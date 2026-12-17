package flow

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// PreviewStore is the orchestrator's view of `flow_previews`. The production
// implementation is *store.Previews; tests pass a fake.
//
// PendingPreviews returns every request without an outcome. FinishPreview
// writes one request's outcome (status, result or error text) only while the
// row is still that request, pending (requested_at unchanged), and reports
// whether it landed; a newer request or a deleted flow is a miss, not an
// error.
type PreviewStore interface {
	PendingPreviews(ctx context.Context) ([]preview.Request, error)
	FinishPreview(ctx context.Context, key flowspec.FlowKey, requestedAt time.Time,
		status preview.Status, result *preview.Result, errMsg string) (landed bool, err error)
}

// previewFinishTimeout bounds the write of a preview's outcome. It runs on a
// context of its own: a pass that completed is recorded even when the
// worker stops right after it.
const previewFinishTimeout = 5 * time.Second

// previewListTimeout bounds the read of the pending requests on each pass.
const previewListTimeout = 5 * time.Second

// WithPreviews makes the Orchestrator run the preview requests of store
// (flow_previews): on every pass, after the flows are reconciled, each
// pending request that is not running yet is started as a one-pass job.
// limits are the deployment settings its stored spec is validated against
// (the loader's). It panics on a nil store, a nil pointer inside the
// interface included: an Orchestrator without previews is one made without
// this option (NoPreviews).
func WithPreviews(store PreviewStore, limits flowspec.Limits) OrchestratorOption {
	if nilPort(store) {
		panic("flow.WithPreviews: the preview store is required (leave the option out for no previews)")
	}
	return func(o *Orchestrator) {
		o.previewStore = store
		o.previewLimits = limits
	}
}

// NoPreviews is the preview store of an Orchestrator made without
// WithPreviews: it holds no request, so no preview runs, and it records no
// outcome.
type NoPreviews struct{}

// PendingPreviews returns no request.
func (NoPreviews) PendingPreviews(context.Context) ([]preview.Request, error) { return nil, nil }

// FinishPreview records nothing (landed false).
func (NoPreviews) FinishPreview(context.Context, flowspec.FlowKey, time.Time, preview.Status, *preview.Result, string) (bool, error) {
	return false, nil
}

// previewJob is one running preview: the request it runs (its requested_at
// is the supersede token), the cancel func that stops it and the channel
// closed when its goroutine has returned.
type previewJob struct {
	requestedAt time.Time
	cancel      context.CancelFunc
	done        chan struct{}
}

// pass is one turn of the orchestrator's loop: reconcile the runners with
// flow_specs, then dispatch the pending previews. A failed flow load does
// not hold the previews back; a pass whose load succeeded moves the
// heartbeat once it is done.
func (o *Orchestrator) pass(ctx context.Context) {
	loaded := o.reconcile(ctx)
	o.dispatchPreviews(ctx)
	if loaded {
		o.beat()
	}
}

// dispatchPreviews starts a job for every pending request that is not
// running yet. The worker learns of a request through the flows_changed
// message the server publishes after it (which triggers a pass at once) and
// through the periodic pass, which also picks up the requests left pending by
// a restart.
//
//   - A request whose job is already running is left alone, so a pass never
//     runs one request twice.
//   - A request that replaced the flow's running one (a later requested_at)
//     supersedes it: the old job is cancelled (its outcome could not land
//     anyway) and a job for the new one starts.
//   - A running job whose request is no longer pending (its flow was deleted,
//     which deletes the row) is cancelled, so it gives its mine slot back.
//
// Only the orchestrator's Run goroutine calls it; previewJobs needs no lock.
func (o *Orchestrator) dispatchPreviews(ctx context.Context) {
	for key, j := range o.previewJobs {
		select {
		case <-j.done:
			delete(o.previewJobs, key)
		default:
		}
	}
	o.previewStopping = slices.DeleteFunc(o.previewStopping, func(j *previewJob) bool {
		select {
		case <-j.done:
			return true
		default:
			return false
		}
	})

	listCtx, cancel := context.WithTimeout(ctx, previewListTimeout)
	reqs, err := o.previewStore.PendingPreviews(listCtx)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("preview dispatch: reading the pending requests failed (retried on the next pass)",
				slog.String("err", err.Error()))
		}
		return
	}

	pending := make(map[flowspec.FlowKey]bool, len(reqs))
	for _, req := range reqs {
		key := flowspec.FlowKey{TenantID: req.TenantID, Name: req.Name}
		pending[key] = true
		if j, ok := o.previewJobs[key]; ok {
			if j.requestedAt.Equal(req.RequestedAt) {
				continue
			}
			j.cancel()
			o.previewStopping = append(o.previewStopping, j)
			slog.Info("preview dispatch: a newer request supersedes the running preview",
				slog.String("tenant_id", key.TenantID),
				slog.String("flow", key.Name),
			)
		}
		o.startPreview(ctx, key, req)
	}
	for key, j := range o.previewJobs {
		if !pending[key] {
			j.cancel()
		}
	}
}

// startPreview starts the job of one request and records it.
func (o *Orchestrator) startPreview(ctx context.Context, key flowspec.FlowKey, req preview.Request) {
	jobCtx, cancel := context.WithCancel(ctx)
	job := &previewJob{requestedAt: req.RequestedAt, cancel: cancel, done: make(chan struct{})}
	o.previewJobs[key] = job
	go func() {
		defer close(job.done)
		defer cancel()
		outcome := o.runPreview(jobCtx, key, req)
		obs.M.Previews.Inc(outcome)
	}()
}

// waitPreviews cancels every running preview job and waits until all have
// returned (shutdown), the superseded ones still returning included. A job
// stopped this way writes nothing, so its request stays pending and a
// restarted worker runs it.
func (o *Orchestrator) waitPreviews() {
	for _, j := range o.previewJobs {
		j.cancel()
	}
	for key, j := range o.previewJobs {
		<-j.done
		delete(o.previewJobs, key)
	}
	for _, j := range o.previewStopping {
		<-j.done
	}
	o.previewStopping = nil
}

// The outcome labels of obs.M.Previews (worker_previews_total in the
// self-hosting guide's Metrics): the preview statuses a job wrote, plus the
// jobs that wrote nothing.
const (
	previewOutcomeSuperseded = "superseded" // the request was replaced or its flow deleted; nothing written
	previewOutcomeDiscarded  = "discarded"  // the job was stopped (a newer request, the flow deleted, shutdown) before it could write
	previewOutcomeWriteError = "write_error"
	previewOutcomePanic      = "panic"
)

// PreviewOutcomes returns every outcome label of worker_previews_total: the
// final preview statuses (preview.Statuses without pending), then
// superseded, discarded, write_error and panic.
func PreviewOutcomes() []string {
	var out []string
	for _, s := range preview.Statuses() {
		if s.Done() {
			out = append(out, s.String())
		}
	}
	return append(out, previewOutcomeSuperseded, previewOutcomeDiscarded, previewOutcomeWriteError, previewOutcomePanic)
}

// runPreview runs one request: one mining pass of its stored spec, then the
// outcome write. It never writes rules, publishes an invalidation or touches
// the flow's run status: it holds no RulesWriter, InvalidationPublisher or
// StatusWriter. It returns the outcome label.
//
//  1. Decode the stored spec with Defaults and Validate it under the
//     orchestrator's limits; a spec that no longer validates is written as
//     `invalid` without mining.
//  2. Take a mine slot (the scheduled runners' MAX_CONCURRENT_MINES), waiting
//     under the job's context; the budget starts once the slot is taken.
//  3. Run the spec's strategy under wall_clock_budget and give the slot back.
//  4. A job stopped meanwhile (superseded, flow deleted, shutdown) writes
//     nothing. A mine error is `timeout` when it wraps the budget deadline,
//     `error` otherwise; a run the budget cut before any rule is `timeout`.
//  5. Otherwise the result: the RunMetrics, the blast-radius guard's verdict
//     (status `guard_tripped` when it trips, else `ok` or `zero_rules`) and
//     the strongest preview.MaxCandidates candidate rules with their support
//     and conversion, among the mined rules the rules writer would accept.
//  6. Write the outcome, guarded by requested_at.
func (o *Orchestrator) runPreview(ctx context.Context, key flowspec.FlowKey, req preview.Request) (outcome string) {
	log := obs.FlowLogger(key.Name, key.TenantID).With(
		slog.String("preview_requested_at", req.RequestedAt.UTC().Format(time.RFC3339Nano)))
	defer func() {
		if rec := recover(); rec != nil {
			log.Error("preview panic", slog.Any("recovered", rec))
			outcome = o.finishPreview(log, key, req, preview.StatusError, nil,
				fmt.Sprintf("the preview pass panicked: %v", rec))
			if outcome != previewOutcomeWriteError && outcome != previewOutcomeSuperseded {
				outcome = previewOutcomePanic
			}
		}
	}()

	spec, err := flowspec.Decode(key, req.Spec)
	if err == nil {
		err = spec.Validate(o.previewLimits)
	}
	if err != nil {
		log.Warn("preview spec does not validate, not run", slog.String("err", err.Error()))
		return o.finishPreview(log, key, req, preview.StatusInvalid, nil,
			"the preview spec does not validate: "+err.Error())
	}
	strat, ok := o.strategies[spec.Strategy]
	if !ok {
		return o.finishPreview(log, key, req, preview.StatusError, nil,
			fmt.Sprintf("no strategy %q is registered", spec.Strategy))
	}

	waitStart := time.Now()
	release, err := o.slots.Acquire(ctx)
	if err != nil {
		log.Info("preview discarded while waiting for a mine slot", slog.String("reason", err.Error()))
		return previewOutcomeDiscarded
	}
	obs.M.FlowRunDuration.ObserveDuration(time.Since(waitStart), "preview_slot_wait")
	defer release() // also covers a panic in the strategy

	budget := spec.WallClockBudget
	if o.previewBudget > 0 {
		budget = o.previewBudget
	}
	runCtx, cancelRun := withBudget(ctx, budget)
	mineStart := time.Now()
	result, err := strat.Run(runCtx, spec)
	cut := runCtx.Err() != nil
	cancelRun()
	release()
	obs.M.FlowRunDuration.ObserveDuration(time.Since(mineStart), "preview_mine")

	if ctx.Err() != nil {
		log.Info("preview discarded: a newer request, a deleted flow or shutdown stopped it",
			slog.String("reason", ctx.Err().Error()))
		return previewOutcomeDiscarded
	}
	if err != nil {
		status := preview.StatusError
		if classifyRunOutcome(err, 0) == runmetrics.RunStatusTimeout {
			status = preview.StatusTimeout
		}
		return o.finishPreview(log, key, req, status, nil, "mine: "+err.Error())
	}
	if cut && len(result.Rules) == 0 {
		return o.finishPreview(log, key, req, preview.StatusTimeout, nil, fmt.Sprintf(
			"mine: time budget (%s) reached before any rule was found: %v",
			spec.WallClockBudget, context.DeadlineExceeded))
	}

	res := previewResult(spec, result, cut)
	status := preview.StatusOK
	switch {
	case res.Guard.Tripped:
		status = preview.StatusGuardTripped
	case classifyRunOutcome(nil, result.Metrics.RulesMined) == runmetrics.RunStatusZeroRules:
		status = preview.StatusZeroRules
	}
	log.Info("preview pass finished",
		slog.String("status", status.String()),
		slog.Int("rules_mined", result.Metrics.RulesMined),
		slog.Int("candidates", res.CandidatesTotal),
		slog.Bool("budget_cut", cut),
		slog.Duration("elapsed", time.Since(mineStart)),
	)
	return o.finishPreview(log, key, req, status, &res, "")
}

// finishPreview writes one request's outcome on a context of its own and
// returns the outcome label: the status written, superseded when the request
// is no longer the flow's pending one, or write_error. A failed write is
// tried once more without the result (status error, naming the failure), so
// a result Postgres refuses does not leave the request pending for ever; if
// that fails too the request stays pending and a later pass runs it again.
func (o *Orchestrator) finishPreview(log *slog.Logger, key flowspec.FlowKey, req preview.Request,
	status preview.Status, res *preview.Result, errMsg string) string {
	write := func(status preview.Status, res *preview.Result, errMsg string) (bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), previewFinishTimeout)
		defer cancel()
		return o.previewStore.FinishPreview(ctx, key, req.RequestedAt, status, res, errMsg)
	}
	landed, err := write(status, res, errMsg)
	if err != nil && res != nil {
		log.Warn("preview result write failed, writing the failure instead", slog.String("err", err.Error()))
		status = preview.StatusError
		landed, err = write(status, nil, "storing the preview result failed: "+err.Error())
	}
	switch {
	case err != nil:
		log.Warn("preview outcome write failed (the request stays pending and runs again on a later pass)",
			slog.String("err", err.Error()))
		return previewOutcomeWriteError
	case !landed:
		log.Info("preview outcome not written: a newer request replaced it or its flow was deleted")
		return previewOutcomeSuperseded
	default:
		return status.String()
	}
}

// previewResult builds the stored result of a completed pass: the metrics,
// whether the budget cut the search, the guard's verdict (CheckGuard, as a
// scheduled run applies it) and the candidates: the mined rules the rules
// writer would accept (rule.ValidateRule against the field table), each with
// its RuleStats when the strategy reported them, ranked strongest first and
// cut to preview.MaxCandidates.
func previewResult(spec flowspec.FlowSpec, result strategy.RunResult, cut bool) preview.Result {
	res := preview.Result{
		Metrics:   result.Metrics,
		BudgetCut: cut,
		Guard:     preview.Guard{Reasons: []string{}},
	}
	if gerr := CheckGuard(spec, result.Metrics); gerr != nil {
		res.Guard.Tripped = true
		for _, r := range gerr.Reasons {
			res.Guard.Reasons = append(res.Guard.Reasons, string(r))
		}
		res.Guard.Message = gerr.Error()
	}

	withStats := len(result.Stats) == len(result.Rules)
	cands := make([]preview.Candidate, 0, len(result.Rules))
	for i := range result.Rules {
		r := result.Rules[i]
		if err := rule.ValidateRule(&r, fields.IsPredicateField); err != nil {
			continue
		}
		c := preview.Candidate{Method: r.Method, Predicates: r.Predicates, Description: r.Description}
		if withStats {
			c.Support, c.Conversion = result.Stats[i].Support, result.Stats[i].Conversion
		}
		cands = append(cands, c)
	}
	res.CandidatesTotal = len(cands)
	res.Candidates = preview.Top(cands, preview.MaxCandidates)
	return res
}

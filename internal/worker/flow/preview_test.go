package flow

// The preview dispatcher (ARCHITECTURE 3.17, 4.19): one pass of a stored
// preview spec, under the runners' mine slots, whose outcome is written to
// flow_previews only, guarded by requested_at.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// finishCall is one recorded FinishPreview.
type finishCall struct {
	key         flowspec.FlowKey
	requestedAt time.Time
	status      preview.Status
	result      *preview.Result
	errMsg      string
}

// fakePreviewStore holds pending requests the way flow_previews does: a
// FinishPreview lands only on a pending request with the same requested_at,
// which it then removes from the pending set.
type fakePreviewStore struct {
	mu        sync.Mutex
	pending   []preview.Request
	finished  []finishCall
	listErr   error
	finishErr []error // returned by the next FinishPreview calls, in order
	lists     int
}

func (s *fakePreviewStore) PendingPreviews(context.Context) ([]preview.Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists++
	if s.listErr != nil {
		return nil, s.listErr
	}
	return append([]preview.Request(nil), s.pending...), nil
}

func (s *fakePreviewStore) FinishPreview(_ context.Context, key flowspec.FlowKey, requestedAt time.Time,
	status preview.Status, result *preview.Result, errMsg string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finished = append(s.finished, finishCall{key, requestedAt, status, result, errMsg})
	if len(s.finishErr) > 0 {
		err := s.finishErr[0]
		s.finishErr = s.finishErr[1:]
		if err != nil {
			return false, err
		}
	}
	for i, r := range s.pending {
		if r.TenantID == key.TenantID && r.Name == key.Name && r.RequestedAt.Equal(requestedAt) {
			s.pending = append(s.pending[:i], s.pending[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (s *fakePreviewStore) set(reqs ...preview.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = reqs
}

func (s *fakePreviewStore) Finished() []finishCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]finishCall(nil), s.finished...)
}

// waitFinished waits until n outcomes were written.
func (s *fakePreviewStore) waitFinished(t *testing.T, n int) []finishCall {
	t.Helper()
	require.Eventually(t, func() bool { return len(s.Finished()) >= n }, 5*time.Second, 5*time.Millisecond,
		"want %d preview outcome writes", n)
	return s.Finished()
}

// stratFunc is a strategy built from a function.
type stratFunc func(ctx context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error)

func (f stratFunc) Run(ctx context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	return f(ctx, spec)
}

// heldPreviewStrategy reports each Run on entered and blocks until release
// or until its context ends (it then returns ctx.Err()).
type heldPreviewStrategy struct {
	entered chan flowspec.FlowSpec
	release chan struct{}
	result  strategy.RunResult
}

func newHeldPreviewStrategy(result strategy.RunResult) *heldPreviewStrategy {
	return &heldPreviewStrategy{entered: make(chan flowspec.FlowSpec, 8), release: make(chan struct{}), result: result}
}

func (s *heldPreviewStrategy) Run(ctx context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	s.entered <- spec
	select {
	case <-s.release:
		return s.result, nil
	case <-ctx.Done():
		return strategy.RunResult{}, ctx.Err()
	}
}

func (s *heldPreviewStrategy) waitEntered(t *testing.T) flowspec.FlowSpec {
	t.Helper()
	select {
	case spec := <-s.entered:
		return spec
	case <-time.After(5 * time.Second):
		t.Fatal("the preview strategy was not called")
		return flowspec.FlowSpec{}
	}
}

var previewLimits = flowspec.Limits{RetentionDays: 30}

// previewRequest is a pending request whose canonical spec is the minimal
// login flow with the given extra keys (validated under previewLimits).
func previewRequest(t *testing.T, tenant, name string, at time.Time, extra string) preview.Request {
	t.Helper()
	key := flowspec.FlowKey{TenantID: tenant, Name: name}
	raw := `{"method":"login","target_method":"signup_verified","included_fields":["gpu_renderer","timezone"]` + extra + `}`
	_, canonical, err := flowspec.DecodeAndValidate(key, []byte(raw), previewLimits)
	require.NoError(t, err, raw)
	return preview.Request{TenantID: tenant, Name: name, RequestedAt: at, Spec: canonical}
}

// previewMetrics pass the guard of the default spec (base conversion 0.5,
// a tenth of the events blocked).
func previewMetrics(rulesMined int) runmetrics.RunMetrics {
	return runmetrics.RunMetrics{
		Strategy:          "eclat",
		RowsTotal:         1000,
		EventsByMethod:    map[string]int64{"login": 667, "signup_verified": 333},
		BaseConversion:    f64(0.5),
		RulesMined:        rulesMined,
		PredictionIfBlock: runmetrics.BlockPrediction{BlockedEvents: 100, BlockedFraction: 0.1},
		SampleRate:        1,
	}
}

// minedRules are n valid rules on timezone, with stats of falling support.
func minedRules(n int) ([]rule.Rule, []strategy.RuleStats) {
	rules := make([]rule.Rule, n)
	stats := make([]strategy.RuleStats, n)
	for i := range rules {
		rules[i] = rule.Rule{
			RuleType: rule.RuleTypeAuto, TenantID: "acme", Method: "login",
			Description: fmt.Sprintf("auto:signup timezone=tz-%03d", i),
			Predicates:  map[string]rule.Predicate{"timezone": {Operator: rule.OpEqual, Value: fmt.Sprintf("tz-%03d", i)}},
			Action:      rule.ActionDryRunBlock, Priority: 20, SourceFlow: "signup",
		}
		stats[i] = strategy.NewRuleStats(int64(1000-i), 0)
	}
	return rules, stats
}

// previewOrchestrator is an orchestrator with no flows, recording ports, and
// the fake preview store.
type previewRig struct {
	o        *Orchestrator
	store    *fakePreviewStore
	rules    *fakeRulesWriter
	notifier *fakeNotifier
	status   *fakeStatusWriter
}

func newPreviewRig(strat strategy.Strategy, opts ...OrchestratorOption) *previewRig {
	r := &previewRig{store: &fakePreviewStore{}, rules: &fakeRulesWriter{}, notifier: &fakeNotifier{}, status: &fakeStatusWriter{}}
	opts = append([]OrchestratorOption{WithPreviews(r.store, previewLimits)}, opts...)
	r.o = NewOrchestrator(&fakeFlowLoader{}, bothRegistry(strat), r.rules, r.notifier, r.status, time.Hour, opts...)
	noJitter(r.o)
	return r
}

// assertWroteNothingElse: a preview never writes rules, publishes an
// invalidation or writes a run status.
func (r *previewRig) assertWroteNothingElse(t *testing.T) {
	t.Helper()
	assert.Empty(t, r.rules.upsertCalls(), "no rules UPSERT")
	assert.Empty(t, r.rules.Deletes(), "no cascade")
	assert.Empty(t, r.notifier.Messages(), "no invalidation")
	assert.Empty(t, r.status.Calls(), "no run status")
	assert.Empty(t, r.status.InvalidCalls(), "no invalid mark")
}

// TestPreview_OnePassResult: a pending request runs once through its spec's
// strategy (with the override the request carries) and writes its outcome
// only: status ok, the metrics, the guard's verdict, the candidate count and
// the strongest 50 candidates with their support and conversion. Nothing else
// is written, and the job is counted.
func TestPreview_OnePassResult(t *testing.T) {
	rules, stats := minedRules(60)
	var mu sync.Mutex
	var seen []flowspec.FlowSpec
	strat := stratFunc(func(_ context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
		mu.Lock()
		seen = append(seen, spec)
		mu.Unlock()
		// Hand them over weakest first: the result ranks them.
		r := make([]rule.Rule, len(rules))
		st := make([]strategy.RuleStats, len(stats))
		for i := range rules {
			r[len(rules)-1-i], st[len(stats)-1-i] = rules[i], stats[i]
		}
		return strategy.RunResult{Rules: r, Stats: st, Metrics: previewMetrics(60)}, nil
	})
	rig := newPreviewRig(strat)
	at := time.Unix(1700000000, 123000).UTC()
	req := previewRequest(t, "acme", "pv-onepass", at, `,"conversion_threshold":0.01`)
	rig.store.set(req)
	before := obs.M.Previews.Get("ok")

	rig.o.dispatchPreviews(t.Context())
	calls := rig.store.waitFinished(t, 1)
	rig.o.waitPreviews()

	require.Len(t, calls, 1)
	c := calls[0]
	assert.Equal(t, flowspec.FlowKey{TenantID: "acme", Name: "pv-onepass"}, c.key)
	assert.True(t, at.Equal(c.requestedAt), "the write is guarded by the request's requested_at")
	assert.Equal(t, preview.StatusOK, c.status)
	assert.Empty(t, c.errMsg)
	require.NotNil(t, c.result)
	assert.Equal(t, previewMetrics(60), c.result.Metrics)
	assert.False(t, c.result.BudgetCut)
	assert.False(t, c.result.Guard.Tripped)
	assert.Equal(t, []string{}, c.result.Guard.Reasons)
	assert.Equal(t, 60, c.result.CandidatesTotal)
	require.Len(t, c.result.Candidates, preview.MaxCandidates)
	for i, cand := range c.result.Candidates {
		assert.Equal(t, int64(1000-i), cand.Support, "strongest first")
		require.NotNil(t, cand.Conversion)
		assert.Equal(t, 0.0, *cand.Conversion)
		assert.Equal(t, "login", cand.Method)
		assert.Equal(t, fmt.Sprintf("tz-%03d", i), cand.Predicates["timezone"].Value)
	}

	mu.Lock()
	require.Len(t, seen, 1, "one pass")
	assert.Equal(t, 0.01, seen[0].ConversionThreshold, "the request's spec, override included")
	assert.Equal(t, "pv-onepass", seen[0].Name)
	mu.Unlock()
	rig.assertWroteNothingElse(t)
	assert.Equal(t, before+1, obs.M.Previews.Get("ok"))
}

// TestPreview_Statuses: the outcome is the status a scheduled run of the
// spec would end with. A tripped guard is reported (status guard_tripped,
// the reasons and message, the candidates still listed) and enforces
// nothing; zero rules is zero_rules; a mine error is error and a deadline
// timeout, both without a result.
func TestPreview_Statuses(t *testing.T) {
	rules, stats := minedRules(3)
	tripped := previewMetrics(3)
	tripped.PredictionIfBlock.BlockedFraction = 0.9
	cases := []struct {
		name    string
		result  strategy.RunResult
		err     error
		status  preview.Status
		reasons []string
		errText string
	}{
		{"guard", strategy.RunResult{Rules: rules, Stats: stats, Metrics: tripped}, nil,
			preview.StatusGuardTripped, []string{"blocked_fraction"}, ""},
		{"zero", strategy.RunResult{Metrics: previewMetrics(0)}, nil, preview.StatusZeroRules, []string{}, ""},
		{"error", strategy.RunResult{}, errors.New("clickhouse down"), preview.StatusError, nil, "mine: clickhouse down"},
		{"timeout", strategy.RunResult{}, fmt.Errorf("load: %w", context.DeadlineExceeded), preview.StatusTimeout, nil, "mine: load"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			strat := stratFunc(func(context.Context, flowspec.FlowSpec) (strategy.RunResult, error) { return tc.result, tc.err })
			rig := newPreviewRig(strat)
			rig.store.set(previewRequest(t, "acme", "pv-"+tc.name, time.Unix(1700000000, 0), ""))
			rig.o.dispatchPreviews(t.Context())
			c := rig.store.waitFinished(t, 1)[0]
			rig.o.waitPreviews()
			assert.Equal(t, tc.status, c.status)
			if tc.errText != "" {
				assert.Nil(t, c.result)
				assert.Contains(t, c.errMsg, tc.errText)
				return
			}
			require.NotNil(t, c.result)
			assert.Equal(t, tc.reasons, c.result.Guard.Reasons)
			assert.Equal(t, len(tc.reasons) > 0, c.result.Guard.Tripped)
			if c.result.Guard.Tripped {
				assert.Contains(t, c.result.Guard.Message, "max_blocked_fraction")
				assert.Len(t, c.result.Candidates, 3, "the candidates are still listed")
			}
			rig.assertWroteNothingElse(t)
		})
	}
}

// TestPreview_BudgetCut: wall_clock_budget bounds the pass. A cut search
// that found rules is ok with budget_cut set; one that found none is
// timeout.
func TestPreview_BudgetCut(t *testing.T) {
	rules, stats := minedRules(2)
	for _, withRules := range []bool{true, false} {
		strat := stratFunc(func(ctx context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
			<-ctx.Done()
			if !withRules {
				return strategy.RunResult{Metrics: previewMetrics(0)}, nil
			}
			return strategy.RunResult{Rules: rules, Stats: stats, Metrics: previewMetrics(2)}, nil
		})
		rig := newPreviewRig(strat)
		rig.o.previewBudget = 20 * time.Millisecond
		rig.store.set(previewRequest(t, "acme", "pv-cut", time.Unix(1700000000, 0), ""))
		rig.o.dispatchPreviews(t.Context())
		c := rig.store.waitFinished(t, 1)[0]
		rig.o.waitPreviews()
		if withRules {
			assert.Equal(t, preview.StatusOK, c.status)
			require.NotNil(t, c.result)
			assert.True(t, c.result.BudgetCut)
			assert.Len(t, c.result.Candidates, 2)
		} else {
			assert.Equal(t, preview.StatusTimeout, c.status)
			assert.Nil(t, c.result)
			assert.Contains(t, c.errMsg, "time budget")
		}
	}
}

// TestPreview_InvalidSpecIsNotRun: a stored preview spec that no longer
// validates under the worker's limits is written invalid, naming the issue,
// without mining.
func TestPreview_InvalidSpecIsNotRun(t *testing.T) {
	strat := &fakeStrategy{}
	rig := newPreviewRig(strat)
	rig.o.previewLimits = flowspec.Limits{RetentionDays: 3} // below the 96h window
	rig.store.set(previewRequest(t, "acme", "pv-invalid", time.Unix(1700000000, 0), ""))
	rig.o.dispatchPreviews(t.Context())
	c := rig.store.waitFinished(t, 1)[0]
	rig.o.waitPreviews()
	assert.Equal(t, preview.StatusInvalid, c.status)
	assert.Contains(t, c.errMsg, "analysis_window")
	assert.Nil(t, c.result)
	assert.Empty(t, strat.Calls(), "not mined")

	// A spec that does not decode at all is invalid too.
	rig = newPreviewRig(strat)
	rig.store.set(preview.Request{TenantID: "acme", Name: "pv-garbage", RequestedAt: time.Unix(1, 0), Spec: []byte(`{"bogus":1}`)})
	rig.o.dispatchPreviews(t.Context())
	c = rig.store.waitFinished(t, 1)[0]
	rig.o.waitPreviews()
	assert.Equal(t, preview.StatusInvalid, c.status)
	assert.Contains(t, c.errMsg, "bogus")
}

// TestPreview_SharesTheMineSlots: a preview pass takes a slot of the
// process-wide MAX_CONCURRENT_MINES bound like a scheduled run: with the
// only slot taken it waits, and mines once the slot is free.
func TestPreview_SharesTheMineSlots(t *testing.T) {
	held := newHeldPreviewStrategy(strategy.RunResult{Metrics: previewMetrics(0)})
	slots := NewMineSlots(1)
	rig := newPreviewRig(held, WithMineSlots(slots))
	release, err := slots.Acquire(t.Context()) // a scheduled run mining
	require.NoError(t, err)

	rig.store.set(previewRequest(t, "acme", "pv-slots", time.Unix(1700000000, 0), ""))
	rig.o.dispatchPreviews(t.Context())
	select {
	case <-held.entered:
		t.Fatal("the preview mined without a free slot")
	case <-time.After(100 * time.Millisecond):
	}
	release()
	held.waitEntered(t)
	assert.Equal(t, 1, slots.InFlight(), "the preview holds the slot while it mines")
	close(held.release)
	c := rig.store.waitFinished(t, 1)[0]
	rig.o.waitPreviews()
	assert.Equal(t, preview.StatusZeroRules, c.status)
	assert.Equal(t, 0, slots.InFlight(), "and gives it back")
}

// TestPreview_RunsOnceSupersededAndDeleted: a pass never runs a request
// twice while it runs; a newer request of the flow cancels the running pass
// (which writes nothing) and runs instead; a request that is no longer
// pending (its flow was deleted) cancels its pass.
func TestPreview_RunsOnceSupersededAndDeleted(t *testing.T) {
	held := newHeldPreviewStrategy(strategy.RunResult{Metrics: previewMetrics(0)})
	rig := newPreviewRig(held)
	ctx := t.Context()
	first := previewRequest(t, "acme", "pv-sup", time.Unix(1700000000, 0), `,"conversion_threshold":0.1`)
	rig.store.set(first)

	rig.o.dispatchPreviews(ctx)
	held.waitEntered(t)
	rig.o.dispatchPreviews(ctx)
	rig.o.dispatchPreviews(ctx)
	select {
	case <-held.entered:
		t.Fatal("a running request was started again")
	case <-time.After(50 * time.Millisecond):
	}

	second := previewRequest(t, "acme", "pv-sup", time.Unix(1700000001, 0), `,"conversion_threshold":0.2`)
	rig.store.set(second)
	rig.o.dispatchPreviews(ctx)
	spec := held.waitEntered(t)
	assert.Equal(t, 0.2, spec.ConversionThreshold, "the newer request runs")
	close(held.release)
	calls := rig.store.waitFinished(t, 1)
	rig.o.waitPreviews()
	require.Len(t, calls, 1, "the superseded pass wrote nothing")
	assert.True(t, second.RequestedAt.Equal(calls[0].requestedAt))

	// A deleted flow: its pending row is gone, the running pass stops.
	held2 := newHeldPreviewStrategy(strategy.RunResult{})
	rig = newPreviewRig(held2)
	rig.store.set(previewRequest(t, "acme", "pv-del", time.Unix(1700000000, 0), ""))
	rig.o.dispatchPreviews(ctx)
	held2.waitEntered(t)
	rig.store.set()
	before := obs.M.Previews.Get("discarded")
	rig.o.dispatchPreviews(ctx)
	rig.o.waitPreviews()
	assert.Empty(t, rig.store.Finished())
	assert.Equal(t, before+1, obs.M.Previews.Get("discarded"))
}

// TestPreview_WaitIncludesTheSupersededJob: a job a newer request
// superseded is cancelled and leaves previewJobs, but a stopped worker
// still waits for it to return (its strategy may take a while to see the
// cancel), so no preview goroutine outlives Run and its outcome is counted
// before the wait ends.
func TestPreview_WaitIncludesTheSupersededJob(t *testing.T) {
	entered := make(chan flowspec.FlowSpec, 2)
	releaseFirst := make(chan struct{})
	var calls atomic.Int32
	strat := stratFunc(func(_ context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
		entered <- spec
		if calls.Add(1) == 1 {
			<-releaseFirst // slow to see its cancel
		}
		return strategy.RunResult{Metrics: previewMetrics(0)}, nil
	})
	rig := newPreviewRig(strat)
	ctx := t.Context()
	rig.store.set(previewRequest(t, "acme", "pv-slow", time.Unix(1700000000, 0), ""))
	rig.o.dispatchPreviews(ctx)
	<-entered
	second := previewRequest(t, "acme", "pv-slow", time.Unix(1700000001, 0), `,"conversion_threshold":0.2`)
	rig.store.set(second)
	rig.o.dispatchPreviews(ctx)
	<-entered
	rig.store.waitFinished(t, 1)

	discarded := obs.M.Previews.Get(previewOutcomeDiscarded)
	waited := make(chan struct{})
	go func() {
		rig.o.waitPreviews()
		close(waited)
	}()
	select {
	case <-waited:
		t.Fatal("waitPreviews returned while the superseded job was still running")
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseFirst)
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("waitPreviews did not return once the superseded job ended")
	}
	assert.Equal(t, discarded+1, obs.M.Previews.Get(previewOutcomeDiscarded), "the superseded job is counted discarded before the wait ends")
	assert.Empty(t, rig.o.previewStopping)
	calls2 := rig.store.Finished()
	require.Len(t, calls2, 1, "only the newer request wrote its outcome")
	assert.True(t, second.RequestedAt.Equal(calls2[0].requestedAt))
}

// TestPreview_ShutdownLeavesTheRequestPending: stopping the worker stops a
// running pass without a write, so the request stays pending for the next
// worker; Run waits for the job.
func TestPreview_ShutdownLeavesTheRequestPending(t *testing.T) {
	held := newHeldPreviewStrategy(strategy.RunResult{})
	rig := newPreviewRig(held)
	rig.store.set(previewRequest(t, "acme", "pv-shutdown", time.Unix(1700000000, 0), ""))
	stop := startOrchestrator(t, rig.o)
	held.waitEntered(t)
	stop()
	assert.Empty(t, rig.store.Finished())
	assert.Empty(t, rig.o.previewJobs, "Run returned after the job")
}

// TestPreview_LearnsOfRequestsOnEveryPass: the first pass runs the requests
// left pending (a restart), and a flows_changed message runs a new request
// at once, without waiting for the periodic pass.
func TestPreview_LearnsOfRequestsOnEveryPass(t *testing.T) {
	strat := stratFunc(func(context.Context, flowspec.FlowSpec) (strategy.RunResult, error) {
		return strategy.RunResult{Metrics: previewMetrics(0)}, nil
	})
	changes := make(chan string, 1)
	rig := newPreviewRig(strat, WithFlowsChanged(changes))
	rig.store.set(previewRequest(t, "acme", "pv-boot", time.Unix(1700000000, 0), ""))
	startOrchestrator(t, rig.o)
	rig.store.waitFinished(t, 1)

	rig.store.set(previewRequest(t, "acme", "pv-new", time.Unix(1700000005, 0), ""))
	changes <- "acme:pv-new"
	calls := rig.store.waitFinished(t, 2)
	assert.Equal(t, "pv-new", calls[1].key.Name)
}

// TestPreview_FailedWrites: a result the store refuses is replaced by an
// error outcome naming the failure; when that fails too the request stays
// pending and a later pass runs it again. A failed read of the pending
// requests starts nothing.
func TestPreview_FailedWrites(t *testing.T) {
	var runs int
	var mu sync.Mutex
	strat := stratFunc(func(context.Context, flowspec.FlowSpec) (strategy.RunResult, error) {
		mu.Lock()
		runs++
		mu.Unlock()
		return strategy.RunResult{Metrics: previewMetrics(0)}, nil
	})
	rig := newPreviewRig(strat)
	rig.store.finishErr = []error{errors.New("jsonb says no")}
	rig.store.set(previewRequest(t, "acme", "pv-write", time.Unix(1700000000, 0), ""))
	rig.o.dispatchPreviews(t.Context())
	calls := rig.store.waitFinished(t, 2)
	rig.o.waitPreviews()
	assert.Equal(t, preview.StatusZeroRules, calls[0].status)
	assert.Equal(t, preview.StatusError, calls[1].status)
	assert.Nil(t, calls[1].result)
	assert.Contains(t, calls[1].errMsg, "jsonb says no")

	rig = newPreviewRig(strat)
	rig.store.finishErr = []error{errors.New("pg down"), errors.New("pg down")}
	rig.store.set(previewRequest(t, "acme", "pv-retry", time.Unix(1700000000, 0), ""))
	before := obs.M.Previews.Get("write_error")
	rig.o.dispatchPreviews(t.Context())
	rig.store.waitFinished(t, 2)
	rig.o.waitPreviews()
	assert.Equal(t, before+1, obs.M.Previews.Get("write_error"))
	rig.o.dispatchPreviews(t.Context())
	calls = rig.store.waitFinished(t, 3)
	rig.o.waitPreviews()
	assert.Equal(t, preview.StatusZeroRules, calls[2].status, "the still-pending request ran again and landed")

	rig = newPreviewRig(strat)
	rig.store.listErr = errors.New("pg down")
	rig.store.set(previewRequest(t, "acme", "pv-list", time.Unix(1700000000, 0), ""))
	rig.o.dispatchPreviews(t.Context())
	assert.Empty(t, rig.o.previewJobs)
	assert.Empty(t, rig.store.Finished())
}

// TestPreview_Panic: a strategy that panics ends the preview with an error
// outcome; the worker goes on.
func TestPreview_Panic(t *testing.T) {
	strat := stratFunc(func(context.Context, flowspec.FlowSpec) (strategy.RunResult, error) { panic("boom") })
	slots := NewMineSlots(1)
	rig := newPreviewRig(strat, WithMineSlots(slots))
	rig.store.set(previewRequest(t, "acme", "pv-panic", time.Unix(1700000000, 0), ""))
	before := obs.M.Previews.Get("panic")
	rig.o.dispatchPreviews(t.Context())
	c := rig.store.waitFinished(t, 1)[0]
	rig.o.waitPreviews()
	assert.Equal(t, preview.StatusError, c.status)
	assert.Contains(t, c.errMsg, "panicked")
	assert.Equal(t, before+1, obs.M.Previews.Get("panic"))
	assert.Equal(t, 0, slots.InFlight(), "the slot is given back")
}

// TestPreviewResult_Candidates: the candidates are the mined rules the rules
// writer would accept (a rule on an unknown field is left out and not
// counted), each with its stats; a strategy that reports no stats gives
// support 0 and a null conversion.
func TestPreviewResult_Candidates(t *testing.T) {
	spec := validFlowSpec("pv", flowspec.StrategyEclat)
	rules, stats := minedRules(3)
	rules[1].Predicates = map[string]rule.Predicate{"not_a_field": {Operator: rule.OpEqual, Value: "x"}}
	res := previewResult(spec, strategy.RunResult{Rules: rules, Stats: stats, Metrics: previewMetrics(3)}, false)
	assert.Equal(t, 2, res.CandidatesTotal)
	require.Len(t, res.Candidates, 2)
	assert.Equal(t, int64(1000), res.Candidates[0].Support)
	assert.Equal(t, int64(998), res.Candidates[1].Support)

	res = previewResult(spec, strategy.RunResult{Rules: rules[:1], Metrics: previewMetrics(1)}, false)
	require.Len(t, res.Candidates, 1)
	assert.Zero(t, res.Candidates[0].Support)
	assert.Nil(t, res.Candidates[0].Conversion)

	res = previewResult(spec, strategy.RunResult{Metrics: previewMetrics(0)}, false)
	assert.NotNil(t, res.Candidates, "an empty list, never null")
	assert.Empty(t, res.Candidates)
}

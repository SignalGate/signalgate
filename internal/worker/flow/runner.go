package flow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// persistTimeout bounds saving (UpsertAutoRules, including its post-commit
// prune) and publishing (PublishInvalidation) together, as one context; the
// WallClockBudget covers mining only (see runCycle). It is
// flowspec.PersistWindow: the flow-spec validation requires
// WallClockBudget + PersistWindow < Schedule, so a maxed-out run (mine for the
// full budget, then save) still finishes before the next tick fires.
const persistTimeout = flowspec.PersistWindow

// statusWriteTimeout bounds the fire-and-forget run-status write.
const statusWriteTimeout = 5 * time.Second

// defaultFirstTickDelay is the runner's fallback first-tick delay when no
// firstTickDelay is injected. It is deterministic: in production the
// Orchestrator injects a per-flow closure computed from
// PhaseOffset(tenant, flow, period) (see first_tick.go), so the whole ticker
// series phase-aligns to the wall clock and runners spread out without any
// randomness in the first-tick path. A runner constructed without that
// injection (no orchestrator) simply fires immediately.
func defaultFirstTickDelay(_ time.Duration) time.Duration {
	return 0
}

// RulesWriter is the runner's view of the rules-table writer. The
// production implementation is *store.Rules; tests can substitute a fake.
//
// UpsertAutoRules is the per-cycle write path: bulk UPSERT keyed by
// (rule_type, tenant_id, method, predicates, source_flow) plus a
// post-commit prune of expired rows. The rules are written with the action
// and priority of the flow's row as it is at write time, not of the run's
// snapshot, so a PATCH {action} made while the run mined is never reverted.
// When that row is gone, paused or no longer has the spec's method, it
// writes nothing and returns an error wrapping flowspec.ErrFlowNotEnabled;
// the runner then discards the run.
//
// ExtendAutoRules is the write of a run the blast-radius guard stopped on
// blocked_fraction alone: it stores none of the run's rules, but moves the
// expiry of the flow's live auto rules the run mined again (the UPSERT
// identity) to now + rule_lifespan, never past 24 hours after the row's
// updated_at (the last UPSERT of the row, or the last change of the
// flow's action) and never earlier than it was. Soft-deleted and expired
// rows stay as they are, and nothing but the expiry changes. It returns
// the number of rows it changed; it reads the flow row as UpsertAutoRules
// does and, without one, changes nothing and returns an error wrapping
// flowspec.ErrFlowNotEnabled.
//
// DeleteBySourceFlow is the cascade-delete path called by the
// Orchestrator when a flow is removed from `flow_specs`: every
// auto-rule that flow ever emitted, scoped to a single tenant, is wiped
// in one statement. The tenant_id arg is mandatory for correctness: two
// tenants may share a flow name, so scoping by name alone would
// cross-wipe. Returns the number of rows deleted so the caller can decide
// whether the invalidation publish is worth doing.
type RulesWriter interface {
	UpsertAutoRules(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) error
	ExtendAutoRules(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) (int64, error)
	DeleteBySourceFlow(ctx context.Context, tenantID, flowName string) (int64, error)
}

// InvalidationPublisher is the runner's view of the Valkey publisher. The
// production implementation is *store.Notifier, and store.NoPublisher for a
// worker without Valkey (dev mode); tests can substitute a fake. Never nil.
//
// PublishFull sends the full-reload message (rule.FullReloadMessage) on the
// rule_invalidation channel. Use it instead of PublishInvalidation(ctx, "*",
// ""), which formats a partition message that does not trigger a full
// reload.
type InvalidationPublisher interface {
	PublishInvalidation(ctx context.Context, tenantID, method string)
	PublishFull(ctx context.Context)
}

// StatusWriter is the worker's view of the flow-spec run-status write path.
// The production implementation is *store.FlowStatus. Tests can substitute a
// fake. Never nil.
//
// UpdateRunStatusWithMetrics is fire-and-forget: a failure must never
// propagate to the tick loop. The caller logs the error and continues.
//
// metricsJSON carries the run's marshalled runmetrics.RunMetrics when the
// status replaces last_run_metrics (runmetrics.RunStatus.WritesMetrics: ok,
// zero_rules, guard_tripped), and nil otherwise (error and timeout leave
// last_run_metrics unchanged).
//
// Status values are the runmetrics.RunStatus vocabulary:
//   - "ok":         the strategy ran, UpsertAutoRules succeeded, ≥1 rule.
//   - "zero_rules": the run succeeded but the strategy emitted zero rules
//     (a success with valid metrics).
//   - "timeout":    the budget ran out before any rule was found, or inside
//     the strategy's own I/O (an error wrapping context.DeadlineExceeded).
//   - "error":      any other mine error, or a failed save.
//   - "guard_tripped": the blast-radius guard refused the run's rules
//     (CheckGuard); none of them was saved, errMsg names the condition, and
//     the metrics are written. A trip on blocked_fraction alone also tried
//     to extend the flow's live rules the run mined again
//     (RulesWriter.ExtendAutoRules), and the status is guard_tripped
//     whether that write succeeded, failed or was refused.
//
// A discarded run (the runner stopped while it ran, or the flow was paused
// or deleted before its rules were written) writes nothing.
//
// MarkInvalid is the orchestrator's write for a stored spec that no longer
// validates (status "invalid"); it is guarded by the row's updated_at and
// reports whether a row was marked. The orchestrator calls it only once the
// flow's runner has exited, so no run's status write can land after it.
type StatusWriter interface {
	UpdateRunStatusWithMetrics(ctx context.Context, tenantID, name, status, errMsg string, metricsJSON []byte) error
	MarkInvalid(ctx context.Context, tenantID, name, errMsg string, specUpdatedAt time.Time) (marked bool, err error)
}

// Runner executes one flow, on its stored schedule, until context
// cancellation. Each tick goes through:
//
//	take a mine slot → Mine (Strategy.Run) → give the slot back →
//	blast-radius guard (CheckGuard) →
//	UpsertAutoRules (PG txn + post-commit prune) → PublishInvalidation (Valkey, best effort)
//
// (after a trip on blocked_fraction alone, ExtendAutoRules in place of
// UpsertAutoRules, then PublishInvalidation when it changed a row) and then,
// fire-and-forget, the run-status write (none for a discarded run).
//
// The Strategy abstracts where the mining happens (in-process for ECLAT,
// pushed-into-CH for Cube). The Runner doesn't know or care.
//
// Hot-swap of FlowSpec
// --------------------
// `spec` is an `atomic.Pointer[flowspec.FlowSpec]` so the orchestrator's
// reconcile loop can swap it without coordinating with the runner. Each
// `tick()` snapshots the pointer ONCE at entry and threads the snapshot
// through `runOnce()` and the strategy. This guarantees:
//
//   - An in-flight tick uses the spec it started with — no torn reads
//     between e.g. WallClockBudget and RuleLifespan.
//   - The next tick (after the current one returns) picks up the new
//     spec naturally.
type Runner struct {
	spec     atomic.Pointer[flowspec.FlowSpec]
	Strategy strategy.Strategy
	Rules    RulesWriter
	Notifier InvalidationPublisher

	// StatusWriter persists last_run_at / last_run_status / last_error to
	// flow_specs after each tick. Never nil.
	StatusWriter StatusWriter

	// slots bounds the mining runs in flight across the process
	// (MAX_CONCURRENT_MINES). The Orchestrator sets its shared MineSlots on
	// every runner it spawns; nil (a runner built with NewRunner alone)
	// means no bound.
	slots *MineSlots

	// firstTickDelay controls the delay before the first scheduled tick.
	// NewRunner sets the deterministic defaultFirstTickDelay (0); in
	// production the Orchestrator replaces it with the phase-aligned
	// PhaseOffset closure, and tests set a fixed (or zero) function. Never nil
	// after NewRunner.
	firstTickDelay func(schedule time.Duration) time.Duration

	// fastFirstTick makes Run mine once at once, before it waits for the
	// phase instant: the Orchestrator sets it for a flow created or enabled
	// less than FastFirstTickWindow ago. Set before Run starts.
	fastFirstTick bool
}

// NewRunner constructs a Runner with the initial spec stored atomically.
// Use this rather than a struct literal so callers can't forget the
// initial Store and end up with a nil-pointer deref on the first tick.
// Every port is required (store.NoPublisher stands in for a missing
// Valkey); it panics on a nil port, a nil pointer inside an interface
// included.
func NewRunner(initial flowspec.FlowSpec, strat strategy.Strategy, rules RulesWriter, notifier InvalidationPublisher, sw StatusWriter) *Runner {
	if nilPort(strat) || nilPort(rules) || nilPort(notifier) || nilPort(sw) {
		panic("flow.NewRunner: every port is required (wire store.NoPublisher for a worker without Valkey)")
	}
	r := &Runner{
		Strategy:       strat,
		Rules:          rules,
		Notifier:       notifier,
		StatusWriter:   sw,
		firstTickDelay: defaultFirstTickDelay,
	}
	r.spec.Store(&initial)
	return r
}

// Spec returns the current FlowSpec snapshot. Lock-free; safe to call
// from any goroutine. Returned by value so the caller can't mutate the
// underlying pointer.
func (r *Runner) Spec() flowspec.FlowSpec {
	return *r.spec.Load()
}

// UpdateSpec atomically replaces the runner's FlowSpec. Called by the
// orchestrator's reconcile loop when flow_specs row was edited. The
// in-flight tick (if any) is unaffected — it captured a snapshot at
// entry. The next tick observes the new spec.
func (r *Runner) UpdateSpec(s flowspec.FlowSpec) {
	r.spec.Store(&s)
}

// Run loops forever (until ctx is cancelled), running one tick per schedule
// period. Errors from a single run are logged and counted; they never
// terminate the loop.
//
// With fastFirstTick set, Run mines once at once. Then the first scheduled
// run is delayed by firstTickDelay(schedule): in production a deterministic,
// phase-aligned offset (PhaseOffset, injected by the Orchestrator per flow)
// that spreads simultaneous first ticks when many runners are spawned at once
// (on every restart, for example). If ctx is cancelled during that delay, Run
// returns immediately. Subsequent runs respect Schedule.
//
// The ticker period is the schedule of the spec the runner was spawned with:
// a change to `schedule` (or `strategy`) respawns the runner (see the
// Orchestrator), every other field is hot-swapped and read by the next tick.
func (r *Runner) Run(ctx context.Context) error {
	initial := r.Spec()
	log := obs.FlowLogger(initial.Name, initial.TenantID)
	log.Info("flow runner started",
		slog.String("method", initial.Method),
		slog.String("target_method", initial.TargetMethod),
		slog.String("strategy", string(initial.Strategy)),
		slog.Duration("schedule", initial.Schedule),
		slog.Duration("wall_clock_budget", initial.WallClockBudget),
		slog.Duration("window", initial.AnalysisWindow),
		slog.Int("included_fields", len(initial.IncludedFields)),
		slog.Bool("fast_first_tick", r.fastFirstTick),
	)

	// A flow created or enabled a moment ago mines now; its later runs
	// follow the phase like every other runner's.
	if r.fastFirstTick {
		r.tick(ctx, log)
		if ctx.Err() != nil {
			log.Info("flow runner stopped", slog.String("reason", ctx.Err().Error()))
			return nil
		}
	}

	// Stagger the first tick to avoid thundering herd when many runners
	// start simultaneously. The delay is ctx-aware: a shutdown during the
	// jitter exits cleanly with no tick fired.
	//
	// The delay is awaited BEFORE the ticker is constructed — deliberately.
	// A ticker built at Run-entry would anchor ticks #2+ to the spawn
	// instant (shared by every runner spawned in the same reconcile pass),
	// collapsing the deterministic phase offset after the first tick and
	// re-creating the thundering herd for the life of the process. Pinned
	// by TestRunner_PhaseAlignmentPersistsAcrossTicks.
	if d := r.firstTickDelay(initial.Schedule); d > 0 {
		select {
		case <-ctx.Done():
			log.Info("flow runner stopped during startup jitter", slog.String("reason", ctx.Err().Error()))
			return nil
		case <-time.After(d):
		}
	}

	// Construct the ticker AT the phase instant (before tick #1 executes) so
	// every subsequent fire lands at a wall-clock instant ≡ offset (mod
	// period) — the whole series stays phase-aligned, not just tick #1.
	ticker := time.NewTicker(initial.Schedule)
	defer ticker.Stop()

	r.tick(ctx, log)

	for {
		select {
		case <-ctx.Done():
			log.Info("flow runner stopped", slog.String("reason", ctx.Err().Error()))
			return nil
		case <-ticker.C:
			r.tick(ctx, log)
		}
	}
}

// tick is one cycle. Wrapped to recover panics so a bug in one flow's
// data path doesn't crash the whole worker.
//
// CRITICAL: snapshots the spec once at entry. Every downstream call uses
// this snapshot. If the orchestrator hot-swaps the spec while this tick
// is running, the swap is invisible until the next tick.
//
// The tick takes a mine slot before it mines and gives it back as soon as
// the strategy returns (runCycle), so saving and publishing never hold one.
// The budget starts once the slot is taken: the wait does not count against
// it. A runner stopped while it waits, mines or saves discards the run: no
// rules saved, nothing published, no status written (outcome discarded).
func (r *Runner) tick(ctx context.Context, log *slog.Logger) {
	spec := r.Spec()
	defer func() {
		if rec := recover(); rec != nil {
			log.Error("flow run panic", slog.Any("recovered", rec))
			obs.M.FlowRuns.Add(1, spec.TenantID, spec.Name, "panic")
		}
	}()

	release, ok := r.acquireSlot(ctx, log, spec)
	if !ok {
		return
	}
	// Normally released by runCycle right after mining; this covers a
	// panic in the strategy (deferred calls run before the recover above).
	defer release()

	runCtx, cancel := withBudget(ctx, spec.WallClockBudget)
	defer cancel()

	start := time.Now()
	c := r.runCycle(ctx, runCtx, log, spec, release)
	elapsed := time.Since(start)

	if c.discarded {
		log.Info("flow run discarded: the flow was paused, deleted or respawned, or the worker shut down, while it ran",
			slog.Duration("elapsed", elapsed),
			slog.String("reason", c.err.Error()),
		)
		obs.M.FlowRuns.Add(1, spec.TenantID, spec.Name, "discarded")
		return
	}

	switch c.status {
	case runmetrics.RunStatusOK, runmetrics.RunStatusZeroRules:
		log.Info("flow run completed", slog.Duration("elapsed", elapsed))
		// A run cut short by its budget that still saved ≥1 rule is a
		// success (status "ok"), but it's counted separately from a
		// complete run so success counts don't hide cut-short runs. No
		// marker is added to the persisted metrics themselves.
		outcomeLabel := "success"
		if c.cut {
			outcomeLabel = "partial"
			log.Warn("flow run cut short by its wall-clock budget; saved the rules found so far",
				slog.Int64("budget_ms", spec.WallClockBudget.Milliseconds()),
				slog.Int64("elapsed_ms", elapsed.Milliseconds()),
				slog.Int64("rules_mined", int64(c.metrics.RulesMined)),
			)
		}
		obs.M.FlowRuns.Add(1, spec.TenantID, spec.Name, outcomeLabel)
	case runmetrics.RunStatusTimeout:
		log.Warn("flow run timed out", slog.Duration("elapsed", elapsed), slog.String("err", c.err.Error()))
		obs.M.FlowRuns.Add(1, spec.TenantID, spec.Name, "timeout")
	case runmetrics.RunStatusGuardTripped:
		reason := string(GuardBaseConversion)
		var gerr *GuardError
		if errors.As(c.err, &gerr) {
			reason = string(gerr.Reason())
		}
		log.Warn("flow run tripped the blast-radius guard: none of its rules written",
			slog.Duration("elapsed", elapsed),
			slog.String("reason", reason),
			slog.Int("rules_mined", c.metrics.RulesMined),
			slog.String("err", c.err.Error()),
		)
		obs.M.GuardTripped.Add(1, spec.TenantID, spec.Name, reason)
		obs.M.FlowRuns.Add(1, spec.TenantID, spec.Name, "guard_tripped")
	default: // runmetrics.RunStatusError
		log.Error("flow run failed", slog.Duration("elapsed", elapsed), slog.String("err", c.err.Error()))
		obs.M.FlowRuns.Add(1, spec.TenantID, spec.Name, "error")
	}
	r.writeRunStatus(log, spec, c)

	logMemStats(ctx, log)
}

// acquireSlot takes a mine slot for one tick, waiting for one under the
// runner context. It returns the slot's release func (a no-op without slots)
// and false when the runner context ended first. The wait is timed in
// worker_flow_run_duration_seconds{step="slot_wait"} and logged when it
// took a second or more.
func (r *Runner) acquireSlot(ctx context.Context, log *slog.Logger, spec flowspec.FlowSpec) (release func(), ok bool) {
	if r.slots == nil {
		return func() {}, true
	}
	waitStart := time.Now()
	release, err := r.slots.Acquire(ctx)
	waited := time.Since(waitStart)
	if err != nil {
		log.Info("flow run discarded: runner stopped while waiting for a mine slot",
			slog.Duration("waited", waited),
			slog.String("reason", err.Error()),
		)
		obs.M.FlowRuns.Add(1, spec.TenantID, spec.Name, "discarded")
		return nil, false
	}
	obs.M.FlowRunDuration.ObserveDuration(waited, "slot_wait")
	if waited >= time.Second {
		log.Info("flow run waited for a mine slot",
			slog.Duration("waited", waited),
			slog.Int("max_concurrent_mines", r.slots.Capacity()),
		)
	}
	return release, true
}

// logMemStats emits a per-cycle heap snapshot at DEBUG, so the memory
// behaviour of a mining run is visible in the logs by setting
// LOG_LEVEL=debug, with no pprof endpoint and no extra network listener.
// Gated on Enabled so the ReadMemStats cost (a brief stop-the-world, ~100µs)
// is only paid when debug logging is actually on.
func logMemStats(ctx context.Context, log *slog.Logger) {
	if !log.Enabled(ctx, slog.LevelDebug) {
		return
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	log.Debug("flow run memory",
		slog.Int64("heap_alloc_mb", int64(ms.HeapAlloc>>20)),
		slog.Int64("heap_sys_mb", int64(ms.HeapSys>>20)),
		slog.Int64("heap_idle_mb", int64(ms.HeapIdle>>20)),
		slog.Int64("num_gc", int64(ms.NumGC)),
		slog.Int64("goroutines", int64(runtime.NumGoroutine())),
	)
}

// marshalMetrics serialises the run's metrics to JSON for the status write.
// On marshal failure (should never happen: the *float64-nil discipline of
// runmetrics keeps Inf/NaN out) it logs at WARN and returns nil, which the status
// write treats as "leave last_run_metrics unchanged" rather than failing the
// whole status write.
func marshalMetrics(log *slog.Logger, spec flowspec.FlowSpec, metrics runmetrics.RunMetrics) []byte {
	b, err := json.Marshal(metrics)
	if err != nil {
		log.Warn("flow run metrics marshal failed (non-fatal)",
			slog.String("tenant_id", spec.TenantID),
			slog.String("flow", spec.Name),
			slog.String("err", err.Error()),
		)
		return nil
	}
	return b
}

// writeRunStatus persists the run outcome to flow_specs.last_run_* columns:
// the status, the error text (empty on success) and, when the status
// replaces last_run_metrics (ok, zero_rules, guard_tripped), the run's
// metrics. This is fire-and-forget: errors are logged and the caller
// continues.
//
// The write runs on a fresh statusWriteTimeout context rather than the
// runner's: a run that completed must still be recorded when the runner is
// stopped right after it.
func (r *Runner) writeRunStatus(log *slog.Logger, spec flowspec.FlowSpec, c cycle) {
	var metricsJSON []byte
	if c.status.WritesMetrics() {
		metricsJSON = marshalMetrics(log, spec, c.metrics)
	}
	errMsg := ""
	if c.err != nil {
		errMsg = c.err.Error()
	}
	writeCtx, cancel := context.WithTimeout(context.Background(), statusWriteTimeout)
	defer cancel()
	if err := r.StatusWriter.UpdateRunStatusWithMetrics(writeCtx, spec.TenantID, spec.Name, c.status.String(), errMsg, metricsJSON); err != nil {
		log.Warn("flow run status write failed (non-fatal)",
			slog.String("tenant_id", spec.TenantID),
			slog.String("flow", spec.Name),
			slog.String("status", c.status.String()),
			slog.String("err", err.Error()),
		)
	}
}

// cycle is the outcome of one runCycle.
type cycle struct {
	// metrics are the run's metrics (zero unless the run succeeded).
	metrics runmetrics.RunMetrics
	// cut is whether the budget had run out when Strategy.Run returned.
	cut bool
	// status is ok, zero_rules, timeout, error or guard_tripped
	// (meaningless when discarded).
	status runmetrics.RunStatus
	// discarded is set when the runner context ended before the run could
	// finish: nothing was saved or published and no status is written.
	discarded bool
	// err is the failure (nil on success); for guard_tripped, the
	// *GuardError that names the condition.
	err error
}

// runOnce is a thin wrapper around runCycle for callers that only have a
// single live context (no separate runner-ctx / budget-ctx split): it runs
// mining and persistence both under ctx, so the "mine: %w" and
// "pg upsert: %w" error prefixes, the empty-rules save and publish, and the
// nil-notifier safety all hold for a live context. The cut flag and the
// status runCycle reports are discarded here; only tick() (which supplies
// genuinely different runner-ctx and budget-ctx values) needs them. Only
// tests call it.
//
// `spec` is the per-tick snapshot taken by tick(). Don't read r.spec
// directly here — that would defeat the hot-swap consistency guarantee.
func (r *Runner) runOnce(ctx context.Context, log *slog.Logger, spec flowspec.FlowSpec) (runmetrics.RunMetrics, error) {
	c := r.runCycle(ctx, ctx, log, spec, nil)
	return c.metrics, c.err
}

// runCycle is the mine → [persist: write → notify] sequence, split across
// two contexts: `runCtx` bounds Strategy.Run only (the mining budget); `ctx`,
// the runner's own context and the parent of runCtx, governs everything
// after mining. The strategy owns its own data access (ECLAT loads via
// DataSource internally; Cube queries ClickHouse directly), so there's no
// separate "load" step at this layer.
//
// Order:
//  1. Run the strategy under runCtx, then call release (the mine slot the
//     caller took; nil when there is none), whatever the outcome.
//  2. Sample `cut := runCtx.Err() != nil` immediately: runCtx can (and for a
//     maxed-out ECLAT run, will) expire later during persistence, and that
//     must never relabel a complete run as cut short.
//  3. If the runner context (ctx, not runCtx) is already done, discard,
//     whatever Strategy.Run returned: no save, no publish, no status. This
//     covers shutdown, flow removal, pause and respawn; the orchestrator's
//     cascade waits for this runner to exit before touching its rules, so
//     saving here would only race that cascade.
//  4. A mine error is "mine: %w": status timeout when it wraps
//     context.DeadlineExceeded (the budget ran out inside the strategy's own
//     ClickHouse I/O), error otherwise.
//  5. If the run was cut short and found zero rules, an interrupted search
//     is not evidence of "nothing suspicious": status timeout (the error
//     wraps context.DeadlineExceeded and names the budget), nothing saved.
//  6. The blast-radius guard (CheckGuard) on the run's metrics: when it
//     trips, status guard_tripped with the metrics and the *GuardError, and
//     none of the run's rules is saved. It runs before any write. A trip on
//     blocked_fraction alone then extends the flow's live rules the run
//     mined again (extendOnTrip: ExtendAutoRules, then PublishInvalidation
//     when a row changed), under the persist context of step 7; a trip on
//     base_conversion, alone or with blocked_fraction, writes and publishes
//     nothing. The status stays guard_tripped either way: also when the
//     extension fails, when the runner context ends during it, and when the
//     store finds the flow paused, deleted or re-created. A tripped run is
//     never discarded after the guard, as before the extension existed.
//  7. Otherwise persist: UpsertAutoRules and PublishInvalidation share one
//     context, `context.WithTimeout(ctx, persistTimeout)`, derived from the
//     runner context, never from runCtx (already expired for a cut run) and
//     never from context.Background() (which would let an in-flight save
//     outlive a cancelled runner by up to persistTimeout). A failed save is
//     status error ("pg upsert: %w"), or a discard when the runner context
//     ended meanwhile or the store found the flow paused or deleted
//     (flowspec.ErrFlowNotEnabled: nothing was written, so nothing is
//     published either).
//  8. Status ok, or zero_rules when the strategy reported no rules.
//
// `spec` is the per-tick snapshot taken by tick(); don't read r.spec
// directly here.
func (r *Runner) runCycle(ctx, runCtx context.Context, log *slog.Logger, spec flowspec.FlowSpec, release func()) cycle {
	// ① Mine via the configured strategy, bounded by the mining budget only,
	// then give the mine slot back: saving and publishing never hold one.
	mineStart := time.Now()
	result, err := r.Strategy.Run(runCtx, spec)
	mineElapsed := time.Since(mineStart)
	if release != nil {
		release()
	}
	obs.M.FlowRunDuration.ObserveDuration(mineElapsed, "mine")

	// Sample immediately, before any further work.
	cut := runCtx.Err() != nil

	// The runner context (never runCtx alone) decides whether the run
	// counts at all. Checked before the error and cut branches below.
	if ctx.Err() != nil {
		return cycle{cut: cut, discarded: true, err: fmt.Errorf("runner context done: %w", ctx.Err())}
	}
	if err != nil {
		return cycle{cut: cut, status: classifyRunOutcome(err, 0), err: fmt.Errorf("mine: %w", err)}
	}

	log.Info("strategy finished",
		slog.String("strategy", string(spec.Strategy)),
		slog.Int("rules_emitted", len(result.Rules)),
		slog.Duration("elapsed", mineElapsed),
		slog.Bool("cut", cut),
	)

	// Cut short with nothing found → timeout, no save attempted.
	if cut && len(result.Rules) == 0 {
		return cycle{cut: cut, status: runmetrics.RunStatusTimeout, err: fmt.Errorf(
			"mine: time budget (%s) reached before any rule was found: %w",
			spec.WallClockBudget, context.DeadlineExceeded,
		)}
	}

	// The blast-radius guard, before any write: a run whose rules would
	// block (nearly) everyone stores none. Rules of earlier runs stay until
	// they expire. When blocked_fraction alone held (a flood, or traffic
	// that is mostly abuse), the rules this run mined again are the ones
	// earlier runs earned, so their expiry moves, for at most 24 hours after
	// their last save; a base_conversion trip usually means the target is
	// misspelled or not stored, so it moves nothing.
	if gerr := CheckGuard(spec, result.Metrics); gerr != nil {
		if gerr.onlyBlockedFraction() {
			r.extendOnTrip(ctx, log, spec, result.Rules)
		}
		return cycle{metrics: result.Metrics, cut: cut, status: runmetrics.RunStatusGuardTripped, err: gerr}
	}

	// ② + ③ persist: save and publish share one context derived from the
	// runner context. A budget-cut run with ≥1 rule saves what it found; a
	// complete run saves unconditionally.
	pctx, pcancel := context.WithTimeout(ctx, persistTimeout)
	defer pcancel()

	writeStart := time.Now()
	if err := r.Rules.UpsertAutoRules(pctx, spec, result.Rules); err != nil {
		obs.M.FlowRunDuration.ObserveDuration(time.Since(writeStart), "write")
		if ctx.Err() != nil {
			return cycle{cut: cut, discarded: true, err: fmt.Errorf("runner context done during save: %w", ctx.Err())}
		}
		if errors.Is(err, flowspec.ErrFlowNotEnabled) {
			// The flow was paused or deleted while the run mined; the
			// reconcile stops this runner and cascades its rules.
			return cycle{cut: cut, discarded: true, err: fmt.Errorf("pg upsert: %w", err)}
		}
		return cycle{cut: cut, status: runmetrics.RunStatusError, err: fmt.Errorf("pg upsert: %w", err)}
	}
	obs.M.FlowRunDuration.ObserveDuration(time.Since(writeStart), "write")

	// ③ Notify Valkey subscribers (best effort, never returns an error).
	notifyStart := time.Now()
	r.Notifier.PublishInvalidation(pctx, spec.TenantID, spec.Method)
	obs.M.FlowRunDuration.ObserveDuration(time.Since(notifyStart), "notify")

	return cycle{metrics: result.Metrics, cut: cut, status: classifyRunOutcome(nil, result.Metrics.RulesMined)}
}

// extendOnTrip is the write of a run the guard stopped on blocked_fraction
// alone: RulesWriter.ExtendAutoRules with the run's rules, then, when it
// changed a row, PublishInvalidation, both under one persist context
// derived from the runner context, as runCycle's save. The run's status
// stays guard_tripped whatever happens here, and the trip is counted. A
// failed extension is logged at ERROR and counted in
// GuardExtensions{result="error"}, and the next run tries again. When the
// runner context ended during the write, or the store found the flow
// paused, deleted or re-created (flowspec.ErrFlowNotEnabled), nothing was
// extended: that is logged at INFO and not counted as an extension, since
// it is not a failure.
func (r *Runner) extendOnTrip(ctx context.Context, log *slog.Logger, spec flowspec.FlowSpec, rules []rule.Rule) {
	pctx, pcancel := context.WithTimeout(ctx, persistTimeout)
	defer pcancel()

	extended, err := r.Rules.ExtendAutoRules(pctx, spec, rules)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, flowspec.ErrFlowNotEnabled) {
			log.Info("flow run tripped the blast-radius guard on blocked_fraction and extended nothing: the flow was paused, deleted or respawned, or the worker shut down, during the write",
				slog.Int("rules_mined", len(rules)),
				slog.String("err", err.Error()),
			)
			return
		}
		log.Error("flow run tripped the blast-radius guard on blocked_fraction, and extending the rules it mined again failed; the next run tries again",
			slog.Int("rules_mined", len(rules)),
			slog.String("err", err.Error()),
		)
		obs.M.GuardExtensions.Add(1, spec.TenantID, spec.Name, obs.ResultError)
		return
	}
	obs.M.GuardExtensions.Add(1, spec.TenantID, spec.Name, obs.ResultOK)
	log.Info("flow run tripped the blast-radius guard on blocked_fraction; extended the rules it mined again",
		slog.Int("rules_mined", len(rules)),
		slog.Int64("rules_extended", extended),
	)
	if extended > 0 {
		r.Notifier.PublishInvalidation(pctx, spec.TenantID, spec.Method)
	}
}

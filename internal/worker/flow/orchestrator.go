package flow

import (
	"context"
	"log/slog"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// Orchestrator owns the runtime-driven set of flow Runners: exactly one
// runner per enabled, valid row of the Postgres `flow_specs` table, keyed by
// (tenant, name). It is the reconciliation controller of the worker: runners
// are spawned, hot-swapped, respawned and cancelled in response to changes in
// that table.
//
// Lifecycle of one reconcile pass (every `interval`, default 30s, and at once
// on each flows_changed message):
//
//  1. Load the desired set from FlowLoader: the enabled rows, each decoded
//     with the flow-spec defaults and validated. A row that no longer
//     validates (for example after CH_RETENTION_DAYS was lowered below its
//     analysis_window) is left out of the desired set and counted once in
//     SpecsRejected{reason}.
//  2. REMOVE every runner whose flow is gone, paused or invalid: cancel it,
//     wait for a clean exit, then (CASCADE) soft-delete the auto rules the
//     flow emitted for its tenant and publish a full reload. Only then mark
//     the invalid flows `invalid` in flow_specs, so a run that was finishing
//     when its flow turned invalid cannot write its status over the mark.
//  3. For every runner whose flow is still desired:
//     - if only hot-swappable fields changed → HOT-SWAP via
//     runner.UpdateSpec. The in-flight tick (if any) is unaffected: it
//     captured a snapshot at entry; the next tick uses the new spec.
//     - if `schedule` or `strategy` changed → RESPAWN (cancel + wait +
//     fresh runner): the ticker period and the strategy are bound at spawn.
//     A run in progress is discarded (it writes no status).
//  4. SPAWN a runner for every desired flow not currently running. The
//     runners-map check makes this idempotent: the same reconcile run twice
//     produces no duplicate runners. A flow created or enabled less than
//     FastFirstTickWindow ago mines at once; every other runner waits for its
//     deterministic phase instant (PhaseOffset).
//
// After each reconcile the pass dispatches the pending preview requests
// (WithPreviews, dispatchPreviews): one-pass jobs of a flow's spec with an
// optional override, which take the same mine slots as the runners and
// write only their own flow_previews row.
//
// Concurrency model
// -----------------
// The runners map is mutated by the reconcile goroutine only. Per-runner
// state (spec) is hot-swappable via atomic.Pointer inside Runner; the
// orchestrator touches it only through Runner.UpdateSpec.
//
// Failure handling
// ----------------
//   - Loader error → log warn, KEEP existing runners running. Transient
//     PG blips are normal; a network hiccup must not cancel every flow.
//   - Bad row in PG → the loader reports it as invalid (see
//     PGFlowLoader.Load); other rows continue.
//   - Cascade-delete failure → log error; the runner is already gone from the
//     map, so no later pass retries it, and the flow's rules stay live until
//     their expiration_time (which the server's engine checks on its own).
//   - Runner.Run never returns until ctx.Done; panics inside tick() are
//     recovered (see Runner.tick).
type Orchestrator struct {
	loader       FlowLoader
	strategies   strategy.Registry
	rules        RulesWriter
	notifier     InvalidationPublisher // never nil (store.NoPublisher without Valkey)
	statusWriter StatusWriter          // never nil; status writes are fire-and-forget
	interval     time.Duration

	// slots is the process-wide mine-slot bound (MAX_CONCURRENT_MINES)
	// shared by every runner this Orchestrator spawns. Never nil.
	slots *MineSlots

	// changes delivers flows_changed messages (WithFlowsChanged); each one
	// triggers a reconcile at once. nil: periodic reconciles only.
	changes <-chan string

	// previewStore holds the preview requests (WithPreviews); never nil:
	// NoPreviews, which has no request, unless WithPreviews set one.
	// previewLimits are the settings their specs are validated against.
	// previewJobs maps each flow to its running preview job; touched only
	// by the Run goroutine (dispatchPreviews, cancelAll).
	previewStore  PreviewStore
	previewLimits flowspec.Limits
	previewJobs   map[flowspec.FlowKey]*previewJob
	// previewStopping holds the jobs a newer request superseded: cancelled,
	// out of previewJobs, and maybe still returning. waitPreviews waits for
	// them too, so a stopped worker leaves no preview goroutine behind.
	// Touched only by the Run goroutine.
	previewStopping []*previewJob
	// previewBudget, when > 0, replaces the wall_clock_budget of every
	// preview pass (a test seam: the spec's bound is at least 10s).
	previewBudget time.Duration

	// now is the clock of the fast-first-tick decision and of the
	// phase-aligned delays (time.Now; tests replace it).
	now func() time.Time

	// heartbeat is when the last reconcile pass that loaded the flows
	// ended (Unix nanoseconds; construction time before the first one): the
	// worker's ops /healthz is healthy while it is recent (Heartbeat).
	heartbeat atomic.Int64

	// runnerFirstTickDelay overrides the first-tick delay function injected
	// into every Runner spawned by this Orchestrator. nil → the production
	// deterministic, phase-aligned PhaseOffset delay (see spawnLocked).
	// Tests set this to a zero-delay function so runners fire their first
	// scheduled tick immediately.
	runnerFirstTickDelay func(schedule time.Duration) time.Duration

	// invalid maps each flow the last load reported invalid to its verdict
	// (the error text and the row's updated_at) and whether the `invalid`
	// status landed, so a flow is counted and logged once per stored version
	// and marked until the mark lands, rather than on every reconcile.
	// Touched only by the reconcile goroutine.
	invalid map[flowspec.FlowKey]invalidState

	// runners is mutated only by the reconcile loop in Run(). The mutex
	// exists so external observers (tests, a future admin endpoint) can
	// take a thread-safe snapshot without racing with reconcile. In
	// production the lock is uncontended.
	runnersMu sync.RWMutex
	runners   map[flowspec.FlowKey]*runnerHandle
}

// invalidStatusTimeout bounds the write that marks a flow invalid.
const invalidStatusTimeout = 5 * time.Second

// invalidState is what the orchestrator remembers of a flow the last load
// reported invalid: the verdict (the error text, reached on the stored row
// whose updated_at is updatedAt) and whether its `invalid` status landed.
type invalidState struct {
	msg       string
	updatedAt time.Time
	marked    bool
}

// runnerHandle bundles a Runner with the cancel func that stops its Run
// goroutine and the channel that signals clean exit. The Orchestrator
// uses these to wait for graceful shutdown during cascade-delete.
type runnerHandle struct {
	runner *Runner
	cancel context.CancelFunc
	done   chan struct{} // closed when the runner goroutine returns
}

// OrchestratorOption configures an Orchestrator.
type OrchestratorOption func(*Orchestrator)

// WithMineSlots makes every runner of the Orchestrator take its mine slots
// from s (the process's MAX_CONCURRENT_MINES bound). A nil s is ignored.
func WithMineSlots(s *MineSlots) OrchestratorOption {
	return func(o *Orchestrator) {
		if s != nil {
			o.slots = s
		}
	}
}

// WithFlowsChanged makes the Orchestrator reconcile at once on every message
// of ch (the flows_changed subscription, store.Notifier.SubscribeFlowsChanged),
// besides its periodic pass. When ch closes, Run goes on with periodic passes
// only. A nil ch is ignored.
func WithFlowsChanged(ch <-chan string) OrchestratorOption {
	return func(o *Orchestrator) {
		if ch != nil {
			o.changes = ch
		}
	}
}

// NewOrchestrator constructs the controller. It does not pre-validate any
// flows (none exist yet; they are loaded at the first reconcile).
//
// `interval` is the reconcile cadence; pass 0 to use the default 30s. Every
// port is required: a worker without Valkey (dev mode) passes
// store.NoPublisher as the notifier. It panics on a nil port, a nil pointer
// inside an interface included. Without WithMineSlots the runners share
// DefaultMaxConcurrentMines slots; without WithPreviews no preview runs
// (NoPreviews).
func NewOrchestrator(
	loader FlowLoader,
	strategies strategy.Registry,
	rules RulesWriter,
	notifier InvalidationPublisher,
	statusWriter StatusWriter,
	interval time.Duration,
	opts ...OrchestratorOption,
) *Orchestrator {
	if nilPort(loader) || nilPort(rules) || nilPort(notifier) || nilPort(statusWriter) {
		panic("flow.NewOrchestrator: every port is required (wire store.NoPublisher for a worker without Valkey)")
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	o := &Orchestrator{
		loader:       loader,
		strategies:   strategies,
		rules:        rules,
		notifier:     notifier,
		statusWriter: statusWriter,
		interval:     interval,
		now:          time.Now,
		slots:        NewMineSlots(DefaultMaxConcurrentMines),
		previewStore: NoPreviews{},
		invalid:      make(map[flowspec.FlowKey]invalidState),
		runners:      make(map[flowspec.FlowKey]*runnerHandle),
		previewJobs:  make(map[flowspec.FlowKey]*previewJob),
	}
	for _, opt := range opts {
		opt(o)
	}
	o.beat()
	return o
}

// Heartbeat returns when the last reconcile pass that loaded the flows
// ended, or when the Orchestrator was made before the first one. A pass
// whose load failed (Postgres unreachable) does not move it, so a worker
// that cannot see its flows turns unhealthy (ops /healthz) once three
// reconcile intervals have passed without a load, and so does a loop
// that is stuck. Safe for concurrent use.
func (o *Orchestrator) Heartbeat() time.Time { return time.Unix(0, o.heartbeat.Load()) }

// beat moves the heartbeat to now.
func (o *Orchestrator) beat() { o.heartbeat.Store(o.now().UnixNano()) }

// ActiveFlows returns the number of running flow runners (the
// worker_active_flows gauge). Safe for concurrent use.
func (o *Orchestrator) ActiveFlows() int { return o.runnerCount() }

// MineSlots returns the mine slots the Orchestrator's runners share.
func (o *Orchestrator) MineSlots() *MineSlots { return o.slots }

// Run drives the reconcile loop until ctx is cancelled. Returns nil on
// graceful shutdown (always: failures are logged, not propagated).
//
// It reconciles at once, then every interval and on every flows_changed
// message; each pass whose flow load succeeded moves the Heartbeat. On ctx
// cancel, every runner is cancelled and Run waits for all of them to exit
// before returning. The wait is bounded by the longest in-flight
// WallClockBudget plus persistTimeout across all runners.
func (o *Orchestrator) Run(ctx context.Context) error {
	_, noPreviews := o.previewStore.(NoPreviews)
	slog.Info("orchestrator starting",
		slog.Duration("reconcile_interval", o.interval),
		slog.Int("registered_strategies", len(o.strategies)),
		slog.Int("max_concurrent_mines", o.slots.Capacity()),
		slog.Bool("flows_changed_subscribed", o.changes != nil),
		slog.Bool("previews", !noPreviews),
	)

	// Initial pass at t=0 so a non-empty PG produces runners (and runs the
	// pending previews) immediately, not one interval later.
	o.pass(ctx)

	reconcileTicker := time.NewTicker(o.interval)
	defer reconcileTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("orchestrator stopping, cancelling all runners",
				slog.Int("runners", o.runnerCount()),
			)
			o.cancelAll()
			slog.Info("orchestrator stopped")
			return nil
		case <-reconcileTicker.C:
			o.pass(ctx)
		case msg, ok := <-o.changes:
			if !ok {
				slog.Warn("flows_changed subscription ended; reconciling every interval only",
					slog.Duration("reconcile_interval", o.interval))
				o.changes = nil
				continue
			}
			slog.Debug("flows_changed received, reconciling now", slog.String("flow", msg))
			o.pass(ctx)
		}
	}
}

// runnerCount returns the number of running runners (one per flow).
func (o *Orchestrator) runnerCount() int {
	o.runnersMu.RLock()
	defer o.runnersMu.RUnlock()
	return len(o.runners)
}

// reconcile is one diff-and-act pass. Single writer (this goroutine);
// the mutex exists for safe external snapshots, not for reconcile-side
// synchronisation. It reports whether the flow load succeeded.
func (o *Orchestrator) reconcile(ctx context.Context) bool {
	loadedFlows, err := o.loader.Load(ctx)
	if err != nil {
		// Transient blip: do not cancel runners. Next tick retries.
		slog.Warn("flow reconcile: load failed",
			slog.String("err", err.Error()),
		)
		return false
	}

	desired := make(map[flowspec.FlowKey]flowspec.FlowSpec, len(loadedFlows.Specs))
	for _, s := range loadedFlows.Specs {
		desired[s.Key()] = s
	}
	invalidNow, unmarked := o.noteInvalid(loadedFlows.Invalid)

	// Phase 1: removals. Every runner whose flow is no longer desired
	// (deleted, paused or invalid) is cancelled, and its flow's auto rules
	// are soft-deleted once its goroutine has returned.
	o.runnersMu.Lock()
	removed := make(map[flowspec.FlowKey]*runnerHandle)
	for key, h := range o.runners {
		if _, present := desired[key]; !present {
			removed[key] = h
			delete(o.runners, key)
		}
	}
	// Release the lock for the cancel-and-wait, the cascade I/O (soft-delete
	// UPDATE on rules + Valkey publish) and the invalid marks, so external
	// snapshot readers aren't blocked.
	o.runnersMu.Unlock()
	if len(removed) > 0 {
		o.removeFlows(ctx, removed, invalidNow)
	}

	// Mark the invalid flows only now. removeFlows has waited for the runner
	// of every flow that left the desired set, and a runner writes its run's
	// status before it exits, on a context of its own that the cancel does
	// not end. Marked earlier, a run that was saving or publishing when its
	// flow turned invalid would write ok or zero_rules over the mark.
	o.markInvalid(ctx, unmarked)

	o.runnersMu.Lock()
	defer o.runnersMu.Unlock()

	// Phase 2: edits. Hot-swap a changed spec into its runner, or respawn
	// the runner when the schedule or the strategy changed (both are bound at
	// spawn). Respawns are deferred until after the range so the runners map
	// is not mutated mid-iteration.
	type respawnItem struct {
		key  flowspec.FlowKey
		h    *runnerHandle
		spec flowspec.FlowSpec
	}
	var respawns []respawnItem
	for key, h := range o.runners {
		next := desired[key]
		cur := h.runner.Spec()
		if reflect.DeepEqual(cur, next) {
			continue
		}
		if cur.Schedule != next.Schedule || cur.Strategy != next.Strategy {
			respawns = append(respawns, respawnItem{key: key, h: h, spec: next})
			continue
		}
		h.runner.UpdateSpec(next)
		slog.Info("flow reconcile: spec hot-swapped",
			slog.String("tenant_id", key.TenantID),
			slog.String("flow", key.Name),
		)
	}
	for _, it := range respawns {
		delete(o.runners, it.key)
		o.runnersMu.Unlock()
		// Cancel-and-wait outside the lock, as in removeFlows. No cascade:
		// this is a re-create, not a removal.
		it.h.cancel()
		<-it.h.done
		slog.Info("flow reconcile: runner respawned (schedule or strategy changed)",
			slog.String("tenant_id", it.key.TenantID),
			slog.String("flow", it.key.Name),
			slog.String("strategy", string(it.spec.Strategy)),
			slog.Duration("schedule", it.spec.Schedule),
		)
		o.runnersMu.Lock()
		o.spawnLocked(ctx, it.spec)
	}

	// Phase 3: spawn a runner for every desired flow not currently running.
	// The map check makes this idempotent: running twice on the same desired
	// set is a no-op the second time.
	for key, spec := range desired {
		if _, ok := o.runners[key]; ok {
			continue
		}
		o.spawnLocked(ctx, spec)
	}

	slog.Debug("flow reconcile complete",
		slog.Int("desired_flows", len(desired)),
		slog.Int("invalid_flows", len(loadedFlows.Invalid)),
		slog.Int("running_runners", len(o.runners)),
	)
	return true
}

// noteInvalid takes in the flows the load reported invalid. A new verdict (a
// flow seen for the first time, a new error text, or a new stored version of
// the row, told by its updated_at) is logged at WARN and counted in
// worker_specs_rejected_total{reason}; a verdict already noted is not counted
// again. A flow that is no longer reported is forgotten. It returns the keys
// of this load's invalid flows and the flows whose `invalid` status has not
// landed yet, which reconcile hands to markInvalid once their runners have
// exited.
func (o *Orchestrator) noteInvalid(invalid []InvalidFlow) (map[flowspec.FlowKey]bool, []InvalidFlow) {
	now := make(map[flowspec.FlowKey]bool, len(invalid))
	var unmarked []InvalidFlow
	for _, f := range invalid {
		now[f.Key] = true
		msg := f.Err.Error()
		if prev, seen := o.invalid[f.Key]; seen && prev.msg == msg && prev.updatedAt.Equal(f.UpdatedAt) {
			if !prev.marked {
				unmarked = append(unmarked, f)
			}
			continue
		}
		o.invalid[f.Key] = invalidState{msg: msg, updatedAt: f.UpdatedAt}
		slog.Warn("flow reconcile: stored spec does not validate, skipping the flow",
			slog.String("tenant_id", f.Key.TenantID),
			slog.String("flow", f.Key.Name),
			slog.String("reason", f.Reason),
			slog.String("err", msg),
		)
		obs.M.SpecsRejected.Inc(f.Reason)
		unmarked = append(unmarked, f)
	}
	for key := range o.invalid {
		if !now[key] {
			delete(o.invalid, key)
		}
	}
	return now, unmarked
}

// markInvalid writes status `invalid` for each flow noteInvalid returned
// (guarded by the row's updated_at). reconcile calls it after the removals,
// when no runner of these flows is left to write a run status over the mark.
// A mark that failed, or matched no row because the row changed since the
// load, is tried again on the next pass (the row's new version is a new
// verdict); one that landed is not repeated while the verdict holds.
func (o *Orchestrator) markInvalid(ctx context.Context, flows []InvalidFlow) {
	for _, f := range flows {
		st, ok := o.invalid[f.Key]
		if !ok {
			continue
		}
		writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), invalidStatusTimeout)
		marked, err := o.statusWriter.MarkInvalid(writeCtx, f.Key.TenantID, f.Key.Name, st.msg, f.UpdatedAt)
		cancel()
		switch {
		case err != nil:
			slog.Warn("flow reconcile: marking the flow invalid failed (retried on the next pass)",
				slog.String("tenant_id", f.Key.TenantID),
				slog.String("flow", f.Key.Name),
				slog.String("err", err.Error()),
			)
		case !marked:
			slog.Info("flow reconcile: invalid flow not marked, its row changed since the load (retried on the next pass)",
				slog.String("tenant_id", f.Key.TenantID),
				slog.String("flow", f.Key.Name),
			)
		default:
			st.marked = true
			o.invalid[f.Key] = st
		}
	}
}

// spawnLocked constructs the Runner of one flow, starts its goroutine, and
// stores the handle under the flow's key. The caller must hold
// o.runnersMu.Lock().
//
// The runner honours the stored spec: its strategy, schedule, budget, field
// set and rule lifespan. A strategy missing from the registry cannot pass the
// flow-spec validation; the spawn still logs and skips it defensively.
//
// First tick: a flow created or enabled less than FastFirstTickWindow ago
// mines at once (Runner.fastFirstTick). Then, in production
// (o.runnerFirstTickDelay == nil), the runner's firstTickDelay is a
// deterministic closure over firstTickDelayFor(spec, period, now), the
// wall-clock-aligned PhaseOffset(tenant, flow, period) delay (see
// first_tick.go). Tests inject o.runnerFirstTickDelay (noJitter → 0), which
// takes precedence.
func (o *Orchestrator) spawnLocked(ctx context.Context, spec flowspec.FlowSpec) {
	strat, ok := o.strategies[spec.Strategy]
	if !ok {
		slog.Error("flow reconcile: unknown strategy, flow not started",
			slog.String("tenant_id", spec.TenantID),
			slog.String("flow", spec.Name),
			slog.String("strategy", string(spec.Strategy)),
		)
		return
	}

	runnerCtx, cancel := context.WithCancel(ctx)
	runner := NewRunner(spec, strat, o.rules, o.notifier, o.statusWriter)
	runner.slots = o.slots
	// Set before the goroutine starts, so Run never races these fields.
	runner.fastFirstTick = recentlyEnabled(spec, o.now())
	if o.runnerFirstTickDelay != nil {
		runner.firstTickDelay = o.runnerFirstTickDelay
	} else {
		spawnSpec, clock := spec, o.now
		runner.firstTickDelay = func(period time.Duration) time.Duration {
			return firstTickDelayFor(spawnSpec, period, clock())
		}
	}
	done := make(chan struct{})

	go func() {
		defer close(done)
		_ = runner.Run(runnerCtx) // Runner.Run only ever returns nil
	}()

	o.runners[spec.Key()] = &runnerHandle{
		runner: runner,
		cancel: cancel,
		done:   done,
	}
	slog.Info("flow reconcile: runner spawned",
		slog.String("tenant_id", spec.TenantID),
		slog.String("flow", spec.Name),
		slog.String("strategy", string(spec.Strategy)),
		slog.Duration("schedule", spec.Schedule),
		slog.Bool("fast_first_tick", runner.fastFirstTick),
	)
}

// removeFlows is the remove path for the runners of flows that left the
// desired set (deleted, paused or invalid):
//
//  1. Cancel every removed runner's ctx and wait for all of them,
//     concurrently, so the pass is bounded by the slowest runner's shutdown,
//     not the sum (removeFlows runs inside the reconcile loop, which every
//     other flow waits on). Each in-flight tick aborts at its next ctx-aware
//     point and is discarded.
//  2. Strictly after every runner has returned (no more UPSERTs can land),
//     soft-delete each flow's auto rules: DeleteBySourceFlow, scoped by tenant
//     and source_flow. The server's rule read filters `deleted_at IS NULL`,
//     so they stop matching at its next reload. Idempotent.
//  3. Publish one full reload when at least one rule changed.
//
// Errors are logged but never propagated: the runners are gone and the next
// reconcile will not re-spawn them while their flows stay out of the desired
// set. invalid marks the flows removed because their spec no longer
// validates (for the log line).
func (o *Orchestrator) removeFlows(ctx context.Context, removed map[flowspec.FlowKey]*runnerHandle, invalid map[flowspec.FlowKey]bool) {
	var wg sync.WaitGroup
	for _, h := range removed {
		wg.Add(1)
		go func(h *runnerHandle) {
			defer wg.Done()
			h.cancel()
			<-h.done
		}(h)
	}
	wg.Wait()

	keys := make([]flowspec.FlowKey, 0, len(removed))
	for key := range removed {
		keys = append(keys, key)
	}
	sortFlowKeys(keys)

	var total int64
	for _, key := range keys {
		// The flow has no runner any more: its last load's row count is no
		// longer exported.
		obs.M.DatasetRowsLoaded.Delete(key.TenantID, key.Name)
		deleted, err := o.rules.DeleteBySourceFlow(ctx, key.TenantID, key.Name)
		if err != nil {
			slog.Error("flow reconcile: cascade delete failed",
				slog.String("tenant_id", key.TenantID),
				slog.String("flow", key.Name),
				slog.String("err", err.Error()),
			)
			continue
		}
		total += deleted
		reason := "removed" // deleted or paused: the loader cannot tell which
		if invalid[key] {
			reason = "invalid"
		}
		slog.Info("flow reconcile: runner stopped, auto rules cascade-deleted",
			slog.String("tenant_id", key.TenantID),
			slog.String("flow", key.Name),
			slog.String("reason", reason),
			slog.Int64("rules_removed", deleted),
		)
	}

	if total > 0 {
		// PublishFull sends the exact full-reload message the server's rule
		// sync checks for. PublishInvalidation(ctx, "*", "") would format a
		// partition message that does not match it.
		o.notifier.PublishFull(ctx)
	}
}

// cancelAll stops every running runner and preview job and waits for them
// all to exit. Called once on shutdown when the parent ctx is cancelled.
// Bounded by the longest in-flight WallClockBudget plus persistTimeout.
// Shutdown removes no rules, and a stopped preview stays pending.
func (o *Orchestrator) cancelAll() {
	for _, j := range o.previewJobs {
		j.cancel()
	}
	defer o.waitPreviews()
	o.runnersMu.Lock()
	handles := make([]*runnerHandle, 0, len(o.runners))
	for _, h := range o.runners {
		handles = append(handles, h)
	}
	o.runners = make(map[flowspec.FlowKey]*runnerHandle)
	o.runnersMu.Unlock()

	// Cancel and wait outside the lock so snapshot readers are not blocked
	// during shutdown. The map is already cleared, so any concurrent
	// RunnerKeys() call sees an empty set, which is accurate.
	var wg sync.WaitGroup
	for _, h := range handles {
		wg.Add(1)
		go func(h *runnerHandle) {
			defer wg.Done()
			h.cancel()
			<-h.done
		}(h)
	}
	wg.Wait()
}

// RunnerKeys returns the (tenant_id, name) identity of every running runner,
// one per flow, ordered by (tenant_id, name). Thread-safe; a snapshot under
// the read lock. Used by tests and intended for a future admin status
// endpoint.
//
// The key is composite: two tenants may share a flow name, so the name alone
// does not identify a flow. Callers that need a single string identifier
// should use FlowKey.String() ("tenant:name").
func (o *Orchestrator) RunnerKeys() []flowspec.FlowKey {
	o.runnersMu.RLock()
	defer o.runnersMu.RUnlock()
	keys := make([]flowspec.FlowKey, 0, len(o.runners))
	for key := range o.runners {
		keys = append(keys, key)
	}
	sortFlowKeys(keys)
	return keys
}

// RunnerSpec returns the current FlowSpec of the flow's runner, or
// (zero, false) if no runner exists for it. Thread-safe.
func (o *Orchestrator) RunnerSpec(key flowspec.FlowKey) (flowspec.FlowSpec, bool) {
	o.runnersMu.RLock()
	defer o.runnersMu.RUnlock()
	h, ok := o.runners[key]
	if !ok {
		return flowspec.FlowSpec{}, false
	}
	return h.runner.Spec(), true
}

// sortFlowKeys orders keys by (tenant_id, name).
func sortFlowKeys(keys []flowspec.FlowKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].TenantID != keys[j].TenantID {
			return keys[i].TenantID < keys[j].TenantID
		}
		return keys[i].Name < keys[j].Name
	})
}

// nilPort reports whether a port is nil or an interface holding a nil
// pointer, map, channel or function (which would panic on first use).
func nilPort(v any) bool {
	if v == nil {
		return true
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Chan, reflect.Func, reflect.Interface, reflect.Slice:
		return rv.IsNil()
	}
	return false
}

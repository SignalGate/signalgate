package flow

// Tests for a scheduled run that reaches its time budget: the rules it found
// before the budget ran out are saved.
//
// Every test drives the real scheduled-run seam, r.tick(parentCtx, log), on a
// Runner built with NewRunner. None of them calls runOnce or any other
// internal method.
//
//   - TestRunner_BudgetCut_SavesPartialRules: a cut run with ≥1 rule saves
//     and publishes through a live context and counts as partial.
//   - TestRunner_BudgetCut_NoRules_IsTimeout: a cut run with 0 rules saves
//     nothing and records a timeout.
//   - TestRunner_RunnerCancelled_DiscardsRules: cancelling the runner
//     context discards the run.
//   - TestRunner_SaveNotBoundByMiningBudget: the budget bounds mining only.
//   - TestRunner_CompleteZeroRules_StillPrunesAndPublishes: the "no save"
//     rule applies only to cut-short runs. A complete zero-rule run still
//     prunes and publishes on the tick path.
//   - TestRunner_SaveAbortsWhenRunnerCancelled: the persist context derives
//     from the runner context (never context.Background()), so a shutdown
//     or flow removal doesn't wait out an in-flight save.
//   - TestRunner_BudgetCut_GuardTripExtendsThroughALiveContext: a cut run
//     the guard stops on blocked_fraction alone extends the rules it mined
//     again, and publishes, through a live context.
//
// Why these fakes exist: fakeRules and fakeNotifier ignore their ctx, so a
// save on an already-expired budget context would "succeed" in tests. The
// real store behaves differently: pgx.BeginFunc fails on a done context. The
// timeout fixture (timeoutingStrategy) also returns DeadlineExceeded, which
// the real ECLAT miner never does when its budget runs out. So this file
// adds:
//   - ctxRules:         a RulesWriter that honours its ctx the way pgx does.
//   - drainingStrategy: a Strategy that blocks until its ctx is done and then
//     returns its rules with err == nil (as the ECLAT pool and miner do).
//   - ctxNotifier:      an InvalidationPublisher that records whether the
//     publish ctx was still live.
// Don't use fakeRules/fakeNotifier to assert anything about save or publish
// context liveness. The bound that budget + persist window stays below the
// schedule is enforced by the flow-spec validation
// (internal/core/flowspec TestValidate_BudgetPlusPersistUnderSchedule);
// TestRunner_PersistTimeoutIsThePersistWindow pins that the runner uses it.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// ─────────────────────────────────────────────────────────────────────────────
// Context-honouring fakes
// ─────────────────────────────────────────────────────────────────────────────

// ctxRulesAttempt is one recorded UpsertAutoRules call: the ctx state at
// entry, the rules handed to the writer, and what the writer returned.
type ctxRulesAttempt struct {
	ctxErr error
	rules  []rule.Rule
	result error
}

// ctxRules is a RulesWriter that honours its context like the production
// store does:
//   - ctx already done at entry AND len(rules) > 0 → returns ctx.Err()
//     (mirrors upsertBatch → pgx.BeginFunc failing on a done context).
//   - len(rules) == 0 → returns nil (the production path skips BeginFunc and
//     logs and swallows a failed prune; see store.Rules.UpsertAutoRules).
//   - otherwise, if delay > 0, waits for delay OR ctx.Done(), whichever comes
//     first. On ctx.Done() it returns ctx.Err().
//
// entered (optional, buffered 1) gets a non-blocking send at entry so a test
// can synchronise on "the save has started".
//
// ExtendAutoRules is recorded apart (ExtendAttempts): it fails with
// ctx.Err() on a context already done at entry, as pgx.BeginFunc does, and
// otherwise reports every rule it was given as changed.
type ctxRules struct {
	delay   time.Duration
	entered chan struct{}

	mu       sync.Mutex
	attempts []ctxRulesAttempt
	extends  []ctxRulesAttempt
}

func (c *ctxRules) UpsertAutoRules(ctx context.Context, _ flowspec.FlowSpec, rules []rule.Rule) error {
	if c.entered != nil {
		select {
		case c.entered <- struct{}{}:
		default:
		}
	}

	entryErr := ctx.Err()
	c.mu.Lock()
	idx := len(c.attempts)
	c.attempts = append(c.attempts, ctxRulesAttempt{ctxErr: entryErr, rules: rules})
	c.mu.Unlock()

	var result error
	switch {
	case len(rules) == 0:
		result = nil
	case entryErr != nil:
		result = entryErr
	case c.delay > 0:
		select {
		case <-time.After(c.delay):
		case <-ctx.Done():
			result = ctx.Err()
		}
	}

	c.mu.Lock()
	c.attempts[idx].result = result
	c.mu.Unlock()
	return result
}

func (c *ctxRules) ExtendAutoRules(ctx context.Context, _ flowspec.FlowSpec, rules []rule.Rule) (int64, error) {
	entryErr := ctx.Err()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.extends = append(c.extends, ctxRulesAttempt{ctxErr: entryErr, rules: rules, result: entryErr})
	if entryErr != nil {
		return 0, entryErr
	}
	return int64(len(rules)), nil
}

func (c *ctxRules) DeleteBySourceFlow(_ context.Context, _, _ string) (int64, error) {
	return 0, nil
}

// Attempts returns a copy of every recorded UpsertAutoRules call.
func (c *ctxRules) Attempts() []ctxRulesAttempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ctxRulesAttempt(nil), c.attempts...)
}

// ExtendAttempts returns a copy of every recorded ExtendAutoRules call.
func (c *ctxRules) ExtendAttempts() []ctxRulesAttempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ctxRulesAttempt(nil), c.extends...)
}

// drainingStrategy mimics the real ECLAT miner when its budget runs out: it
// blocks until ctx is done, then returns the rules it "found" with err == nil
// and metrics where RulesMined == len(rules), as the ECLAT pool and miner do,
// or metrics when it is set. entered (optional, buffered 1) gets a
// non-blocking send once Run starts.
type drainingStrategy struct {
	rules   []rule.Rule
	metrics *runmetrics.RunMetrics
	entered chan struct{}
}

func (d *drainingStrategy) Run(ctx context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
	if d.entered != nil {
		select {
		case d.entered <- struct{}{}:
		default:
		}
	}
	<-ctx.Done()
	m := runmetrics.RunMetrics{Strategy: "eclat", RulesMined: len(d.rules)}
	if d.metrics != nil {
		m = *d.metrics
	}
	return strategy.RunResult{Rules: d.rules, Metrics: m}, nil
}

// ctxPublish is one recorded publish: the wire message and the ctx state at
// the moment of publishing.
type ctxPublish struct {
	msg    string
	ctxErr error
}

// ctxNotifier is an InvalidationPublisher that records {msg, ctxErr} so a
// test can prove a publish ran under a LIVE context.
type ctxNotifier struct {
	mu   sync.Mutex
	pubs []ctxPublish
}

func (n *ctxNotifier) PublishInvalidation(ctx context.Context, tenantID, method string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pubs = append(n.pubs, ctxPublish{msg: tenantID + ":" + method, ctxErr: ctx.Err()})
}

func (n *ctxNotifier) PublishFull(ctx context.Context) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pubs = append(n.pubs, ctxPublish{msg: "*", ctxErr: ctx.Err()})
}

// Publishes returns a copy of every recorded publish.
func (n *ctxNotifier) Publishes() []ctxPublish {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]ctxPublish(nil), n.pubs...)
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

// budgetCutRules builds two distinct, fixed auto-rules. Call it once for the
// strategy and once more for the expected value, so the expectation is an
// independent literal and not the same slice the code under test forwarded.
func budgetCutRules() []rule.Rule {
	return []rule.Rule{
		{
			TenantID: "acme", Method: "login", RuleType: rule.RuleTypeAuto,
			Predicates: map[string]rule.Predicate{"f1": {Operator: rule.OpEqual, Value: "a"}},
		},
		{
			TenantID: "acme", Method: "login", RuleType: rule.RuleTypeAuto,
			Predicates: map[string]rule.Predicate{"f1": {Operator: rule.OpEqual, Value: "b"}},
		},
	}
}

// flowRunsBefore snapshots obs.M.FlowRuns for one flow. obs.M is
// process-global and survives -count=N reruns, so every counter assertion in
// this file is a before/after delta.
func flowRunsBefore(name string) map[string]uint64 {
	out := map[string]uint64{}
	for _, outcome := range []string{"success", "partial", "timeout", "error", "discarded"} {
		out[outcome] = obs.M.FlowRuns.Get("acme", name, outcome)
	}
	return out
}

// flowRunsDelta returns how much FlowRuns{acme, name, outcome} grew since before.
func flowRunsDelta(before map[string]uint64, name, outcome string) uint64 {
	return obs.M.FlowRuns.Get("acme", name, outcome) - before[outcome]
}

// waitOrFatal blocks until ch fires, or fails the test after `within`.
func waitOrFatal(t *testing.T, ch <-chan struct{}, within time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(within):
		t.Fatalf("timed out after %v waiting for %s", within, what)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Budget-cut behaviour
// ─────────────────────────────────────────────────────────────────────────────

// TestRunner_BudgetCut_SavesPartialRules pins that a budget-cut run with ≥1
// rule saves and publishes through a LIVE context, records "ok" with unmarked
// metrics and counts as FlowRuns{partial}. A save on the expired runCtx would
// fail with DeadlineExceeded → "pg upsert: …" → timeout → status "error".
func TestRunner_BudgetCut_SavesPartialRules(t *testing.T) {
	const name = "budget_cut_partial"
	spec := validFlowSpec(name, flowspec.StrategyEclat)
	spec.WallClockBudget = 50 * time.Millisecond

	strat := &drainingStrategy{rules: budgetCutRules()}
	rw := &ctxRules{}
	nf := &ctxNotifier{}
	sw := &fakeStatusWriter{}
	r := NewRunner(spec, strat, rw, nf, sw)

	before := flowRunsBefore(name)
	r.tick(context.Background(), discardLogger())

	// Save: exactly once, through a live context, with exactly the rules found.
	attempts := rw.Attempts()
	require.Len(t, attempts, 1, "a budget-cut run with ≥1 rule must attempt exactly one save")
	assert.NoError(t, attempts[0].ctxErr,
		"the save must run under a LIVE context, not the expired mining-budget context")
	assert.Equal(t, budgetCutRules(), attempts[0].rules,
		"the save must carry exactly the rules the cut-short strategy returned")
	assert.NoError(t, attempts[0].result, "the save must succeed")

	// Publish: exactly once, tenant:method, through a live context.
	pubs := nf.Publishes()
	if assert.Len(t, pubs, 1, "a saved budget-cut run must publish exactly one invalidation") {
		assert.Equal(t, "acme:login", pubs[0].msg)
		assert.NoError(t, pubs[0].ctxErr,
			"the publish must run under a LIVE context, not the expired mining-budget context")
	}

	// Status: "ok" with the run's metrics and no partial marker.
	calls := sw.Calls()
	require.Len(t, calls, 1, "exactly one status write per tick")
	assert.Equal(t, "ok", calls[0].status, "a budget-cut run that saved ≥1 rule records \"ok\"")
	assert.Equal(t, "", calls[0].errMsg, "an ok run carries no last_error")
	if assert.NotNil(t, calls[0].metricsJSON, "an ok run writes its metrics") {
		mj := string(calls[0].metricsJSON)
		assert.Contains(t, mj, `"rules_mined":2`, "metrics must describe the saved rule set")
		assert.NotContains(t, mj, `"metrics_stage"`, "scheduled metrics carry no stage keys")
		assert.NotContains(t, mj, `"metrics_partial"`, "scheduled metrics carry no partial marker")
		assert.NotContains(t, mj, `"partial":`, "no partial marker in scheduled last_run_metrics")
	}

	// Counters: partial replaces success; nothing else moves.
	assert.Equal(t, uint64(1), flowRunsDelta(before, name, "partial"), "FlowRuns{partial} must be +1")
	assert.Equal(t, uint64(0), flowRunsDelta(before, name, "success"), "FlowRuns{success} must NOT count a cut-short run")
	assert.Equal(t, uint64(0), flowRunsDelta(before, name, "timeout"), "FlowRuns{timeout} must be +0")
	assert.Equal(t, uint64(0), flowRunsDelta(before, name, "error"), "FlowRuns{error} must be +0")
}

// TestRunner_BudgetCut_NoRules_IsTimeout pins that a budget-cut run with 0
// rules saves and publishes nothing and records status "timeout" with a
// last_error that names the budget. Recording it as "zero_rules" would be a
// misleading "nothing suspicious found".
func TestRunner_BudgetCut_NoRules_IsTimeout(t *testing.T) {
	const name = "budget_cut_zero"
	spec := validFlowSpec(name, flowspec.StrategyEclat)
	spec.WallClockBudget = 50 * time.Millisecond

	strat := &drainingStrategy{rules: nil}
	rw := &ctxRules{}
	nf := &ctxNotifier{}
	sw := &fakeStatusWriter{}
	r := NewRunner(spec, strat, rw, nf, sw)

	before := flowRunsBefore(name)
	r.tick(context.Background(), discardLogger())

	assert.Empty(t, rw.Attempts(), "a budget-cut run with 0 rules must NOT attempt a save (or prune)")
	assert.Empty(t, nf.Publishes(), "a budget-cut run with 0 rules must NOT publish")

	calls := sw.Calls()
	require.Len(t, calls, 1, "exactly one status write per tick")
	assert.Equal(t, "timeout", calls[0].status, "a cut-short zero-rule run is a timeout")
	assert.True(t, calls[0].metricsJSON == nil,
		"a timeout must write nil metrics (leave last_run_metrics untouched); got %s", calls[0].metricsJSON)
	assert.Contains(t, calls[0].errMsg, spec.WallClockBudget.String(),
		"last_error must name the budget that cut the run short")
	assert.NotContains(t, calls[0].errMsg, "pg upsert",
		"last_error must not blame the database for a mining-budget cut")

	assert.Equal(t, uint64(1), flowRunsDelta(before, name, "timeout"),
		"FlowRuns{timeout} must be +1 (the error wraps context.DeadlineExceeded)")
	assert.Equal(t, uint64(0), flowRunsDelta(before, name, "partial"), "FlowRuns{partial} must be +0")
	assert.Equal(t, uint64(0), flowRunsDelta(before, name, "success"), "FlowRuns{success} must be +0")
}

// TestRunner_RunnerCancelled_DiscardsRules pins that cancelling the RUNNER
// context mid-mining (shutdown, flow removed or disabled) discards the
// strategy's rules: no save, no publish, no status. The parent cancel reaches
// runCtx and the strategy returns rules with err == nil, so without the
// runner-context check a save would be attempted on the cancelled context.
func TestRunner_RunnerCancelled_DiscardsRules(t *testing.T) {
	const name = "runner_cancel_discard"
	spec := validFlowSpec(name, flowspec.StrategyEclat)
	spec.WallClockBudget = time.Minute // ≫ test duration: only the parent cancel can end mining

	strat := &drainingStrategy{rules: budgetCutRules(), entered: make(chan struct{}, 1)}
	rw := &ctxRules{}
	nf := &ctxNotifier{}
	sw := &fakeStatusWriter{}
	r := NewRunner(spec, strat, rw, nf, sw)

	parent, cancel := context.WithCancel(context.Background())
	defer cancel()

	before := flowRunsBefore(name)
	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		r.tick(parent, discardLogger())
	}()

	waitOrFatal(t, strat.entered, 5*time.Second, "Strategy.Run to start")
	cancel()
	waitOrFatal(t, tickDone, 5*time.Second, "tick to return after the runner ctx was cancelled")

	assert.Empty(t, rw.Attempts(), "a cancelled runner must NOT attempt to save the strategy's rules")
	assert.Empty(t, nf.Publishes(), "a cancelled runner must NOT publish")
	assert.Equal(t, uint64(0), flowRunsDelta(before, name, "partial"),
		"a discarded run is not a partial success (the runner-context check comes first)")
	assert.Equal(t, uint64(0), flowRunsDelta(before, name, "success"), "a discarded run is not a success")
	assert.Equal(t, uint64(1), flowRunsDelta(before, name, "discarded"), "it counts as discarded")
	assert.Empty(t, sw.Calls(), "a discarded run writes no status (the row keeps its last_run_*)")
}

// TestRunner_SaveNotBoundByMiningBudget pins that the mining budget bounds
// Strategy.Run only: a save that starts inside the budget and runs past it
// still succeeds, and a budget that expires DURING the save must not relabel
// a complete run as partial. This is the only wall-clock test (100ms budget
// vs a 250ms save). A save under runCtx would expire mid-save →
// DeadlineExceeded → status "error".
func TestRunner_SaveNotBoundByMiningBudget(t *testing.T) {
	const name = "save_outlasts_budget"
	spec := validFlowSpec(name, flowspec.StrategyEclat)
	spec.WallClockBudget = 100 * time.Millisecond

	strat := &fakeStrategy{
		rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: rule.RuleTypeAuto}},
		metrics: runmetrics.RunMetrics{Strategy: "eclat", RulesMined: 1},
	}
	rw := &ctxRules{delay: 250 * time.Millisecond}
	nf := &ctxNotifier{}
	sw := &fakeStatusWriter{}
	r := NewRunner(spec, strat, rw, nf, sw)

	before := flowRunsBefore(name)
	r.tick(context.Background(), discardLogger())

	attempts := rw.Attempts()
	require.Len(t, attempts, 1, "a complete run with 1 rule must attempt exactly one save")
	assert.NoError(t, attempts[0].ctxErr, "the save starts under a live context")
	assert.NoError(t, attempts[0].result,
		"a save that outlasts the mining budget must still succeed (the budget bounds mining only)")

	pubs := nf.Publishes()
	if assert.Len(t, pubs, 1, "a saved run must publish exactly one invalidation") {
		assert.NoError(t, pubs[0].ctxErr, "the publish must run under a live context")
	}

	calls := sw.Calls()
	require.Len(t, calls, 1, "exactly one status write per tick")
	assert.Equal(t, "ok", calls[0].status, "a complete run whose save outlasted the budget records \"ok\"")
	assert.NotNil(t, calls[0].metricsJSON, "an ok run writes its metrics")

	assert.Equal(t, uint64(1), flowRunsDelta(before, name, "success"),
		"a run that completed mining inside its budget is a success")
	assert.Equal(t, uint64(0), flowRunsDelta(before, name, "partial"),
		"a budget expiring during the save must not relabel a complete run as partial")
}

// TestRunner_BudgetCut_GuardTripExtendsThroughALiveContext pins that the
// extension of a guard trip runs, like the save, under a context derived
// from the runner context, not under the mining budget's: for a maxed-out
// ECLAT run the budget has expired when the guard trips. An extension on
// runCtx would fail at once in the store and extend nothing.
func TestRunner_BudgetCut_GuardTripExtendsThroughALiveContext(t *testing.T) {
	const name = "budget_cut_guard_extend"
	spec := guardSpec(name, 0.005, 0.2)
	spec.WallClockBudget = 50 * time.Millisecond

	tripping := guardMetrics(f64(0.05), 0.6) // blocked_fraction alone
	strat := &drainingStrategy{rules: budgetCutRules(), metrics: &tripping}
	rw := &ctxRules{}
	nf := &ctxNotifier{}
	sw := &fakeStatusWriter{}
	r := NewRunner(spec, strat, rw, nf, sw)

	okBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultOK)
	r.tick(context.Background(), discardLogger())

	assert.Empty(t, rw.Attempts(), "a tripped run stores none of its rules")
	ext := rw.ExtendAttempts()
	require.Len(t, ext, 1, "a blocked_fraction trip extends once")
	assert.NoError(t, ext[0].ctxErr,
		"the extension must run under a LIVE context, not the expired mining-budget context")
	assert.Equal(t, budgetCutRules(), ext[0].rules, "with exactly the rules the cut-short strategy returned")

	pubs := nf.Publishes()
	if assert.Len(t, pubs, 1, "the changed rules are published once") {
		assert.Equal(t, "acme:login", pubs[0].msg)
		assert.NoError(t, pubs[0].ctxErr, "the publish must run under a LIVE context")
	}

	calls := sw.Calls()
	require.Len(t, calls, 1, "exactly one status write per tick")
	assert.Equal(t, "guard_tripped", calls[0].status)
	assert.Equal(t, okBefore+1, obs.M.GuardExtensions.Get("acme", name, obs.ResultOK))
}

// ─────────────────────────────────────────────────────────────────────────────
// Guards
// ─────────────────────────────────────────────────────────────────────────────

// TestRunner_CompleteZeroRules_StillPrunesAndPublishes pins that the "no save"
// rule for cut-short runs doesn't leak into COMPLETE zero-rule runs on the
// tick path: they still call the save (which triggers the prune), publish,
// and record "zero_rules" with metrics.
func TestRunner_CompleteZeroRules_StillPrunesAndPublishes(t *testing.T) {
	const name = "complete_zero_rules_guard"
	spec := validFlowSpec(name, flowspec.StrategyEclat) // default 1s budget; the strategy returns immediately

	strat := &fakeStrategy{rules: nil, metrics: runmetrics.RunMetrics{Strategy: "eclat", RulesMined: 0}}
	rw := &ctxRules{}
	nf := &ctxNotifier{}
	sw := &fakeStatusWriter{}
	r := NewRunner(spec, strat, rw, nf, sw)

	before := flowRunsBefore(name)
	r.tick(context.Background(), discardLogger())

	attempts := rw.Attempts()
	require.Len(t, attempts, 1, "a complete zero-rule run must still call the save (it drives the prune)")
	assert.Empty(t, attempts[0].rules, "the save is called with an empty rule set")
	assert.NoError(t, attempts[0].result)

	pubs := nf.Publishes()
	if assert.Len(t, pubs, 1, "a complete zero-rule run must still publish") {
		assert.Equal(t, "acme:login", pubs[0].msg)
	}

	calls := sw.Calls()
	require.Len(t, calls, 1, "exactly one status write per tick")
	assert.Equal(t, "zero_rules", calls[0].status, "a complete run with 0 rules records \"zero_rules\"")
	assert.NotNil(t, calls[0].metricsJSON, "zero_rules is a success and writes metrics")

	assert.Equal(t, uint64(1), flowRunsDelta(before, name, "success"), "a complete zero-rule run is a success")
}

// TestRunner_SaveAbortsWhenRunnerCancelled pins that the save context derives
// from the RUNNER context: cancelling the runner mid-save aborts the save
// promptly with context.Canceled, nothing is published and the run is
// discarded (no status). A context.Background()-derived persist context would
// hold tick for the full 10s save and fail the 2s guard.
func TestRunner_SaveAbortsWhenRunnerCancelled(t *testing.T) {
	const name = "save_abort_on_cancel"
	spec := validFlowSpec(name, flowspec.StrategyEclat)
	spec.WallClockBudget = time.Minute // the budget must not be what ends the save

	strat := &fakeStrategy{
		rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: rule.RuleTypeAuto}},
		metrics: runmetrics.RunMetrics{Strategy: "eclat", RulesMined: 1},
	}
	rw := &ctxRules{delay: 10 * time.Second, entered: make(chan struct{}, 1)}
	nf := &ctxNotifier{}
	sw := &fakeStatusWriter{}
	r := NewRunner(spec, strat, rw, nf, sw)

	parent, cancel := context.WithCancel(context.Background())
	defer cancel()

	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		r.tick(parent, discardLogger())
	}()

	waitOrFatal(t, rw.entered, 5*time.Second, "UpsertAutoRules to start")
	cancel()
	waitOrFatal(t, tickDone, 2*time.Second,
		"tick to return after the runner ctx was cancelled mid-save (persist ctx must derive from the runner ctx)")

	attempts := rw.Attempts()
	require.Len(t, attempts, 1, "exactly one save was in flight")
	assert.True(t, errors.Is(attempts[0].result, context.Canceled),
		"the in-flight save must be aborted by the runner-ctx cancel; got %v", attempts[0].result)
	assert.Empty(t, nf.Publishes(), "an aborted save must not be followed by a publish")
	assert.Empty(t, sw.Calls(), "a run whose runner stopped during the save writes no status")
}

// TestRunner_PersistTimeoutIsThePersistWindow: the runner's save-and-publish
// window is the one the flow-spec validation reserves after the budget.
func TestRunner_PersistTimeoutIsThePersistWindow(t *testing.T) {
	assert.Equal(t, flowspec.PersistWindow, persistTimeout)
	assert.Equal(t, 20*time.Second, persistTimeout)
}

package flow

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
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// noJitter disables the phase-aligned first-tick delay on an Orchestrator so
// that runners spawned during tests fire their first tick immediately. Most
// tests have short ctx timeouts (100–200ms) that would otherwise expire
// during a delay of up to one schedule.
func noJitter(o *Orchestrator) {
	o.runnerFirstTickDelay = func(_ time.Duration) time.Duration { return 0 }
}

// fakeStrategy is the test stand-in for any strategy.Strategy.
// Records every Run call and returns whatever pre-built rules + metrics +
// error the test wants.
type fakeStrategy struct {
	mu      sync.Mutex
	rules   []rule.Rule
	metrics runmetrics.RunMetrics
	err     error
	calls   []flowspec.FlowSpec
}

func (f *fakeStrategy) Run(_ context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, spec)
	return strategy.RunResult{Rules: f.rules, Metrics: f.metrics}, f.err
}

func (f *fakeStrategy) Calls() []flowspec.FlowSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]flowspec.FlowSpec(nil), f.calls...)
}

func validFlowSpec(name string, kind flowspec.StrategyKind) flowspec.FlowSpec {
	return flowspec.FlowSpec{
		Name:                 name,
		TenantID:             "acme",
		Method:               "login",
		TargetMethod:         "signup_verified",
		AnalysisWindow:       time.Hour,
		IncludedFields:       []string{"f1"},
		MinNumElInGroup:      1,
		MaxItemsetSize:       2,
		MaxDivisionsPerField: 100,
		MaxNumRulesFlow:      10,
		InnerPoolSize:        1,
		ConversionThreshold:  0.5,
		WallClockBudget:      time.Second,
		Schedule:             time.Hour,
		Action:               rule.ActionDryRunBlock,
		Strategy:             kind,
		RuleLifespan:         48 * time.Hour,
	}
}

// fakeFlowLoader is a swappable, race-safe FlowLoader for orchestrator
// tests. Tests mutate `specs` and `invalid` between reconcile cycles to
// simulate operator INSERT/UPDATE/DELETE on flow_specs.
type fakeFlowLoader struct {
	mu      sync.Mutex
	specs   []flowspec.FlowSpec
	invalid []InvalidFlow
	err     error
	loads   int
}

func (l *fakeFlowLoader) Load(_ context.Context) (LoadResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.loads++
	if l.err != nil {
		return LoadResult{}, l.err
	}
	return LoadResult{
		Specs:   append([]flowspec.FlowSpec(nil), l.specs...),
		Invalid: append([]InvalidFlow(nil), l.invalid...),
	}, nil
}

func (l *fakeFlowLoader) set(specs []flowspec.FlowSpec) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.specs = specs
}

func (l *fakeFlowLoader) setInvalid(invalid []InvalidFlow) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.invalid = invalid
}

func (l *fakeFlowLoader) setError(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.err = err
}

func (l *fakeFlowLoader) Loads() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.loads
}

// fakeRulesWriter records UpsertAutoRules + DeleteBySourceFlow calls
// (ExtendAutoRules changes nothing and records nothing). Deletes capture
// (tenant_id, flow_name) per call so tests can assert that the cascade is
// correctly tenant-scoped.
type fakeRulesWriter struct {
	mu      sync.Mutex
	upserts []upsertCall
	deletes []deleteCall
}

func (f *fakeRulesWriter) UpsertAutoRules(_ context.Context, spec flowspec.FlowSpec, rules []rule.Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upserts = append(f.upserts, upsertCall{spec: spec, rules: rules})
	return nil
}

func (f *fakeRulesWriter) ExtendAutoRules(context.Context, flowspec.FlowSpec, []rule.Rule) (int64, error) {
	return 0, nil
}

func (f *fakeRulesWriter) DeleteBySourceFlow(_ context.Context, tenantID, flowName string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, deleteCall{tenantID: tenantID, flowName: flowName})
	return 1, nil // pretend we deleted one row
}

func (f *fakeRulesWriter) upsertCalls() []upsertCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]upsertCall(nil), f.upserts...)
}

func (f *fakeRulesWriter) Deletes() []deleteCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]deleteCall(nil), f.deletes...)
}

// runnerHandles snapshots flow key → handle pointer, to tell a hot-swap (same
// handle) from a respawn (new handle) and to reach a flow's runner.
func runnerHandles(o *Orchestrator) map[flowspec.FlowKey]*runnerHandle {
	o.runnersMu.RLock()
	defer o.runnersMu.RUnlock()
	out := make(map[flowspec.FlowKey]*runnerHandle, len(o.runners))
	for k, h := range o.runners {
		out[k] = h
	}
	return out
}

// runnerSpecsSnapshot returns the current FlowSpec of every live runner.
func runnerSpecsSnapshot(o *Orchestrator) []flowspec.FlowSpec {
	o.runnersMu.RLock()
	defer o.runnersMu.RUnlock()
	out := make([]flowspec.FlowSpec, 0, len(o.runners))
	for _, h := range o.runners {
		out = append(out, h.runner.Spec())
	}
	return out
}

// bothRegistry registers strat under both strategy names.
func bothRegistry(strat strategy.Strategy) strategy.Registry {
	return strategy.Registry{flowspec.StrategyEclat: strat, flowspec.StrategyCube: strat}
}

// startOrchestrator runs o in the background and returns a stop function that
// cancels it and waits for Run to return.
func startOrchestrator(t *testing.T, o *Orchestrator) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = o.Run(ctx); close(done) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return stop
}

// TestOrchestrator_EmptyAtStart: with no flow_specs rows, the orchestrator
// boots, runs reconcile (returns 0 desired flows), and idles. ctx-cancel
// exits cleanly.
func TestOrchestrator_EmptyAtStart(t *testing.T) {
	loader := &fakeFlowLoader{}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, 50*time.Millisecond)
	noJitter(o)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	err := o.Run(ctx)
	require.NoError(t, err)
	assert.Empty(t, o.RunnerKeys(), "no runners spawned with empty desired set")
}

// TestOrchestrator_SpawnsOnFirstReconcile: pre-populated loader → reconcile
// at t=0 spawns the flow's one runner; its first tick runs (Strategy.Run
// called with the stored spec).
func TestOrchestrator_SpawnsOnFirstReconcile(t *testing.T) {
	spec := validFlowSpec("a", flowspec.StrategyEclat)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{spec}}
	strat := &fakeStrategy{}
	o := NewOrchestrator(loader, bothRegistry(strat), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, 1*time.Second)
	noJitter(o)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = o.Run(ctx)

	require.GreaterOrEqual(t, len(strat.Calls()), 1, "Strategy.Run called at least once via initial t=0 tick")
	assert.Equal(t, spec, strat.Calls()[0], "the runner mines with the stored spec as loaded")
}

// TestOrchestrator_IdempotentSpawn: reconcile twice with the same desired set
// spawns one runner per flow and keeps the same handle on the second pass.
func TestOrchestrator_IdempotentSpawn(t *testing.T) {
	spec := validFlowSpec("a", flowspec.StrategyEclat)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{spec}}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	noJitter(o)
	defer o.cancelAll()

	o.reconcile(context.Background())
	first := runnerHandles(o)
	require.Len(t, first, 1, "one runner per flow")

	o.reconcile(context.Background())
	second := runnerHandles(o)
	require.Len(t, second, 1)
	assert.Same(t, first[spec.Key()], second[spec.Key()], "the second pass spawns nothing new")
}

// TestOrchestrator_CascadeDeleteOnRemoval: a flow that disappears between
// reconciles triggers cancel + one tenant-scoped DeleteBySourceFlow and one
// full-reload publish.
func TestOrchestrator_CascadeDeleteOnRemoval(t *testing.T) {
	spec := validFlowSpec("doomed", flowspec.StrategyEclat)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{spec}}
	rules := &fakeRulesWriter{}
	nf := &fakeNotifier{}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), rules, nf, &fakeStatusWriter{}, 30*time.Millisecond)
	noJitter(o)
	startOrchestrator(t, o)

	require.Eventually(t, func() bool {
		return len(o.RunnerKeys()) == 1
	}, 2*time.Second, 10*time.Millisecond, "the flow's runner spawned")

	// Operator deletes (or pauses) the flow.
	loader.set(nil)

	require.Eventually(t, func() bool {
		return len(rules.Deletes()) == 1 && len(o.RunnerKeys()) == 0
	}, 2*time.Second, 10*time.Millisecond, "cascade-delete observed")

	assert.Equal(t, []deleteCall{{tenantID: "acme", flowName: "doomed"}}, rules.Deletes(),
		"cascade DELETE must be tenant-scoped and called once")
	assert.Contains(t, nf.Messages(), "*", "the cascade publishes a full reload")
}

// TestOrchestrator_HotSwapOnSpecChange: editing a hot-swappable field
// (conversion_threshold) swaps the new spec into the same runner.
func TestOrchestrator_HotSwapOnSpecChange(t *testing.T) {
	spec := validFlowSpec("editable", flowspec.StrategyEclat)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{spec}}
	strat := &fakeStrategy{}
	o := NewOrchestrator(loader, bothRegistry(strat), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, 30*time.Millisecond)
	noJitter(o)
	startOrchestrator(t, o)

	require.Eventually(t, func() bool {
		return len(strat.Calls()) >= 1
	}, time.Second, 10*time.Millisecond, "first tick observed")
	assert.InDelta(t, 0.5, strat.Calls()[0].ConversionThreshold, 1e-9)
	before := runnerHandles(o)[spec.Key()]

	updated := spec
	updated.ConversionThreshold = 0.05
	loader.set([]flowspec.FlowSpec{updated})

	require.Eventually(t, func() bool {
		s, ok := o.RunnerSpec(spec.Key())
		return ok && s.ConversionThreshold == 0.05
	}, 2*time.Second, 10*time.Millisecond, "the edit is hot-swapped into the runner")
	assert.Same(t, before, runnerHandles(o)[spec.Key()], "a hot-swap keeps the runner")
}

// TestOrchestrator_LoaderErrorKeepsRunners: a transient PG blip should
// NOT cause the orchestrator to cancel running flows.
func TestOrchestrator_LoaderErrorKeepsRunners(t *testing.T) {
	spec := validFlowSpec("survivor", flowspec.StrategyEclat)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{spec}}
	rules := &fakeRulesWriter{}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), rules, &fakeNotifier{}, &fakeStatusWriter{}, 20*time.Millisecond)
	noJitter(o)
	startOrchestrator(t, o)

	require.Eventually(t, func() bool { return len(o.RunnerKeys()) == 1 }, time.Second, 5*time.Millisecond)

	loader.setError(errors.New("simulated PG outage"))

	time.Sleep(150 * time.Millisecond)
	assert.Len(t, o.RunnerKeys(), 1, "loader errors must not cancel runners")
	assert.Empty(t, rules.Deletes(), "nor cascade any rules")
}

// TestOrchestrator_TwoTenantsSameFlowName_BothSpawn pins the composite flow
// key: two tenants may share a flow name and each flow gets its own runner.
// Cascade-deleting one leaves the other's runner and makes one tenant-scoped
// DeleteBySourceFlow.
func TestOrchestrator_TwoTenantsSameFlowName_BothSpawn(t *testing.T) {
	acmeSpec := validFlowSpec("login-conversion", flowspec.StrategyEclat)
	acmeSpec.TenantID = "acme"
	zetaSpec := validFlowSpec("login-conversion", flowspec.StrategyEclat) // same Name!
	zetaSpec.TenantID = "zeta"

	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{acmeSpec, zetaSpec}}
	rules := &fakeRulesWriter{}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), rules, &fakeNotifier{}, &fakeStatusWriter{}, 20*time.Millisecond)
	noJitter(o)
	startOrchestrator(t, o)

	require.Eventually(t, func() bool {
		return len(o.RunnerKeys()) == 2
	}, 2*time.Second, 10*time.Millisecond, "both same-name-different-tenant flows spawn")
	assert.Equal(t, []flowspec.FlowKey{
		{TenantID: "acme", Name: "login-conversion"},
		{TenantID: "zeta", Name: "login-conversion"},
	}, o.RunnerKeys(), "sorted by tenant, then name")

	loader.set([]flowspec.FlowSpec{zetaSpec})

	require.Eventually(t, func() bool {
		dels := rules.Deletes()
		return len(dels) == 1 &&
			dels[0].tenantID == "acme" &&
			dels[0].flowName == "login-conversion" &&
			len(o.RunnerKeys()) == 1
	}, 2*time.Second, 10*time.Millisecond, "cascade hit only acme; zeta's runner survives")
	assert.Equal(t, []flowspec.FlowKey{{TenantID: "zeta", Name: "login-conversion"}}, o.RunnerKeys())
}

// TestOrchestrator_UnknownStrategySkipped: a flow whose strategy the registry
// lacks (it cannot pass the flow-spec validation; the spawn checks anyway) is
// logged and skipped; other flows keep working.
func TestOrchestrator_UnknownStrategySkipped(t *testing.T) {
	good := validFlowSpec("good", flowspec.StrategyEclat)
	odd := validFlowSpec("odd", flowspec.StrategyCube)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{good, odd}}
	strat := &fakeStrategy{}
	registry := strategy.Registry{flowspec.StrategyEclat: strat} // no cube on purpose
	o := NewOrchestrator(loader, registry, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	noJitter(o)
	defer o.cancelAll()

	require.NotPanics(t, func() { o.reconcile(context.Background()) })
	assert.Equal(t, []flowspec.FlowKey{good.Key()}, o.RunnerKeys(), "only the flow with a registered strategy runs")
}

// TestOrchestrator_ScheduleEditRespawns: the ticker period is bound at spawn,
// so editing the stored schedule cancels the runner and spawns a new one with
// the new schedule.
func TestOrchestrator_ScheduleEditRespawns(t *testing.T) {
	orig := validFlowSpec("sched-change", flowspec.StrategyEclat)
	orig.Schedule = 5 * time.Minute
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{orig}}
	rules := &fakeRulesWriter{}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), rules, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	noJitter(o)
	defer o.cancelAll()

	o.reconcile(context.Background())
	before := runnerHandles(o)[orig.Key()]
	require.NotNil(t, before)

	edited := orig
	edited.Schedule = 10 * time.Minute
	loader.set([]flowspec.FlowSpec{edited})
	o.reconcile(context.Background())

	after := runnerHandles(o)[orig.Key()]
	require.NotNil(t, after)
	assert.NotSame(t, before, after, "a schedule change respawns the runner")
	assert.Equal(t, 10*time.Minute, after.runner.Spec().Schedule)
	select {
	case <-before.done:
	default:
		t.Fatal("the old runner must have exited before the new one was spawned")
	}
	assert.Empty(t, rules.Deletes(), "a respawn is not a removal: no cascade")
}

// TestOrchestrator_StrategyEditRespawns: the strategy is bound at spawn, so
// editing the stored strategy respawns the runner on the new strategy, which
// then mines the flow.
func TestOrchestrator_StrategyEditRespawns(t *testing.T) {
	orig := validFlowSpec("strat-change", flowspec.StrategyEclat)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{orig}}
	eclatStrat, cubeStrat := &fakeStrategy{}, &fakeStrategy{}
	registry := strategy.Registry{flowspec.StrategyEclat: eclatStrat, flowspec.StrategyCube: cubeStrat}
	o := NewOrchestrator(loader, registry, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	noJitter(o)
	defer o.cancelAll()

	o.reconcile(context.Background())
	before := runnerHandles(o)[orig.Key()]
	require.Eventually(t, func() bool { return len(eclatStrat.Calls()) >= 1 }, time.Second, 5*time.Millisecond)

	edited := orig
	edited.Strategy = flowspec.StrategyCube
	edited.IncludedFields = []string{"gpu_renderer"}
	loader.set([]flowspec.FlowSpec{edited})
	o.reconcile(context.Background())

	after := runnerHandles(o)[orig.Key()]
	assert.NotSame(t, before, after, "a strategy change respawns the runner")
	assert.Same(t, cubeStrat, after.runner.Strategy, "the new runner runs the new strategy")
	require.Eventually(t, func() bool { return len(cubeStrat.Calls()) >= 1 }, time.Second, 5*time.Millisecond)
	assert.Equal(t, flowspec.StrategyCube, cubeStrat.Calls()[0].Strategy)
}

// TestOrchestrator_HotSwappableFields: every field but schedule and strategy
// is swapped into the running runner (same handle): included_fields,
// wall_clock_budget, rule_lifespan, analysis_window, the knobs, the action and
// the priority.
func TestOrchestrator_HotSwappableFields(t *testing.T) {
	orig := validFlowSpec("hot-fields", flowspec.StrategyEclat)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{orig}}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	noJitter(o)
	defer o.cancelAll()
	o.reconcile(context.Background())
	handle := runnerHandles(o)[orig.Key()]

	edits := map[string]func(*flowspec.FlowSpec){
		"included_fields":      func(s *flowspec.FlowSpec) { s.IncludedFields = []string{"gpu_renderer", "timezone"} },
		"wall_clock_budget":    func(s *flowspec.FlowSpec) { s.WallClockBudget = 2 * time.Minute },
		"rule_lifespan":        func(s *flowspec.FlowSpec) { s.RuleLifespan = 72 * time.Hour },
		"analysis_window":      func(s *flowspec.FlowSpec) { s.AnalysisWindow = 2 * time.Hour },
		"max_blocked_fraction": func(s *flowspec.FlowSpec) { s.MaxBlockedFraction = 0.5 },
		"action":               func(s *flowspec.FlowSpec) { s.Action = rule.ActionBlock },
		"priority":             func(s *flowspec.FlowSpec) { s.Priority = 99 },
		"target_method":        func(s *flowspec.FlowSpec) { s.TargetMethod = "purchase" },
	}
	cur := orig
	for field, edit := range edits {
		edit(&cur)
		loader.set([]flowspec.FlowSpec{cur})
		o.reconcile(context.Background())
		assert.Samef(t, handle, runnerHandles(o)[orig.Key()], "%s: hot-swapped, not respawned", field)
		assert.Equalf(t, cur, handle.runner.Spec(), "%s: the runner holds the edited spec", field)
	}
}

// TestOrchestrator_HonoursTheStoredSpec: the runner gets exactly the stored
// spec, the five fields the worker used to override included: strategy,
// schedule, wall_clock_budget, included_fields and rule_lifespan.
func TestOrchestrator_HonoursTheStoredSpec(t *testing.T) {
	stored := validFlowSpec("honoured", flowspec.StrategyCube)
	stored.Schedule = 7 * time.Minute
	stored.WallClockBudget = 3 * time.Minute
	stored.IncludedFields = []string{"timezone", "screen_width", "gpu_vendor"}
	stored.RuleLifespan = 5 * time.Hour
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{stored}}
	eclatStrat, cubeStrat := &fakeStrategy{}, &fakeStrategy{}
	o := NewOrchestrator(loader, strategy.Registry{flowspec.StrategyEclat: eclatStrat, flowspec.StrategyCube: cubeStrat},
		&fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	noJitter(o)
	defer o.cancelAll()

	o.reconcile(context.Background())
	got, ok := o.RunnerSpec(stored.Key())
	require.True(t, ok)
	assert.Equal(t, stored, got)
	require.Eventually(t, func() bool { return len(cubeStrat.Calls()) >= 1 }, time.Second, 5*time.Millisecond)
	assert.Equal(t, stored, cubeStrat.Calls()[0], "the cube strategy mines the stored spec unchanged")
	assert.Empty(t, eclatStrat.Calls(), "no other strategy runs the flow")
}

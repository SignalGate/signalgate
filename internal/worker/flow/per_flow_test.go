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
	"github.com/SignalGate/signalgate/internal/obs"
)

// Tests of one runner per flow: the flow's own runner writes its run status,
// a stored spec that stops validating is skipped as `invalid` (and a running
// one cascaded like a pause), and a flows_changed message reconciles at once.

// invalidFlow builds the loader's report of an invalid stored spec.
func invalidFlow(tenant, name, reason, msg string, updatedAt time.Time) InvalidFlow {
	return InvalidFlow{
		Key:       flowspec.FlowKey{TenantID: tenant, Name: name},
		Reason:    reason,
		Err:       errors.New(msg),
		UpdatedAt: updatedAt,
	}
}

// TestOrchestrator_TheFlowRunnerWritesItsStatus: the flow's one runner
// writes last_run_* after its run, with the run's metrics.
func TestOrchestrator_TheFlowRunnerWritesItsStatus(t *testing.T) {
	spec := validFlowSpec("watch", flowspec.StrategyCube)
	strat := &fakeStrategy{metrics: runmetrics.RunMetrics{Strategy: "cube", RowsTotal: 7}}
	sw := &fakeStatusWriter{}
	o := NewOrchestrator(&fakeFlowLoader{specs: []flowspec.FlowSpec{spec}}, bothRegistry(strat),
		&fakeRulesWriter{}, &fakeNotifier{}, sw, time.Hour)
	noJitter(o)
	defer o.cancelAll()
	o.reconcile(context.Background())

	require.Eventually(t, func() bool { return len(sw.Calls()) >= 1 }, 2*time.Second, 5*time.Millisecond)
	c := sw.Calls()[0]
	assert.Equal(t, "acme", c.tenantID)
	assert.Equal(t, "watch", c.name)
	assert.Equal(t, "zero_rules", c.status)
	assert.Contains(t, string(c.metricsJSON), `"strategy":"cube"`)
}

// TestOrchestrator_InvalidSpecCascadesARunningFlow: a running flow whose
// stored spec stops validating (for example after CH_RETENTION_DAYS was
// lowered) is dropped from the desired set: its runner is cancelled and its
// auto rules cascade-deleted, exactly as on a pause; the flow is counted once,
// marked invalid once (with the row's updated_at) and never respawned while
// it stays invalid. When the spec validates again the flow runs again.
func TestOrchestrator_InvalidSpecCascadesARunningFlow(t *testing.T) {
	const tenant = "inv-cascade"
	spec := validFlowSpec("window", flowspec.StrategyEclat)
	spec.TenantID = tenant
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{spec}}
	rules := &fakeRulesWriter{}
	nf := &fakeNotifier{}
	sw := &fakeStatusWriter{}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), rules, nf, sw, time.Hour)
	noJitter(o)
	defer o.cancelAll()

	o.reconcile(context.Background())
	require.Len(t, o.RunnerKeys(), 1)
	handle := runnerHandles(o)[spec.Key()]

	updatedAt := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	const msg = "validate: analysis_window: must be in (0, 72h0m0s] (got 96h0m0s)"
	before := obs.M.SpecsRejected.Get(flowspec.IssueOutOfRange)
	loader.set(nil)
	loader.setInvalid([]InvalidFlow{invalidFlow(tenant, "window", flowspec.IssueOutOfRange, msg, updatedAt)})

	o.reconcile(context.Background())
	assert.Empty(t, o.RunnerKeys(), "the invalid flow's runner is stopped")
	select {
	case <-handle.done:
	default:
		t.Fatal("the runner must have exited")
	}
	assert.Equal(t, []deleteCall{{tenantID: tenant, flowName: "window"}}, rules.Deletes(),
		"its auto rules are cascaded like a pause")
	assert.Contains(t, nf.Messages(), "*")
	assert.Equal(t, []invalidCall{{tenantID: tenant, name: "window", errMsg: msg, updatedAt: updatedAt}}, sw.InvalidCalls(),
		"marked invalid with the validation message, guarded by the loaded updated_at")
	assert.Equal(t, before+1, obs.M.SpecsRejected.Get(flowspec.IssueOutOfRange))

	// Further passes with the same verdict: no new count, mark or cascade.
	o.reconcile(context.Background())
	o.reconcile(context.Background())
	assert.Empty(t, o.RunnerKeys(), "an invalid flow is never respawned")
	assert.Len(t, sw.InvalidCalls(), 1, "marked once per verdict, not per reconcile")
	assert.Equal(t, before+1, obs.M.SpecsRejected.Get(flowspec.IssueOutOfRange), "counted once")
	assert.Len(t, rules.Deletes(), 1)

	// A different reason is a new verdict.
	loader.setInvalid([]InvalidFlow{invalidFlow(tenant, "window", flowspec.IssueNotMinable, "validate: other", updatedAt)})
	o.reconcile(context.Background())
	assert.Len(t, sw.InvalidCalls(), 2)

	// The operator fixes the spec: the flow runs again.
	loader.setInvalid(nil)
	loader.set([]flowspec.FlowSpec{spec})
	o.reconcile(context.Background())
	assert.Equal(t, []flowspec.FlowKey{spec.Key()}, o.RunnerKeys())
	assert.Empty(t, o.invalid, "the fixed flow is forgotten")
}

// TestOrchestrator_InvalidSpecOfAStoppedFlow: a flow that is invalid at the
// first load (no runner yet) is marked and counted, nothing is cascaded, and
// the valid flows of the same load spawn.
func TestOrchestrator_InvalidSpecOfAStoppedFlow(t *testing.T) {
	const tenant = "inv-cold"
	good := validFlowSpec("good", flowspec.StrategyEclat)
	good.TenantID = tenant
	loader := &fakeFlowLoader{
		specs:   []flowspec.FlowSpec{good},
		invalid: []InvalidFlow{invalidFlow(tenant, "bad", flowspec.IssueRequired, "target_method: is required", time.Time{})},
	}
	rules := &fakeRulesWriter{}
	sw := &fakeStatusWriter{}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), rules, &fakeNotifier{}, sw, time.Hour)
	noJitter(o)
	defer o.cancelAll()

	o.reconcile(context.Background())
	assert.Equal(t, []flowspec.FlowKey{good.Key()}, o.RunnerKeys())
	assert.Empty(t, rules.Deletes(), "no runner, nothing to cascade")
	require.Len(t, sw.InvalidCalls(), 1)
	assert.Equal(t, "bad", sw.InvalidCalls()[0].name)
}

// TestOrchestrator_MarkInvalidFailureIsRetried: when the invalid status write
// fails (a Postgres blip), the next pass tries again, without counting the
// flow a second time.
func TestOrchestrator_MarkInvalidFailureIsRetried(t *testing.T) {
	loader := &fakeFlowLoader{invalid: []InvalidFlow{
		invalidFlow("inv-retry", "bad", flowspec.IssueInvalid, "strategy: must be one of eclat|cube", time.Time{}),
	}}
	sw := &fakeStatusWriter{invalidErr: errors.New("pg down")}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, sw, time.Hour)
	before := obs.M.SpecsRejected.Get(flowspec.IssueInvalid)

	o.reconcile(context.Background())
	require.Len(t, sw.InvalidCalls(), 1)

	sw.mu.Lock()
	sw.invalidErr = nil
	sw.mu.Unlock()
	o.reconcile(context.Background())
	assert.Len(t, sw.InvalidCalls(), 2, "the failed mark is retried")
	o.reconcile(context.Background())
	assert.Len(t, sw.InvalidCalls(), 2, "and not repeated once it landed")
	assert.Equal(t, before+1, obs.M.SpecsRejected.Get(flowspec.IssueInvalid),
		"a retried mark is not a new rejection")
}

// TestOrchestrator_InvalidVerdictPerStoredVersion: a mark that matched no row
// (the row was edited, or paused and re-enabled, between the load and the
// mark) is retried on the next pass rather than taken as landed; and a flow
// edited while it stays invalid with the same error text is a new verdict,
// told by its updated_at: counted and marked again with the new updated_at.
func TestOrchestrator_InvalidVerdictPerStoredVersion(t *testing.T) {
	const tenant, name, msg = "inv-version", "edited", "validate: analysis_window: must be in (0, 72h0m0s] (got 96h0m0s)"
	v1 := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	v2 := v1.Add(time.Second)
	loader := &fakeFlowLoader{invalid: []InvalidFlow{invalidFlow(tenant, name, flowspec.IssueOutOfRange, msg, v1)}}
	sw := &fakeStatusWriter{invalidNoRow: true}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, sw, time.Hour)
	count := func() uint64 { return obs.M.SpecsRejected.Get(flowspec.IssueOutOfRange) }
	before := count()

	o.reconcile(context.Background())
	require.Len(t, sw.InvalidCalls(), 1)
	assert.Empty(t, sw.Order(), "the guarded mark matched no row")

	sw.mu.Lock()
	sw.invalidNoRow = false
	sw.mu.Unlock()
	o.reconcile(context.Background())
	assert.Len(t, sw.InvalidCalls(), 2, "a mark that matched no row is retried")
	assert.Equal(t, []string{"mark:invalid"}, sw.Order())
	o.reconcile(context.Background())
	assert.Len(t, sw.InvalidCalls(), 2, "and not repeated once it landed")
	assert.Equal(t, before+1, count(), "the same verdict is counted once")

	// The operator edits the row; it is still invalid with the same text.
	loader.setInvalid([]InvalidFlow{invalidFlow(tenant, name, flowspec.IssueOutOfRange, msg, v2)})
	o.reconcile(context.Background())
	calls := sw.InvalidCalls()
	require.Len(t, calls, 3, "the edited row is marked again")
	assert.Equal(t, v2, calls[2].updatedAt, "guarded by the new updated_at")
	assert.Equal(t, before+2, count(), "the new stored version is a new rejection")
}

// stallingNotifier blocks the post-save publish of the given tenant's runs
// until the runner context ends, standing in for a Valkey publish still in
// flight when a reconcile pass runs; other tenants' publishes return at once.
type stallingNotifier struct {
	tenant  string
	entered chan struct{}
	once    sync.Once
}

func newStallingNotifier(tenant string) *stallingNotifier {
	return &stallingNotifier{tenant: tenant, entered: make(chan struct{})}
}

func (n *stallingNotifier) PublishInvalidation(ctx context.Context, tenantID, _ string) {
	if tenantID != n.tenant {
		return
	}
	n.once.Do(func() { close(n.entered) })
	<-ctx.Done()
}

func (n *stallingNotifier) PublishFull(context.Context) {}

// TestOrchestrator_InvalidMarkLandsAfterTheInFlightRun: a run that saved its
// rules and is still publishing when its flow turns invalid is not discarded:
// it writes its status as it finishes, on a context of its own. The reconcile
// marks the flow only once its runner has exited, so the last write is the
// mark, and later passes with the same verdict leave it alone.
func TestOrchestrator_InvalidMarkLandsAfterTheInFlightRun(t *testing.T) {
	const tenant = "inv-inflight"
	spec := validFlowSpec("race", flowspec.StrategyEclat)
	spec.TenantID = tenant
	strat := &fakeStrategy{
		rules:   []rule.Rule{{TenantID: tenant, Method: spec.Method, RuleType: "auto"}},
		metrics: runmetrics.RunMetrics{Strategy: "eclat", RulesMined: 1},
	}
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{spec}}
	rules := &fakeRulesWriter{}
	nf := newStallingNotifier(tenant)
	sw := &fakeStatusWriter{}
	o := NewOrchestrator(loader, bothRegistry(strat), rules, nf, sw, time.Hour)
	noJitter(o)
	defer o.cancelAll()

	o.reconcile(context.Background())
	select {
	case <-nf.entered: // the run saved its rules and is publishing
	case <-time.After(5 * time.Second):
		t.Fatal("the run never reached its publish")
	}
	require.Empty(t, sw.Order(), "no status yet: the run is still publishing")

	const msg = "validate: analysis_window: must be in (0, 72h0m0s] (got 96h0m0s)"
	loader.set(nil)
	loader.setInvalid([]InvalidFlow{invalidFlow(tenant, "race", flowspec.IssueOutOfRange, msg, time.Time{})})
	o.reconcile(context.Background())
	assert.Empty(t, o.RunnerKeys(), "the invalid flow's runner is stopped")
	assert.Equal(t, []deleteCall{{tenantID: tenant, flowName: "race"}}, rules.Deletes(), "and its rules cascaded")
	assert.Equal(t, []string{"run:ok", "mark:invalid"}, sw.Order(),
		"the in-flight run's status lands first, the invalid mark last")

	o.reconcile(context.Background())
	o.reconcile(context.Background())
	assert.Equal(t, []string{"run:ok", "mark:invalid"}, sw.Order(), "the same verdict is not marked again")
}

// TestOrchestrator_FlowsChangedReconcilesAtOnce: with an hour-long periodic
// interval, a flows_changed message makes the orchestrator load and spawn
// a new flow at once; a closed subscription leaves the periodic loop running.
func TestOrchestrator_FlowsChangedReconcilesAtOnce(t *testing.T) {
	loader := &fakeFlowLoader{}
	changes := make(chan string, 1)
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour,
		WithFlowsChanged(changes))
	noJitter(o)
	stop := startOrchestrator(t, o)

	require.Eventually(t, func() bool { return loader.Loads() == 1 }, time.Second, 5*time.Millisecond, "the initial pass")

	spec := validFlowSpec("new-flow", flowspec.StrategyEclat)
	loader.set([]flowspec.FlowSpec{spec})
	changes <- flowspec.FormatFlowsChanged(spec.Key())

	require.Eventually(t, func() bool { return len(o.RunnerKeys()) == 1 }, time.Second, 5*time.Millisecond,
		"the message reconciles at once, not after the hour-long interval")
	assert.Equal(t, 2, loader.Loads())

	close(changes)
	time.Sleep(20 * time.Millisecond)
	assert.Len(t, o.RunnerKeys(), 1, "a closed subscription stops nothing")
	stop()
	assert.Empty(t, o.RunnerKeys(), "shutdown still cancels every runner")
}

// TestWithFlowsChanged_NilIgnored: a nil channel leaves the orchestrator on
// periodic reconciles only.
func TestWithFlowsChanged_NilIgnored(t *testing.T) {
	o := NewOrchestrator(&fakeFlowLoader{}, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour,
		WithFlowsChanged(nil))
	assert.Nil(t, o.changes)
}

package flow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/store"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// fakeRules records every UpsertAutoRules, ExtendAutoRules and
// DeleteBySourceFlow call. Returns whatever error the test stuffs into Err /
// ExtendErr / DeleteErr; ExtendAutoRules reports Extended rows changed.
type fakeRules struct {
	mu        sync.Mutex
	calls     []upsertCall
	extends   []upsertCall
	deletes   []deleteCall
	Err       error
	ExtendErr error
	Extended  int64
	DeleteErr error
	BlockOn   chan struct{} // optional: hold UpsertAutoRules until closed
}

type upsertCall struct {
	spec  flowspec.FlowSpec
	rules []rule.Rule
}

type deleteCall struct {
	tenantID string
	flowName string
}

func (f *fakeRules) UpsertAutoRules(_ context.Context, spec flowspec.FlowSpec, rules []rule.Rule) error {
	if f.BlockOn != nil {
		<-f.BlockOn
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, upsertCall{spec: spec, rules: rules})
	return f.Err
}

func (f *fakeRules) ExtendAutoRules(_ context.Context, spec flowspec.FlowSpec, rules []rule.Rule) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extends = append(f.extends, upsertCall{spec: spec, rules: rules})
	if f.ExtendErr != nil {
		return 0, f.ExtendErr
	}
	return f.Extended, nil
}

func (f *fakeRules) DeleteBySourceFlow(_ context.Context, tenantID, flowName string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, deleteCall{tenantID: tenantID, flowName: flowName})
	if f.DeleteErr != nil {
		return 0, f.DeleteErr
	}
	return 1, nil
}

func (f *fakeRules) Calls() []upsertCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]upsertCall(nil), f.calls...)
}

// Extends returns every recorded ExtendAutoRules call.
func (f *fakeRules) Extends() []upsertCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]upsertCall(nil), f.extends...)
}

// fakeNotifier records every PublishInvalidation call. Never errors.
type fakeNotifier struct {
	mu       sync.Mutex
	messages []string
}

func (f *fakeNotifier) PublishInvalidation(_ context.Context, tenantID, method string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.messages = append(f.messages, tenantID+":"+method)
}

func (f *fakeNotifier) PublishFull(_ context.Context) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.messages = append(f.messages, "*")
}

func (f *fakeNotifier) Messages() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.messages...)
}

func newRunner(strat *fakeStrategy, rules *fakeRules, notifier *fakeNotifier, name string) *Runner {
	return NewRunner(validFlowSpec(name, flowspec.StrategyEclat), strat, rules, notifier, &fakeStatusWriter{})
}

// TestRunner_HappyPath: strategy returns rules → Rules.UpsertAutoRules
// is called with those rules → Notifier.PublishInvalidation is called
// with the right (tenant, method) tuple.
func TestRunner_HappyPath(t *testing.T) {
	rules := []rule.Rule{
		{TenantID: "acme", Method: "login", RuleType: "auto"},
		{TenantID: "acme", Method: "login", RuleType: "auto"},
	}
	strat := &fakeStrategy{rules: rules}
	rw := &fakeRules{}
	nf := &fakeNotifier{}
	r := newRunner(strat, rw, nf, "happy_path")

	_, err := r.runOnce(context.Background(), discardLogger(), r.Spec())
	require.NoError(t, err)

	require.Len(t, strat.Calls(), 1, "Strategy.Run called exactly once")
	assert.Equal(t, "happy_path", strat.Calls()[0].Name)

	require.Len(t, rw.Calls(), 1, "Rules.UpsertAutoRules called exactly once")
	assert.Equal(t, rules, rw.Calls()[0].rules, "rules forwarded verbatim")
	assert.Equal(t, "acme", rw.Calls()[0].spec.TenantID)

	assert.Equal(t, []string{"acme:login"}, nf.Messages(),
		"PublishInvalidation receives tenant_id:method")
}

// TestRunner_StrategyError_ShortCircuits: if Strategy.Run errors, neither
// Rules nor Notifier should be called. Stale rules from the prior cycle
// stay in PG; better than half-writing.
func TestRunner_StrategyError_ShortCircuits(t *testing.T) {
	strat := &fakeStrategy{err: errors.New("ch unreachable")}
	rw := &fakeRules{}
	nf := &fakeNotifier{}
	r := newRunner(strat, rw, nf, "strategy_err")

	_, err := r.runOnce(context.Background(), discardLogger(), r.Spec())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mine")

	assert.Empty(t, rw.Calls(), "Rules.UpsertAutoRules NOT called on strategy error")
	assert.Empty(t, nf.Messages(), "Notifier NOT called on strategy error")
}

// TestRunner_PGError_NoNotify: if PG fails, the Valkey publish must NOT
// fire; otherwise subscribers would invalidate their cache and re-read the
// (still-stale) PG state.
func TestRunner_PGError_NoNotify(t *testing.T) {
	strat := &fakeStrategy{rules: []rule.Rule{{}}}
	rw := &fakeRules{Err: errors.New("pg conn lost")}
	nf := &fakeNotifier{}
	r := newRunner(strat, rw, nf, "pg_err")

	_, err := r.runOnce(context.Background(), discardLogger(), r.Spec())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pg upsert")

	require.Len(t, rw.Calls(), 1, "Rules.UpsertAutoRules WAS called (and failed)")
	assert.Empty(t, nf.Messages(), "Notifier NOT called when PG commit failed")
}

// TestRunner_NoPublisherStillWrites: a worker without Valkey (dev mode)
// wires the explicit no-op publisher; a run still writes its rules to PG,
// and the server's periodic rule sync is the convergence safety net.
func TestRunner_NoPublisherStillWrites(t *testing.T) {
	strat := &fakeStrategy{rules: []rule.Rule{{}}}
	rw := &fakeRules{}
	r := NewRunner(validFlowSpec("no_publisher", flowspec.StrategyEclat), strat, rw, store.NoPublisher{}, &fakeStatusWriter{})

	require.NotPanics(t, func() {
		_, err := r.runOnce(context.Background(), discardLogger(), r.Spec())
		require.NoError(t, err)
	})
	require.Len(t, rw.Calls(), 1, "PG write still happens with the no-op publisher")
}

// TestNewRunner_RefusesNilPorts: every port of a runner is required: a nil
// strategy, rules writer, publisher or status writer (also a nil pointer
// inside the interface) is refused at construction, never read as "feature
// off" later.
func TestNewRunner_RefusesNilPorts(t *testing.T) {
	spec := validFlowSpec("ports", flowspec.StrategyEclat)
	strat, rw, nf, sw := &fakeStrategy{}, &fakeRules{}, &fakeNotifier{}, &fakeStatusWriter{}
	var nilNotifier *store.Notifier
	var nilStatus *store.FlowStatus
	for name, build := range map[string]func(){
		"strategy":        func() { NewRunner(spec, nil, rw, nf, sw) },
		"rules":           func() { NewRunner(spec, strat, nil, nf, sw) },
		"publisher":       func() { NewRunner(spec, strat, rw, nil, sw) },
		"nil *Notifier":   func() { NewRunner(spec, strat, rw, nilNotifier, sw) },
		"status writer":   func() { NewRunner(spec, strat, rw, nf, nil) },
		"nil *FlowStatus": func() { NewRunner(spec, strat, rw, nf, nilStatus) },
	} {
		assert.PanicsWithValue(t, "flow.NewRunner: every port is required (wire store.NoPublisher for a worker without Valkey)", build, name)
	}
	assert.NotPanics(t, func() { NewRunner(spec, strat, rw, store.NoPublisher{}, sw) })
}

// TestRunner_EmptyRulesStillCommits: an empty rules slice means "this
// run found no problematic clusters". Under the lifespan model this no
// longer clears the partition — surviving rules continue to expire on
// their own. But the runner must still call UpsertAutoRules (which
// triggers the post-commit prune for any rows that have already expired)
// AND publish the invalidation so the server reloads the partition in case
// the prune actually removed something.
func TestRunner_EmptyRulesStillCommits(t *testing.T) {
	strat := &fakeStrategy{rules: nil}
	rw := &fakeRules{}
	nf := &fakeNotifier{}
	r := newRunner(strat, rw, nf, "empty_rules")

	_, err := r.runOnce(context.Background(), discardLogger(), r.Spec())
	require.NoError(t, err)

	require.Len(t, rw.Calls(), 1)
	assert.Empty(t, rw.Calls()[0].rules, "empty rules forwarded as empty (NOT skipped)")
	require.Len(t, nf.Messages(), 1, "publish still happens: the server needs to reload")
}

// TestRunner_TickRecoversPanics: a panic anywhere in the strategy / write
// / notify path must NOT kill the runner — tick has a deferred recover.
type panicStrategy struct{}

func (panicStrategy) Run(_ context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
	panic("boom")
}

func TestRunner_TickRecoversPanics(t *testing.T) {
	r := NewRunner(validFlowSpec("panic_recovery", flowspec.StrategyEclat),
		panicStrategy{}, &fakeRules{}, &fakeNotifier{}, &fakeStatusWriter{})
	// tick logs + counters but does not return — completion is the assertion.
	require.NotPanics(t, func() {
		r.tick(context.Background(), discardLogger())
	})
}

// TestRunner_BudgetCancellation: when the parent ctx is cancelled
// mid-run, the strategy receives a cancelled ctx. We assert the runner
// returns the wrapped DeadlineExceeded / Canceled.
func TestRunner_BudgetCancellation(t *testing.T) {
	strat := &ctxAwareStrategy{}
	rw := &fakeRules{}
	spec := validFlowSpec("budget", flowspec.StrategyEclat)
	spec.WallClockBudget = 50 * time.Millisecond
	r := NewRunner(spec, strat, rw, &fakeNotifier{}, &fakeStatusWriter{})

	r.tick(context.Background(), discardLogger())

	assert.Empty(t, rw.Calls(), "ctx-cancelled strategy short-circuits write")
}

type ctxAwareStrategy struct{}

func (ctxAwareStrategy) Run(ctx context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
	<-ctx.Done()
	return strategy.RunResult{}, ctx.Err()
}

// TestRunner_HotSwapTakesEffectOnNextTick: pin the central hot-swap
// invariant. Spec A → tick observes A. UpdateSpec(B). Next tick
// observes B.
//
// Implementation note: we drive ticks via direct r.tick() calls rather
// than running r.Run(), so we control timing and observe each tick's
// spec via the strategy's recorded calls.
func TestRunner_HotSwapTakesEffectOnNextTick(t *testing.T) {
	strat := &fakeStrategy{}
	rw := &fakeRules{}
	specA := validFlowSpec("hot_swap", flowspec.StrategyEclat)
	specA.ConversionThreshold = 0.10
	r := NewRunner(specA, strat, rw, &fakeNotifier{}, &fakeStatusWriter{})

	r.tick(context.Background(), discardLogger())
	require.Len(t, strat.Calls(), 1)
	assert.InDelta(t, 0.10, strat.Calls()[0].ConversionThreshold, 1e-9,
		"first tick observes spec A's threshold")

	// Hot-swap.
	specB := specA
	specB.ConversionThreshold = 0.50
	r.UpdateSpec(specB)

	// Spec accessor reflects the swap.
	assert.InDelta(t, 0.50, r.Spec().ConversionThreshold, 1e-9)

	// Next tick observes spec B.
	r.tick(context.Background(), discardLogger())
	require.Len(t, strat.Calls(), 2)
	assert.InDelta(t, 0.50, strat.Calls()[1].ConversionThreshold, 1e-9,
		"second tick observes spec B's threshold (hot-swap took effect)")
}

// TestRunner_HotSwap_InFlightTickSeesOldSpec: pin the invariant that an
// in-flight tick is never disturbed. While Strategy.Run is blocked, swap the spec; the
// blocked call must continue to see the old spec when it eventually
// returns.
func TestRunner_HotSwap_InFlightTickSeesOldSpec(t *testing.T) {
	strat := &blockingStrategy{released: make(chan struct{})}
	rw := &fakeRules{}
	specA := validFlowSpec("in_flight", flowspec.StrategyEclat)
	specA.ConversionThreshold = 0.10
	r := NewRunner(specA, strat, rw, &fakeNotifier{}, &fakeStatusWriter{})

	tickDone := make(chan struct{})
	go func() {
		r.tick(context.Background(), discardLogger())
		close(tickDone)
	}()

	// Wait until Strategy.Run has been entered (it captured spec A).
	require.Eventually(t, func() bool {
		return strat.Entered()
	}, time.Second, 10*time.Millisecond)

	// Swap to spec B mid-flight.
	specB := specA
	specB.ConversionThreshold = 0.50
	r.UpdateSpec(specB)

	// Release the blocked Strategy.Run and let the tick complete.
	close(strat.released)
	<-tickDone

	// The in-flight tick observed spec A, NOT spec B.
	require.Len(t, strat.Calls(), 1)
	assert.InDelta(t, 0.10, strat.Calls()[0].ConversionThreshold, 1e-9,
		"in-flight tick saw spec A even though spec B was Stored mid-call")
}

// blockingStrategy holds Strategy.Run open until `released` is closed,
// then captures and returns. Used to test the "in-flight tick sees old
// spec" invariant.
type blockingStrategy struct {
	released chan struct{}
	mu       sync.Mutex
	calls    []flowspec.FlowSpec
	entered  bool
}

func (b *blockingStrategy) Run(_ context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	b.mu.Lock()
	b.entered = true
	b.mu.Unlock()
	<-b.released
	b.mu.Lock()
	b.calls = append(b.calls, spec)
	b.mu.Unlock()
	return strategy.RunResult{}, nil
}

func (b *blockingStrategy) Entered() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.entered
}

func (b *blockingStrategy) Calls() []flowspec.FlowSpec {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]flowspec.FlowSpec(nil), b.calls...)
}

// discardLogger returns a slog.Logger that drops every record. Keeps
// test output clean even though the runner emits info/warn/error lines.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 100}))
}

// ─────────────────────────────────────────────────────────────────────────────
// StatusWriter metrics threading tests
// ─────────────────────────────────────────────────────────────────────────────

// fakeStatusWriter records every UpdateRunStatusWithMetrics call so tests can
// assert that the runner threads the correct status + metricsJSON to the writer.
type fakeStatusWriter struct {
	mu         sync.Mutex
	calls      []statusWriterCall
	invalid    []invalidCall
	invalidErr error
	// invalidNoRow makes MarkInvalid match no row (the row changed since
	// the load), without an error.
	invalidNoRow bool
	// order records every write in the order it happened: "run:<status>"
	// or "mark:invalid".
	order []string
}

// invalidCall is one recorded MarkInvalid.
type invalidCall struct {
	tenantID, name, errMsg string
	updatedAt              time.Time
}

type statusWriterCall struct {
	tenantID    string
	name        string
	status      string
	errMsg      string
	metricsJSON []byte
}

func (sw *fakeStatusWriter) UpdateRunStatusWithMetrics(_ context.Context, tenantID, name, status, errMsg string, metricsJSON []byte) error {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.calls = append(sw.calls, statusWriterCall{
		tenantID:    tenantID,
		name:        name,
		status:      status,
		errMsg:      errMsg,
		metricsJSON: metricsJSON,
	})
	sw.order = append(sw.order, "run:"+status)
	return nil
}

func (sw *fakeStatusWriter) MarkInvalid(_ context.Context, tenantID, name, errMsg string, updatedAt time.Time) (bool, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.invalid = append(sw.invalid, invalidCall{tenantID: tenantID, name: name, errMsg: errMsg, updatedAt: updatedAt})
	if sw.invalidErr != nil {
		return false, sw.invalidErr
	}
	if sw.invalidNoRow {
		return false, nil
	}
	sw.order = append(sw.order, "mark:invalid")
	return true, nil
}

// Order returns every landed write in the order it happened.
func (sw *fakeStatusWriter) Order() []string {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return append([]string(nil), sw.order...)
}

func (sw *fakeStatusWriter) InvalidCalls() []invalidCall {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return append([]invalidCall(nil), sw.invalid...)
}

func (sw *fakeStatusWriter) Calls() []statusWriterCall {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return append([]statusWriterCall(nil), sw.calls...)
}

// TestRunner_StatusWriter_SuccessTickWritesNonNilMetrics: on a successful tick
// (strategy returns rules + metrics), the StatusWriter must receive status "ok"
// (or "zero_rules" for zero rules) AND a non-nil metricsJSON (metrics JSON is
// only written on success, never on error or timeout).
func TestRunner_StatusWriter_SuccessTickWritesNonNilMetrics(t *testing.T) {
	t.Run("with_rules", func(t *testing.T) {
		strat := &fakeStrategy{
			rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}},
			metrics: runmetrics.RunMetrics{Strategy: "eclat", RowsTotal: 42, RulesMined: 1},
		}
		rw := &fakeRules{}
		nf := &fakeNotifier{}
		sw := &fakeStatusWriter{}

		r := NewRunner(validFlowSpec("sw_success", flowspec.StrategyEclat), strat, rw, nf, sw)
		r.tick(context.Background(), discardLogger())

		calls := sw.Calls()
		require.Len(t, calls, 1, "StatusWriter must be called exactly once on a successful tick")
		assert.Equal(t, "ok", calls[0].status, "non-zero rules → status 'ok'")
		assert.NotNil(t, calls[0].metricsJSON, "successful tick must write non-nil metricsJSON")
		assert.Contains(t, string(calls[0].metricsJSON), `"strategy":"eclat"`,
			"metricsJSON must encode the run metrics")
		// The metrics are exactly the run's RunMetrics: no extra keys.
		assert.NotContains(t, string(calls[0].metricsJSON), `"metrics_stage"`,
			"scheduled-runner writes carry no stage keys")
		assert.NotContains(t, string(calls[0].metricsJSON), `"metrics_partial"`,
			"scheduled-runner writes carry no partial marker")
	})

	t.Run("zero_rules", func(t *testing.T) {
		strat := &fakeStrategy{
			rules:   nil,
			metrics: runmetrics.RunMetrics{Strategy: "eclat", RowsTotal: 5},
		}
		rw := &fakeRules{}
		nf := &fakeNotifier{}
		sw := &fakeStatusWriter{}

		r := NewRunner(validFlowSpec("sw_zero_rules", flowspec.StrategyEclat), strat, rw, nf, sw)
		r.tick(context.Background(), discardLogger())

		calls := sw.Calls()
		require.Len(t, calls, 1, "StatusWriter must be called on a zero-rules successful tick")
		assert.Equal(t, "zero_rules", calls[0].status, "zero rules → status 'zero_rules'")
		assert.NotNil(t, calls[0].metricsJSON, "zero_rules tick must still write non-nil metricsJSON")
	})
}

// TestRunner_StatusWriter_ErrorTickWritesNilMetrics: on a failed tick (strategy
// error or PG error), the StatusWriter must receive a non-success status AND
// nil metricsJSON (last_run_metrics is left unchanged, so readers still see
// the last valid metrics rather than a blank).
func TestRunner_StatusWriter_ErrorTickWritesNilMetrics(t *testing.T) {
	t.Run("strategy_error", func(t *testing.T) {
		strat := &fakeStrategy{err: errors.New("ch unreachable")}
		rw := &fakeRules{}
		sw := &fakeStatusWriter{}

		r := NewRunner(validFlowSpec("sw_strat_err", flowspec.StrategyEclat), strat, rw, &fakeNotifier{}, sw)
		r.tick(context.Background(), discardLogger())

		calls := sw.Calls()
		require.Len(t, calls, 1, "StatusWriter must be called even on strategy error")
		assert.Equal(t, "error", calls[0].status, "strategy error → status 'error'")
		assert.Nil(t, calls[0].metricsJSON, "error tick must write nil metricsJSON")
		assert.Contains(t, calls[0].errMsg, "ch unreachable")
	})

	t.Run("pg_error", func(t *testing.T) {
		strat := &fakeStrategy{rules: []rule.Rule{{}}}
		rw := &fakeRules{Err: errors.New("pg conn lost")}
		sw := &fakeStatusWriter{}

		r := NewRunner(validFlowSpec("sw_pg_err", flowspec.StrategyEclat), strat, rw, &fakeNotifier{}, sw)
		r.tick(context.Background(), discardLogger())

		calls := sw.Calls()
		require.Len(t, calls, 1, "StatusWriter must be called even on PG error")
		assert.Equal(t, "error", calls[0].status, "pg error → status 'error'")
		assert.Nil(t, calls[0].metricsJSON, "pg error tick must write nil metricsJSON")
	})
}

// timeoutingStrategy simulates a mining run that exhausted its
// WallClockBudget: it returns context.DeadlineExceeded directly.
type timeoutingStrategy struct{}

func (timeoutingStrategy) Run(_ context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
	return strategy.RunResult{}, context.DeadlineExceeded
}

// TestRunner_Timeout_WritesTimeoutStatus: a run whose strategy returns an
// error wrapping context.DeadlineExceeded (the budget ran out inside its own
// I/O) records status "timeout", nil metrics (last_run_metrics unchanged) and
// the error text, and counts as FlowRuns{timeout}.
func TestRunner_Timeout_WritesTimeoutStatus(t *testing.T) {
	require.Equal(t, runmetrics.RunStatusTimeout, classifyRunOutcome(context.DeadlineExceeded, 0))

	const name = "timeout_status"
	rw := &fakeRules{}
	sw := &fakeStatusWriter{}
	r := NewRunner(validFlowSpec(name, flowspec.StrategyEclat), timeoutingStrategy{}, rw, &fakeNotifier{}, sw)

	before := flowRunsBefore(name)
	r.tick(context.Background(), discardLogger())

	calls := sw.Calls()
	require.Len(t, calls, 1, "StatusWriter must be called on a timed-out tick")
	assert.Equal(t, "timeout", calls[0].status, "a budget that ran out inside the strategy's I/O is a timeout")
	assert.Nil(t, calls[0].metricsJSON, "timeout writes nil metrics")
	assert.Contains(t, calls[0].errMsg, context.DeadlineExceeded.Error())
	assert.Empty(t, rw.Calls(), "a timed-out run saves nothing")
	assert.Equal(t, uint64(1), flowRunsDelta(before, name, "timeout"))
}

// TestRunner_SaveDeadlineIsAnError: a save that fails with its own deadline
// is a write failure, status "error", not a mining timeout.
func TestRunner_SaveDeadlineIsAnError(t *testing.T) {
	strat := &fakeStrategy{rules: []rule.Rule{{}}}
	rw := &fakeRules{Err: context.DeadlineExceeded}
	sw := &fakeStatusWriter{}
	r := NewRunner(validFlowSpec("save_deadline", flowspec.StrategyEclat), strat, rw, &fakeNotifier{}, sw)

	r.tick(context.Background(), discardLogger())

	calls := sw.Calls()
	require.Len(t, calls, 1)
	assert.Equal(t, "error", calls[0].status)
	assert.Contains(t, calls[0].errMsg, "pg upsert")
}

// TestRunner_DiscardedRunWritesNoStatus: a runner stopped while its strategy
// runs (pause, delete, respawn, shutdown) discards the run whatever the
// strategy returns, a mine error included: nothing saved, nothing published,
// no status written, counted as FlowRuns{discarded}.
func TestRunner_DiscardedRunWritesNoStatus(t *testing.T) {
	for name, strat := range map[string]strategy.Strategy{
		"rules returned": &drainingStrategy{rules: budgetCutRules(), entered: make(chan struct{}, 1)},
		"error returned": &erroringOnCancel{entered: make(chan struct{}, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			flow := "discard_" + strings.ReplaceAll(name, " ", "_")
			spec := validFlowSpec(flow, flowspec.StrategyEclat)
			spec.WallClockBudget = time.Minute
			rw := &ctxRules{}
			nf := &ctxNotifier{}
			sw := &fakeStatusWriter{}
			r := NewRunner(spec, strat, rw, nf, sw)

			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			before := obs.M.FlowRuns.Get("acme", flow, "discarded")
			tickDone := make(chan struct{})
			go func() {
				defer close(tickDone)
				r.tick(parent, discardLogger())
			}()

			waitOrFatal(t, entered(strat), 5*time.Second, "Strategy.Run to start")
			cancel()
			waitOrFatal(t, tickDone, 5*time.Second, "tick to return")

			assert.Empty(t, rw.Attempts(), "no save")
			assert.Empty(t, nf.Publishes(), "no publish")
			assert.Empty(t, sw.Calls(), "a discarded run writes no status")
			assert.Equal(t, before+1, obs.M.FlowRuns.Get("acme", flow, "discarded"))
		})
	}
}

// erroringOnCancel blocks until its ctx ends and then returns the ctx error,
// as a strategy whose ClickHouse query is cancelled does.
type erroringOnCancel struct{ entered chan struct{} }

func (e *erroringOnCancel) Run(ctx context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
	select {
	case e.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return strategy.RunResult{}, fmt.Errorf("clickhouse query: %w", ctx.Err())
}

// entered returns the entered channel of a blocking test strategy.
func entered(s strategy.Strategy) <-chan struct{} {
	switch v := s.(type) {
	case *drainingStrategy:
		return v.entered
	case *erroringOnCancel:
		return v.entered
	}
	return nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Staggered first tick
// ─────────────────────────────────────────────────────────────────────────────

// TestRunner_FirstTickDelayedByInjectedDelay: when firstTickDelay is
// set to a fixed value, the runner waits that duration before firing its
// first tick. Using a zero delay makes the test deterministic: the first
// tick fires immediately (as in the old behaviour) and Strategy.Run is
// called. Using a non-zero fixed delay confirms the runner waits.
func TestRunner_FirstTickDelayedByInjectedDelay(t *testing.T) {
	// Subtest A: zero delay → first tick fires immediately.
	t.Run("zero_delay_fires_immediately", func(t *testing.T) {
		strat := &fakeStrategy{rules: []rule.Rule{{}}}
		rw := &fakeRules{}
		r := NewRunner(validFlowSpec("jitter_zero", flowspec.StrategyEclat), strat, rw, &fakeNotifier{}, &fakeStatusWriter{})
		r.firstTickDelay = func(_ time.Duration) time.Duration { return 0 }

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		go func() { _ = r.Run(ctx) }()

		require.Eventually(t, func() bool {
			return len(strat.Calls()) >= 1
		}, time.Second, 5*time.Millisecond, "zero-delay runner must fire first tick immediately")
	})

	// Subtest B: fixed 50ms delay → first tick NOT fired within 20ms, but
	// fires before 200ms. Confirms the delay is actually observed.
	t.Run("fixed_delay_defers_first_tick", func(t *testing.T) {
		strat := &fakeStrategy{rules: []rule.Rule{{}}}
		rw := &fakeRules{}
		r := NewRunner(validFlowSpec("jitter_50ms", flowspec.StrategyEclat), strat, rw, &fakeNotifier{}, &fakeStatusWriter{})
		r.firstTickDelay = func(_ time.Duration) time.Duration { return 50 * time.Millisecond }

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		go func() { _ = r.Run(ctx) }()

		// 20ms passes — tick should NOT have fired yet (delay is 50ms).
		time.Sleep(20 * time.Millisecond)
		assert.Empty(t, strat.Calls(), "first tick must not fire before the injected delay elapses")

		// By 200ms the delay is past and the tick should have fired.
		require.Eventually(t, func() bool {
			return len(strat.Calls()) >= 1
		}, 500*time.Millisecond, 10*time.Millisecond, "first tick must fire after the injected delay")
	})
}

// TestRunner_CtxCancelDuringJitterExitsCleanly: cancelling the runner's
// ctx while it is sleeping in the startup jitter must cause Run to return
// immediately with no tick fired.
func TestRunner_CtxCancelDuringJitterExitsCleanly(t *testing.T) {
	strat := &fakeStrategy{rules: []rule.Rule{{}}}
	rw := &fakeRules{}
	r := NewRunner(validFlowSpec("jitter_cancel", flowspec.StrategyEclat), strat, rw, &fakeNotifier{}, &fakeStatusWriter{})
	// Use a long delay so the ctx-cancel arrives well before the jitter expires.
	r.firstTickDelay = func(_ time.Duration) time.Duration { return 10 * time.Second }

	ctx, cancel := context.WithCancel(context.Background())

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = r.Run(ctx)
	}()

	// Give the runner time to enter the jitter sleep.
	time.Sleep(20 * time.Millisecond)

	// Cancel — should unblock the select immediately.
	cancel()

	// Run must return promptly (well within 1s).
	select {
	case <-runDone:
		// Good.
	case <-time.After(time.Second):
		t.Fatal("Run did not return after ctx cancel during startup jitter")
	}

	// No tick should have fired.
	assert.Empty(t, strat.Calls(), "no tick must fire when ctx is cancelled during startup jitter")
	assert.Empty(t, rw.Calls(), "no write must happen when cancelled during startup jitter")
}

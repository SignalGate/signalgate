package app

// The immediate action change and the blast-radius guard end to end: the
// real server (HTTP, Postgres, Valkey), a real worker runner on the same
// database (store.Rules, store.FlowStatus, store.Notifier) and a strategy
// the test holds in the middle of its run.

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/worker/flow"
	"github.com/SignalGate/signalgate/internal/worker/store"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// heldStrategy mines one rule on the check body's IP (checkBody sends
// 198.51.100.7 on method login) with the action and priority of the run's
// spec snapshot, as the real strategies do. Run reports on entered and then
// waits for release, so the test can change the flow in the middle of the
// run.
type heldStrategy struct {
	entered chan struct{}
	release chan struct{}
	metrics runmetrics.RunMetrics
}

func newHeldStrategy(metrics runmetrics.RunMetrics) *heldStrategy {
	return &heldStrategy{entered: make(chan struct{}, 1), release: make(chan struct{}), metrics: metrics}
}

func (s *heldStrategy) Run(ctx context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	s.entered <- struct{}{}
	select {
	case <-s.release:
	case <-ctx.Done():
		return strategy.RunResult{}, ctx.Err()
	}
	exp := time.Now().Add(spec.RuleLifespan)
	return strategy.RunResult{
		Rules: []rule.Rule{{
			RuleType:       rule.RuleTypeAuto,
			TenantID:       spec.TenantID,
			Method:         spec.Method,
			Description:    "auto:" + spec.Name + " ip=198.51.100.7",
			Predicates:     map[string]rule.Predicate{"ip": {Operator: rule.OpEqual, Value: "198.51.100.7"}},
			Action:         spec.Action,
			Priority:       spec.Priority,
			ExpirationTime: &exp,
			SourceFlow:     spec.Name,
		}},
		Metrics: s.metrics,
	}, nil
}

// upsertProbe wraps the worker's rules store and reports each UPSERT's
// result once it returned.
type upsertProbe struct {
	inner *store.Rules
	done  chan error
}

func (p *upsertProbe) UpsertAutoRules(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) error {
	err := p.inner.UpsertAutoRules(ctx, spec, rules)
	p.done <- err
	return err
}

func (p *upsertProbe) ExtendAutoRules(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) (int64, error) {
	return p.inner.ExtendAutoRules(ctx, spec, rules)
}

func (p *upsertProbe) DeleteBySourceFlow(ctx context.Context, tenantID, flowName string) (int64, error) {
	return p.inner.DeleteBySourceFlow(ctx, tenantID, flowName)
}

// publishProbe wraps the worker's Valkey publisher and reports each
// invalidation once it was published (or failed).
type publishProbe struct {
	inner flow.InvalidationPublisher
	done  chan struct{}
}

func (p *publishProbe) PublishInvalidation(ctx context.Context, tenantID, method string) {
	p.inner.PublishInvalidation(ctx, tenantID, method)
	p.done <- struct{}{}
}

func (p *publishProbe) PublishFull(ctx context.Context) {
	p.inner.PublishFull(ctx)
}

// statusProbe wraps the worker's status writer and counts the run status
// writes.
type statusProbe struct {
	inner *store.FlowStatus
	mu    sync.Mutex
	runs  []string
}

func (p *statusProbe) UpdateRunStatusWithMetrics(ctx context.Context, tenantID, name, status, errMsg string, metricsJSON []byte) error {
	p.mu.Lock()
	p.runs = append(p.runs, status)
	p.mu.Unlock()
	return p.inner.UpdateRunStatusWithMetrics(ctx, tenantID, name, status, errMsg, metricsJSON)
}

func (p *statusProbe) MarkInvalid(ctx context.Context, tenantID, name, errMsg string, at time.Time) (bool, error) {
	return p.inner.MarkInvalid(ctx, tenantID, name, errMsg, at)
}

func (p *statusProbe) Runs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.runs...)
}

// workerSide is a worker runner's ports on the test's database and Valkey.
type workerSide struct {
	pool     *pgxpool.Pool
	notifier *store.Notifier
}

func newWorkerSide(t *testing.T, dsn string) *workerSide {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	n, err := store.NewNotifier(testValkey.Addr, "", false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = n.Close() })
	return &workerSide{pool: pool, notifier: n}
}

// loadSpec loads one flow's spec as the worker's loader does.
func (w *workerSide) loadSpec(t *testing.T, tenant, name string) flowspec.FlowSpec {
	t.Helper()
	res, err := flow.NewPGFlowLoader(w.pool, flowspec.Limits{RetentionDays: 30}).Load(t.Context())
	require.NoError(t, err)
	for _, s := range res.Specs {
		if s.TenantID == tenant && s.Name == name {
			return s
		}
	}
	t.Fatalf("flow %s:%s is not in the loaded set", tenant, name)
	return flowspec.FlowSpec{}
}

// heldRun is one runner tick held inside its strategy.
type heldRun struct {
	strat   *heldStrategy
	rules   *upsertProbe
	publish *publishProbe
	status  *statusProbe
	cancel  context.CancelFunc
	done    chan struct{}
}

// startHeldRun starts a runner for the stored flow and returns once its
// strategy is mining. The runner's first tick runs at once; its schedule is
// the spec's (20m), so it runs exactly one tick in the test.
func (w *workerSide) startHeldRun(t *testing.T, tenant, name string, metrics runmetrics.RunMetrics) *heldRun {
	t.Helper()
	h := &heldRun{
		strat:   newHeldStrategy(metrics),
		rules:   &upsertProbe{inner: store.NewRules(w.pool), done: make(chan error, 1)},
		publish: &publishProbe{inner: w.notifier, done: make(chan struct{}, 1)},
		status:  &statusProbe{inner: store.NewFlowStatus(w.pool)},
		done:    make(chan struct{}),
	}
	r := flow.NewRunner(w.loadSpec(t, tenant, name), h.strat, h.rules, h.publish, h.status)
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() { _ = r.Run(ctx); close(h.done) }()
	t.Cleanup(h.stop)
	select {
	case <-h.strat.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the runner never started mining")
	}
	return h
}

// finish lets the strategy return and waits for the UPSERT's result and,
// when it saved, for the invalidation the runner publishes after it: the
// publish runs under the runner's context, so stopping the runner any
// earlier would cancel it, and the server would see the new rules only at
// its periodic reload. The runner is then stopped (its first tick is its
// only one).
func (h *heldRun) finish(t *testing.T) error {
	t.Helper()
	close(h.strat.release)
	var err error
	select {
	case err = <-h.rules.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the run never wrote its rules")
	}
	if err == nil {
		select {
		case <-h.publish.done:
		case <-time.After(10 * time.Second):
			t.Fatal("the run never published its invalidation")
		}
	}
	h.stop()
	return err
}

func (h *heldRun) stop() {
	h.cancel()
	<-h.done
}

// flowRules returns the action of every live auto rule of the flow.
func flowRules(t *testing.T, pool *pgxpool.Pool, tenant, name string) []string {
	t.Helper()
	rows, err := pool.Query(t.Context(),
		`SELECT action FROM rules WHERE rule_type = 'auto' AND tenant_id = $1 AND source_flow = $2 AND deleted_at IS NULL`,
		tenant, name)
	require.NoError(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		require.NoError(t, rows.Scan(&a))
		out = append(out, a)
	}
	require.NoError(t, rows.Err())
	return out
}

// lastRun reads the flow's last run status and error ("" for NULL).
func lastRun(t *testing.T, pool *pgxpool.Pool, tenant, name string) (status, lastError string, hasMetrics bool) {
	t.Helper()
	var s, e *string
	require.NoError(t, pool.QueryRow(t.Context(),
		`SELECT last_run_status, last_error, last_run_metrics IS NOT NULL FROM flow_specs WHERE tenant_id = $1 AND name = $2`,
		tenant, name).Scan(&s, &e, &hasMetrics))
	if s != nil {
		status = *s
	}
	if e != nil {
		lastError = *e
	}
	return status, lastError, hasMetrics
}

// eventuallyVerdict waits until /v1/check answers want for the check body.
func eventuallyVerdict(t *testing.T, base, apiKey, want, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var got string
	for time.Now().Before(deadline) {
		if got = verdict(t, base, apiKey, checkBody(t, apiKey, "u_patch_race")).Action; got == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s: /v1/check answers %q, want %q", what, got, want)
}

// passingMetrics are run metrics inside both guard bounds.
func passingMetrics() runmetrics.RunMetrics {
	base := 0.5
	return minedMetrics(runmetrics.RunMetrics{RowsTotal: 1000, BaseConversion: &base, RulesMined: 1,
		PredictionIfBlock: runmetrics.BlockPrediction{BlockedEvents: 10, BlockedFraction: 0.01}})
}

// minedMetrics fills in the members a real miner always sets
// (runmetrics.ComputeRunMetricsFromCounts), so the stored metrics read as
// the API document describes them: an eclat bitmap run over the default
// window, nothing sampled.
func minedMetrics(m runmetrics.RunMetrics) runmetrics.RunMetrics {
	m.ComputedAt = time.Now().UTC()
	m.Strategy, m.PredictionMethod, m.AnalysisWindow = "eclat", "bitmap", "96h0m0s"
	m.EventsByMethod = map[string]int64{}
	m.SampleRate = 1
	return m
}

// TestPatchDuringRun_CannotBeReverted is the PATCH-during-run race: a run
// that mined with the old action (its spec snapshot) and writes after a
// PATCH {action} committed writes the new action, in both directions (going
// live, and the incident rollback), and the PATCH reaches the flow's
// existing rules and the server's engine at once, before the run ends. A
// PATCH {enabled:false} during a run makes the run write nothing and no
// status.
func TestPatchDuringRun_CannotBeReverted(t *testing.T) {
	dsn := serveEnv(t, nil)
	served := launchServe(t)
	base := served.base
	apiKey, _ := issueKey(t, served, "acme")
	w := newWorkerSide(t, dsn)
	const name = "login-guard"
	flowURL := "/admin/v1/tenants/acme/flows/" + name

	status, resp := adminCall(t, served, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"login-guard","method":"login","target_method":"login_ok"}`))
	require.Equal(t, http.StatusCreated, status, "%v", resp)
	eventuallyVerdict(t, base, apiKey, "allow", "no rules yet")

	// Going live during the run: the snapshot says dry_run_block, the PATCH
	// commits block while the strategy mines, and the run writes block.
	run := w.startHeldRun(t, "acme", name, passingMetrics())
	status, resp = adminCall(t, served, http.MethodPatch, flowURL, []byte(`{"action":"block"}`))
	require.Equal(t, http.StatusOK, status, "%v", resp)
	require.NoError(t, run.finish(t))
	assert.Equal(t, []string{"block"}, flowRules(t, w.pool, "acme", name), "the run cannot revert the go-live")
	st, _, _ := lastRun(t, w.pool, "acme", name)
	assert.Equal(t, "ok", st)
	eventuallyVerdict(t, base, apiKey, "block", "after the run's publish")

	// The rollback during a run: the PATCH reaches the existing rule and
	// the engine at once, while the run (snapshot: block) is still mining,
	// and the run then writes dry_run_block.
	run = w.startHeldRun(t, "acme", name, passingMetrics())
	status, resp = adminCall(t, served, http.MethodPatch, flowURL, []byte(`{"action":"dry_run_block"}`))
	require.Equal(t, http.StatusOK, status, "%v", resp)
	assert.Equal(t, []string{"dry_run_block"}, flowRules(t, w.pool, "acme", name), "the PATCH rewrote the live rule in its transaction")
	eventuallyVerdict(t, base, apiKey, "dry_run_block", "the PATCH's invalidation, before the run ends")
	require.NoError(t, run.finish(t))
	assert.Equal(t, []string{"dry_run_block"}, flowRules(t, w.pool, "acme", name), "the run cannot revert the rollback")
	eventuallyVerdict(t, base, apiKey, "dry_run_block", "after the run's publish")

	// A pause during the run: the UPSERT finds no enabled row, writes
	// nothing, and the run is discarded without a status write.
	_, err := w.pool.Exec(t.Context(), `UPDATE rules SET deleted_at = now() WHERE tenant_id = 'acme' AND source_flow = $1`, name)
	require.NoError(t, err)
	run = w.startHeldRun(t, "acme", name, passingMetrics())
	status, resp = adminCall(t, served, http.MethodPatch, flowURL, []byte(`{"enabled":false}`))
	require.Equal(t, http.StatusOK, status, "%v", resp)
	err = run.finish(t)
	require.Error(t, err)
	assert.True(t, errors.Is(err, flowspec.ErrFlowNotEnabled), "%v", err)
	assert.Empty(t, flowRules(t, w.pool, "acme", name), "a paused flow's run writes no rule")
	assert.Empty(t, run.status.Runs(), "and no status")
}

// TestGuardTripped_RefusesGoLive: a run whose base conversion is below the
// threshold (a misspelled target) writes no rules and ends guard_tripped
// with the reason and its metrics; going live is then 409 GUARD_TRIPPED
// through PATCH and PUT, a rollback is allowed, and ?force=true goes live.
func TestGuardTripped_RefusesGoLive(t *testing.T) {
	dsn := serveEnv(t, nil)
	served := launchServe(t)
	createTenants(t, dsn, "acme")
	w := newWorkerSide(t, dsn)
	const name = "login-typo"
	flowURL := "/admin/v1/tenants/acme/flows/" + name

	status, resp := adminCall(t, served, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"login-typo","method":"login","target_method":"login_okk"}`))
	require.Equal(t, http.StatusCreated, status, "%v", resp)

	zero := 0.0
	run := w.startHeldRun(t, "acme", name, minedMetrics(runmetrics.RunMetrics{RowsTotal: 1000,
		BaseConversion: &zero, RulesMined: 1,
		PredictionIfBlock: runmetrics.BlockPrediction{BlockedEvents: 990, BlockedFraction: 0.99}}))
	close(run.strat.release)
	require.Eventually(t, func() bool {
		st, _, _ := lastRun(t, w.pool, "acme", name)
		return st == "guard_tripped"
	}, 10*time.Second, 20*time.Millisecond)
	run.stop()
	st, lastErr, hasMetrics := lastRun(t, w.pool, "acme", name)
	assert.Equal(t, "guard_tripped", st)
	assert.Contains(t, lastErr, "base_conversion 0 is below conversion_threshold 0.05")
	assert.Contains(t, lastErr, "above max_blocked_fraction 0.2")
	assert.True(t, hasMetrics, "a tripped run writes its metrics")
	assert.Empty(t, flowRules(t, w.pool, "acme", name), "a tripped run writes no rules")
	select {
	case err := <-run.rules.done:
		t.Fatalf("a tripped run must not reach the UPSERT (it returned %v)", err)
	default:
	}

	status, resp = adminCall(t, served, http.MethodPatch, flowURL, []byte(`{"action":"block"}`))
	require.Equal(t, http.StatusConflict, status, "%v", resp)
	require.NotNil(t, resp.Error)
	assert.Equal(t, "GUARD_TRIPPED", resp.Error.Code)
	status, resp = adminCall(t, served, http.MethodPut, flowURL,
		[]byte(`{"name":"login-typo","enabled":true,"method":"login","target_method":"login_okk","action":"block"}`))
	require.Equal(t, http.StatusConflict, status, "%v", resp)
	assert.Equal(t, "GUARD_TRIPPED", resp.Error.Code)

	status, resp = adminCall(t, served, http.MethodPatch, flowURL, []byte(`{"action":"dry_run_block"}`))
	require.Equal(t, http.StatusOK, status, "a rollback is allowed: %v", resp)
	status, resp = adminCall(t, served, http.MethodPatch, flowURL+"?force=true", []byte(`{"action":"block"}`))
	require.Equal(t, http.StatusOK, status, "%v", resp)
	assert.Contains(t, string(resp.Data), `"action":"block"`)
}

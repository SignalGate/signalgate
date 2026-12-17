package app

// The preview end to end: the real server (HTTP, Postgres, Valkey) stores a
// request; a real worker orchestrator on the same database (the flow loader,
// the rules, status and preview stores, the Valkey notifier and the
// flows_changed subscription) runs it with a strategy the test controls; the
// server reads the outcome back.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/worker/flow"
	"github.com/SignalGate/signalgate/internal/worker/store"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// previewStrategy mines three timezone rules with stats, after an optional
// hold: each Run reports its spec on entered, then waits for release (when
// hold is set) or its context.
type previewStrategy struct {
	hold    bool
	entered chan flowspec.FlowSpec
	release chan struct{}
	once    sync.Once
}

func newPreviewStrategy(hold bool) *previewStrategy {
	return &previewStrategy{hold: hold, entered: make(chan flowspec.FlowSpec, 8), release: make(chan struct{})}
}

func (s *previewStrategy) Run(ctx context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	s.entered <- spec
	if s.hold {
		select {
		case <-s.release:
		case <-ctx.Done():
			return strategy.RunResult{}, ctx.Err()
		}
	}
	var res strategy.RunResult
	for i, support := range []int64{40, 300, 120} {
		res.Rules = append(res.Rules, rule.Rule{
			RuleType: rule.RuleTypeAuto, TenantID: spec.TenantID, Method: spec.Method, SourceFlow: spec.Name,
			Description: fmt.Sprintf("auto:%s timezone=tz-%d", spec.Name, i),
			Predicates:  map[string]rule.Predicate{"timezone": {Operator: rule.OpEqual, Value: fmt.Sprintf("tz-%d", i)}},
			Action:      spec.Action, Priority: spec.Priority,
		})
		res.Stats = append(res.Stats, strategy.NewRuleStats(support, 0))
	}
	res.Metrics = passingMetrics()
	res.Metrics.RulesMined = len(res.Rules)
	return res, nil
}

func (s *previewStrategy) letGo() { s.once.Do(func() { close(s.release) }) }

// startPreviewWorker runs a worker orchestrator on the serve test's
// database: its loader, rules, status and preview stores, the Valkey
// notifier, and the flows_changed subscription when subscribe is set. Its
// periodic pass is every interval.
func startPreviewWorker(t *testing.T, dsn string, strat strategy.Strategy, subscribe bool, interval time.Duration) {
	t.Helper()
	w := newWorkerSide(t, dsn)
	limits := flowspec.Limits{RetentionDays: 30}
	opts := []flow.OrchestratorOption{flow.WithPreviews(store.NewPreviews(w.pool), limits)}
	ctx, cancel := context.WithCancel(context.Background())
	if subscribe {
		changes, err := w.notifier.SubscribeFlowsChanged(ctx)
		require.NoError(t, err)
		opts = append(opts, flow.WithFlowsChanged(changes))
	}
	o := flow.NewOrchestrator(flow.NewPGFlowLoader(w.pool, limits),
		strategy.Registry{flowspec.StrategyEclat: strat, flowspec.StrategyCube: strat},
		store.NewRules(w.pool), w.notifier, store.NewFlowStatus(w.pool), interval, opts...)
	done := make(chan struct{})
	go func() { _ = o.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// previewView is the data of a preview response.
type previewView struct {
	RequestedAt time.Time       `json:"requested_at"`
	Status      string          `json:"status"`
	Override    json.RawMessage `json:"override"`
	Spec        json.RawMessage `json:"spec"`
	Result      *preview.Result `json:"result"`
	Error       *string         `json:"error"`
	RanAt       *time.Time      `json:"ran_at"`
}

// requestPreview POSTs a preview request through the admin listener and
// returns the stored request.
func requestPreview(t *testing.T, s *servedRole, path, body string) previewView {
	t.Helper()
	var b []byte
	if body != "" {
		b = []byte(body)
	}
	status, resp := adminCall(t, s, http.MethodPost, path, b)
	require.Equal(t, http.StatusCreated, status, "%+v", resp)
	var v previewView
	require.NoError(t, json.Unmarshal(resp.Data, &v))
	return v
}

// awaitPreview polls GET until the preview is no longer pending.
func awaitPreview(t *testing.T, s *servedRole, path string) previewView {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		status, resp := adminCall(t, s, http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, status, "%+v", resp)
		var v previewView
		require.NoError(t, json.Unmarshal(resp.Data, &v))
		if v.Status != string(preview.StatusPending) {
			return v
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("the preview stayed pending")
	return previewView{}
}

// TestPreview_EndToEnd: a preview of a paused flow, requested through the
// server with an override, is run by the worker at once (the flows_changed
// message; its periodic pass is an hour away) with the override applied,
// and its outcome is read back: status ok, the metrics, the guard's verdict
// and the candidates strongest first with their support and conversion. The
// pass writes no rule, publishes no invalidation and leaves the flow's
// last_run_* as they were; the paused flow gets no runner.
func TestPreview_EndToEnd(t *testing.T) {
	dsn := serveEnv(t, nil)
	srv := launchServe(t)
	createTenants(t, dsn, "acme")
	ctx := t.Context()

	status, resp := adminCall(t, srv, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"signup","method":"signup","target_method":"signup_verified","enabled":false}`))
	require.Equal(t, http.StatusCreated, status, "%+v", resp)

	rc := redis.NewClient(&redis.Options{Addr: testValkey.Addr})
	defer func() { _ = rc.Close() }()
	sub := rc.Subscribe(ctx, rule.InvalidationChannel)
	defer func() { _ = sub.Close() }()
	_, err := sub.Receive(ctx)
	require.NoError(t, err)

	strat := newPreviewStrategy(false)
	startPreviewWorker(t, dsn, strat, true, time.Hour)
	time.Sleep(200 * time.Millisecond) // the worker's first pass (nothing pending yet)

	req := requestPreview(t, srv, "/admin/v1/tenants/acme/flows/signup/preview",
		`{"override":{"conversion_threshold":0.01,"included_fields":["timezone","gpu_renderer"]}}`)
	assert.Equal(t, "pending", req.Status)

	got := awaitPreview(t, srv, "/admin/v1/tenants/acme/flows/signup/preview")
	assert.Equal(t, "ok", got.Status)
	assert.True(t, req.RequestedAt.Equal(got.RequestedAt))
	require.NotNil(t, got.RanAt)
	assert.Nil(t, got.Error)
	require.NotNil(t, got.Result)
	assert.Equal(t, 3, got.Result.Metrics.RulesMined)
	assert.False(t, got.Result.Guard.Tripped)
	assert.Equal(t, 3, got.Result.CandidatesTotal)
	require.Len(t, got.Result.Candidates, 3)
	assert.Equal(t, []int64{300, 120, 40}, []int64{
		got.Result.Candidates[0].Support, got.Result.Candidates[1].Support, got.Result.Candidates[2].Support})
	require.NotNil(t, got.Result.Candidates[0].Conversion)
	assert.Equal(t, 0.0, *got.Result.Candidates[0].Conversion)

	select {
	case spec := <-strat.entered:
		assert.Equal(t, 0.01, spec.ConversionThreshold, "the override reached the pass")
		assert.Equal(t, []string{"timezone", "gpu_renderer"}, spec.IncludedFields)
	default:
		t.Fatal("the strategy was not called")
	}
	select {
	case spec := <-strat.entered:
		t.Fatalf("a second pass ran (%s); the paused flow has no runner and the preview runs once", spec.Name)
	case <-time.After(300 * time.Millisecond):
	}

	w := newWorkerSide(t, dsn)
	assert.Empty(t, flowRules(t, w.pool, "acme", "signup"), "no rules written")
	runStatus, lastErr, hasMetrics := lastRun(t, w.pool, "acme", "signup")
	assert.Empty(t, runStatus, "last_run_status untouched")
	assert.Empty(t, lastErr)
	assert.False(t, hasMetrics, "last_run_metrics untouched")
	select {
	case m := <-sub.Channel():
		t.Fatalf("an invalidation was published: %q", m.Payload)
	case <-time.After(200 * time.Millisecond):
	}

	// The stored spec is what ran; the flow itself is unchanged.
	var spec map[string]any
	require.NoError(t, json.Unmarshal(got.Spec, &spec))
	assert.Equal(t, 0.01, spec["conversion_threshold"])
	status, resp = adminCall(t, srv, http.MethodGet, "/admin/v1/tenants/acme/flows/signup", nil)
	require.Equal(t, http.StatusOK, status)
	var flowView struct {
		Spec map[string]any `json:"spec"`
	}
	require.NoError(t, json.Unmarshal(resp.Data, &flowView))
	assert.Equal(t, 0.05, flowView.Spec["conversion_threshold"])

	// Deleting the flow deletes its preview.
	status, _ = adminCall(t, srv, http.MethodDelete, "/admin/v1/tenants/acme/flows/signup", nil)
	require.Equal(t, http.StatusNoContent, status)
	status, resp = adminCall(t, srv, http.MethodGet, "/admin/v1/tenants/acme/flows/signup/preview", nil)
	assert.Equal(t, http.StatusNotFound, status, "%+v", resp)
}

// TestPreview_NewerRequestSupersedes: a request made while the flow's
// previous preview is still mining supersedes it: the worker drops the old
// pass (its outcome is never written) and runs the new one, whose outcome is
// the one the server returns.
func TestPreview_NewerRequestSupersedes(t *testing.T) {
	dsn := serveEnv(t, nil)
	srv := launchServe(t)
	createTenants(t, dsn, "acme")
	status, resp := adminCall(t, srv, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"signup","method":"signup","target_method":"signup_verified"}`))
	require.Equal(t, http.StatusCreated, status, "%+v", resp)
	// The flow is enabled: its runner mines on the same held strategy.
	strat := newPreviewStrategy(true)
	startPreviewWorker(t, dsn, strat, true, time.Hour)
	var runnerSpec flowspec.FlowSpec
	select {
	case runnerSpec = <-strat.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the flow's runner never started")
	}
	assert.Equal(t, flowspec.DefaultConversionThreshold, runnerSpec.ConversionThreshold, "the flow's own runner")

	first := requestPreview(t, srv, "/admin/v1/tenants/acme/flows/signup/preview", `{"override":{"conversion_threshold":0.1}}`)
	select {
	case spec := <-strat.entered:
		require.Equal(t, 0.1, spec.ConversionThreshold, "the first preview mines")
	case <-time.After(10 * time.Second):
		t.Fatal("the first preview never started")
	}
	second := requestPreview(t, srv, "/admin/v1/tenants/acme/flows/signup/preview", `{"override":{"conversion_threshold":0.2}}`)
	assert.True(t, second.RequestedAt.After(first.RequestedAt))
	select {
	case spec := <-strat.entered:
		require.Equal(t, 0.2, spec.ConversionThreshold, "the newer request runs")
	case <-time.After(10 * time.Second):
		t.Fatal("the second preview never started")
	}
	strat.letGo()

	got := awaitPreview(t, srv, "/admin/v1/tenants/acme/flows/signup/preview")
	assert.Equal(t, "ok", got.Status)
	assert.True(t, second.RequestedAt.Equal(got.RequestedAt), "the newer request's outcome")
	assert.JSONEq(t, `{"conversion_threshold":0.2}`, string(got.Override))
}

// TestPreview_PeriodicPassPicksItUp: without a flows_changed subscription the
// worker's periodic pass runs the request.
func TestPreview_PeriodicPassPicksItUp(t *testing.T) {
	dsn := serveEnv(t, nil)
	srv := launchServe(t)
	createTenants(t, dsn, "acme")
	status, resp := adminCall(t, srv, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"signup","method":"signup","target_method":"signup_verified","enabled":false}`))
	require.Equal(t, http.StatusCreated, status, "%+v", resp)

	startPreviewWorker(t, dsn, newPreviewStrategy(false), false, 100*time.Millisecond)
	requestPreview(t, srv, "/admin/v1/tenants/acme/flows/signup/preview", "")
	got := awaitPreview(t, srv, "/admin/v1/tenants/acme/flows/signup/preview")
	assert.Equal(t, "ok", got.Status)
	require.NotNil(t, got.Result)
	assert.Equal(t, passingMetrics().RowsTotal, got.Result.Metrics.RowsTotal)
}

package app

// signalgate demo end to end: the real server (both listeners, Postgres,
// Valkey and the ClickHouse sink), the real worker (the CUBE strategy on
// the same ClickHouse) and `signalgate demo --assert`, run twice in a row.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/demo"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// demoBudget is the time a demo run may take once the stack is healthy.
const demoBudget = 60 * time.Second

// launchWorker runs RunWorker in the background on an ephemeral ops port
// and waits until its ops /healthz answers 200 (its first reconcile pass
// has loaded the flows, after it subscribed to flows_changed); it returns
// the ops listener's base URL. Cleanup stops it and requires a clean
// return, before the listen seam is restored.
func launchWorker(t *testing.T) (ops string) {
	t.Helper()
	opsCh := make(chan string, 1)
	prev := listen
	listen = func(name, addr string) (net.Listener, error) {
		ln, err := prev(name, addr)
		if err == nil && name == listenerOps {
			select {
			case opsCh <- ln.Addr().String():
			default:
			}
		}
		return ln, err
	}
	t.Cleanup(func() { listen = prev })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunWorker(ctx, "v-test") }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("RunWorker after cancel = %v, want nil", err)
			}
		case <-time.After(bootTimeout):
			t.Errorf("RunWorker did not stop within %v of cancel", bootTimeout)
		}
	})
	select {
	case ops = <-opsCh:
	case err := <-done:
		t.Fatalf("RunWorker returned before listening: %v", err)
	case <-time.After(bootTimeout):
		t.Fatalf("RunWorker did not open its ops listener within %v", bootTimeout)
	}
	eventually(t, func() bool {
		resp, err := http.Get("http://" + ops + "/healthz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, "the worker's /healthz answers 200")
	return "http://" + ops
}

// exchange is one request a planeProxy forwarded and the status of the
// answer it returned.
type exchange struct {
	Method, Path string
	Status       int
}

func (e exchange) String() string { return fmt.Sprintf("%s %s -> %d", e.Method, e.Path, e.Status) }

// planeProxy is a reverse proxy to one listener of the server that records
// every exchange it forwards, with the status the server answered: the
// demo's output does not show them, so the test counts them here.
type planeProxy struct {
	URL     string
	mu      sync.Mutex
	log     []exchange
	checked atomic.Int64 // exchanges checked against the API document
}

func (p *planeProxy) record(method, path string, status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log = append(p.log, exchange{Method: method, Path: path, Status: status})
}

// exchanges returns a copy of the exchanges recorded so far.
func (p *planeProxy) exchanges() []exchange {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.log)
}

// statuses counts the exchanges per answer status.
func (p *planeProxy) statuses() map[int]int {
	n := map[int]int{}
	for _, e := range p.exchanges() {
		n[e.Status]++
	}
	return n
}

// matching returns the exchanges of method and path.
func (p *planeProxy) matching(method, path string) []exchange {
	var out []exchange
	for _, e := range p.exchanges() {
		if e.Method == method && e.Path == path {
			out = append(out, e)
		}
	}
	return out
}

// withStatus returns the exchanges answered with status.
func (p *planeProxy) withStatus(status int) []exchange {
	var out []exchange
	for _, e := range p.exchanges() {
		if e.Status == status {
			out = append(out, e)
		}
	}
	return out
}

// newPlaneProxy starts a recording reverse proxy to the listener at target.
// With check, it also checks every request it forwards and every answer it
// returns against plane's part of the API document (it buffers both), so a
// client sent through it (the demo, the admin CLI) is held to the
// documented contract on both sides, against the real server. Without check it streams, recording
// only the status, so a run sent through it keeps the demo's own timing.
func newPlaneProxy(t *testing.T, target string, plane apitest.Plane, check bool) *planeProxy {
	t.Helper()
	u, err := url.Parse(target)
	require.NoError(t, err)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 32 // the demo's 8 senders, each held open
	t.Cleanup(tr.CloseIdleConnections)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = tr
	p := &planeProxy{}
	var h http.Handler
	if check {
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("%s %s: read the body: %v", r.Method, r.URL.Path, err)
				return
			}
			if err := apitest.CheckRequest(plane, r, body); err != nil {
				t.Errorf("a client sent a request the API document refuses: %v", err)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			rec := httptest.NewRecorder()
			rp.ServeHTTP(rec, r)
			p.record(r.Method, r.URL.Path, rec.Code)
			if err := apitest.CheckOn(plane, r, rec.Code, rec.Header(), rec.Body.Bytes()); err != nil {
				t.Errorf("the server answered against the API document: %v", err)
			}
			p.checked.Add(1)
			validatedAnswers.Add(1)
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		})
	} else {
		rp.ModifyResponse = func(resp *http.Response) error {
			p.record(resp.Request.Method, resp.Request.URL.Path, resp.StatusCode)
			return nil
		}
		rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			t.Errorf("proxy %s %s: %v", r.Method, r.URL.Path, err)
			p.record(r.Method, r.URL.Path, http.StatusBadGateway)
			w.WriteHeader(http.StatusBadGateway)
		}
		h = rp
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	return p
}

// tenantState is what the demo must leave alone of a tenant: its row, its
// API keys, its flows and its rules.
type tenantState struct {
	Keys, ActiveKeys, Flows, Rules, LiveRules   int
	KeyIDs                                      string
	CollectorID, Name, InvalidAction, CreatedAt string
	Deleted                                     bool
}

func readTenant(t *testing.T, conn *pgx.Conn, id string) tenantState {
	t.Helper()
	var s tenantState
	var created time.Time
	var deleted *time.Time
	require.NoError(t, conn.QueryRow(t.Context(),
		`SELECT collector_id, name, invalid_envelope_action, created_at, deleted_at FROM tenants WHERE id = $1`, id).
		Scan(&s.CollectorID, &s.Name, &s.InvalidAction, &created, &deleted))
	s.CreatedAt, s.Deleted = created.UTC().Format(time.RFC3339Nano), deleted != nil
	require.NoError(t, conn.QueryRow(t.Context(),
		`SELECT count(*), count(*) FILTER (WHERE revoked_at IS NULL), coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM api_keys WHERE tenant_id = $1`, id).
		Scan(&s.Keys, &s.ActiveKeys, &s.KeyIDs))
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT count(*) FROM flow_specs WHERE tenant_id = $1`, id).Scan(&s.Flows))
	require.NoError(t, conn.QueryRow(t.Context(),
		`SELECT count(*), count(*) FILTER (WHERE deleted_at IS NULL) FROM rules WHERE tenant_id = $1`, id).Scan(&s.Rules, &s.LiveRules))
	return s
}

var (
	demoTenantRE = regexp.MustCompile(`created tenant (demo-[0-9a-f]{8}) `)
	demoBotRE    = regexp.MustCompile(`bot   -> BLOCK \(check [0-9a-f-]{36}\): rule of flow demo-signup [0-9a-f-]{36} \(block\): `)
	demoHumanRE  = regexp.MustCompile(`human -> ALLOW \(check [0-9a-f-]{36}\): no rule matched`)
)

// TestDemo_AgainstServeAndWorker: `signalgate demo --assert` against a real
// serve (EVENT_SINK=clickhouse) and a real worker (MAX_CONCURRENT_MINES=2,
// as compose runs it) passes twice in a row, each
// run within 60 seconds: its ~2,900 sealed events reach ClickHouse, the
// worker's CUBE run mines the farms' rules, the fresh bot is blocked by a
// rule of flow demo-signup, the fresh human allowed, and both checks are
// explained. The second run gets a tenant of its own, each run deletes its
// tenant (keys revoked, flow gone, rules soft-deleted), and the tenant
// default, made before with a key of its own, is untouched. Both runs talk
// to the listeners through recording proxies that count every answer's
// status: no answer of either run is a 409, and each run created its tenant
// with one POST. The first run's proxies also check every request it sends
// and every answer it gets against the API document; the second run's only
// stream and record, so its time is the demo's own.
func TestDemo_AgainstServeAndWorker(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	// The default rule reload: rules reach the index through the worker's
	// invalidation, as in compose.
	reload := ruleSyncInterval
	dsn := serveEnv(t, withClickHouse(chDB, map[string]string{
		"EVENT_SINK":           "clickhouse",
		"MAX_CONCURRENT_MINES": "2",
	}))
	setVar(t, &ruleSyncInterval, reload)
	require.NoError(t, RunMigrate(ctx, "v-test"))
	s := launchServe(t)
	launchWorker(t)

	// The tenant default with one key, as bootstrap init leaves it.
	issueKey(t, s, "default")
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	before := readTenant(t, conn, "default")
	require.Equal(t, 1, before.ActiveKeys)

	traffic := demo.Generate(demo.Seed)
	var tenants []string
	for run := 1; run <= 2; run++ {
		// Each run gets proxies of its own, so each run's answers are
		// counted apart: the first run's check against the API document,
		// the second run's only record.
		check := run == 1
		data := newPlaneProxy(t, s.base, apitest.DataPlane, check)
		admin := newPlaneProxy(t, s.admin, apitest.AdminPlane, check)
		t.Setenv("SIGNALGATE_URL", data.URL)
		t.Setenv("SIGNALGATE_ADMIN_URL", admin.URL)
		var out, errOut bytes.Buffer
		start := time.Now()
		code := demo.Main(ctx, []string{"--assert"}, &out, &errOut)
		elapsed := time.Since(start)
		t.Logf("demo run %d (answers checked against the API document: %t): exit %d in %.1fs\n%s%s",
			run, check, code, elapsed.Seconds(), out.String(), errOut.String())
		require.Equal(t, 0, code, "demo run %d failed: %s", run, errOut.String())
		assert.Less(t, elapsed, demoBudget, "demo run %d took %v", run, elapsed)
		assert.Empty(t, errOut.String())
		assert.NotContains(t, out.String(), "warning")
		assert.NotContains(t, out.String(), "re-arming", "the drain wait leaves the first run the whole traffic")
		m := demoTenantRE.FindStringSubmatch(out.String())
		require.NotNil(t, m, "no tenant in the output")
		tenants = append(tenants, m[1])
		assert.Regexp(t, demoBotRE, out.String())
		assert.Regexp(t, demoHumanRE, out.String())
		assert.Contains(t, out.String(), "cleaned up: flow demo-signup disabled, API key revoked, tenant "+m[1]+" deleted")

		// No 409 on either plane, and the run's tenant came from its one POST.
		t.Logf("demo run %d answers: data plane %v, admin plane %v", run, data.statuses(), admin.statuses())
		assert.Empty(t, admin.withStatus(http.StatusConflict), "run %d: admin answers 409", run)
		assert.Empty(t, data.withStatus(http.StatusConflict), "run %d: data-plane answers 409", run)
		assert.Equal(t, []exchange{{Method: http.MethodPost, Path: "/admin/v1/tenants", Status: http.StatusCreated}},
			admin.matching(http.MethodPost, "/admin/v1/tenants"), "run %d creates its tenant with one POST", run)
		// Every event went to /v1/log once and was accepted; the two
		// checks answered 200; nothing else reached the data plane.
		assert.Equal(t, map[int]int{http.StatusAccepted: len(traffic.Events), http.StatusOK: 2}, data.statuses(),
			"run %d: the data-plane answers", run)
		assert.Len(t, data.matching(http.MethodPost, "/v1/log"), len(traffic.Events))
		assert.Len(t, data.matching(http.MethodPost, "/v1/check"), 2)
		if check {
			t.Logf("the API document checked %d exchanges of the data plane and %d of the admin plane", data.checked.Load(), admin.checked.Load())
			assert.Equal(t, int64(len(data.exchanges())), data.checked.Load(), "every data-plane exchange of run 1 was checked")
			assert.Equal(t, int64(len(admin.exchanges())), admin.checked.Load(), "every admin exchange of run 1 was checked")
		} else {
			assert.Zero(t, data.checked.Load()+admin.checked.Load(), "run 2 is not checked, so its time is the demo's own")
		}
		assert.Positive(t, len(admin.exchanges()))
	}
	require.Len(t, tenants, 2)
	assert.NotEqual(t, tenants[0], tenants[1], "each run gets a tenant of its own")

	for _, id := range tenants {
		st := readTenant(t, conn, id)
		assert.True(t, st.Deleted, "%s is deleted", id)
		assert.Equal(t, 1, st.Keys, "%s had one key", id)
		assert.Zero(t, st.ActiveKeys, "%s's key is revoked", id)
		assert.Zero(t, st.Flows, "%s's flow is gone", id)
		assert.Positive(t, st.Rules, "%s's flow mined rules", id)
		assert.Zero(t, st.LiveRules, "%s's rules are soft-deleted", id)
	}
	assert.Equal(t, before, readTenant(t, conn, "default"), "the tenant default is untouched")
	assert.Zero(t, before.Flows)
	assert.Zero(t, before.Rules)
}

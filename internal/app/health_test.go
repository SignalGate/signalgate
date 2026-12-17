package app

// The dependency checks of /readyz and GET /admin/v1/status against the
// test services, with any of them replaced by a listener that accepts
// connections and never answers. Each check reports its own dependency: a
// hanging Valkey (the replay fail-open case the status exists to show) is
// valkey:false, with its memory and evictions null, and Postgres still
// reachable and migrated, a hanging
// Postgres leaves Valkey and ClickHouse reachable, and with every dependency
// hanging the status still answers before its deadline because the checks
// run at the same time.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/server/admin"
	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
	"github.com/SignalGate/signalgate/internal/testinfra"
)

// hungListener listens on a loopback port that accepts TCP connections,
// reads what they send and never answers: a dependency that hangs. The
// connections stay open until the test ends.
func hungListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() { _, _ = io.Copy(io.Discard, c) }() // reads, never answers
		}
	}()
	return ln.Addr().String()
}

// healthUnderTest is serve's health over a Postgres DSN, a Valkey address
// and a ClickHouse target, wired as RunServe wires them (serve's Valkey
// client options, a replay guard on that client), with the first rule sync
// done.
func healthUnderTest(t *testing.T, pgDSN, valkeyAddr string, ch migrate.ClickHouse) serveHealth {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), pgDSN)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	host, port, err := net.SplitHostPort(valkeyAddr)
	require.NoError(t, err)
	client := redis.NewClient(replayValkeyOptions(config.Common{RedisHost: host, RedisPort: port}))
	t.Cleanup(func() { _ = client.Close() })
	guard, err := envelope.NewReplayGuard(client, envelope.ReplayConfig{MaxAge: time.Minute, ClockSkew: time.Second})
	require.NoError(t, err)
	return serveHealth{
		ready:      readiness{pool: pool, synced: func() bool { return true }, guard: guard, valkey: client},
		clickhouse: &ch,
	}
}

// statusBody is the part of the GET /admin/v1/status body the health tests
// read.
type statusBody struct {
	Ready  bool `json:"ready"`
	Checks struct {
		PG                bool  `json:"pg"`
		Valkey            bool  `json:"valkey"`
		ClickHouse        *bool `json:"clickhouse"`
		MigrationsApplied bool  `json:"migrations_applied"`
		FirstRuleSync     bool  `json:"first_rule_sync"`
	} `json:"checks"`
	Schema struct {
		PGVersion *uint `json:"pg_version"`
		CHVersion *uint `json:"ch_version"`
		CHTTLDays *int  `json:"ch_ttl_days"`
	} `json:"schema"`
	Sink struct {
		CHMemoryLimitErrors    *uint64    `json:"clickhouse_memory_limit_errors"`
		CHMemoryLimitErrorLast *time.Time `json:"clickhouse_memory_limit_error_last"`
	} `json:"sink"`
	Valkey struct {
		UsedMemory  *uint64 `json:"used_memory"`
		MaxMemory   *uint64 `json:"maxmemory"`
		EvictedKeys *uint64 `json:"evicted_keys"`
	} `json:"valkey"`
}

// getStatus calls GET /admin/v1/status on the admin router as serve mounts
// it, over health, and returns the body and how long the call took.
func getStatus(t *testing.T, health serveHealth) (statusBody, time.Duration) {
	t.Helper()
	token, err := credential.New(credential.AdminToken)
	require.NoError(t, err)
	ring := envelopetest.Ring(t)
	h := admin.New(admin.Deps{
		Tenants: &storage.TenantStore{}, APIKeys: &storage.APIKeyStore{}, KeyUsage: &storage.KeyUsageStore{},
		Flows: &storage.FlowSpecStore{}, Previews: &storage.FlowPreviewStore{}, Rules: &storage.RuleAdminStore{},
		Checks: sink.NoChecks{}, Publisher: storage.NoPublisher{},
		KeyCache: middleware.NewKeyCache(&storage.APIKeyStore{}, middleware.KeyCacheFresh, 1),
		Keyring:  ring, Usage: envelope.NewOpener(ring, mustGuard(t)), Collector: &browser.Bundle{},
		Engine: engine.NewEngine(), Health: health, Sink: queueDepth{sink.Noop{}}, Shares: dataplane.NewEnvelopeShares(),
		CollectorRequests: dataplane.NewCollectorRequests(),
	}, admin.Config{Version: "v-test", Started: time.Now()})
	r := newAdminRouter(h, token)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/admin/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	start := time.Now()
	r.ServeHTTP(rec, req)
	took := time.Since(start)
	apitest.ValidateAdmin(t, req, rec)
	require.Equal(t, http.StatusOK, rec.Code, "a dependency that is down is reported in a 200: %s", rec.Body.String())
	var resp struct {
		OK   bool       `json:"ok"`
		Data statusBody `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp), "%s", rec.Body.String())
	require.True(t, resp.OK, "%s", rec.Body.String())
	return resp.Data, took
}

// getReadyz calls GET /readyz on the data router as serve mounts it, with
// health's readiness, and returns the status code, the state and how long
// the call took.
func getReadyz(t *testing.T, health serveHealth) (int, string, time.Duration) {
	t.Helper()
	dp := dataplane.New(dataplane.Deps{
		Opener:    envelope.NewOpener(envelopetest.Ring(t), mustGuard(t)),
		Evaluator: engine.NewEngine(),
		Sink:      sink.Noop{},
		Collector: &browser.Bundle{},
		Readiness: health.ready,
	}, dataplane.Config{})
	r := newRouter(dp, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	start := time.Now()
	r.ServeHTTP(rec, req)
	took := time.Since(start)
	apitest.Validate(t, req, rec)
	var body struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "%s", rec.Body.String())
	return rec.Code, body.Status, took
}

// TestServeHealth_EachCheckReportsItsOwnDependency: the status and /readyz
// over a real, migrated Postgres, Valkey and ClickHouse, with none, one or
// all of them hanging. Every check reports its own dependency, the status
// answers 200 within its deadline, and ready is the /readyz decision on the
// same facts.
func TestServeHealth_EachCheckReportsItsOwnDependency(t *testing.T) {
	pgDSN := freshDatabase(t)
	_, err := migrate.Run(t.Context(), migrate.Config{PostgresDSN: pgDSN})
	require.NoError(t, err)
	chDB := chDatabaseName(t)
	require.NoError(t, testCH.Migrate(t.Context(), chDB))
	pgWant, chWant := migrate.PostgresSchemaVersion(), migrate.ClickHouseSchemaVersion()

	cases := []struct {
		name                     string
		pgHangs, vkHangs, chHang bool
		ready                    bool
		readyz                   string
	}{
		{name: "every dependency answers", ready: true, readyz: string(dataplane.Ready)},
		{name: "valkey hangs", vkHangs: true, ready: true, readyz: string(dataplane.Degraded)},
		{name: "postgres hangs", pgHangs: true, ready: false, readyz: string(dataplane.NotReady)},
		{name: "clickhouse hangs", chHang: true, ready: true, readyz: string(dataplane.Ready)},
		{name: "every dependency hangs", pgHangs: true, vkHangs: true, chHang: true, ready: false, readyz: string(dataplane.NotReady)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dsn, valkeyAddr, ch := pgDSN, testValkey.Addr, testCH.Target(chDB)
			if tc.pgHangs {
				dsn = "postgres://signalgate@" + hungListener(t) + "/signalgate?sslmode=disable"
			}
			if tc.vkHangs {
				valkeyAddr = hungListener(t)
			}
			if tc.chHang {
				ch = migrate.ClickHouse{Addr: hungListener(t), Database: chDB, User: testCH.User}
			}
			health := healthUnderTest(t, dsn, valkeyAddr, ch)

			got, took := getStatus(t, health)
			assert.Less(t, took, admin.StatusProbeTimeout,
				"the checks run at the same time, each within %s: the status answers before its own deadline", healthCheckTimeout)
			assert.Equal(t, tc.ready, got.Ready, "ready")
			assert.True(t, got.Checks.FirstRuleSync, "first_rule_sync")
			assert.Equal(t, !tc.pgHangs, got.Checks.PG, "checks.pg")
			assert.Equal(t, !tc.vkHangs, got.Checks.Valkey, "checks.valkey")
			if tc.vkHangs {
				assert.Nil(t, got.Valkey.UsedMemory, "valkey.used_memory: not read")
				assert.Nil(t, got.Valkey.MaxMemory, "valkey.maxmemory: not read")
				assert.Nil(t, got.Valkey.EvictedKeys, "valkey.evicted_keys: not read")
			} else {
				// A real Valkey gives the three integers.
				if assert.NotNil(t, got.Valkey.UsedMemory, "valkey.used_memory") {
					assert.Positive(t, *got.Valkey.UsedMemory, "valkey.used_memory")
				}
				assert.NotNil(t, got.Valkey.MaxMemory, "valkey.maxmemory")
				assert.NotNil(t, got.Valkey.EvictedKeys, "valkey.evicted_keys")
			}
			if assert.NotNil(t, got.Checks.ClickHouse, "checks.clickhouse with EVENT_SINK=clickhouse") {
				assert.Equal(t, !tc.chHang, *got.Checks.ClickHouse, "checks.clickhouse")
			}
			assert.Equal(t, !tc.pgHangs && !tc.chHang, got.Checks.MigrationsApplied, "checks.migrations_applied")
			if tc.pgHangs {
				assert.Nil(t, got.Schema.PGVersion, "schema.pg_version")
			} else if assert.NotNil(t, got.Schema.PGVersion, "schema.pg_version") {
				assert.Equal(t, pgWant, *got.Schema.PGVersion, "schema.pg_version")
			}
			if tc.chHang {
				assert.Nil(t, got.Schema.CHVersion, "schema.ch_version")
				assert.Nil(t, got.Schema.CHTTLDays, "schema.ch_ttl_days")
				assert.Nil(t, got.Sink.CHMemoryLimitErrors, "sink.clickhouse_memory_limit_errors: not read")
				assert.Nil(t, got.Sink.CHMemoryLimitErrorLast, "sink.clickhouse_memory_limit_error_last")
			} else {
				// A real ClickHouse gives a count; the time is set only
				// with an error.
				if assert.NotNil(t, got.Sink.CHMemoryLimitErrors, "sink.clickhouse_memory_limit_errors") {
					assert.Equal(t, *got.Sink.CHMemoryLimitErrors > 0, got.Sink.CHMemoryLimitErrorLast != nil,
						"sink.clickhouse_memory_limit_error_last is set exactly when the count is above 0")
				}
				if assert.NotNil(t, got.Schema.CHVersion, "schema.ch_version") {
					assert.Equal(t, chWant, *got.Schema.CHVersion, "schema.ch_version")
				}
				if assert.NotNil(t, got.Schema.CHTTLDays, "schema.ch_ttl_days") {
					assert.Positive(t, *got.Schema.CHTTLDays, "schema.ch_ttl_days")
				}
			}

			code, state, took := getReadyz(t, health)
			assert.Equal(t, tc.readyz, state, "/readyz")
			wantCode := http.StatusOK
			if !tc.ready {
				wantCode = http.StatusServiceUnavailable
			}
			assert.Equal(t, wantCode, code, "/readyz status")
			assert.Less(t, took, admin.StatusProbeTimeout, "/readyz answers within its own budget")
		})
	}
}

// TestServeHealth_ClickHouseMemoryLimitErrors: after a query over its own
// memory limit on a real ClickHouse, the status counts the error and gives
// its time, in UTC. ClickHouse keeps that count (system.errors) until it
// restarts, so the test raises it on a ClickHouse of its own: on the
// package's shared server it would leave every later status with the
// error, and doctor with a warning (TestDoctor_AgainstServeAndWorker
// expects a healthy deployment).
func TestServeHealth_ClickHouseMemoryLimitErrors(t *testing.T) {
	pgDSN := freshDatabase(t)
	_, err := migrate.Run(t.Context(), migrate.Config{PostgresDSN: pgDSN})
	require.NoError(t, err)
	chDB := chDatabaseName(t)
	own, err := testinfra.StartClickHouse(t.Context())
	require.NoError(t, err, "Docker is required; use -short to skip this test")
	t.Cleanup(func() { _ = own.Terminate(context.Background()) })
	require.NoError(t, own.Migrate(t.Context(), chDB))
	conn, err := own.Open(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	start := time.Now()
	var n uint64
	err = conn.QueryRow(t.Context(), "SELECT length(groupArray(number)) FROM numbers(10000000) SETTINGS max_memory_usage = 1000000").Scan(&n)
	require.ErrorContains(t, err, "code: 241", "a query over its own memory limit")

	got, _ := getStatus(t, healthUnderTest(t, pgDSN, testValkey.Addr, own.Target(chDB)))
	if assert.NotNil(t, got.Sink.CHMemoryLimitErrors, "sink.clickhouse_memory_limit_errors") {
		assert.Positive(t, *got.Sink.CHMemoryLimitErrors, "sink.clickhouse_memory_limit_errors")
	}
	if assert.NotNil(t, got.Sink.CHMemoryLimitErrorLast, "sink.clickhouse_memory_limit_error_last") {
		assert.Equal(t, time.UTC, got.Sink.CHMemoryLimitErrorLast.Location())
		assert.WithinDuration(t, start, *got.Sink.CHMemoryLimitErrorLast, time.Minute)
	}
}

// TestServeHealth_ValkeyMemory: against the real Valkey the status gives
// its used memory, its maxmemory as CONFIG GET reads it, and its evicted
// keys as INFO stats counts them; without a Valkey client (dev mode) the
// three are null.
func TestServeHealth_ValkeyMemory(t *testing.T) {
	pgDSN := freshDatabase(t)
	_, err := migrate.Run(t.Context(), migrate.Config{PostgresDSN: pgDSN})
	require.NoError(t, err)
	chDB := chDatabaseName(t)
	require.NoError(t, testCH.Migrate(t.Context(), chDB))
	health := healthUnderTest(t, pgDSN, testValkey.Addr, testCH.Target(chDB))

	got, _ := getStatus(t, health)
	cfg, err := health.ready.valkey.ConfigGet(t.Context(), "maxmemory").Result()
	require.NoError(t, err)
	if assert.NotNil(t, got.Valkey.MaxMemory, "valkey.maxmemory") {
		assert.Equal(t, cfg["maxmemory"], strconv.FormatUint(*got.Valkey.MaxMemory, 10), "valkey.maxmemory is CONFIG GET maxmemory")
	}
	if assert.NotNil(t, got.Valkey.UsedMemory, "valkey.used_memory") {
		assert.Positive(t, *got.Valkey.UsedMemory, "valkey.used_memory")
	}
	stats, err := health.ready.valkey.Info(t.Context(), "stats").Result()
	require.NoError(t, err)
	if want := infoUint(stats, "evicted_keys"); assert.NotNil(t, want, "INFO stats has evicted_keys") &&
		assert.NotNil(t, got.Valkey.EvictedKeys, "valkey.evicted_keys") {
		assert.Equal(t, *want, *got.Valkey.EvictedKeys, "valkey.evicted_keys")
	}

	health.ready.valkey = nil
	got, _ = getStatus(t, health)
	assert.Nil(t, got.Valkey.UsedMemory, "no Valkey client: valkey.used_memory")
	assert.Nil(t, got.Valkey.MaxMemory, "no Valkey client: valkey.maxmemory")
	assert.Nil(t, got.Valkey.EvictedKeys, "no Valkey client: valkey.evicted_keys")
}

// TestInfoUint: a field of an INFO answer as Valkey sends it (CRLF line
// ends, section headers), nil for a missing field or one that is not an
// unsigned integer; a field whose name only starts like another's is not
// taken for it.
func TestInfoUint(t *testing.T) {
	info := "# Memory\r\nused_memory:45403136\r\nused_memory_human:43.30M\r\nused_memory_peak:45403136\r\n" +
		"maxmemory:167772160\r\nmaxmemory_human:160.00M\r\nmaxmemory_policy:volatile-ttl\r\n\r\n" +
		"# Stats\r\nevicted_keys:12\r\nevicted_clients:0\r\n"
	for name, want := range map[string]uint64{"used_memory": 45403136, "maxmemory": 167772160, "evicted_keys": 12} {
		if got := infoUint(info, name); got == nil || *got != want {
			t.Errorf("%s = %v, want %d", name, got, want)
		}
	}
	for _, name := range []string{"used_memory_rss", "maxmemory_policy", "evicted", ""} {
		if got := infoUint(info, name); got != nil {
			t.Errorf("%s = %d, want nil", name, *got)
		}
	}
	if got := readValkeyMemory(t.Context(), nil); got.usedMemory != nil || got.maxMemory != nil || got.evictedKeys != nil {
		t.Errorf("no client: %+v", got)
	}
}

// TestHealthCheckTimeout_LeavesTheStatusTimeToAnswer: each check's deadline
// is under the status route's, so the route answers with the checks'
// results rather than its own timeout.
func TestHealthCheckTimeout_LeavesTheStatusTimeToAnswer(t *testing.T) {
	if healthCheckTimeout <= 0 || healthCheckTimeout >= admin.StatusProbeTimeout {
		t.Errorf("healthCheckTimeout %s, want a positive duration under admin.StatusProbeTimeout %s", healthCheckTimeout, admin.StatusProbeTimeout)
	}
}

// TestAwait_ReportsALateCheckAsDown: a check that overstays the caller's
// context (a driver that ignores its deadline) is reported with the down
// value when the context ends, not waited for; a result that is already
// there is taken even after the context ended.
func TestAwait_ReportsALateCheckAsDown(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	late := probe(ctx, func(context.Context) bool { <-release; return true })
	start := time.Now()
	if got := await(ctx, late, false); got {
		t.Error("a check that never returned is reported up")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("await waited %s for a check past the context", took)
	}

	done := make(chan bool, 1)
	done <- true
	if !await(ctx, done, false) {
		t.Error("a result that arrived is dropped after the context ended")
	}
}

// fakeGuard is the replay-guard seam of readiness: it fails open until
// ValkeyAnswered clears it.
type fakeGuard struct {
	mu      sync.Mutex
	failing bool
	cleared int
}

func (g *fakeGuard) FailingOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failing
}

func (g *fakeGuard) ValkeyAnswered() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.failing = false
	g.cleared++
}

// TestReadiness_APingClearsTheFailOpen: after a nonce claim failed open,
// /readyz stays degraded while Valkey does not answer the readiness ping,
// and is ready at the first ping Valkey answers, with no claim in between
// (no envelope arrives): the ping clears the guard's fail-open state.
func TestReadiness_APingClearsTheFailOpen(t *testing.T) {
	pgDSN := freshDatabase(t)
	_, err := migrate.Run(t.Context(), migrate.Config{PostgresDSN: pgDSN})
	require.NoError(t, err)
	pool, err := pgxpool.New(t.Context(), pgDSN)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	client := func(addr string) *redis.Client {
		host, port, err := net.SplitHostPort(addr)
		require.NoError(t, err)
		c := redis.NewClient(replayValkeyOptions(config.Common{RedisHost: host, RedisPort: port}))
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	guard := &fakeGuard{failing: true}
	r := readiness{pool: pool, synced: func() bool { return true }, guard: guard, valkey: client(hungListener(t))}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if got := r.Ready(ctx); got != dataplane.Degraded || !guard.FailingOpen() || guard.cleared != 0 {
		t.Fatalf("a Valkey that does not answer: %s, failing %v, cleared %d; want degraded and the state kept", got, guard.FailingOpen(), guard.cleared)
	}
	r.valkey = client(testValkey.Addr)
	ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if got := r.Ready(ctx); got != dataplane.Ready || guard.FailingOpen() || guard.cleared != 1 {
		t.Errorf("Valkey answers again: %s, failing %v, cleared %d; want ready", got, guard.FailingOpen(), guard.cleared)
	}
	// The status reads the same facts.
	h := serveHealth{ready: r}
	ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if got := h.Health(ctx); !got.Ready || got.ReplayFailOpen || !got.Valkey {
		t.Errorf("status %+v", got)
	}
}

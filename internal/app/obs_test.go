package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// roleLogs replaces the role's logger with obs.NewLogger at debug level (in
// the format LOG_FORMAT names) writing to a buffer, for one test.
func roleLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	logs := &lockedBuffer{}
	prevLogger, prevDefault := setupLogger, slog.Default()
	setupLogger = func(_, format, version, service string) {
		slog.SetDefault(obs.NewLogger(logs, "debug", format, version, service))
	}
	t.Cleanup(func() { setupLogger = prevLogger; slog.SetDefault(prevDefault) })
	return logs
}

// jsonRecords decodes every line of a JSON log.
func jsonRecords(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec), "a log line is not one JSON record: %q", line)
		out = append(out, rec)
	}
	return out
}

// scrapeOps GETs base/metrics and returns the metric names its TYPE lines
// declare, with every sample line's value by its series text.
func scrapeOps(t *testing.T, base string) (names []string, samples map[string]float64) {
	t.Helper()
	resp, err := http.Get(base + "/metrics")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, obs.ContentType, resp.Header.Get("Content-Type"))
	samples = map[string]float64{}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "# TYPE "):
			names = append(names, strings.Fields(line)[2])
		case strings.HasPrefix(line, "#"):
		default:
			i := strings.LastIndexByte(line, ' ')
			require.Positive(t, i, "a sample line: %q", line)
			v, err := strconv.ParseFloat(line[i+1:], 64)
			require.NoError(t, err, "a sample value: %q", line)
			samples[line[:i]] = v
		}
	}
	require.NoError(t, sc.Err())
	return names, samples
}

func registeredNames(p obs.Process) []string {
	var out []string
	for _, d := range obs.Registered(p) {
		out = append(out, d.Name)
	}
	return out
}

// TestRunServe_OpsListener: serve opens its ops listener on OPS_ADDR and
// serves the serve metrics there, exactly the registered names, with the
// counters, the latency histogram and the scrape-time gauges moving as the
// data plane answers; the ops listener has no /healthz, and neither plane
// serves /metrics.
func TestRunServe_OpsListener(t *testing.T) {
	serveEnv(t, nil)
	s := launchServe(t)
	assert.Equal(t, "127.0.0.1:0", s.opsAddr, "serve listens on OPS_ADDR")

	_, before := scrapeOps(t, s.ops)
	key, _ := issueKey(t, s, "obs-ops")
	for i := 0; i < 3; i++ {
		require.Equal(t, "allow", verdict(t, s.base, key, checkBody(t, key, fmt.Sprintf("u-%d", i))).Action)
	}

	names, after := scrapeOps(t, s.ops)
	assert.Equal(t, registeredNames(obs.ProcessServe), names, "exactly the serve metrics")
	assert.Equal(t, 3.0, after[`check_requests_total{verdict="allow"}`]-before[`check_requests_total{verdict="allow"}`])
	assert.Equal(t, 3.0, after["check_latency_seconds_count"]-before["check_latency_seconds_count"])
	assert.Equal(t, after["check_latency_seconds_count"], after[`check_latency_seconds_bucket{le="+Inf"}`])
	assert.Contains(t, after, "sink_queue_depth", "the sink gauge is exported")
	assert.Contains(t, after, "rules_loaded")
	assert.Contains(t, after, "rules_partitions")
	assert.GreaterOrEqual(t, after[`rulesync_reloads_total{trigger="initial",outcome="ok"}`], 1.0)

	status, _ := callRaw(t, http.MethodGet, s.ops+"/healthz", "", nil)
	assert.Equal(t, http.StatusNotFound, status, "serve's liveness is the data listener's /healthz")
	status, raw := callRaw(t, http.MethodGet, s.base+"/metrics", "", nil)
	assert.Equal(t, http.StatusNotFound, status, "the data listener never serves /metrics: %s", raw)
	status, _ = callRaw(t, http.MethodGet, s.admin+"/metrics", testAdminToken(t), nil)
	assert.Equal(t, http.StatusNotFound, status, "nor does the admin listener")
}

// TestRunServe_OpsAddress: a non-loopback OPS_ADDR is refused at boot
// unless SIGNALGATE_ADMIN_ALLOW_REMOTE=true (and in dev mode even with it);
// an ops listener that cannot be opened fails the boot and closes the two
// listeners opened before it.
func TestRunServe_OpsAddress(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"remote without the flag": {"OPS_ADDR": ":9090"},
		"remote in dev mode":      {"OPS_ADDR": "0.0.0.0:9090", "SIGNALGATE_ADMIN_ALLOW_REMOTE": "true", "SIGNALGATE_ENV": "dev"},
		"not host:port":           {"OPS_ADDR": "9090"},
	} {
		t.Run(name, func(t *testing.T) {
			serveEnv(t, env)
			noListen(t)
			err := RunServe(context.Background(), "v-test")
			require.Error(t, err)
			assert.True(t, strings.HasPrefix(err.Error(), "config: OPS_ADDR must"), err.Error())
		})
	}

	t.Run("remote with the flag", func(t *testing.T) {
		serveEnv(t, map[string]string{"OPS_ADDR": "0.0.0.0:9090", "SIGNALGATE_ADMIN_ALLOW_REMOTE": "true"})
		assert.Equal(t, "0.0.0.0:9090", launchServe(t).opsAddr)
	})

	t.Run("the ops listener cannot be opened", func(t *testing.T) {
		serveEnv(t, nil)
		var opened []net.Listener
		prev := listen
		listen = func(name, _ string) (net.Listener, error) {
			if name == listenerOps {
				return nil, errors.New("address already in use")
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			opened = append(opened, ln)
			return ln, err
		}
		t.Cleanup(func() { listen = prev })
		err := RunServe(context.Background(), "v-test")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "listen (ops): address already in use")
		require.Len(t, opened, 2)
		for _, ln := range opened {
			_, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			assert.Error(t, err, "the %s listener is closed again", ln.Addr())
		}
	})
}

// TestRunServe_AccessLog: every plane writes one "request" record per
// failure and per refused envelope and samples the other successes (the
// first one included), with the subcommand as the service; across accepted and refused API keys and
// admin tokens, an envelope, a missing envelope and an oversized body, no
// record at any level holds a credential, the envelope, the user id, the
// IP or a fingerprint value.
func TestRunServe_AccessLog(t *testing.T) {
	serveEnv(t, nil)
	logs := roleLogs(t)
	s := launchServe(t)
	key, _ := issueKey(t, s, "obs-access")
	token := testAdminToken(t)

	const user = "u-access-7f3c"
	now := time.Now()
	env := sealFor(t, keyCID(t, key), now, "")
	require.Equal(t, "allow", verdict(t, s.base, key, requestBody(t, user, env, now)).Action)
	missing := verdict(t, s.base, key, requestBody(t, user, "", now))
	require.Equal(t, "ENVELOPE_MISSING", missing.EnvelopeError)
	status, _ := callRaw(t, http.MethodPost, s.base+"/v1/check", otherKey(t, key), requestBody(t, user, env, now))
	require.Equal(t, http.StatusUnauthorized, status)
	status, _ = callRaw(t, http.MethodPost, s.base+"/v1/log", key, []byte(`{"user_id":"`+user+`","pad":"`+strings.Repeat("x", 70<<10)+`"}`))
	require.Equal(t, http.StatusRequestEntityTooLarge, status)
	status, _ = callRaw(t, http.MethodGet, s.admin+"/admin/v1/status", key, nil)
	require.Equal(t, http.StatusUnauthorized, status)
	returned, err := s.stop(bootTimeout)
	require.True(t, returned)
	require.NoError(t, err)

	out := logs.String()
	for _, secret := range []string{key, token, key[4:20], token[4:20], env, env[5:40], user, "198.51.100.7", "ANGLE (boot test)"} {
		assert.NotContains(t, out, secret, "a log record holds a credential, a body or a device value")
	}

	var failures, successes, refusals int
	for _, rec := range jsonRecords(t, out) {
		assert.Equal(t, "serve", rec["service"], "every record names its subcommand: %v", rec)
		if rec["msg"] != "request" || rec["route"] == "/readyz" {
			continue // launchServe polls /readyz until the first rule sync
		}
		code, _ := rec["status"].(float64)
		if rec["envelope_error"] != nil {
			// A refused envelope's verdict is always logged, at INFO
			// (TestRunServe_EveryEnvelopeRefusalLogged has the cases).
			refusals++
			assert.Equal(t, map[string]any{"status": 200.0, "envelope_error": "ENVELOPE_MISSING", "envelope_reason": "missing", "level": "INFO"},
				map[string]any{"status": code, "envelope_error": rec["envelope_error"], "envelope_reason": rec["envelope_reason"], "level": rec["level"]})
			continue
		}
		if code < 400 {
			successes++
			continue
		}
		failures++
		switch {
		case rec["listener"] == "data" && code == 401:
			assert.Equal(t, "UNAUTHORIZED", rec["code"])
			assert.Equal(t, "no API key has this hash", rec["reason"])
			assert.Equal(t, "/v1/check", rec["route"])
		case rec["listener"] == "data" && code == 413:
			assert.Equal(t, "PAYLOAD_TOO_LARGE", rec["code"])
			assert.Equal(t, "obs-access", rec["tenant"])
		case rec["listener"] == "admin" && code == 401:
			assert.Contains(t, rec["reason"], "wrong kind")
		default:
			t.Errorf("an unexpected failure line: %v", rec)
		}
	}
	assert.Equal(t, 3, failures, "every failure is logged")
	assert.Equal(t, 1, refusals, "the missing envelope's verdict is logged")
	// Each listener samples its own successes: the admin listener's first
	// (the tenant create) is logged, the data listener's first was a
	// /readyz poll, so no verdict with an opened envelope is.
	assert.Equal(t, 1, successes, "only the first success of the admin listener, of the few sent")
}

// TestRunServe_EveryEnvelopeRefusalLogged: at the default LOG_LEVEL (info),
// every refused envelope on /v1/check (200) and /v1/log (202), missing or
// failing to open, leaves exactly one INFO record with its raw code and
// reason, though successes are sampled; an envelope that opened leaves none
// of these, and no record holds an envelope.
func TestRunServe_EveryEnvelopeRefusalLogged(t *testing.T) {
	serveEnv(t, map[string]string{"LOG_LEVEL": ""}) // empty reads as the default
	require.Equal(t, "info", config.DefaultLogLevel)
	logs := &lockedBuffer{}
	prevLogger, prevDefault := setupLogger, slog.Default()
	setupLogger = func(level, format, version, service string) {
		slog.SetDefault(obs.NewLogger(logs, level, format, version, service)) // the configured level
	}
	t.Cleanup(func() { setupLogger = prevLogger; slog.SetDefault(prevDefault) })
	s := launchServe(t)
	key, _ := issueKey(t, s, "obs-refusals")
	other, _ := issueKey(t, s, "obs-refusals-other")

	now := time.Now()
	replayed := sealFor(t, keyCID(t, key), now, "")
	foreign := sealFor(t, keyCID(t, other), now, "")
	sent := []struct{ path, env, code, reason string }{
		{"/v1/check", "", "ENVELOPE_MISSING", "missing"},
		{"/v1/log", "", "ENVELOPE_MISSING", "missing"},
		{"/v1/check", "not-sgo1-at-all", "ENVELOPE_FORMAT_UNSUPPORTED", "foreign_format"},
		{"/v1/log", "sgo1.***", "ENVELOPE_BASE64_INVALID", "invalid"},
		{"/v1/check", foreign, "ENVELOPE_TENANT_MISMATCH", "tenant_mismatch"},
		{"/v1/log", foreign, "ENVELOPE_TENANT_MISMATCH", "tenant_mismatch"},
		{"/v1/check", replayed, "", ""}, // opens: a sampled success, not a refusal
		{"/v1/check", replayed, "REPLAY_NONCE_REUSED", "replay"},
		{"/v1/log", replayed, "REPLAY_NONCE_REUSED", "replay"},
	}
	const rounds = 3 // the missing envelopes again, past the first sampled success
	for i := 0; i < rounds; i++ {
		sent = append(sent, sent[0], sent[1])
	}
	var want []string
	for _, r := range sent {
		status, raw := callRaw(t, http.MethodPost, s.base+r.path, key, requestBody(t, "u-refusal", r.env, now))
		wantStatus := http.StatusOK
		if r.path == "/v1/log" {
			wantStatus = http.StatusAccepted
		}
		require.Equal(t, wantStatus, status, "%s %q: %s", r.path, r.code, raw)
		if r.code != "" {
			want = append(want, r.path+" "+r.code+" "+r.reason)
		}
	}
	returned, err := s.stop(bootTimeout)
	require.True(t, returned)
	require.NoError(t, err)

	out := logs.String()
	for _, env := range []string{replayed, replayed[5:40], foreign, foreign[5:40], "not-sgo1-at-all", "sgo1.***"} {
		assert.NotContains(t, out, env, "a log record holds an envelope")
	}
	var got []string
	for _, rec := range jsonRecords(t, out) {
		if rec["level"] == "DEBUG" {
			t.Errorf("a debug record at LOG_LEVEL=info: %v", rec)
		}
		code, ok := rec["envelope_error"].(string)
		if !ok {
			continue
		}
		assert.Equal(t, "request", rec["msg"], "the raw code is on the request's access record: %v", rec)
		assert.Equal(t, "INFO", rec["level"], "%v", rec)
		assert.Equal(t, "obs-refusals", rec["tenant"], "%v", rec)
		got = append(got, fmt.Sprintf("%v %s %v", rec["route"], code, rec["envelope_reason"]))
	}
	assert.Equal(t, want, got, "one INFO record per refused envelope, in order")
}

// otherKey is a well-formed API key that no tenant holds.
func otherKey(t *testing.T, key string) string {
	t.Helper()
	other, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	require.NotEqual(t, key, other)
	return other
}

// TestRunServe_LogFormatText: LOG_FORMAT=text makes the role log slog's
// key=value lines, each naming the subcommand.
func TestRunServe_LogFormatText(t *testing.T) {
	serveEnv(t, map[string]string{"LOG_FORMAT": "text"})
	logs := roleLogs(t)
	s := launchServe(t)
	returned, err := s.stop(bootTimeout)
	require.True(t, returned)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	require.NotEmpty(t, lines)
	for _, line := range lines {
		assert.True(t, strings.HasPrefix(line, "time="), "a text line: %q", line)
		assert.Contains(t, line, "service=serve", "the subcommand is the service attribute: %q", line)
	}
	assert.Contains(t, logs.String(), `msg="server starting"`)
}

// TestRunServe_ShutdownOrder: serve's shutdown runs its steps in the order
// internal/app owns: the listeners, the rule sync, the sink drain (and the
// check reader with the ClickHouse sink), the key-usage flush, the Valkey
// clients, Postgres, and last the scrape-time gauges.
func TestRunServe_ShutdownOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		env  func(t *testing.T) map[string]string
		want []string
	}{
		"no sink": {
			env:  func(t *testing.T) map[string]string { return nil },
			want: []string{"listeners", "rule sync", "event sink", "key usage", "valkey", "postgres", "metrics"},
		},
		"clickhouse sink": {
			env: func(t *testing.T) map[string]string {
				return withClickHouse(chDatabaseName(t), map[string]string{"EVENT_SINK": "clickhouse"})
			},
			want: []string{"listeners", "rule sync", "event sink", "check reader", "key usage", "valkey", "postgres", "metrics"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			serveEnv(t, tc.env(t))
			if name == "clickhouse sink" {
				require.NoError(t, RunMigrate(t.Context(), "v-test"))
			}
			steps := captureShutdown(t)
			s := launchServe(t)
			returned, err := s.stop(bootTimeout)
			require.True(t, returned)
			require.NoError(t, err)
			assert.Equal(t, tc.want, steps("serve"))
		})
	}
}

// captureShutdown records the steps each role's shutdown ran.
func captureShutdown(t *testing.T) func(role string) []string {
	t.Helper()
	got := map[string][]string{}
	var mu lockedBuffer // a lock only
	prev := shutdownRan
	shutdownRan = func(role string, steps []string) {
		mu.mu.Lock()
		defer mu.mu.Unlock()
		got[role] = steps
	}
	t.Cleanup(func() { shutdownRan = prev })
	return func(role string) []string {
		mu.mu.Lock()
		defer mu.mu.Unlock()
		return got[role]
	}
}

// TestRunWorker_OpsListener: the worker opens one listener, ops on
// OPS_ADDR: /metrics with exactly the worker metrics, and /healthz, 200
// while the reconcile heartbeat is fresh and 503 once three reconcile
// intervals have passed without a flow load (here the flow table is
// renamed away), 200 again when loads succeed; it stops cleanly, runners
// first and then its shutdown steps in order.
func TestRunWorker_OpsListener(t *testing.T) {
	chDB := chDatabaseName(t)
	dsn := workerEnv(t, chDB)
	require.NoError(t, RunMigrate(t.Context(), "v-test"))
	setVar(t, &flowReloadInterval, 100*time.Millisecond)
	steps := captureShutdown(t)

	type bound struct{ name, asked, got string }
	addrCh := make(chan bound, 1)
	prev := listen
	listen = func(name, addr string) (net.Listener, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			addrCh <- bound{name, addr, ln.Addr().String()}
		}
		return ln, err
	}
	t.Cleanup(func() { listen = prev })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- RunWorker(ctx, "v-test") }()
	var ops string
	select {
	case b := <-addrCh:
		require.Equal(t, listenerOps, b.name, "the worker's only listener is ops")
		require.Equal(t, "127.0.0.1:0", b.asked, "on OPS_ADDR")
		ops = "http://" + b.got
	case err := <-done:
		t.Fatalf("RunWorker returned before listening: %v", err)
	case <-time.After(bootTimeout):
		t.Fatal("RunWorker did not open its ops listener")
	}

	names, samples := scrapeOps(t, ops)
	assert.Equal(t, registeredNames(obs.ProcessWorker), names, "exactly the worker metrics")
	assert.Equal(t, 0.0, samples["worker_active_flows"])
	assert.Equal(t, 0.0, samples["worker_mines_in_flight"])
	// The row cap and the memory limit doctor's headroom check reads: the
	// test process sets no GOMEMLIMIT and no MAX_DATASET_ROWS, so the cap is
	// derived (from the assumed limit), one series labeled so, and the limit
	// is exported as 0.
	wantRows, _, _ := dataset.DeriveMaxRows(debug.SetMemoryLimit(-1), config.DefaultMaxConcurrentMines)
	assert.Equal(t, float64(wantRows), samples[`worker_dataset_row_cap{source="derived"}`])
	assert.NotContains(t, samples, `worker_dataset_row_cap{source="max_dataset_rows"}`, "one source series")
	assert.Equal(t, float64(exportedMemoryLimit(debug.SetMemoryLimit(-1))), samples["worker_memory_limit_bytes"])

	health := func() (int, string) {
		status, raw := callRaw(t, http.MethodGet, ops+"/healthz", "", nil)
		return status, string(raw)
	}
	status, body := health()
	require.Equal(t, http.StatusOK, status, body)
	assert.JSONEq(t, `{"status":"ok"}`, body)

	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	_, err = conn.Exec(t.Context(), `ALTER TABLE flow_specs RENAME TO flow_specs_away`)
	require.NoError(t, err)
	eventually(t, func() bool { s, _ := health(); return s == http.StatusServiceUnavailable },
		"/healthz turns 503 while the flows cannot be loaded")
	_, body = health()
	assert.Contains(t, body, "more than 300ms", "three reconcile intervals")
	_, err = conn.Exec(t.Context(), `ALTER TABLE flow_specs_away RENAME TO flow_specs`)
	require.NoError(t, err)
	eventually(t, func() bool { s, _ := health(); return s == http.StatusOK }, "/healthz recovers")

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(bootTimeout):
		t.Fatal("RunWorker did not stop after cancel")
	}
	assert.Equal(t, []string{"listeners", "valkey", "clickhouse", "postgres", "metrics"}, steps("worker"))
	_, err = http.Get(ops + "/metrics")
	assert.Error(t, err, "the ops listener is closed")
}

// TestRunWorker_OpsListenErrorFails: a worker whose ops listener cannot be
// opened does not start, and closes what it opened.
func TestRunWorker_OpsListenErrorFails(t *testing.T) {
	chDB := chDatabaseName(t)
	workerEnv(t, chDB)
	require.NoError(t, RunMigrate(t.Context(), "v-test"))
	steps := captureShutdown(t)
	prev := listen
	listen = func(string, string) (net.Listener, error) { return nil, errors.New("address already in use") }
	t.Cleanup(func() { listen = prev })
	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()
	err := RunWorker(ctx, "v-test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "listen (ops): address already in use")
	assert.Equal(t, []string{"valkey", "clickhouse", "postgres", "metrics"}, steps("worker"))
}

// TestLibraryLogs_GoThroughSlog: the Valkey client's own lines and an HTTP
// server's error log are slog records (WARN) of the role's logger, not
// plain text on stderr.
func TestLibraryLogs_GoThroughSlog(t *testing.T) {
	logs := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(obs.NewLogger(logs, "info", "json", "v-test", "serve"))
	t.Cleanup(func() { slog.SetDefault(prev) })

	valkeyLog{}.Printf(context.Background(), "pool: dial %s: %v", "127.0.0.1:6379", errors.New("connection refused"))
	newHTTPServer(http.NotFoundHandler()).ErrorLog.Printf("http: TLS handshake error from %s", "192.0.2.1:5000")

	recs := jsonRecords(t, logs.String())
	require.Len(t, recs, 2)
	assert.Equal(t, "WARN", recs[0]["level"])
	assert.Equal(t, "valkey client: pool: dial 127.0.0.1:6379: connection refused", recs[0]["msg"])
	assert.Equal(t, "WARN", recs[1]["level"])
	assert.Equal(t, "http: TLS handshake error from 192.0.2.1:5000", recs[1]["msg"])
	for _, rec := range recs {
		assert.Equal(t, "serve", rec["service"])
	}
}

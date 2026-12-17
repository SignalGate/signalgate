package app

// signalgate doctor against the real server (both listeners, Postgres,
// Valkey and the ClickHouse sink) and the real worker: healthy, then each
// problem it must name.

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/doctor"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/sink"
)

// doctorRun is one `signalgate doctor -o json` run.
type doctorRun struct {
	code   int
	report doctor.Report
	text   string // stdout and stderr
}

// findings returns the run's findings of id.
func (r doctorRun) findings(id string) []doctor.Finding {
	var out []doctor.Finding
	for _, f := range r.report.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

// notOK lists the findings that are not ok, as "<severity> <id>".
func (r doctorRun) notOK() []string {
	var out []string
	for _, f := range r.report.Findings {
		if f.Severity != doctor.SeverityOK {
			out = append(out, string(f.Severity)+" "+f.ID)
		}
	}
	return out
}

func runDoctor(t *testing.T, secrets []string, args ...string) doctorRun {
	t.Helper()
	var out, errOut bytes.Buffer
	code := doctor.Main(t.Context(), append([]string{"-o", "json"}, args...), "v-test", &out, &errOut)
	r := doctorRun{code: code, text: out.String() + errOut.String()}
	require.NoError(t, json.Unmarshal(out.Bytes(), &r.report), "the report: %s", r.text)
	for _, s := range secrets {
		if strings.Contains(r.text, s) {
			t.Fatal("the doctor's output holds the admin token or an API key")
		}
	}
	for _, f := range r.report.Findings {
		t.Logf("  %-7s %-15s %s", f.Severity, f.ID, f.Message)
	}
	return r
}

// TestDoctor_AgainstServeAndWorker: `signalgate doctor` against a real
// serve (EVENT_SINK=clickhouse) and a real worker finds nothing to fix and
// exits 0: the round trip's check is read back through explain, and
// credentials.json's URLs (a third server here) get no request; a second
// worker whose row cap MAX_DATASET_ROWS sets, without GOMEMLIMIT, is healthy
// too. Then each problem gives its finding: a worker ops URL that the flag
// names and that does not answer is a warning (exit 1 only with --strict);
// a key added to the keyring directory without a reload names
// the HUP; 10% invalid envelopes over 100 checks of a tenant is a warning;
// a flow whose last run was capped is a headroom warning; CH_RETENTION_DAYS
// lowered below the flow's analysis_window (by signalgate migrate) is a
// retention error and exit 1.
func TestDoctor_AgainstServeAndWorker(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	reload := ruleSyncInterval // the default rule reload, as in compose
	dsn := serveEnv(t, withClickHouse(chDB, map[string]string{"EVENT_SINK": "clickhouse"}))
	setVar(t, &ruleSyncInterval, reload)
	require.NoError(t, RunMigrate(ctx, "v-test"))
	// The worker derives its row cap from GOMEMLIMIT, which the test process
	// does not set; a limit makes it the healthy compose setting.
	prevLimit := debug.SetMemoryLimit(8 << 30)
	t.Cleanup(func() { debug.SetMemoryLimit(prevLimit) })
	s := launchServe(t)
	ops := launchWorker(t)

	apiKey, _ := issueKey(t, s, "default")
	third := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("doctor sent %s %s to a URL of credentials.json", r.Method, r.URL.Path)
	}))
	t.Cleanup(third.Close)
	creds := filepath.Join(t.TempDir(), "credentials.json")
	raw, err := json.Marshal(map[string]string{"base_url": third.URL, "admin_url": third.URL, "tenant_id": "default",
		"api_key": apiKey, "collector_config": "sgc1_not-used"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(creds, raw, 0o600))
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", creds)
	t.Setenv("SIGNALGATE_ADMIN_URL", s.admin)
	t.Setenv("SIGNALGATE_URL", s.base)
	t.Setenv("SIGNALGATE_WORKER_OPS_URL", ops)
	secrets := []string{testAdminToken(t), apiKey, apiKey[4:20]}

	// Healthy. The event-drop counters are process-global: a test before
	// this one may have moved them, which the status reports since this
	// process started; doctor then warns, and --strict is checked only
	// without such drops.
	var dropped uint64
	for _, reason := range sink.DropReasons() {
		dropped += obs.M.EventsDropped.Get(reason)
	}
	r := runDoctor(t, secrets)
	require.Equal(t, 0, r.code, "a healthy deployment: %s", r.text)
	allowed := []string{"info collector.no_build"} // the tests' binaries embed no collector build
	if dropped > 0 {
		allowed = append(allowed, "warn sink.dropped")
	}
	assert.Subset(t, allowed, r.notOK(), "a healthy deployment's findings")
	require.Len(t, r.findings("round_trip.ok"), 1)
	assert.Contains(t, r.findings("round_trip.ok")[0].Message, "explain found the check")
	require.Len(t, r.findings("worker.ok"), 1)
	assert.Len(t, r.findings("keyring.ok"), 1)
	if dropped == 0 {
		assert.Equal(t, 0, runDoctor(t, secrets, "--strict").code, "--strict on a healthy deployment")
	}

	// A worker whose row cap MAX_DATASET_ROWS sets, booted without
	// GOMEMLIMIT (a plain binary): the cap needs no memory limit, so doctor
	// warns about none, as the worker's own boot log does not. The gauges are
	// process-global: from here on both ops listeners report this boot's.
	t.Setenv("MAX_DATASET_ROWS", "50000")
	debug.SetMemoryLimit(math.MaxInt64)
	plain := launchWorker(t)
	debug.SetMemoryLimit(8 << 30)
	r = runDoctor(t, secrets, "--worker-ops-url", plain)
	assert.Empty(t, r.findings("worker.no_memory_limit"), "a MAX_DATASET_ROWS cap without GOMEMLIMIT")
	require.Len(t, r.findings("worker.ok"), 1, "the worker's findings: %v", r.notOK())
	assert.Contains(t, r.findings("worker.ok")[0].Message, "row cap 50000 rows set by MAX_DATASET_ROWS (memory limit: no limit)")
	if dropped == 0 {
		assert.Equal(t, 0, runDoctor(t, secrets, "--strict", "--worker-ops-url", plain).code, "--strict with MAX_DATASET_ROWS and no GOMEMLIMIT")
	}

	// A worker ops URL the flag names, where no worker answers: a warning,
	// not an error, and exit 1 with --strict.
	r = runDoctor(t, secrets, "--worker-ops-url", "http://127.0.0.1:1")
	assert.Equal(t, 0, r.code)
	require.Len(t, r.findings("worker.unreachable"), 1)
	assert.Equal(t, doctor.SeverityWarn, r.findings("worker.unreachable")[0].Severity)
	assert.Equal(t, 1, runDoctor(t, secrets, "--strict", "--worker-ops-url", "http://127.0.0.1:1").code, "a named worker that does not answer, with --strict")

	// A key added to the keyring directory, the server not reloaded.
	priv, err := envelope.GenerateKey()
	require.NoError(t, err)
	added, err := envelope.WriteKeyFile(os.Getenv("SIGNALGATE_RSA_KEYS_DIR"), priv)
	require.NoError(t, err)
	r = runDoctor(t, secrets)
	require.Len(t, r.findings("keyring.not_reloaded"), 1, "the keyring finding")
	f := r.findings("keyring.not_reloaded")[0]
	assert.Equal(t, doctor.SeverityWarn, f.Severity)
	assert.Contains(t, f.Message, "the server has not loaded "+added.KID.String())
	assert.Contains(t, f.Fix, "docker compose kill -s HUP server")
	assert.Equal(t, 0, r.code)
	assert.Equal(t, 1, runDoctor(t, secrets, "--strict").code, "a warning with --strict")
	require.Len(t, r.findings("round_trip.ok"), 1, "the round trip seals with the served config, the old key")

	// 10% invalid envelopes over 100 checks of tenant acme.
	acmeKey, _ := issueKey(t, s, "acme")
	secrets = append(secrets, acmeKey)
	for i := 0; i < 100; i++ {
		body := checkBody(t, acmeKey, "user-"+string(rune('a'+i%26)))
		if i%10 == 0 {
			body = requestBody(t, "user-x", "", time.Now())
		}
		status, _ := call(t, http.MethodPost, s.base+"/v1/check", acmeKey, body)
		require.Equal(t, http.StatusOK, status)
	}
	r = runDoctor(t, secrets)
	require.Len(t, r.findings("envelope_share.high"), 1, "the share finding")
	assert.Contains(t, r.findings("envelope_share.high")[0].Message, "tenant acme: 10.0% of its /v1/check calls in the last hour had no valid envelope (10 of 100)")

	// A flow whose last run was capped (paused, so no run replaces the
	// metrics written here).
	status, resp := adminCall(t, s, http.MethodPost, "/admin/v1/tenants/default/flows", []byte(
		`{"name":"doctor-capped","method":"signup","target_method":"signup_verified","enabled":false,`+
			`"strategy":"cube","included_fields":["gpu_renderer"],"analysis_window":"72h"}`))
	require.Equal(t, http.StatusCreated, status, "%v", resp)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	_, err = conn.Exec(ctx, `UPDATE flow_specs SET last_run_at = now(), last_run_status = 'ok', last_run_metrics = $1
		WHERE tenant_id = 'default' AND name = 'doctor-capped'`,
		`{"computed_at":"2026-11-25T10:00:00Z","strategy":"cube","prediction_method":"ch_replay","analysis_window":"72h0m0s",`+
			`"rows_total":200000,"events_by_method":{"signup":150000,"signup_verified":50000},"base_conversion":0.33,"rules_mined":2,`+
			`"prediction_if_block":{"blocked_events":900,"blocked_fraction":0.0045,"survivor_conversion":0.34,"conversion_uplift":0.01},`+
			`"sample_rate":0.25,"capped":true}`)
	require.NoError(t, err)
	r = runDoctor(t, secrets)
	require.Len(t, r.findings("worker.capped"), 1, "the headroom finding")
	assert.Contains(t, r.findings("worker.capped")[0].Message, "flow default/doctor-capped: its last run hit the worker's row cap")
	assert.Equal(t, 0, r.code)

	// CH_RETENTION_DAYS lowered below the flow's 72h window.
	t.Setenv("CH_RETENTION_DAYS", "1")
	t.Setenv("CH_RETENTION_ALLOW_SHRINK", "true")
	require.NoError(t, RunMigrate(ctx, "v-test"))
	r = runDoctor(t, secrets)
	require.Len(t, r.findings("retention.window_over_ttl"), 1, "the retention finding")
	f = r.findings("retention.window_over_ttl")[0]
	assert.Equal(t, doctor.SeverityError, f.Severity)
	assert.Contains(t, f.Message, "flow default/doctor-capped reads a 72h0m0s window, but ClickHouse keeps events for 1 day")
	assert.Contains(t, f.Fix, "at most 1d")
	assert.Equal(t, 1, r.code, "a retention error")
}

package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient/adminclienttest"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// testVersion is the version of the doctor and of the healthy server.
const testVersion = "0.1.0"

// checkID is the check id the fake data plane answers.
const checkID = "019c0000-0000-7000-8000-000000000001"

// fixture is a deployment of fakes: the admin plane and the data plane
// (adminclienttest: every request and answer checked against the API
// document), the worker's ops listener (httptest), a keyring directory with
// one key, which the fake server reports as its newest and names in the
// tenant default's collector config, and a credentials.json for tenant
// default whose URLs name a third server that fails the test on any
// request. Each part is healthy until a test changes it before run.
type fixture struct {
	t          *testing.T
	admin      *adminclienttest.Server
	data       *adminclienttest.Server
	token      string
	apiKey     string
	kid        string
	config     string
	keyringDir string
	creds      string

	status      map[string]any
	keys        []map[string]any
	flows       []map[string]any
	opsHealth   int
	opsMetrics  string
	verdict     map[string]any
	explainNow  bool // explain finds the check at once
	logStatus   int
	opsRequests atomic.Int64
	ops         *httptest.Server
	noOpsFlag   bool         // run without --worker-ops-url: the variable or the default names the worker
	third       atomic.Int64 // requests the credentials' URLs received
	adminURL    string
	settings    settings
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, admin: adminclienttest.New(t, apitest.AdminPlane), data: adminclienttest.New(t, apitest.DataPlane),
		token: adminclienttest.AdminToken(t), opsHealth: http.StatusOK, explainNow: true, logStatus: http.StatusAccepted,
		settings: settings{explainWait: 2 * time.Second, explainPoll: 10 * time.Millisecond, now: time.Now}}
	f.adminURL = f.admin.URL()
	var err error
	if f.apiKey, err = credential.New(credential.APIKey); err != nil {
		t.Fatal(err)
	}
	f.keyringDir = t.TempDir()
	priv, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := envelope.WriteKeyFile(f.keyringDir, priv)
	if err != nil {
		t.Fatal(err)
	}
	f.kid = key.KID.String()
	cid, err := tenant.NewCollectorID()
	if err != nil {
		t.Fatal(err)
	}
	cc, err := key.CollectorConfig(cid)
	if err != nil {
		t.Fatal(err)
	}
	f.config = cc.String()

	third := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.third.Add(1)
		t.Errorf("doctor sent %s %s to a URL of credentials.json", r.Method, r.URL.Path)
	}))
	t.Cleanup(third.Close)
	f.creds = filepath.Join(t.TempDir(), "credentials.json")
	f.writeCredentials(map[string]any{"base_url": third.URL, "admin_url": third.URL, "tenant_id": "default",
		"api_key": f.apiKey, "collector_config": f.config})

	pg, ch := migrate.PostgresSchemaVersion(), migrate.ClickHouseSchemaVersion()
	f.status = map[string]any{
		"version": testVersion, "uptime_s": 120, "time": time.Now().UTC().Format(time.RFC3339Nano), "ready": true,
		"checks":           map[string]any{"pg": true, "valkey": true, "clickhouse": true, "migrations_applied": true, "first_rule_sync": true},
		"schema":           map[string]any{"pg_version": pg, "ch_version": ch, "ch_ttl_days": 30},
		"replay_fail_open": false,
		"valkey":           map[string]any{"used_memory": 1 << 20, "maxmemory": 160 << 20, "evicted_keys": 0},
		"replay":           map[string]any{"max_age_s": 300, "clock_skew_s": 30, "outer_window_s": 600},
		"sink": map[string]any{"queue_depth": 0, "dropped_total": map[string]any{
			"buffer_full": 0, "insert_failed": 0, "invalid_row": 0, "shutdown": 0, "closed": 0},
			"clickhouse_memory_limit_errors": 0, "clickhouse_memory_limit_error_last": nil},
		"engine":    map[string]any{"loaded": true, "last_reload_at": time.Now().UTC().Format(time.RFC3339), "rules_total": 0, "partitions": []any{}},
		"collector": map[string]any{"version": testVersion, "previous_version": nil, "requests_24h": map[string]any{testVersion: 3}},
		"tenants": []any{map[string]any{"id": "default", "invalid_envelope_share_1h": 0.01, "checks": 200, "invalid": 2,
			"window": "1h, since boot"}},
	}
	f.keys = []map[string]any{{"kid": f.kid, "created_at": key.Created.UTC().Format(time.RFC3339Nano), "newest": true,
		"retired": false, "last_opened_at": nil, "opened_since_boot": 0}}
	f.flows = []map[string]any{flow("signup-light", "96h0m0s", nil)}
	f.opsMetrics = "# HELP worker_dataset_row_cap x\n# TYPE worker_dataset_row_cap gauge\n" + `worker_dataset_row_cap{source="derived"} 100000` + "\n" +
		"worker_memory_limit_bytes 1258291200\n" +
		`worker_dataset_rows_loaded{tenant="default",flow="signup-light"} 5000` + "\n"
	f.verdict = map[string]any{"check_id": checkID, "action": "allow", "processing_time_us": 900}
	f.ops = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.opsRequests.Add(1)
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(f.opsHealth)
			fmt.Fprint(w, `{"status":"unhealthy","reason":"the last reconcile pass that loaded the flows ended 31s ago, more than 30s"}`)
		case "/metrics":
			fmt.Fprint(w, f.opsMetrics)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.ops.Close)

	t.Setenv("SIGNALGATE_ADMIN_TOKEN", f.token)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", "")
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", f.creds)
	for _, k := range []string{"SIGNALGATE_ADMIN_URL", "SIGNALGATE_URL", "SIGNALGATE_WORKER_OPS_URL", "SIGNALGATE_RSA_KEYS_DIR"} {
		t.Setenv(k, "")
	}
	return f
}

// flow is a stored flow of tenant default with its analysis window and
// last run metrics (nil before its first run).
func flow(name, window string, metrics map[string]any) map[string]any {
	f := map[string]any{
		"name": name, "enabled": true, "created_at": "2026-11-20T10:00:00Z", "updated_at": "2026-11-20T10:00:00Z",
		"spec": map[string]any{
			"name": name, "tenant_id": "default", "method": "signup", "target_method": "signup_verified",
			"strategy": "cube", "schedule": "20m0s", "wall_clock_budget": "15m0s",
			"included_fields": []string{"gpu_renderer", "timezone"}, "rule_lifespan": "1h0m0s", "analysis_window": window,
			"conversion_threshold": 0.005, "min_num_el_in_group": 50, "max_itemset_size": 3, "max_divisions_per_field": 10,
			"inner_pool_size": 4, "max_num_rules_flow": 100, "max_blocked_fraction": 0.2, "action": "dry_run_block", "priority": 20,
		},
	}
	if metrics != nil {
		f["last_run_at"], f["last_run_status"], f["last_run_metrics"] = "2026-11-25T10:00:00Z", "ok", metrics
	}
	return f
}

// runMetrics is a last run of rows rows at sampleRate (capped below 1).
func runMetrics(rows int, sampleRate float64) map[string]any {
	return map[string]any{
		"computed_at": "2026-11-25T10:00:00Z", "strategy": "cube", "prediction_method": "ch_replay", "analysis_window": "96h0m0s",
		"rows_total": rows, "events_by_method": map[string]any{"signup": rows, "signup_verified": 0}, "base_conversion": 0.3,
		"rules_mined": 1, "prediction_if_block": map[string]any{"blocked_events": 1, "blocked_fraction": 0.01,
			"survivor_conversion": 0.3, "conversion_uplift": 0.0},
		"sample_rate": sampleRate, "capped": sampleRate < 1,
	}
}

func (f *fixture) writeCredentials(c map[string]any) {
	f.t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.creds, raw, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func jsonText(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// route sets every fake route from the fixture's state.
func (f *fixture) route() {
	t := f.t
	f.admin.On(http.MethodGet, "/admin/v1/status", adminclienttest.OK(jsonText(t, f.status)))
	f.admin.On(http.MethodGet, "/admin/v1/keys", adminclienttest.OK(jsonText(t, map[string]any{"items": f.keys})))
	f.admin.On(http.MethodGet, "/admin/v1/tenants", adminclienttest.OK(`{"items":[{"id":"default","name":"default",`+
		`"collector_id":"AAAAAAAAAAAAAAAAAAAAAA","invalid_envelope_action":"dry_run_block","created_at":"2026-11-20T10:00:00Z"}],"next_cursor":null}`))
	f.admin.On(http.MethodGet, "/admin/v1/tenants/default/flows", adminclienttest.OK(jsonText(t, map[string]any{"items": f.flows, "next_cursor": nil})))
	f.admin.On(http.MethodGet, "/admin/v1/tenants/default/collector-config", adminclienttest.OK(jsonText(t, map[string]any{
		"tenant_id": "default", "collector_id": "AAAAAAAAAAAAAAAAAAAAAA", "kid": f.kid, "config": f.config,
		"warning": "this binary embeds no collector build"})))
	explained := adminclienttest.OK(`{"check_id":"` + checkID + `","timestamp":"2026-11-25T10:00:00Z","method":"` + Method +
		`","user_id":"signalgate-doctor","ip":"192.0.2.1","verdict":"allow","processing_time_us":900,"matched":[]}`)
	notYet := adminclienttest.Error(http.StatusNotFound, "NOT_YET_VISIBLE", "the check is not readable yet")
	if f.explainNow {
		f.admin.On(http.MethodGet, "/admin/v1/tenants/default/checks/"+checkID, notYet, explained)
	} else {
		f.admin.On(http.MethodGet, "/admin/v1/tenants/default/checks/"+checkID, notYet)
	}
	f.data.On(http.MethodPost, "/v1/check", adminclienttest.OK(jsonText(t, f.verdict)))
	if f.logStatus == http.StatusAccepted {
		f.data.On(http.MethodPost, "/v1/log", adminclienttest.Accepted())
	} else {
		f.data.On(http.MethodPost, "/v1/log", adminclienttest.Error(f.logStatus, "UNAUTHORIZED", "the API key is not valid"))
	}
}

// result is one run of the doctor.
type result struct {
	code        int
	out, errOut string
	report      Report
}

// find returns the findings of id.
func (r result) find(id string) []Finding {
	var out []Finding
	for _, f := range r.report.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

// targets are the flags that point the doctor at the fakes.
func (f *fixture) targets() []string {
	base := []string{"--admin-url", f.adminURL, "--url", f.data.URL(), "--keyring-dir", f.keyringDir}
	if f.noOpsFlag {
		return base
	}
	return append(base, "--worker-ops-url", f.ops.URL)
}

// run routes the fakes and runs the doctor with -o json and args against
// them; the table form of the same report is checked to hold every
// finding's message and fix.
func (f *fixture) run(args ...string) result {
	f.t.Helper()
	f.route()
	var out, errOut bytes.Buffer
	code := run(context.Background(), append(append(f.targets(), "-o", "json"), args...), testVersion, &out, &errOut, f.settings)
	r := result{code: code, out: out.String(), errOut: errOut.String()}
	if err := json.Unmarshal(out.Bytes(), &r.report); err != nil {
		f.t.Fatalf("the JSON report does not decode: %v\n%s%s", err, out.String(), errOut.String())
	}
	f.checkSecrets(r.out + r.errOut)
	if f.third.Load() != 0 {
		f.t.Errorf("credentials.json's URLs received %d requests", f.third.Load())
	}
	return r
}

// checkSecrets fails the test when text holds the admin token, the API key
// or a slice of either.
func (f *fixture) checkSecrets(text string) {
	f.t.Helper()
	for _, s := range []string{f.token, f.apiKey, f.token[4:20], f.apiKey[4:20], f.apiKey[30:46]} {
		if strings.Contains(text, s) {
			f.t.Fatal("the output holds the admin token or the API key")
		}
	}
}

// expect requires exactly one finding of id with that severity and fix
// (and a message holding each of msg).
func expect(t *testing.T, r result, id string, sev Severity, fix string, msg ...string) Finding {
	t.Helper()
	got := r.find(id)
	if len(got) != 1 {
		t.Fatalf("%d findings %s, want 1; findings:\n%s", len(got), id, describe(r.report.Findings))
	}
	if got[0].Severity != sev || got[0].Fix != fix {
		t.Errorf("%s: severity %s, fix %q; want %s, %q", id, got[0].Severity, got[0].Fix, sev, fix)
	}
	for _, m := range msg {
		if !strings.Contains(got[0].Message, m) {
			t.Errorf("%s: message %q lacks %q", id, got[0].Message, m)
		}
	}
	return got[0]
}

func describe(fs []Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "  %s %s %s: %s | %s\n", f.Severity, f.Check, f.ID, f.Message, f.Fix)
	}
	return b.String()
}

// TestDoctor_Healthy: against a healthy deployment every check gives one
// ok finding, in the order of Checks, and doctor exits 0, with --strict
// too; the round trip seals with the served collector config, reads the
// check back through explain, and sends credentials.json's key to the
// data plane only; the table names the targets and the summary.
func TestDoctor_Healthy(t *testing.T) {
	f := newFixture(t)
	r := f.run("--strict")
	if r.code != 0 || r.errOut != "" {
		t.Fatalf("exit %d, stderr %q\n%s", r.code, r.errOut, describe(r.report.Findings))
	}
	var checks []string
	for _, fd := range r.report.Findings {
		if fd.Severity != SeverityOK || fd.Fix != "" || fd.ID != fd.Check+".ok" {
			t.Errorf("not ok: %+v", fd)
		}
		checks = append(checks, fd.Check)
	}
	if fmt.Sprint(checks) != fmt.Sprint(Checks()) {
		t.Errorf("checks %v, want one ok each of %v", checks, Checks())
	}
	if r.report.Summary[SeverityOK] != len(Checks()) || r.report.Version != testVersion || r.report.ServerVersion != testVersion {
		t.Errorf("report %+v", r.report)
	}
	expect(t, r, "round_trip.ok", SeverityOK, "", "tenant default", "check "+checkID, "explain found the check")
	expect(t, r, "keyring.ok", SeverityOK, "", "the same 1 key", f.kid)
	var check, logged int
	for _, req := range f.data.Requests() {
		if req.Auth != "Bearer "+f.apiKey {
			t.Errorf("%s %s without credentials.json's key", req.Method, req.Path)
		}
		var b tripBody
		if err := json.Unmarshal([]byte(req.Body), &b); err != nil || b.Method != Method || !strings.HasPrefix(b.Envelope, "sgo1.") {
			t.Errorf("%s %s body %s", req.Method, req.Path, req.Body)
		}
		switch req.Path {
		case "/v1/check":
			check++
		case "/v1/log":
			logged++
		}
	}
	if check != 1 || logged != 1 {
		t.Errorf("%d checks and %d logs, want 1 each", check, logged)
	}
	for _, req := range f.admin.Requests() {
		if req.Auth != "Bearer "+f.token {
			t.Errorf("%s %s without the admin token", req.Method, req.Path)
		}
	}

	// The table form of the same run.
	f2 := newFixture(t)
	f2.route()
	var out bytes.Buffer
	code := run(context.Background(), []string{"--admin-url", f2.adminURL, "--url", f2.data.URL(), "--worker-ops-url", f2.ops.URL,
		"--keyring-dir", f2.keyringDir}, testVersion, &out, &bytes.Buffer{}, f2.settings)
	f2.checkSecrets(out.String())
	t.Logf("the table:\n%s", out.String())
	if code != 0 || !strings.Contains(out.String(), "signalgate doctor 0.1.0: admin plane "+f2.adminURL) ||
		!strings.Contains(out.String(), "OK       round_trip") || !strings.Contains(out.String(), "12 findings: 12 ok, 0 info, 0 warn, 0 error, 0 skipped") {
		t.Errorf("table: exit %d\n%s", code, out.String())
	}
}

// TestDoctor_AdminPlane: an admin plane that does not answer, or refuses
// the token, is an error (exit 1), and every check that needs the status is
// skipped; the worker is still checked.
func TestDoctor_AdminPlane(t *testing.T) {
	f := newFixture(t)
	closed := httptest.NewServer(http.NotFoundHandler())
	f.adminURL = closed.URL
	closed.Close()
	r := f.run()
	if r.code != 1 {
		t.Errorf("exit %d, want 1", r.code)
	}
	expect(t, r, "admin.unreachable", SeverityError,
		"start the server (docker compose up -d --wait), or point --admin-url or SIGNALGATE_ADMIN_URL at its admin listener (inside compose: http://server:8081)",
		"did not answer")
	expect(t, r, "readiness.not_checked", SeveritySkipped, "", "status could not be read")
	expect(t, r, "round_trip.not_checked", SeveritySkipped, "")
	expect(t, r, "worker.ok", SeverityOK, "", "row cap 100000 rows at a memory limit of 1200 MiB")

	f = newFixture(t)
	f.route()
	f.admin.On(http.MethodGet, "/admin/v1/status", adminclienttest.Error(http.StatusUnauthorized, "UNAUTHORIZED", "the admin token is not valid"))
	r = f.runRouted()
	expect(t, r, "admin.unauthorized", SeverityError,
		"use the deployment's admin token: SIGNALGATE_ADMIN_TOKEN_FILE naming the admin_token file of the sg-app-secrets volume (docker compose run --rm doctor reads it)",
		"refused the admin token (401)")
}

// runRouted is run without setting the routes again (a test changed one
// after route).
func (f *fixture) runRouted(args ...string) result {
	f.t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), append(append(f.targets(), "-o", "json"), args...), testVersion, &out, &errOut, f.settings)
	r := result{code: code, out: out.String(), errOut: errOut.String()}
	if err := json.Unmarshal(out.Bytes(), &r.report); err != nil {
		f.t.Fatalf("the JSON report does not decode: %v\n%s", err, out.String())
	}
	f.checkSecrets(r.out + r.errOut)
	return r
}

func setIn(m map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		m = m[p].(map[string]any)
	}
	m[parts[len(parts)-1]] = v
}

// TestDoctor_Readiness: each readiness check down gives its finding and
// fix: Postgres, ClickHouse and the first rule sync are errors, Valkey and
// replay fail-open warnings.
func TestDoctor_Readiness(t *testing.T) {
	for _, tc := range []struct {
		path, id string
		v        any
		sev      Severity
		fix      string
	}{
		{"checks.pg", "readiness.postgres", false, SeverityError, "check Postgres and the server's DB_* settings: docker compose ps postgres; docker compose logs postgres server"},
		{"checks.clickhouse", "readiness.clickhouse", false, SeverityError, "check ClickHouse and the server's CH_* settings (docker compose logs clickhouse server); a schema the server does not expect needs signalgate migrate (docker compose up -d runs it through init)"},
		{"checks.valkey", "readiness.valkey", false, SeverityWarn, "check Valkey and the server's REDIS_* settings: docker compose logs valkey server"},
		{"checks.first_rule_sync", "readiness.rule_sync", false, SeverityError, "read the rule load's error in the server's log (docker compose logs server); /readyz stays 503 until a load succeeds"},
		{"replay_fail_open", "readiness.replay_fail_open", true, SeverityWarn, "check Valkey (docker compose logs valkey); the flag clears once the server's readiness ping of Valkey succeeds"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			f := newFixture(t)
			setIn(f.status, tc.path, tc.v)
			r := f.run()
			expect(t, r, tc.id, tc.sev, tc.fix)
			if len(r.find("readiness.ok")) != 0 {
				t.Error("readiness ok beside a failing check")
			}
			want := 0
			if tc.sev == SeverityError {
				want = 1
			}
			if r.code != want {
				t.Errorf("exit %d, want %d", r.code, want)
			}
		})
	}
}

// fixValkeyRoomText is the fix of readiness.valkey_evicting and
// readiness.valkey_near_full.
const fixValkeyRoomText = "give Valkey more room: maxmemory in valkey.conf and its container's mem_limit; see docs/self-hosting.md#sizing"

// TestDoctor_ValkeyRoom: an eviction since Valkey started is a readiness
// warning naming the count; used memory above 80% of maxmemory is info;
// both can show at once, and neither leaves readiness.ok. Exactly 80%, no
// maxmemory, null fields or a status without valkey (an older server) give
// no finding.
func TestDoctor_ValkeyRoom(t *testing.T) {
	f := newFixture(t)
	setIn(f.status, "valkey.evicted_keys", 1234)
	r := f.run()
	expect(t, r, "readiness.valkey_evicting", SeverityWarn, fixValkeyRoomText,
		"Valkey evicted 1234 keys since it started: replay nonces expired early, so an envelope could be accepted twice")
	if len(r.find("readiness.ok")) != 0 || len(r.find("readiness.valkey_near_full")) != 0 {
		t.Errorf("an eviction alone: %s", describe(r.report.Findings))
	}
	if r.code != 0 {
		t.Errorf("a warning without --strict: exit %d, want 0", r.code)
	}
	if r = f.runRouted("--strict"); r.code != 1 {
		t.Errorf("a warning with --strict: exit %d, want 1", r.code)
	}

	f = newFixture(t)
	setIn(f.status, "valkey.evicted_keys", 1)
	expect(t, f.run(), "readiness.valkey_evicting", SeverityWarn, fixValkeyRoomText, "Valkey evicted 1 key since it started")

	f = newFixture(t)
	setIn(f.status, "valkey.used_memory", 140<<20)
	r = f.run()
	expect(t, r, "readiness.valkey_near_full", SeverityInfo, fixValkeyRoomText,
		"Valkey holds 140.0 MiB of its 160.0 MiB maxmemory (87.5%): when it is full, Valkey evicts nonces early or refuses them "+
			"and the replay guard fails open, as its maxmemory-policy decides (the generated valkey.conf evicts the nonces closest "+
			"to expiry)")
	if len(r.find("readiness.ok")) != 0 || len(r.find("readiness.valkey_evicting")) != 0 {
		t.Errorf("near full alone: %s", describe(r.report.Findings))
	}
	if r = f.runRouted("--strict"); r.code != 0 {
		t.Errorf("info with --strict: exit %d, want 0", r.code)
	}

	f = newFixture(t)
	setIn(f.status, "valkey.used_memory", 159<<20)
	setIn(f.status, "valkey.evicted_keys", 7)
	r = f.run()
	expect(t, r, "readiness.valkey_evicting", SeverityWarn, fixValkeyRoomText, "evicted 7 keys")
	expect(t, r, "readiness.valkey_near_full", SeverityInfo, fixValkeyRoomText, "(99.4%)")

	// A Valkey that is down: its own warning, nothing about its room.
	f = newFixture(t)
	setIn(f.status, "checks.valkey", false)
	setIn(f.status, "valkey", map[string]any{"used_memory": nil, "maxmemory": nil, "evicted_keys": nil})
	r = f.run()
	expect(t, r, "readiness.valkey", SeverityWarn, "check Valkey and the server's REDIS_* settings: docker compose logs valkey server")
	if len(r.find("readiness.valkey_evicting")) != 0 || len(r.find("readiness.valkey_near_full")) != 0 {
		t.Errorf("Valkey not read: %s", describe(r.report.Findings))
	}

	for name, valkey := range map[string]map[string]any{
		"at 80%":       {"used_memory": 128 << 20, "maxmemory": 160 << 20, "evicted_keys": 0},
		"no maxmemory": {"used_memory": 900 << 20, "maxmemory": 0, "evicted_keys": 0},
		"null":         {"used_memory": nil, "maxmemory": nil, "evicted_keys": nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			setIn(f.status, "valkey", valkey)
			expect(t, f.run(), "readiness.ok", SeverityOK, "", "the server is ready")
		})
	}

	// An older server's status has no valkey member (not this API
	// document's status, so the fake does not check it).
	f = newFixture(t)
	delete(f.status, "valkey")
	f.route()
	f.admin.On(http.MethodGet, "/admin/v1/status", adminclienttest.Answer{Status: http.StatusOK,
		Body: `{"ok":true,"data":` + jsonText(t, f.status) + `}`, Undocumented: true})
	expect(t, f.runRouted(), "readiness.ok", SeverityOK, "", "the server is ready")
}

// TestDoctor_VersionAndSchema: a server of another version is a warning,
// unapplied migrations an error, databases at another build's schema a
// warning.
func TestDoctor_VersionAndSchema(t *testing.T) {
	f := newFixture(t)
	f.status["version"] = "0.0.9"
	r := f.run()
	expect(t, r, "version.mismatch", SeverityWarn,
		"run the doctor of the server's own image (docker compose run --rm doctor), or upgrade the server and this binary to one release",
		"the server is version 0.0.9, this doctor 0.1.0")
	if r.code != 0 {
		t.Errorf("a warning alone: exit %d, want 0", r.code)
	}
	if r = f.runRouted("--strict"); r.code != 1 {
		t.Errorf("a warning with --strict: exit %d, want 1", r.code)
	}

	f = newFixture(t)
	setIn(f.status, "checks.migrations_applied", false)
	r = f.run()
	expect(t, r, "schema.not_migrated", SeverityError,
		"run signalgate migrate with the server's settings (docker compose up -d runs it through init), then restart the server")

	f = newFixture(t)
	setIn(f.status, "schema.pg_version", migrate.PostgresSchemaVersion()+1)
	r = f.run()
	expect(t, r, "schema.other_build", SeverityWarn,
		"run the doctor of the server's own image (docker compose run --rm doctor), or upgrade both to one release")
}

// TestDoctor_Keyring: a key in the directory the server has not loaded (a
// rotation before the reload) is a warning whose fix names the reload for
// each way the server runs, since doctor cannot tell which: the HUP in
// compose, kill -s HUP for a plain binary on Linux or macOS, and a restart
// on Windows, which has no SIGHUP; so is a key the server holds that the
// directory lost. A key file of mode 0000 is listed without error, since
// no key file is opened. No directory, or one that cannot be listed, skips
// the comparison; a served config that names another key is an error.
func TestDoctor_Keyring(t *testing.T) {
	const hup = "reload the server's keyring: docker compose kill -s HUP server in compose; kill -s HUP <pid> for a signalgate serve process on Linux or macOS; on Windows, which has no SIGHUP, restart signalgate serve"
	f := newFixture(t)
	priv, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	added, err := envelope.WriteKeyFile(f.keyringDir, priv)
	if err != nil {
		t.Fatal(err)
	}
	r := f.run()
	expect(t, r, "keyring.not_reloaded", SeverityWarn, hup,
		"its newest key is "+added.KID.String()+", the server's newest "+f.kid, "the server has not loaded "+added.KID.String())

	// After the reload the server holds both, the new one newest.
	f.keys = []map[string]any{
		{"kid": added.KID.String(), "created_at": "2026-11-25T10:00:01Z", "newest": true, "retired": false, "last_opened_at": nil, "opened_since_boot": 0},
		{"kid": f.kid, "created_at": "2026-11-25T10:00:00Z", "newest": false, "retired": false, "last_opened_at": nil, "opened_since_boot": 2},
	}
	r = f.run()
	expect(t, r, "keyring.served_config", SeverityError,
		"restart the server (docker compose restart server): the collector config it hands out must name its newest key",
		"names key "+f.kid+", not the server's newest key "+added.KID.String())

	// A key the server holds that the directory lost (a retire before the
	// reload); a retired key (no longer loaded) does not count.
	f = newFixture(t)
	f.keys = append(f.keys, map[string]any{"kid": "00112233aabbccdd", "created_at": "2026-11-01T10:00:00Z", "newest": false,
		"retired": false, "last_opened_at": nil, "opened_since_boot": 0},
		map[string]any{"kid": "99887766aabbccdd", "created_at": nil, "newest": false, "retired": true,
			"last_opened_at": "2026-11-01T10:00:00Z", "opened_since_boot": 0})
	r = f.run()
	expect(t, r, "keyring.not_reloaded", SeverityWarn, hup, "the server still holds 00112233aabbccdd, which the directory no longer has")

	// A key file of mode 0000: listed by name and time, never opened.
	f = newFixture(t)
	if err := os.Chmod(filepath.Join(f.keyringDir, f.kid+".pem"), 0); err != nil {
		t.Fatal(err)
	}
	r = f.run()
	expect(t, r, "keyring.ok", SeverityOK, "", f.kid)

	const dirFix = "point SIGNALGATE_RSA_KEYS_DIR or --keyring-dir at the server's keyring directory (docker compose run --rm doctor mounts the sg-keyring volume read-only)"
	f = newFixture(t)
	f.keyringDir = ""
	r = f.run()
	expect(t, r, "keyring.no_dir", SeveritySkipped, dirFix, "the server holds 1 key, newest "+f.kid)
	f = newFixture(t)
	f.keyringDir = filepath.Join(t.TempDir(), "missing")
	r = f.run()
	expect(t, r, "keyring.dir_unreadable", SeveritySkipped, dirFix)
	f = newFixture(t)
	f.keyringDir = t.TempDir()
	r = f.run()
	expect(t, r, "keyring.empty_dir", SeverityWarn, dirFix)
	if r.code != 0 {
		t.Errorf("exit %d", r.code)
	}

	// The server's keyring cannot be read.
	f = newFixture(t)
	f.route()
	f.admin.On(http.MethodGet, "/admin/v1/keys", adminclienttest.Error(http.StatusInternalServerError, "INTERNAL_ERROR", "internal error"))
	expect(t, f.runRouted(), "keyring.unreadable", SeverityError,
		"read the server's log (docker compose logs server): the admin plane answered the status but not this read", "500 INTERNAL_ERROR")
}

// TestDoctor_EnvelopeShare: a share above 5% is a warning with at least 100
// checks in the hour and an info finding below that; 5% or less is fine.
func TestDoctor_EnvelopeShare(t *testing.T) {
	const fix = "find the cause before you switch the tenant to block: the server's access log names each refused envelope's envelope_error (docker compose logs server) and explain shows it per check; ENVELOPE_MISSING means the page runs no collector or the backend does not pass the envelope on"
	share := func(checks, invalid int) []any {
		return []any{map[string]any{"id": "acme", "invalid_envelope_share_1h": float64(invalid) / float64(checks),
			"checks": checks, "invalid": invalid, "window": "1h, since boot"}}
	}
	f := newFixture(t)
	f.status["tenants"] = share(100, 6)
	r := f.run()
	expect(t, r, "envelope_share.high", SeverityWarn, fix, "tenant acme: 6.0% of its /v1/check calls in the last hour had no valid envelope (6 of 100)")

	f = newFixture(t)
	f.status["tenants"] = share(99, 6)
	r = f.run()
	expect(t, r, "envelope_share.few_checks", SeverityInfo, "", "(6 of 99), but fewer than 100 checks are too few to judge")
	if r.code != 0 || len(r.find("envelope_share.high")) != 0 {
		t.Errorf("under the minimum: exit %d", r.code)
	}

	f = newFixture(t)
	f.status["tenants"] = share(100, 5)
	r = f.run()
	expect(t, r, "envelope_share.ok", SeverityOK, "", "1 tenant with checks")
}

// TestDoctor_Collector: a request for the previous minor's build in the
// last 24 hours is a warning; a server without a versioned build an info
// finding.
func TestDoctor_Collector(t *testing.T) {
	f := newFixture(t)
	f.status["collector"] = map[string]any{"version": "0.2.1", "previous_version": "0.1.4", "requests_24h": map[string]any{"0.2.1": 10, "0.1.4": 2}}
	r := f.run()
	expect(t, r, "collector.previous_requested", SeverityWarn,
		"a page still loads the previous minor's collector: replace its script tag with the current one (docker compose run --rm cli collector-config); the previous build is served only until the next minor release",
		"2 requests for the previous minor's collector 0.1.4")

	f = newFixture(t)
	f.status["collector"] = map[string]any{"version": "0.2.1", "previous_version": "0.1.4", "requests_24h": map[string]any{"0.2.1": 10}}
	expect(t, f.run(), "collector.ok", SeverityOK, "", "collector 0.2.1 served")

	f = newFixture(t)
	f.status["collector"] = map[string]any{"version": nil, "previous_version": nil, "requests_24h": map[string]any{}}
	expect(t, f.run(), "collector.no_build", SeverityInfo,
		"run a release image, or build the binary after make collector with a release version, to serve the versioned collector script")
}

// TestDoctor_Clock: this host's clock more than half of REPLAY_CLOCK_SKEW
// from the server's is a warning, more than all of it an error; the half
// round trip is taken off.
func TestDoctor_Clock(t *testing.T) {
	const fix = "synchronise this host's and the server's clocks (NTP): an envelope stamped more than REPLAY_CLOCK_SKEW ahead of the server's clock, or older than REPLAY_MAX_AGE, is refused"
	for _, tc := range []struct {
		offset time.Duration
		id     string
		sev    Severity
	}{
		{20 * time.Second, "clock.skew", SeverityWarn},
		{-20 * time.Second, "clock.skew", SeverityWarn},
		{40 * time.Second, "clock.skew", SeverityError},
		{5 * time.Second, "clock.ok", SeverityOK},
	} {
		f := newFixture(t)
		f.status["time"] = time.Now().Add(tc.offset).UTC().Format(time.RFC3339Nano)
		fix := fix
		if tc.sev == SeverityOK {
			fix = ""
		}
		expect(t, f.run(), tc.id, tc.sev, fix, "REPLAY_CLOCK_SKEW is 30s")
	}
}

// TestDoctor_Retention: a flow whose analysis_window is longer than the
// ClickHouse TTL is an error, so is an invalid flow; without a TTL the
// windows are not compared (info).
func TestDoctor_Retention(t *testing.T) {
	f := newFixture(t)
	setIn(f.status, "schema.ch_ttl_days", 3)
	r := f.run()
	expect(t, r, "retention.window_over_ttl", SeverityError,
		"shorten the flow's analysis_window to at most 3d, or raise CH_RETENTION_DAYS and run signalgate migrate (docker compose up -d runs it through init)",
		"flow default/signup-light reads a 96h0m0s window, but ClickHouse keeps events for 3 days")
	if r.code != 1 {
		t.Errorf("exit %d, want 1", r.code)
	}
	setIn(f.status, "schema.ch_ttl_days", 4)
	expect(t, f.run(), "retention.ok", SeverityOK, "", "1 flow of 1 tenant", "4-day retention")

	f = newFixture(t)
	invalid := flow("signup-heavy", "96h0m0s", nil)
	invalid["last_run_at"], invalid["last_run_status"], invalid["last_error"] = "2026-11-25T10:00:00Z", "invalid", "analysis_window: out_of_range"
	f.flows = append(f.flows, invalid)
	expect(t, f.run(), "retention.invalid_flow", SeverityError,
		"read the flow's last_error (docker compose run --rm cli flows get <name>) and fix its spec: a stored flow that fails validation does not run, and its auto rules are gone",
		"flow default/signup-heavy is invalid and does not run: analysis_window: out_of_range")

	f = newFixture(t)
	setIn(f.status, "schema.ch_ttl_days", nil)
	expect(t, f.run(), "retention.ttl_unknown", SeverityInfo,
		"keep every analysis_window within the real TTL: set CH_RETENTION_DAYS above 0 and let signalgate migrate manage the TTL, or compare the windows by hand")
}

// fixCHMemoryText is the fix of sink.clickhouse_memory.
const fixCHMemoryText = "give ClickHouse more memory (SG_CH_MEM_LIMIT in .env, then docker compose up -d), or raise CH_QUERY_MAX_MEMORY when the worker's runs failed; see docs/self-hosting.md#sizing"

// TestDoctor_Sink: any dropped row is a warning naming each reason;
// ClickHouse's memory-limit errors above 0 are a warning of their own,
// beside the drops, naming the count and the last one's time; a count of 0
// or a null count (not read) gives no finding.
func TestDoctor_Sink(t *testing.T) {
	const fixDroppedText = "check ClickHouse (docker compose logs clickhouse server): insert_failed means inserts failed after their retries, buffer_full that the sink's queue (SINK_BUFFER) filled while ClickHouse was slow; the counts start over when the server restarts"
	f := newFixture(t)
	setIn(f.status, "sink.dropped_total.insert_failed", 3)
	setIn(f.status, "sink.dropped_total.buffer_full", 1)
	r := f.run()
	expect(t, r, "sink.dropped", SeverityWarn, fixDroppedText,
		"dropped 4 rows since the server started (buffer_full 1, insert_failed 3)")
	if got := r.find("sink.clickhouse_memory"); len(got) != 0 {
		t.Errorf("a count of 0: %+v", got)
	}

	setIn(f.status, "sink.clickhouse_memory_limit_errors", 16978)
	setIn(f.status, "sink.clickhouse_memory_limit_error_last", "2026-12-10T14:46:07Z")
	r = f.run()
	expect(t, r, "sink.dropped", SeverityWarn, fixDroppedText, "dropped 4 rows")
	expect(t, r, "sink.clickhouse_memory", SeverityWarn, fixCHMemoryText,
		"ClickHouse hit a memory limit 16978 times since it started, the last at 2026-12-10T14:46:07Z: merges, inserts or queries failed "+
			"(an insert that still fails after its retries counts in sink.dropped_total; a mining query over CH_QUERY_MAX_MEMORY fails its run)")
	if r.code != 0 {
		t.Errorf("warnings without --strict: exit %d, want 0", r.code)
	}
	if got := r.find("sink.ok"); len(got) != 0 {
		t.Errorf("sink.ok beside warnings: %+v", got)
	}

	f = newFixture(t)
	setIn(f.status, "sink.clickhouse_memory_limit_errors", 1)
	setIn(f.status, "sink.clickhouse_memory_limit_error_last", "2026-12-10T14:46:07Z")
	r = f.run()
	expect(t, r, "sink.clickhouse_memory", SeverityWarn, fixCHMemoryText, "ClickHouse hit a memory limit 1 time since it started, the last at 2026-12-10T14:46:07Z:")
	if got := r.find("sink.dropped"); len(got) != 0 || len(r.find("sink.ok")) != 0 {
		t.Errorf("memory-limit errors alone: %s", describe(r.report.Findings))
	}

	f = newFixture(t)
	setIn(f.status, "sink.clickhouse_memory_limit_errors", nil)
	expect(t, f.run(), "sink.ok", SeverityOK, "", "the event sink dropped no row since the server started")
}

// fixWorkerReachText is the fix of worker.unreachable skipped at the
// default URL, and fixWorkerDownText its fix as a warning, at a URL the
// operator named: the worker is down or elsewhere, where the doctor runs
// is not the cause.
const (
	fixWorkerReachText = "run the doctor where it reaches the worker (docker compose run --rm doctor), or pass --worker-ops-url or SIGNALGATE_WORKER_OPS_URL"
	fixWorkerDownText  = "the worker is down or not at the URL named: start it or read its log (docker compose ps worker; docker compose logs worker), or correct --worker-ops-url or SIGNALGATE_WORKER_OPS_URL"
)

// TestDoctor_Worker: an ops listener that does not answer at the URL
// --worker-ops-url names is a warning (exit 1 only with --strict); a 503
// /healthz is an error; a capped last run, a load above 80% of the row cap
// and a derived row cap without GOMEMLIMIT are warnings; a
// MAX_DATASET_ROWS cap without GOMEMLIMIT is not.
func TestDoctor_Worker(t *testing.T) {
	const headroom = "give the worker more memory (SG_WORKER_MEM_LIMIT and SG_WORKER_GOMEMLIMIT, or GOMEMLIMIT) or raise MAX_DATASET_ROWS, or shorten the flow's analysis_window"
	f := newFixture(t)
	f.ops.Close()
	r := f.run()
	expect(t, r, "worker.unreachable", SeverityWarn, fixWorkerDownText, "did not answer")
	if r.code != 0 {
		t.Errorf("an unreachable worker without --strict: exit %d, want 0 (a warning is no error)\n%s", r.code, describe(r.report.Findings))
	}
	if r = f.run("--strict"); r.code != 1 {
		t.Errorf("an unreachable worker at a named URL with --strict: exit %d, want 1\n%s", r.code, describe(r.report.Findings))
	}

	f = newFixture(t)
	f.opsHealth = http.StatusServiceUnavailable
	r = f.run()
	expect(t, r, "worker.unhealthy", SeverityError,
		"read the worker's log (docker compose logs worker): its /healthz answers 503 when the reconcile loop has not loaded the flows for 30s",
		"answered 503")

	f = newFixture(t)
	f.flows = []map[string]any{flow("signup-light", "96h0m0s", runMetrics(100000, 0.5))}
	expect(t, f.run(), "worker.capped", SeverityWarn, headroom, "flow default/signup-light: its last run hit the worker's row cap", "sample rate of 0.5")

	f = newFixture(t)
	f.flows = []map[string]any{flow("signup-light", "96h0m0s", runMetrics(85000, 1))}
	f.opsMetrics = `worker_dataset_row_cap{source="derived"} 100000` + "\nworker_memory_limit_bytes 1258291200\n" +
		`worker_dataset_rows_loaded{tenant="default",flow="signup-light"} 85000` + "\n"
	r = f.run()
	expect(t, r, "worker.near_cap", SeverityWarn, headroom, "flow default/signup-light: its last load held 85000 rows, 85.0% of the worker's row cap (100000)")
	if len(r.find("worker.capped")) != 0 {
		t.Error("an uncapped run reported as capped")
	}

	f = newFixture(t)
	f.opsMetrics = `worker_dataset_row_cap{source="derived"} 1000000` + "\nworker_memory_limit_bytes 0\n"
	expect(t, f.run(), "worker.no_memory_limit", SeverityWarn,
		"set GOMEMLIMIT on the worker to about 80% of its container's memory (compose: SG_WORKER_GOMEMLIMIT), or set MAX_DATASET_ROWS",
		"row cap (1000000 rows)")

	// A cap set by MAX_DATASET_ROWS needs no GOMEMLIMIT (the worker does not
	// warn either): no finding, and --strict exits 0; the headroom is still
	// checked against that cap.
	f = newFixture(t)
	f.opsMetrics = `worker_dataset_row_cap{source="max_dataset_rows"} 500000` + "\nworker_memory_limit_bytes 0\n" +
		`worker_dataset_rows_loaded{tenant="default",flow="signup-light"} 5000` + "\n"
	r = f.run("--strict")
	expect(t, r, "worker.ok", SeverityOK, "", "row cap 500000 rows set by MAX_DATASET_ROWS (memory limit: no limit)")
	if len(r.find("worker.no_memory_limit")) != 0 || r.code != 0 {
		t.Errorf("MAX_DATASET_ROWS without GOMEMLIMIT: exit %d with --strict, want 0 and no worker.no_memory_limit\n%s", r.code, describe(r.report.Findings))
	}
	f = newFixture(t)
	f.opsMetrics = `worker_dataset_row_cap{source="max_dataset_rows"} 5000` + "\nworker_memory_limit_bytes 1258291200\n" +
		`worker_dataset_rows_loaded{tenant="default",flow="signup-light"} 4500` + "\n"
	expect(t, f.run(), "worker.near_cap", SeverityWarn, headroom, "flow default/signup-light: its last load held 4500 rows, 90.0% of the worker's row cap (5000)")

	// No cap, a cap without its source, an unknown source or two series:
	// the headroom is not checked.
	for _, metrics := range []string{
		"worker_active_flows 1\n",
		"worker_dataset_row_cap 100000\nworker_memory_limit_bytes 0\n",
		`worker_dataset_row_cap{source="guessed"} 100000` + "\nworker_memory_limit_bytes 0\n",
		`worker_dataset_row_cap{source="derived"} 100000` + "\n" + `worker_dataset_row_cap{source="max_dataset_rows"} 5000` + "\nworker_memory_limit_bytes 0\n",
	} {
		f = newFixture(t)
		f.opsMetrics = metrics
		r = f.run()
		expect(t, r, "worker.not_reported", SeveritySkipped,
			"run the doctor of the server's own image (docker compose run --rm doctor), or upgrade the server and this binary to one release")
		if len(r.find("worker.no_memory_limit")) != 0 {
			t.Errorf("%q: a memory-limit finding without a known cap source", metrics)
		}
	}
}

// TestDoctor_WorkerURL: the worker's URL is named when --worker-ops-url or
// SIGNALGATE_WORKER_OPS_URL gives another URL than the default (as
// compose's variable does); a worker that does not answer there is a
// warning, and --strict exits 1. At the default URL, however it was given,
// it is skipped and --strict exits 0.
func TestDoctor_WorkerURL(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name, env string
		args      []string
		named     bool
	}{
		{"neither", "", nil, false},
		{"the variable at the default", "http://127.0.0.1:9090", nil, false},
		{"the variable", "http://worker:9090", nil, true},
		{"the flag", "", []string{"--worker-ops-url", "http://worker:9090"}, true},
		{"the flag at the default", "", []string{"--worker-ops-url", "http://127.0.0.1:9090"}, false},
		{"the flag at the default, with a slash", "", []string{"--worker-ops-url", "http://127.0.0.1:9090/"}, false},
		{"the flag over the variable at the default", "http://worker:9090", []string{"--worker-ops-url", "http://127.0.0.1:9090"}, false},
	} {
		t.Setenv("SIGNALGATE_WORKER_OPS_URL", tc.env)
		o, err := parseArgs(append([]string{"--admin-url", f.adminURL}, tc.args...))
		if err != nil || o.opsNamed != tc.named {
			t.Errorf("%s: named %t, want %t (%v)", tc.name, o.opsNamed, tc.named, err)
		}
	}

	// The variable names a worker that does not answer.
	f.ops.Close()
	f.noOpsFlag = true
	t.Setenv("SIGNALGATE_WORKER_OPS_URL", f.ops.URL)
	r := f.run("--strict")
	expect(t, r, "worker.unreachable", SeverityWarn, fixWorkerDownText, "did not answer")
	if r.code != 1 {
		t.Errorf("an unreachable worker the variable names, with --strict: exit %d, want 1\n%s", r.code, describe(r.report.Findings))
	}

	// The default URL. Something may answer there on a test host, so the
	// run reads the closed listener in its place, named as the default is.
	t.Setenv("SIGNALGATE_WORKER_OPS_URL", "")
	f.route()
	o, err := parseArgs(append(f.targets(), "-o", "json"))
	if err != nil || o.opsNamed || o.opsURL.String() != "http://127.0.0.1:9090" {
		t.Fatalf("no flag and no variable: %s, named %t (%v)", o.opsURL, o.opsNamed, err)
	}
	if o.opsURL, err = url.Parse(f.ops.URL); err != nil {
		t.Fatal(err)
	}
	d := newDoctor(o, f.settings, testVersion)
	d.run(context.Background())
	r = result{report: d.report()}
	r.code = r.report.exitCode(true)
	expect(t, r, "worker.unreachable", SeveritySkipped, fixWorkerReachText, "did not answer")
	if r.code != 0 {
		t.Errorf("an unreachable worker at the default URL with --strict: exit %d, want 0 (skipped is no warning)\n%s", r.code, describe(r.report.Findings))
	}
}

// TestDoctor_RoundTrip: without credentials the round trip is skipped; an
// envelope_error, a refused /v1/log and a check explain never finds are
// errors; --tenant with --api-key-file replaces credentials.json.
func TestDoctor_RoundTrip(t *testing.T) {
	f := newFixture(t)
	if err := os.Remove(f.creds); err != nil {
		t.Fatal(err)
	}
	r := f.run()
	expect(t, r, "round_trip.no_credentials", SeveritySkipped,
		"pass --tenant and --api-key-file, or set SIGNALGATE_CREDENTIALS_FILE to the credentials.json bootstrap init wrote (docker compose run --rm doctor mounts it)",
		"no credentials file")
	if len(f.data.Requests()) != 0 || r.code != 0 {
		t.Errorf("no credentials: %d data-plane requests, exit %d", len(f.data.Requests()), r.code)
	}

	f = newFixture(t)
	f.verdict["action"], f.verdict["envelope_error"] = "dry_run_block", "INVALID_PAYLOAD"
	expect(t, f.run(), "round_trip.envelope", SeverityError,
		"the server refused an envelope sealed with its own collector config: compare the clocks, then reload the keyring (docker compose kill -s HUP server)",
		"envelope_error INVALID_PAYLOAD", "(key "+f.kid+")")

	f = newFixture(t)
	f.logStatus = http.StatusUnauthorized
	expect(t, f.run(), "round_trip.log", SeverityError,
		"check the data plane on --url or SIGNALGATE_URL (inside compose: http://server:8080) and the API key: the error above names the refusal",
		"POST /v1/log of tenant default failed")

	f = newFixture(t)
	f.explainNow = false
	f.settings.explainWait = 100 * time.Millisecond
	expect(t, f.run(), "round_trip.explain", SeverityError,
		"the event sink has not written the check: check ClickHouse and the status's sink.queue_depth (docker compose logs clickhouse server)",
		"explain did not find the check within 100ms")

	// With EVENT_SINK=none the check is not read back.
	f = newFixture(t)
	setIn(f.status, "checks.clickhouse", nil)
	expect(t, f.run(), "round_trip.ok", SeverityOK, "", "not read back")

	// A credentials file whose key is not one.
	f = newFixture(t)
	f.writeCredentials(map[string]any{"base_url": "http://x", "admin_url": "http://x", "tenant_id": "default",
		"api_key": "sgk_" + strings.Repeat("A", 48), "collector_config": f.config})
	expect(t, f.run(), "round_trip.credentials", SeverityError,
		"fix or rewrite credentials.json, or pass --tenant and --api-key-file (docker compose run --rm cli api-keys create --name <name> makes a new key)",
		"api_key is not a usable API key")

	// --tenant and --api-key-file: that key, and credentials.json unread.
	f = newFixture(t)
	other, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.creds, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = f.run("--tenant", "default", "--api-key-file", keyFile)
	expect(t, r, "round_trip.ok", SeverityOK, "")
	for _, req := range f.data.Requests() {
		if req.Auth != "Bearer "+other {
			t.Errorf("%s %s without the --api-key-file key", req.Method, req.Path)
		}
	}
	if strings.Contains(r.out, other) || strings.Contains(r.out, other[4:20]) {
		t.Error("the output holds the --api-key-file key")
	}
}

// TestDoctor_Usage: usage errors exit 2 before any request.
func TestDoctor_Usage(t *testing.T) {
	f := newFixture(t)
	f.route()
	for _, args := range [][]string{
		{"extra"}, {"--output", "yaml"}, {"--timeout", "0s"}, {"--tenant", "acme"}, {"--api-key-file", "k"},
		{"--tenant", "a:b", "--api-key-file", "k"}, {"--admin-url", "ftp://x"},
	} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, testVersion, &out, &errOut, f.settings); code != 2 || !strings.Contains(errOut.String(), "usage: signalgate doctor") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut.String())
		}
	}
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", "")
	var errOut bytes.Buffer
	if code := run(context.Background(), nil, testVersion, &bytes.Buffer{}, &errOut, f.settings); code != 2 ||
		!strings.Contains(errOut.String(), "set SIGNALGATE_ADMIN_TOKEN (or SIGNALGATE_ADMIN_TOKEN_FILE)") {
		t.Errorf("no token: exit %d, %q", code, errOut.String())
	}
	if n := len(f.admin.Requests()) + len(f.data.Requests()); n != 0 || f.opsRequests.Load() != 0 {
		t.Errorf("a usage error sent %d requests", n)
	}
	var out bytes.Buffer
	if code := run(context.Background(), []string{"--help"}, testVersion, &out, &bytes.Buffer{}, f.settings); code != 0 || out.String() != Usage {
		t.Errorf("--help: exit %d", code)
	}
}

// TestParseMetrics: the exposition's samples with labels (escapes
// included); a malformed line is an error naming its number.
func TestParseMetrics(t *testing.T) {
	s, err := parseMetrics(strings.NewReader("# HELP x y\nworker_dataset_row_cap 5\n" +
		`worker_dataset_rows_loaded{tenant="a\"b",flow="f,g"} 7 1700000000` + "\n\n"))
	if err != nil || len(s) != 2 || s[1].labels["tenant"] != `a"b` || s[1].labels["flow"] != "f,g" || s[1].value != 7 {
		t.Fatalf("%+v %v", s, err)
	}
	if v, ok := metricValue(s, "worker_dataset_row_cap"); !ok || v != 5 {
		t.Errorf("row cap %v %t", v, ok)
	}
	if v, src, ok := labeledValue(s, "worker_dataset_rows_loaded", "tenant"); ok {
		t.Errorf("a sample with two labels read as one-label: %v %q", v, src)
	}
	s, err = parseMetrics(strings.NewReader(`worker_dataset_row_cap{source="derived"} 9` + "\n"))
	if v, src, ok := labeledValue(s, "worker_dataset_row_cap", "source"); err != nil || !ok || v != 9 || src != "derived" {
		t.Errorf("labeled row cap %v %q %t %v", v, src, ok, err)
	}
	for _, bad := range []string{"novalue", `m{a="b} 1`, "m x", `m{a=b} 1`} {
		if _, err := parseMetrics(strings.NewReader("ok 1\n" + bad + "\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// TestDoctor_TenantDeletedMeanwhile: a tenant deleted between the tenants
// list and its flows list (404 NOT_FOUND) is passed over, not an error;
// any other failure of the flows list is a retention error.
func TestDoctor_TenantDeletedMeanwhile(t *testing.T) {
	f := newFixture(t)
	f.route()
	tenants := adminclienttest.OK(`{"items":[` +
		`{"id":"default","name":"default","collector_id":"AAAAAAAAAAAAAAAAAAAAAA","invalid_envelope_action":"dry_run_block","created_at":"2026-11-20T10:00:00Z"},` +
		`{"id":"demo-1a2b3c4d","name":"SignalGate demo","collector_id":"BAAAAAAAAAAAAAAAAAAAAA","invalid_envelope_action":"dry_run_block","created_at":"2026-11-20T10:00:00Z"}],"next_cursor":null}`)
	f.admin.On(http.MethodGet, "/admin/v1/tenants", tenants)
	f.admin.On(http.MethodGet, "/admin/v1/tenants/demo-1a2b3c4d/flows", adminclienttest.Error(http.StatusNotFound, "NOT_FOUND", "no such tenant"))
	r := f.runRouted("--strict")
	expect(t, r, "retention.ok", SeverityOK, "", "1 flow of 2 tenants")
	if r.code != 0 {
		t.Errorf("exit %d\n%s", r.code, describe(r.report.Findings))
	}

	f.admin.On(http.MethodGet, "/admin/v1/tenants/demo-1a2b3c4d/flows", adminclienttest.Error(http.StatusInternalServerError, "INTERNAL_ERROR", "internal error"))
	r = f.runRouted()
	expect(t, r, "retention.unlisted", SeverityError,
		"read the server's log (docker compose logs server): the admin plane answered the status but not this read",
		"the flows could not be listed")
}

// TestReadAPIKeyFile_ByteOrderMarks: --api-key-file reads a key file as
// the _FILE variables do: a UTF-8 byte-order mark is not part of the key,
// and a file saved as UTF-16 (Windows PowerShell 5.1's >) is refused with
// that cause, never with the value.
func TestReadAPIKeyFile_ByteOrderMarks(t *testing.T) {
	key, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	utf8 := filepath.Join(dir, "utf8")
	if err := os.WriteFile(utf8, append([]byte{0xEF, 0xBB, 0xBF}, key+"\r\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readAPIKeyFile(utf8); err != nil || got != key {
		t.Errorf("a UTF-8 file with a byte-order mark: the key read back %v, error %v", got == key, err)
	}
	utf16 := filepath.Join(dir, "utf16")
	data := []byte{0xFF, 0xFE}
	for _, c := range []byte(key + "\r\n") {
		data = append(data, c, 0)
	}
	if err := os.WriteFile(utf16, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = readAPIKeyFile(utf16)
	want := "--api-key-file " + utf16 + " is UTF-16 (Windows PowerShell's > writes UTF-16): save it as UTF-8 or ASCII"
	if err == nil || err.Error() != want {
		t.Errorf("a UTF-16 file: %v; want %q", err, want)
	}
}

package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/adminclient/adminclienttest"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// testTenant is the tenant id the harness's runs draw.
const testTenant = "demo-0000beef"

// harness is the demo against two fake planes that check every request
// and answer against the API document: the admin plane and the data plane.
type harness struct {
	t           *testing.T
	admin, data *adminclienttest.Server
	traffic     Traffic
	cid         string
	apiKey      string
	keyID       string
	botCheck    string
	humanCheck  string
	settings    settings
}

// stamp is the time every answer of the fakes carries.
const stamp = "2026-11-24T10:00:00Z"

// newHarness starts both fakes with the answers of a run that succeeds, on
// the first events of the seeded traffic (the whole traffic is the T1
// test's), and points the demo's environment at them.
func newHarness(t *testing.T, events int) *harness {
	t.Helper()
	tr := Generate(Seed)
	tr.Events = tr.Events[:events]
	key, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	cid, err := tenant.NewCollectorID()
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t:          t,
		admin:      adminclienttest.New(t, apitest.AdminPlane),
		data:       adminclienttest.New(t, apitest.DataPlane),
		traffic:    tr,
		cid:        cid,
		apiKey:     key,
		keyID:      uuid.NewString(),
		botCheck:   mustV7(t),
		humanCheck: mustV7(t),
	}
	h.settings = settings{
		traffic:     tr,
		senders:     4,
		poll:        time.Millisecond,
		drainWait:   2 * time.Second,
		rulesWait:   2 * time.Second,
		explainPoll: time.Millisecond,
		// Well above one round trip of the validating fakes on a loaded
		// host; only the explain-timeout test shortens it.
		explainWait: 5 * time.Second,
		rearmPause:  time.Millisecond,
		cleanupWait: 5 * time.Second,
		newTenantID: func() (string, error) { return testTenant, nil },
		now:         time.Now,
	}
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", adminclienttest.AdminToken(t))
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", "")
	t.Setenv("SIGNALGATE_URL", h.data.URL())
	t.Setenv("SIGNALGATE_ADMIN_URL", h.admin.URL())

	tp := "/admin/v1/tenants/" + testTenant
	h.admin.On("POST", "/admin/v1/tenants", adminclienttest.Created(h.tenantJSON(testTenant)))
	h.admin.On("POST", tp+"/api-keys", adminclienttest.Created(fmt.Sprintf(
		`{"id":%q,"name":"demo","prefix":%q,"status":"active","created_at":%q,"key":%q}`, h.keyID, key[:12], stamp, key)))
	cfg := envelopetest.Config(t, cid)
	h.admin.On("GET", tp+"/collector-config", adminclienttest.OK(fmt.Sprintf(
		`{"tenant_id":%q,"collector_id":%q,"kid":%q,"config":%q,"warning":"no collector build is embedded in this binary"}`,
		testTenant, cid, cfg.KID.String(), cfg.String())))
	h.admin.On("GET", "/admin/v1/status", adminclienttest.OK(status(0, 0, 7)))
	h.admin.On("POST", tp+"/flows", adminclienttest.Created(h.flowJSON(testTenant, "")))
	h.admin.On("GET", tp+"/flows/"+FlowName, adminclienttest.OK(h.flowJSON(testTenant, "")), adminclienttest.OK(h.flowJSON(testTenant, h.okRun(len(tr.Events)))))
	h.admin.On("GET", tp+"/checks/"+h.botCheck,
		adminclienttest.Error(http.StatusNotFound, "NOT_YET_VISIBLE", "the check is not visible yet; retry"),
		adminclienttest.OK(h.explainJSON(h.botCheck, "block", true)))
	h.admin.On("GET", tp+"/checks/"+h.humanCheck, adminclienttest.OK(h.explainJSON(h.humanCheck, "allow", false)))
	h.admin.On("PATCH", tp+"/flows/"+FlowName, adminclienttest.OK(h.flowJSON(testTenant, "")))
	h.admin.On("DELETE", tp+"/api-keys/"+h.keyID, adminclienttest.NoContent)
	h.admin.On("DELETE", tp, adminclienttest.NoContent)
	h.admin.On("DELETE", tp+"/flows/"+FlowName, adminclienttest.NoContent)
	h.data.On("POST", "/v1/log", adminclienttest.Accepted())
	h.data.On("POST", "/v1/check", h.verdict(h.botCheck, "block"), h.verdict(h.humanCheck, "allow"))
	return h
}

func mustV7(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}

func (h *harness) tenantJSON(id string) string {
	return fmt.Sprintf(`{"id":%q,"name":"SignalGate demo","collector_id":%q,"invalid_envelope_action":"dry_run_block","created_at":%q}`, id, h.cid, stamp)
}

// status is a status answer: the sink's queue depth and drops, and the
// rule count of the demo partition (0: no partition).
func status(queue int, dropped uint64, rules int) string {
	parts := "[]"
	if rules > 0 {
		parts = fmt.Sprintf(`[{"key":%q,"rules":%d}]`, testTenant+":"+Method, rules)
	}
	return fmt.Sprintf(`{"version":"v-test","uptime_s":12,"time":%q,"ready":true,
		"checks":{"pg":true,"valkey":true,"clickhouse":true,"migrations_applied":true,"first_rule_sync":true},
		"schema":{"pg_version":1,"ch_version":1,"ch_ttl_days":30},"replay_fail_open":false,
		"valkey":{"used_memory":1048576,"maxmemory":167772160,"evicted_keys":0},
		"replay":{"max_age_s":300,"clock_skew_s":30,"outer_window_s":600},
		"collector":{"version":null,"previous_version":null,"requests_24h":{}},
		"sink":{"queue_depth":%d,"dropped_total":{"buffer_full":%d,"insert_failed":0,"invalid_row":0,"shutdown":0,"closed":0},
			"clickhouse_memory_limit_errors":0,"clickhouse_memory_limit_error_last":null},
		"engine":{"loaded":true,"last_reload_at":%q,"rules_total":%d,"partitions":%s},
		"tenants":[{"id":%q,"invalid_envelope_share_1h":null,"checks":0,"invalid":0,"window":"1h, since boot"}]}`,
		stamp, queue, dropped, stamp, rules, parts, testTenant)
}

// run fields of a flow answer: "" for a flow that has not run.
func (h *harness) okRun(rows int) string   { return h.runFields("ok", "", rows, 7) }
func (h *harness) zeroRun(rows int) string { return h.runFields("zero_rules", "", rows, 0) }

// runFields are the last-run fields of a flow answer.
func (h *harness) runFields(status, lastError string, rows, rules int) string {
	s := fmt.Sprintf(`,"last_run_at":%q,"last_run_status":%q`, stamp, status)
	if lastError != "" {
		s += fmt.Sprintf(`,"last_error":%q`, lastError)
	}
	return s + fmt.Sprintf(`,"last_run_metrics":{"computed_at":%q,"strategy":"cube","prediction_method":"ch_replay",
		"analysis_window":"1h0m0s","rows_total":%d,"events_by_method":{%q:%d,%q:%d},"base_conversion":0.26,"rules_mined":%d,
		"prediction_if_block":{"blocked_events":%d,"blocked_fraction":0.1,"survivor_conversion":0.29,"conversion_uplift":0.03},
		"sample_rate":1,"capped":false}`, stamp, rows, Method, rows, TargetMethod, 0, rules, rows/10)
}

// flowJSON is a flow answer: the demo flow's stored spec and the run
// fields given.
func (h *harness) flowJSON(tenantID, run string) string {
	_, spec, err := flowspec.DecodeAndValidate(flowspec.FlowKey{TenantID: tenantID, Name: FlowName}, FlowBody(), flowspec.Limits{RetentionDays: 30})
	if err != nil {
		h.t.Fatal(err)
	}
	return fmt.Sprintf(`{"name":%q,"enabled":true,"spec":%s,"created_at":%q,"updated_at":%q%s}`, FlowName, spec, stamp, stamp, run)
}

func (h *harness) verdict(checkID, action string) adminclienttest.Answer {
	return adminclienttest.OK(fmt.Sprintf(`{"check_id":%q,"action":%q,"processing_time_us":1840}`, checkID, action))
}

// explainJSON is an explanation; a block matched farm 1's mined rule.
func (h *harness) explainJSON(checkID, verdict string, matched bool) string {
	m := "[]"
	if matched {
		gpu := FarmValue(1, "gpu_renderer").(string)
		m = fmt.Sprintf(`[{"rule_id":%q,"rule":{"id":%q,"type":"auto","method":%q,
			"predicates":{"gpu_renderer":{"operator":"equal","value":%q},"user_agent_platform":{"operator":"equal","value":"Linux x86_64"}},
			"action":"block","priority":20,"enabled":true,"active":true,"description":"auto:demo-signup","source_flow":%q,
			"expires_at":%q,"created_at":%q,"updated_at":%q},"values":{"gpu_renderer":%q,"user_agent_platform":"Linux x86_64"}}]`,
			"0b6c3a52-6f2e-4b8e-9a51-2d4c7e9f1a30", "0b6c3a52-6f2e-4b8e-9a51-2d4c7e9f1a30", Method, gpu, FlowName, stamp, stamp, stamp, gpu)
	}
	return fmt.Sprintf(`{"check_id":%q,"timestamp":%q,"method":%q,"user_id":"demo-fresh-x","ip":"198.51.100.200","verdict":%q,
		"processing_time_us":1840,"matched":%s}`, checkID, stamp, Method, verdict, m)
}

// runDemo runs the demo with the harness's settings and returns the exit
// status, stdout and stderr.
func (h *harness) runDemo(ctx context.Context, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(ctx, args, &out, &errOut, h.settings)
	return code, out.String(), errOut.String()
}

// calls lists the requests a fake received as "METHOD path[?query]".
func calls(s *adminclienttest.Server) []string {
	var out []string
	for _, r := range s.Requests() {
		c := r.Method + " " + r.Path
		if r.Query != "" {
			c += "?" + r.Query
		}
		out = append(out, c)
	}
	return out
}

// count counts the calls equal to c.
func count(cs []string, c string) int {
	n := 0
	for _, x := range cs {
		if x == c {
			n++
		}
	}
	return n
}

// The calls of the admin plane a run makes.
var (
	callTenant    = "POST /admin/v1/tenants"
	callKey       = "POST /admin/v1/tenants/" + testTenant + "/api-keys"
	callConfig    = "GET /admin/v1/tenants/" + testTenant + "/collector-config"
	callStatus    = "GET /admin/v1/status?tenant=" + testTenant
	callFlow      = "POST /admin/v1/tenants/" + testTenant + "/flows"
	callGetFlow   = "GET /admin/v1/tenants/" + testTenant + "/flows/" + FlowName
	callDelFlow   = "DELETE /admin/v1/tenants/" + testTenant + "/flows/" + FlowName
	callPatchFlow = "PATCH /admin/v1/tenants/" + testTenant + "/flows/" + FlowName
	callDelTenant = "DELETE /admin/v1/tenants/" + testTenant
)

func (h *harness) callDelKey() string {
	return "DELETE /admin/v1/tenants/" + testTenant + "/api-keys/" + h.keyID
}

// TestRun_Success: the demo creates its tenant and key, reads the
// collector config, sends every event to /v1/log in an envelope sealed with
// that config (each opens with the config's private key for the tenant's
// collector id, holding the event's fingerprint), waits for the sink,
// creates the flow, waits for its run and its rules, checks the fresh bot
// and human, explains both (retrying while a check is not yet visible),
// prints the verdicts and cleans up: flow disabled, key revoked, tenant
// deleted. Every request and answer passed the API document.
func TestRun_Success(t *testing.T) {
	h := newHarness(t, 40)
	code, out, errOut := h.runDemo(t.Context())
	if code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	for _, want := range []string{
		"created tenant " + testTenant,
		"sent 40 events to /v1/log",
		"the event sink has written them",
		"created flow demo-signup: cube on gpu_renderer, hardware_concurrency, device_memory, user_agent_platform, timezone, every 1m, action block",
		"its run mined 7 rules from 40 rows",
		"the server's rule index holds 7 rules for " + testTenant + ":demo.signup",
		"bot   -> BLOCK (check " + h.botCheck + "): rule of flow demo-signup 0b6c3a52-6f2e-4b8e-9a51-2d4c7e9f1a30 (block): gpu_renderer equal",
		"human -> ALLOW (check " + h.humanCheck + "): no rule matched",
		"done in ",
		"cleaned up: flow demo-signup disabled, API key revoked, tenant " + testTenant + " deleted",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	if errOut != "" {
		t.Errorf("stderr: %q", errOut)
	}

	cs := calls(h.admin)
	order := []string{callTenant, callKey, callConfig, callStatus, callFlow, callGetFlow, callStatus, callPatchFlow, h.callDelKey(), callDelTenant}
	at := 0
	for _, want := range order {
		i := slices.Index(cs[at:], want)
		if i < 0 {
			t.Fatalf("the admin calls lack %q after call %d:\n%s", want, at, strings.Join(cs, "\n"))
		}
		at += i + 1
	}
	if n := count(cs, callFlow); n != 1 {
		t.Errorf("%d flow creates, want 1", n)
	}
	for _, r := range h.admin.Requests() {
		if r.Method == "POST" && strings.HasSuffix(r.Path, "/flows") {
			var got, want any
			_ = json.Unmarshal([]byte(r.Body), &got)
			_ = json.Unmarshal(FlowBody(), &want)
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("the flow body %s, want %s", r.Body, FlowBody())
			}
		}
		if r.Method == "POST" && r.Path == "/admin/v1/tenants" && !strings.Contains(r.Body, `"id":"`+testTenant+`"`) {
			t.Errorf("the tenant body %s", r.Body)
		}
	}

	// The data plane: every event once, with the run's key, sealed for the
	// tenant; then the bot's and the human's checks.
	g, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	opener := envelope.NewOpener(envelopetest.Ring(t), g)
	want := map[string]Event{}
	for _, ev := range h.traffic.Events {
		want[ev.UserID+" "+ev.Method] = ev
	}
	var checks []string
	for _, r := range h.data.Requests() {
		if r.Auth != "Bearer "+h.apiKey {
			t.Fatalf("%s %s sent another bearer", r.Method, r.Path)
		}
		var body dataRequest
		if err := json.Unmarshal([]byte(r.Body), &body); err != nil {
			t.Fatal(err)
		}
		if ts, err := time.Parse(time.RFC3339Nano, body.Timestamp); err != nil || time.Since(ts) > time.Minute {
			t.Errorf("timestamp %q", body.Timestamp)
		}
		op, err := opener.Open(t.Context(), body.Envelope, envelope.Tenant{ID: testTenant, CollectorID: h.cid})
		if err != nil {
			t.Fatalf("%s of %s: the envelope does not open: %v", r.Path, body.UserID, err)
		}
		switch r.Path {
		case "/v1/check":
			checks = append(checks, body.UserID)
			continue
		case "/v1/log":
		default:
			t.Fatalf("unexpected %s", r.Path)
		}
		ev, ok := want[body.UserID+" "+body.Method]
		if !ok {
			t.Fatalf("an event not in the traffic, or sent twice: %+v", body)
		}
		delete(want, body.UserID+" "+body.Method)
		if body.IP != ev.IP || len(op.Fields) != len(ev.FP) {
			t.Errorf("%s: ip %s, %d fields; want %s, %d", ev.UserID, body.IP, len(op.Fields), ev.IP, len(ev.FP))
		}
		for name, v := range ev.FP {
			if fmt.Sprint(op.Fields[name]) != fmt.Sprint(v) {
				t.Errorf("%s: %s opened as %v, sent %v", ev.UserID, name, op.Fields[name], v)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("%d events never sent", len(want))
	}
	if !slices.Equal(checks, []string{"demo-fresh-bot", "demo-fresh-human"}) {
		t.Errorf("checks %v", checks)
	}
}

// TestRun_WaitsForTheSinkToDrain: with a late sink (rows still queued, and
// a batch that arrives after the queue was empty once) the flow is created
// only after two status polls in a row show an empty queue.
func TestRun_WaitsForTheSinkToDrain(t *testing.T) {
	h := newHarness(t, 10)
	h.admin.On("GET", "/admin/v1/status",
		adminclienttest.OK(status(40, 0, 0)), // before the traffic
		adminclienttest.OK(status(25, 0, 0)),
		adminclienttest.OK(status(0, 0, 0)),
		adminclienttest.OK(status(7, 0, 0)), // a late batch
		adminclienttest.OK(status(0, 0, 0)),
		adminclienttest.OK(status(0, 0, 0)), // drained
		adminclienttest.OK(status(0, 0, 7)))
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	cs := calls(h.admin)
	create := slices.Index(cs, callFlow)
	polls := 0
	for _, c := range cs[:create] {
		if c == callStatus {
			polls++
		}
	}
	if polls != 6 {
		t.Errorf("the flow was created after %d status polls, want 6 (the baseline and five until two empty queues in a row):\n%s", polls, strings.Join(cs, "\n"))
	}
}

// TestRun_SinkThatNeverDrains: a queue that never empties fails --assert
// before any flow is created, and the cleanup still runs.
func TestRun_SinkThatNeverDrains(t *testing.T) {
	h := newHarness(t, 5)
	h.settings.drainWait = 20 * time.Millisecond
	h.admin.On("GET", "/admin/v1/status", adminclienttest.OK(status(3, 0, 0)))
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 1 || !strings.Contains(errOut, "the event sink still has 3 rows to write") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	cs := calls(h.admin)
	if slices.Contains(cs, callFlow) || !slices.Contains(cs, callDelTenant) {
		t.Errorf("calls:\n%s", strings.Join(cs, "\n"))
	}
}

// TestRun_RearmsOnce: a first run that saw part of the traffic (a late
// sink), or mined no rule, re-arms the flow exactly once: delete, then
// create again; the run after it succeeds.
func TestRun_RearmsOnce(t *testing.T) {
	for name, first := range map[string]func(h *harness) string{
		"short rows": func(h *harness) string { return h.okRun(len(h.traffic.Events) - 3) },
		"zero rules": func(h *harness) string { return h.zeroRun(len(h.traffic.Events) - 3) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, 10)
			n := len(h.traffic.Events)
			h.admin.On("GET", "/admin/v1/tenants/"+testTenant+"/flows/"+FlowName,
				adminclienttest.OK(h.flowJSON(testTenant, "")),
				adminclienttest.OK(h.flowJSON(testTenant, first(h))),
				adminclienttest.OK(h.flowJSON(testTenant, "")),
				adminclienttest.OK(h.flowJSON(testTenant, h.okRun(n))))
			code, out, errOut := h.runDemo(t.Context(), "--assert")
			if code != 0 {
				t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
			}
			cs := calls(h.admin)
			del := slices.Index(cs, callDelFlow)
			if count(cs, callDelFlow) != 1 || count(cs, callFlow) != 2 || del < 0 || slices.Index(cs[del:], callFlow) < 0 || slices.Index(cs, callFlow) > del {
				t.Errorf("want create, delete, create:\n%s", strings.Join(cs, "\n"))
			}
			if !strings.Contains(out, "re-arming the flow once (delete, create)") {
				t.Errorf("stdout:\n%s", out)
			}
		})
	}
}

// TestRun_RearmsOnlyOnce: when the run after the re-arm is short again,
// --assert fails; there is no second re-arm.
func TestRun_RearmsOnlyOnce(t *testing.T) {
	h := newHarness(t, 10)
	h.admin.On("GET", "/admin/v1/tenants/"+testTenant+"/flows/"+FlowName, adminclienttest.OK(h.flowJSON(testTenant, h.zeroRun(10))))
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 1 || !strings.Contains(errOut, "mined no rule from 10 rows, also after the re-arm") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	cs := calls(h.admin)
	if count(cs, callDelFlow) != 1 || count(cs, callFlow) != 2 {
		t.Errorf("calls:\n%s", strings.Join(cs, "\n"))
	}
	for _, r := range h.data.Requests() {
		if r.Path == "/v1/check" {
			t.Fatal("--assert checked the verdicts after a failed wait")
		}
	}
}

// TestRun_GuardTripped: a run that tripped the blast-radius guard fails
// --assert (naming the guard's reason) and is cleaned up; without --assert
// it is a warning, and the verdicts are still shown.
func TestRun_GuardTripped(t *testing.T) {
	const reason = "the mined rules would block 0.6 of the loaded events (6 of 10), above max_blocked_fraction 0.5"
	h := newHarness(t, 10)
	h.admin.On("GET", "/admin/v1/tenants/"+testTenant+"/flows/"+FlowName, adminclienttest.OK(h.flowJSON(testTenant, h.runFields("guard_tripped", reason, 10, 0))))
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 1 || !strings.Contains(errOut, "tripped the blast-radius guard: "+reason) {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if cs := calls(h.admin); !slices.Contains(cs, callDelTenant) {
		t.Errorf("no cleanup:\n%s", strings.Join(cs, "\n"))
	}
	for _, r := range h.data.Requests() {
		if r.Path == "/v1/check" {
			t.Fatal("--assert checked the verdicts after the guard tripped")
		}
	}

	h = newHarness(t, 10)
	h.admin.On("GET", "/admin/v1/tenants/"+testTenant+"/flows/"+FlowName, adminclienttest.OK(h.flowJSON(testTenant, h.runFields("guard_tripped", reason, 10, 0))))
	code, out, errOut = h.runDemo(t.Context())
	if code != 0 || !strings.Contains(out, "warning: the run of flow demo-signup tripped the blast-radius guard") || !strings.Contains(out, "bot   -> BLOCK") {
		t.Fatalf("without --assert: exit %d\n%s\n%s", code, out, errOut)
	}
}

// TestRun_Timeout: no rule in the server's rule index within the wait
// fails --assert: a flow that never runs, and a run whose rules never
// reach the index.
func TestRun_Timeout(t *testing.T) {
	for name, set := range map[string]func(h *harness){
		"no run": func(h *harness) {
			h.admin.On("GET", "/admin/v1/tenants/"+testTenant+"/flows/"+FlowName, adminclienttest.OK(h.flowJSON(testTenant, "")))
		},
		"rules never loaded": func(h *harness) {
			h.admin.On("GET", "/admin/v1/status", adminclienttest.OK(status(0, 0, 0)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, 5)
			h.settings.rulesWait = 30 * time.Millisecond
			set(h)
			code, out, errOut := h.runDemo(t.Context(), "--assert")
			if code != 1 || !strings.Contains(errOut, "no rule of flow demo-signup reached the server's rule index within 30ms") {
				t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
			}
			if !slices.Contains(calls(h.admin), callDelTenant) {
				t.Error("no cleanup")
			}
		})
	}
}

// TestRun_WrongVerdict: a bot allowed, a human blocked or an envelope the
// server refused fails --assert after both verdicts were shown; without
// --assert it is a warning and the exit status is 0.
func TestRun_WrongVerdict(t *testing.T) {
	for name, want := range map[string]string{
		"bot allowed":    "the fresh bot got allow, want block",
		"human blocked":  "the fresh human got block, want allow",
		"envelope error": "the fresh bot's envelope was refused (ENVELOPE_TENANT_MISMATCH)",
	} {
		t.Run(name, func(t *testing.T) {
			for _, assert := range []bool{true, false} {
				h := newHarness(t, 5)
				bot, human := h.verdict(h.botCheck, "block"), h.verdict(h.humanCheck, "allow")
				switch name {
				case "bot allowed":
					bot = h.verdict(h.botCheck, "allow")
				case "human blocked":
					human = h.verdict(h.humanCheck, "block")
				case "envelope error":
					bot = adminclienttest.OK(fmt.Sprintf(`{"check_id":%q,"action":"block","processing_time_us":1840,"envelope_error":"ENVELOPE_TENANT_MISMATCH"}`, h.botCheck))
				}
				h.data.On("POST", "/v1/check", bot, human)
				var args []string
				if assert {
					args = []string{"--assert"}
				}
				code, out, errOut := h.runDemo(t.Context(), args...)
				if !strings.Contains(out, "bot   -> ") || !strings.Contains(out, "human -> ") {
					t.Errorf("assert %t: the verdicts were not both shown:\n%s", assert, out)
				}
				if assert && (code != 1 || !strings.Contains(errOut, want)) {
					t.Errorf("--assert: exit %d, stderr %q, want 1 and %q", code, errOut, want)
				}
				if !assert && (code != 0 || !strings.Contains(out, "warning: "+want)) {
					t.Errorf("without --assert: exit %d, stdout:\n%s", code, out)
				}
			}
		})
	}
}

// TestRun_ExplainNotFound: a check explain still cannot find after the
// wait fails --assert. The one test with a short explain wait.
func TestRun_ExplainNotFound(t *testing.T) {
	h := newHarness(t, 5)
	h.settings.explainWait = 200 * time.Millisecond
	h.admin.On("GET", "/admin/v1/tenants/"+testTenant+"/checks/"+h.humanCheck,
		adminclienttest.Error(http.StatusNotFound, "NOT_YET_VISIBLE", "the check is not visible yet; retry"))
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 1 || !strings.Contains(errOut, "explain did not find the human's check "+h.humanCheck+" within 200ms") ||
		!strings.Contains(out, "human -> ALLOW (check "+h.humanCheck+"): not explained yet") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
}

// TestRun_ExplainRetriesOnceAfterNotYetVisible: a NOT_YET_VISIBLE answer
// is retried once even when the explain wait is already over (here it is
// zero), so one slow first round trip never ends the wait: the bot's
// check, NOT_YET_VISIBLE on the first GET, is explained by the second.
func TestRun_ExplainRetriesOnceAfterNotYetVisible(t *testing.T) {
	h := newHarness(t, 5)
	h.settings.explainWait = 0
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 0 || !strings.Contains(out, "bot   -> BLOCK (check "+h.botCheck+"): rule of flow demo-signup") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if n := count(calls(h.admin), "GET /admin/v1/tenants/"+testTenant+"/checks/"+h.botCheck); n != 2 {
		t.Errorf("%d explain requests for the bot's check, want 2 (NOT_YET_VISIBLE, then the answer)", n)
	}
}

// TestRun_DroppedEvents: drop counters that rose during the run fail
// --assert.
func TestRun_DroppedEvents(t *testing.T) {
	h := newHarness(t, 5)
	h.admin.On("GET", "/admin/v1/status",
		adminclienttest.OK(status(0, 4, 7)),
		adminclienttest.OK(status(0, 4, 7)),
		adminclienttest.OK(status(0, 4, 7)),
		adminclienttest.OK(status(0, 4, 7)),
		adminclienttest.OK(status(0, 9, 7)))
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 1 || !strings.Contains(errOut, "the event sink dropped 5 rows during the demo") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
}

// TestRun_Keep: with --keep nothing is cleaned up and the kept tenant is
// printed.
func TestRun_Keep(t *testing.T) {
	h := newHarness(t, 5)
	code, out, errOut := h.runDemo(t.Context(), "--keep", "--assert")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	for _, c := range calls(h.admin) {
		if strings.HasPrefix(c, "PATCH ") || strings.HasPrefix(c, "DELETE ") {
			t.Errorf("--keep sent %s", c)
		}
	}
	if !strings.Contains(out, "kept tenant "+testTenant+", its API key and flow demo-signup\n") {
		t.Errorf("stdout:\n%s", out)
	}
}

// TestRun_CleanupFailedNamesTheDelete: a cleanup step that fails prints
// the command that deletes the tenant, in the form the demo runs in: the
// host's binary, or under compose (SIGNALGATE_CLI_COMMAND set for the demo
// service) the cli service.
func TestRun_CleanupFailedNamesTheDelete(t *testing.T) {
	for name, tc := range map[string]struct{ command, want string }{
		"host":    {"", "signalgate admin tenants delete " + testTenant},
		"compose": {"docker compose run --rm cli", "docker compose run --rm cli tenants delete " + testTenant},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, 5)
			t.Setenv("SIGNALGATE_CLI_COMMAND", tc.command)
			h.admin.On("DELETE", "/admin/v1/tenants/"+testTenant,
				adminclienttest.Error(http.StatusInternalServerError, "INTERNAL_ERROR", "internal error (see the server log for this request id)"))
			code, out, errOut := h.runDemo(t.Context(), "--assert")
			if code != 0 || !strings.Contains(out, "cleanup failed: tenant "+testTenant+" deleted: ") ||
				!strings.Contains(out, "(delete the tenant with: "+tc.want+")\n") {
				t.Errorf("exit %d\n%s\n%s", code, out, errOut)
			}
		})
	}
}

// TestRun_RefusedBeforeAnyRequest: a missing or malformed admin token, a
// bad URL (one naming a key as its host included) and a bad flag are usage
// errors (exit 2) and nothing is sent.
func TestRun_RefusedBeforeAnyRequest(t *testing.T) {
	good, _ := credential.New(credential.AdminToken)
	key, _ := credential.New(credential.APIKey)
	tokenFile := filepath.Join(t.TempDir(), "admin_token")
	if err := os.WriteFile(tokenFile, []byte("sga_not-a-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"a key as the host": {env: map[string]string{"SIGNALGATE_ADMIN_URL": "http://" + key}, want: "the admin URL holds an sga_ or sgk_ credential"},
		"no token":          {env: map[string]string{"SIGNALGATE_ADMIN_TOKEN": ""}, want: "set SIGNALGATE_ADMIN_TOKEN (or SIGNALGATE_ADMIN_TOKEN_FILE)"},
		"an example token":  {env: map[string]string{"SIGNALGATE_ADMIN_TOKEN": credential.Example(credential.AdminToken)}, want: "SIGNALGATE_ADMIN_TOKEN is not a usable admin token"},
		"a bad token file":  {env: map[string]string{"SIGNALGATE_ADMIN_TOKEN": "", "SIGNALGATE_ADMIN_TOKEN_FILE": tokenFile}, want: "SIGNALGATE_ADMIN_TOKEN_FILE (" + tokenFile + ") is not a usable admin token"},
		"an API key":        {env: map[string]string{"SIGNALGATE_ADMIN_TOKEN": credential.Example(credential.APIKey)}, want: "is not a usable admin token"},
		"a URL with a user": {env: map[string]string{"SIGNALGATE_URL": "http://u:secret@127.0.0.1:1"}, want: `the data-plane URL holds an "@"`},
		"a bad admin URL":   {args: []string{"--admin-url", "ftp://host"}, want: "the scheme must be http or https (--admin-url or SIGNALGATE_ADMIN_URL)"},
		"an unknown flag":   {args: []string{"--serve-ui"}, want: "flag provided but not defined: -serve-ui"},
		"an argument":       {args: []string{"now"}, want: `unexpected arguments ["now"]`},
		"a zero timeout":    {args: []string{"--timeout", "0s"}, want: "--timeout must be positive"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, 5)
			t.Setenv("SIGNALGATE_ADMIN_TOKEN", good)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			code, out, errOut := h.runDemo(t.Context(), tc.args...)
			if code != 2 || out != "" || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "usage: signalgate demo") {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2 and %q", code, out, errOut, tc.want)
			}
			if strings.Contains(errOut, "secret") || strings.Contains(errOut, good) || strings.Contains(errOut, key[4:20]) || strings.Contains(errOut, key[20:36]) {
				t.Errorf("stderr holds a secret: %q", strings.ReplaceAll(errOut, key, "<key>"))
			}
			if n := len(h.admin.Requests()) + len(h.data.Requests()); n != 0 {
				t.Errorf("%d requests were sent", n)
			}
		})
	}
}

// TestRun_Help: --help prints the usage, which never offers a page server.
func TestRun_Help(t *testing.T) {
	h := newHarness(t, 1)
	code, out, errOut := h.runDemo(t.Context(), "--help")
	if code != 0 || out != Usage || errOut != "" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if strings.Contains(Usage, "serve-ui") {
		t.Error("the usage offers --serve-ui")
	}
}

// cancelOn is a writer that cancels a context once the text written to it
// holds a marker: an interrupt at a given step.
type cancelOn struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	marker string
	cancel context.CancelFunc
}

func (w *cancelOn) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buf.Write(p)
	if strings.Contains(w.buf.String(), w.marker) {
		w.cancel()
	}
	return n, err
}

// TestRun_InterruptCleansUp: an interrupt (the context SIGINT cancels)
// stops the demo, which still revokes its key and deletes its tenant, and
// exits 1.
func TestRun_InterruptCleansUp(t *testing.T) {
	h := newHarness(t, 5)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &cancelOn{marker: "made an API key", cancel: cancel}
	var errOut bytes.Buffer
	code := run(ctx, nil, out, &errOut, h.settings)
	if code != 1 || !strings.Contains(errOut.String(), "interrupted") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	cs := calls(h.admin)
	if !slices.Contains(cs, h.callDelKey()) || cs[len(cs)-1] != callDelTenant || slices.Contains(cs, callFlow) {
		t.Errorf("calls:\n%s", strings.Join(cs, "\n"))
	}
	if !strings.Contains(out.buf.String(), "cleaned up: API key revoked, tenant "+testTenant+" deleted") {
		t.Errorf("stdout:\n%s", out.buf.String())
	}
}

// TestNewTenantID: fresh ids are demo tenant ids with 8 hex characters,
// and they differ.
func TestNewTenantID(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		id, err := newTenantID()
		if err != nil {
			t.Fatal(err)
		}
		if !tenant.ValidID(id) || len(id) != len(TenantPrefix)+8 || !strings.HasPrefix(id, TenantPrefix) {
			t.Fatalf("id %q", id)
		}
		seen[id] = true
	}
	if len(seen) < 49 {
		t.Errorf("%d distinct ids of 50", len(seen))
	}
}

// TestRun_TenantThatExistsFails: a drawn id that exists or existed (409)
// fails the run with the server's answer, and the cleanup leaves that
// tenant alone.
func TestRun_TenantThatExistsFails(t *testing.T) {
	h := newHarness(t, 3)
	h.admin.On("POST", "/admin/v1/tenants", adminclienttest.Error(http.StatusConflict, "CONFLICT", "tenant "+testTenant+" exists or existed"))
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 1 || !strings.Contains(errOut, "tenant "+testTenant+" exists or existed") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if cs := calls(h.admin); !slices.Equal(cs, []string{callTenant}) {
		t.Errorf("calls:\n%s", strings.Join(cs, "\n"))
	}
}

// TestRun_TenantCreateWithoutAClearAnswerIsCleanedUp: when the tenant
// create gets an answer the demo cannot read (the tenant may exist), the
// run fails and the cleanup still deletes the tenant.
func TestRun_TenantCreateWithoutAClearAnswerIsCleanedUp(t *testing.T) {
	h := newHarness(t, 3)
	h.admin.On("POST", "/admin/v1/tenants", adminclienttest.Answer{Status: http.StatusCreated, Body: `{"ok":true,"data":[1]}`, Undocumented: true})
	code, out, errOut := h.runDemo(t.Context(), "--assert")
	if code != 1 || !strings.Contains(errOut, "the answer's data is not what the API documents") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if cs := calls(h.admin); !slices.Equal(cs, []string{callTenant, callDelTenant}) {
		t.Errorf("calls:\n%s", strings.Join(cs, "\n"))
	}
}

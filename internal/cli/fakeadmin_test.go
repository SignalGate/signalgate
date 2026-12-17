package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/adminclient/adminclienttest"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// The fake server of the CLI's tests is adminclienttest's: every request
// it receives and every answer it gives is checked against the API
// document. These names keep the tests short.
type (
	fakeServer = adminclienttest.Server
	fakeAnswer = adminclienttest.Answer
)

var (
	okData    = adminclienttest.OK
	created   = adminclienttest.Created
	apiErr    = adminclienttest.Error
	noContent = adminclienttest.NoContent
)

// newFakeServer starts a fake of one plane.
func newFakeServer(t *testing.T, plane apitest.Plane) *fakeServer {
	t.Helper()
	return adminclienttest.New(t, plane)
}

// newFakeAdmin starts a fake admin plane and points the CLI at it: the
// admin URL and a fresh admin token in the environment. The hints'
// command is cleared, so they name the host's binary (signalgate admin).
func newFakeAdmin(t *testing.T) *fakeServer {
	t.Helper()
	f := newFakeServer(t, apitest.AdminPlane)
	t.Setenv("SIGNALGATE_ADMIN_URL", f.URL())
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", adminclienttest.AdminToken(t))
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", "")
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")
	return f
}

// jsonEq reports whether two JSON texts hold the same value.
func jsonEq(t *testing.T, got, want string) bool {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Errorf("not JSON: %q (%v)", got, err)
		return false
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("the test's JSON %q: %v", want, err)
	}
	gb, _ := json.Marshal(g)
	wb, _ := json.Marshal(w)
	return bytes.Equal(gb, wb)
}

// runAdmin runs `signalgate admin args…` with stdin.
func runAdmin(stdin io.Reader, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	code = Admin(args, stdin, &out, &errOut)
	return code, out.String(), errOut.String()
}

// The answers' data of the fakes: shapes the API document accepts.
const (
	tenantAcme = `{"id":"acme","name":"Acme","collector_id":"AAAAAAAAAAAAAAAAAAAAAA","invalid_envelope_action":"dry_run_block","created_at":"2026-11-01T10:00:00Z"}`
	apiKeyView = `{"id":"7d9c5f0e-1a2b-4c3d-8e9f-0a1b2c3d4e5f","name":"backend","prefix":"sgk_AbCdEfGh","status":"active","created_at":"2026-11-01T10:00:00Z"}`
	flowSpec   = `{"name":"signup-medium","tenant_id":"acme","method":"signup","target_method":"signup_verified","strategy":"eclat",` +
		`"schedule":"20m","wall_clock_budget":"15m","included_fields":["gpu_renderer","timezone"],"rule_lifespan":"1h",` +
		`"analysis_window":"96h","conversion_threshold":0.05,"min_num_el_in_group":50,"max_itemset_size":7,` +
		`"max_divisions_per_field":100,"inner_pool_size":4,"max_num_rules_flow":1000,"max_blocked_fraction":0.2,` +
		`"action":"dry_run_block","priority":20}`
	runMetrics = `{"computed_at":"2026-11-02T10:00:00Z","strategy":"eclat","prediction_method":"bitmap","analysis_window":"96h",` +
		`"rows_total":10000,"events_by_method":{"signup":8000,"signup_verified":32},"base_conversion":0.004,"rules_mined":12,` +
		`"prediction_if_block":{"blocked_events":830,"blocked_fraction":0.083,"survivor_conversion":0.031,"conversion_uplift":0.027},` +
		`"sample_rate":1,"capped":false}`
	flowView = `{"name":"signup-medium","enabled":true,"spec":` + flowSpec + `,"created_at":"2026-11-01T10:00:00Z",` +
		`"updated_at":"2026-11-01T10:00:00Z","last_run_at":"2026-11-02T10:00:00Z","last_run_status":"guard_tripped",` +
		`"last_error":"blocked_fraction 0.3 above max_blocked_fraction 0.2","last_run_metrics":` + runMetrics + `}`
	ruleID    = "0f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
	autoRule  = `{"id":"` + ruleID + `","type":"auto","method":"signup","predicates":{"gpu_renderer":{"operator":"equal","value":"SwiftShader"},"timezone":{"operator":"in","values":["UTC","Etc/GMT"]}},"action":"block","priority":20,"enabled":true,"active":true,"description":"mined","source_flow":"signup-medium","created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-01T10:00:00Z"}`
	manualRul = `{"id":"1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d","type":"manual","method":"signup","predicates":{"gpu_renderer":{"operator":"equal","value":"SwiftShader"}},"action":"allow","priority":100,"enabled":true,"active":true,"description":"allow","created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-01T10:00:00Z"}`
)

package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// evaluateData is evaluate's data.
type evaluateData struct {
	Action  string `json:"action"`
	Matched []struct {
		RuleID   string             `json:"rule_id"`
		Action   string             `json:"action"`
		Priority *int               `json:"priority"`
		Rule     *ruleData          `json:"rule"`
		Values   map[string]*string `json:"values"`
	} `json:"matched"`
}

// loadEngine puts the tenant's rules of a method into the harness engine,
// as the rule sync would.
func (h *harness) loadEngine(rules ...storage.StoredRule) {
	byPartition := map[string][]rule.Rule{}
	for _, r := range rules {
		byPartition[r.PartitionKey()] = append(byPartition[r.PartitionKey()], r.Rule)
	}
	h.engine.ReloadAll(byPartition)
}

// TestEvaluate: the engine's verdict for plaintext fields, with each matched
// rule's action and priority, its definition and the values it tested; a
// manual allow above the flow's block wins. Nothing is stored or published.
func TestEvaluate(t *testing.T) {
	h := flowsHarness(t)
	block := h.rules.addAuto("acme", "login-guard", "login",
		map[string]rule.Predicate{"ip": {Operator: rule.OpEqual, Value: "192.0.2.4"}, "screen_width": {Operator: rule.OpGT, Value: "3000"}},
		rule.ActionBlock, 20)
	allow := h.rules.addAuto("acme", "partner", "login",
		map[string]rule.Predicate{"user_id": {Operator: rule.OpPrefix, Value: "partner_"}}, rule.ActionAllow, 100)
	h.loadEngine(block, allow)
	h.publisher.published()

	var e evaluateData
	expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/evaluate",
		`{"method":"login","ip":"::ffff:192.0.2.4","user_id":"u_1","fields":{"screen_width":3840,"gpu_vendor":"Example","cookie_enabled":true,"languages":["en","de"]}}`),
		http.StatusOK, &e)
	if e.Action != "block" || len(e.Matched) != 1 {
		t.Fatalf("evaluate %+v", e)
	}
	m := e.Matched[0]
	if m.RuleID != block.ID || m.Action != "block" || m.Priority == nil || *m.Priority != 20 || m.Rule == nil ||
		m.Values["ip"] == nil || *m.Values["ip"] != "192.0.2.4" || m.Values["screen_width"] == nil || *m.Values["screen_width"] != "3840" {
		t.Errorf("match %+v", m)
	}

	expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/evaluate",
		`{"method":"login","ip":"192.0.2.4","user_id":"partner_7","fields":{"screen_width":3840}}`), http.StatusOK, &e)
	if e.Action != "allow" || len(e.Matched) != 2 {
		t.Errorf("the allow above the block: %+v", e)
	}
	expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/evaluate", `{"method":"signup"}`), http.StatusOK, &e)
	if e.Action != "allow" || e.Matched == nil || len(e.Matched) != 0 {
		t.Errorf("no rule: %+v", e)
	}
	// Another tenant's partition is not evaluated.
	expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/globex/evaluate", `{"method":"login","ip":"192.0.2.4","fields":{"screen_width":3840}}`),
		http.StatusOK, &e)
	if e.Action != "allow" || len(e.Matched) != 0 {
		t.Errorf("globex: %+v", e)
	}
	if full, flows, partitions := h.publisher.published(); full+len(flows)+len(partitions) != 0 || len(h.rules.creates) != 0 {
		t.Errorf("evaluate wrote or published")
	}
}

// TestEvaluate_ManualAllowAboveAFlowAtTheMaximum: a flow takes priority
// 1000 at most, a manual rule 10000: a manual allow at 1001 is accepted
// and wins over the block of an auto rule of a flow at 1000, which an
// allow at 1000 cannot do (a tie goes to the stricter action).
func TestEvaluate_ManualAllowAboveAFlowAtTheMaximum(t *testing.T) {
	h := flowsHarness(t)
	f := h.createFlow("acme", `{"name":"login-guard","method":"login","target_method":"login_ok","action":"block","priority":1000}`)
	if f.Spec["priority"] != float64(1000) {
		t.Fatalf("flow %+v", f.Spec)
	}
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/flows",
		`{"name":"login-over","method":"login","target_method":"login_ok","priority":1001}`), http.StatusBadRequest, middleware.CodeValidationFailed)
	pred := map[string]rule.Predicate{"ip": {Operator: rule.OpEqual, Value: "192.0.2.4"}}
	block := h.rules.addAuto("acme", "login-guard", "login", pred, rule.ActionBlock, 1000)
	evaluate := func() evaluateData {
		var e evaluateData
		expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/evaluate", `{"method":"login","ip":"192.0.2.4"}`), http.StatusOK, &e)
		return e
	}
	tie := h.createRule(`{"method":"login","predicates":{"ip":{"operator":"equal","value":"192.0.2.4"}},"action":"allow","priority":1000,"description":"tie"}`)
	tieRule, err := h.rules.Get(t.Context(), "acme", tie.ID)
	if err != nil {
		t.Fatal(err)
	}
	h.loadEngine(block, *tieRule)
	if e := evaluate(); e.Action != "block" {
		t.Errorf("an allow at the flow's priority: %+v, want block (a tie goes to the stricter action)", e)
	}
	above := h.createRule(`{"method":"login","predicates":{"ip":{"operator":"equal","value":"192.0.2.4"}},"action":"allow","priority":1001,"description":"false positive"}`)
	if above.Priority != 1001 {
		t.Fatalf("rule %+v", above)
	}
	aboveRule, err := h.rules.Get(t.Context(), "acme", above.ID)
	if err != nil {
		t.Fatal(err)
	}
	h.loadEngine(block, *tieRule, *aboveRule)
	if e := evaluate(); e.Action != "allow" || len(e.Matched) != 3 {
		t.Errorf("an allow above the flow's maximum: %+v, want allow", e)
	}
	top := h.createRule(`{"method":"login","predicates":{"ip":{"operator":"equal","value":"192.0.2.4"}},"action":"block","priority":10000,"description":"top"}`)
	if top.Priority != rule.MaxManualPriority {
		t.Errorf("rule %+v", top)
	}
}

// TestEvaluate_Refusals: a missing method, a request field inside fields,
// an unknown field, a value of the wrong type or outside its column's range,
// a bad ip or user_id and an unknown member are 400 VALIDATION_FAILED; a
// tenant that is not there is 404.
func TestEvaluate_Refusals(t *testing.T) {
	h := flowsHarness(t)
	for _, tc := range []struct{ name, body, field, issue string }{
		{"no method", `{"ip":"192.0.2.4"}`, "method", middleware.IssueRequired},
		{"a request field inside fields", `{"method":"login","fields":{"ip":"192.0.2.4"}}`, "fields.ip", middleware.IssueUnknownField},
		{"an unknown field", `{"method":"login","fields":{"screen_wdth":1}}`, "fields.screen_wdth", middleware.IssueUnknownField},
		{"a server-set name", `{"method":"login","fields":{"verdict":"allow"}}`, "fields.verdict", middleware.IssueUnknownField},
		{"a wrong type", `{"method":"login","fields":{"screen_width":"wide"}}`, "fields.screen_width", middleware.IssueInvalid},
		{"out of range", `{"method":"login","fields":{"screen_width":70000}}`, "fields.screen_width", middleware.IssueInvalid},
		{"null", `{"method":"login","fields":{"gpu_vendor":null}}`, "fields.gpu_vendor", middleware.IssueInvalid},
		{"a bad ip", `{"method":"login","ip":"192.0.2.4:80"}`, "ip", middleware.IssueInvalid},
		{"a null ip", `{"method":"login","ip":null}`, "ip", middleware.IssueInvalid},
		{"a long user_id", `{"method":"login","user_id":"` + strings.Repeat("u", MaxUserIDLength+1) + `"}`, "user_id", middleware.IssueOutOfRange},
		{"an unknown member", `{"method":"login","fp":{}}`, "fp", middleware.IssueUnknownField},
		{"fields not an object", `{"method":"login","fields":[1]}`, "fields", middleware.IssueInvalid},
	} {
		rec := h.do(http.MethodPost, "/admin/v1/tenants/acme/evaluate", tc.body)
		details := expectError(t, rec, http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, tc.field, tc.issue) {
			t.Errorf("%s: details %+v", tc.name, details)
		}
		if strings.Contains(rec.Body.String(), "70000") || strings.Contains(rec.Body.String(), "wide") {
			t.Errorf("%s: the answer holds the value: %s", tc.name, rec.Body.String())
		}
	}
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/nobody/evaluate", `{"method":"login"}`), http.StatusNotFound, middleware.CodeNotFound)
	h.rules.err = errStore
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/evaluate", `{"method":"login"}`), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestDecodeEvalFields_MatchesTheEnvelope: every value type of the field
// table decodes as the envelope opener decodes it.
func TestDecodeEvalFields_MatchesTheEnvelope(t *testing.T) {
	raw := map[string]json.RawMessage{
		"screen_width": json.RawMessage(`1920`), "device_memory": json.RawMessage(`8`), "cookie_enabled": json.RawMessage(`false`),
		"languages": json.RawMessage(`["en"]`), "gpu_vendor": json.RawMessage(`"Example"`),
	}
	got, details := decodeEvalFields(raw)
	if len(details) != 0 || len(got) != len(raw) {
		t.Fatalf("got %v, details %+v", got, details)
	}
	if got["screen_width"] != int64(1920) || got["cookie_enabled"] != false || got["gpu_vendor"] != "Example" {
		t.Errorf("values %#v", got)
	}
}

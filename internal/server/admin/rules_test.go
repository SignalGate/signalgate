package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// ruleData is a rule answer's data.
type ruleData struct {
	ID          string                     `json:"id"`
	Type        string                     `json:"type"`
	Method      string                     `json:"method"`
	Predicates  map[string]json.RawMessage `json:"predicates"`
	Action      string                     `json:"action"`
	Priority    int                        `json:"priority"`
	Enabled     bool                       `json:"enabled"`
	Active      bool                       `json:"active"`
	Description string                     `json:"description"`
	ExpiresAt   *time.Time                 `json:"expires_at"`
	SourceFlow  string                     `json:"source_flow"`
	DeletedAt   *time.Time                 `json:"deleted_at"`
}

// manualRule builds a create body around predicates.
func manualRule(predicates string) string {
	return `{"method":"login","predicates":` + predicates + `,"action":"block","description":"blocked by hand"}`
}

// createRule creates a manual rule of acme and requires 201.
func (h *harness) createRule(body string) ruleData {
	h.t.Helper()
	var r ruleData
	expectData(h.t, h.do(http.MethodPost, "/admin/v1/tenants/acme/rules", body), http.StatusCreated, &r)
	return r
}

// TestCreateRule: a manual rule with its defaults (priority 100, enabled,
// no expiry), the predicates in the API's shape and canonicalised (ip
// unmapped, in deduplicated, a mapped mask written as IPv4), and
// tenant:method published.
func TestCreateRule(t *testing.T) {
	h := flowsHarness(t)
	r := h.createRule(`{"method":"login","action":"block","description":"a farm","predicates":{
		"ip":{"operator":"in","values":["::ffff:192.0.2.4","192.0.2.4","2001:DB8::1"]},
		"webrtc_stun_reflexive_ip":{"operator":"mask","value":"::ffff:198.51.100.7/120"},
		"gpu_renderer":{"operator":"prefix","value":"ANGLE (Apple"},
		"timezone":{"operator":"missing"},
		"screen_width":{"operator":"gt","value":"3000"},
		"user_agent_platform":{"operator":"regex","value":"^Linux"}}}`)
	if r.Type != rule.RuleTypeManual || r.Priority != DefaultManualRulePriority || !r.Enabled || !r.Active ||
		r.ExpiresAt != nil || r.SourceFlow != "" || r.Method != "login" || r.Action != "block" {
		t.Errorf("rule %+v", r)
	}
	want := map[string]string{
		"ip":                       `{"operator":"in","values":["192.0.2.4","2001:db8::1"]}`,
		"webrtc_stun_reflexive_ip": `{"operator":"mask","value":"198.51.100.0/24"}`,
		"gpu_renderer":             `{"operator":"prefix","value":"ANGLE (Apple"}`,
		"timezone":                 `{"operator":"missing"}`,
		"screen_width":             `{"operator":"gt","value":"3000"}`,
		"user_agent_platform":      `{"operator":"regex","value":"^Linux"}`,
	}
	for f, w := range want {
		if string(r.Predicates[f]) != w {
			t.Errorf("predicate %s = %s, want %s", f, r.Predicates[f], w)
		}
	}
	stored := h.rules.creates[0].Predicates
	if stored["ip"].Value != `["192.0.2.4","2001:db8::1"]` || stored["timezone"].Value != "" || stored["timezone"].Operator != rule.OpMissing {
		t.Errorf("stored predicates %+v", stored)
	}
	if _, _, partitions := h.publisher.published(); fmt.Sprint(partitions) != "[acme:login]" {
		t.Errorf("published %v", partitions)
	}

	exp := t0.Add(48 * time.Hour).Format(time.RFC3339)
	r = h.createRule(`{"method":"login","predicates":{"ip":{"operator":"equal","value":"::ffff:192.0.2.9"}},"action":"allow",` +
		`"priority":1000,"expires_at":"` + exp + `","description":"a partner"}`)
	if r.Priority != 1000 || r.Action != "allow" || r.ExpiresAt == nil || !r.ExpiresAt.Equal(t0.Add(48*time.Hour)) ||
		string(r.Predicates["ip"]) != `{"operator":"equal","value":"192.0.2.9"}` {
		t.Errorf("rule %+v", r)
	}
	r = h.createRule(manualRule(`{"user_id":{"operator":"equal","value":"u1"}}`)[:len(manualRule(`{"user_id":{"operator":"equal","value":"u1"}}`))-1] + `,"priority":0}`)
	if r.Priority != 0 {
		t.Errorf("priority 0: %+v", r)
	}
}

// TestCreateRule_InvalidPredicates: every predicate shape the API does not
// take, every field outside the field table and every predicate that does
// not compile in the engine is 400 INVALID_PREDICATE naming the predicate;
// nothing is stored.
func TestCreateRule_InvalidPredicates(t *testing.T) {
	h := flowsHarness(t)
	values := make([]string, MaxInValues+1)
	for i := range values {
		values[i] = fmt.Sprintf("v%d", i)
	}
	tooMany, _ := json.Marshal(values)
	for _, tc := range []struct{ name, field, pred, issue string }{
		{"unknown field", "nonsense", `{"operator":"equal","value":"x"}`, middleware.IssueUnknownField},
		{"a server-set name", "verdict", `{"operator":"equal","value":"block"}`, middleware.IssueUnknownField},
		{"not an object", "ip", `"192.0.2.4"`, middleware.IssueInvalid},
		{"null", "ip", `null`, middleware.IssueInvalid},
		{"unknown member", "ip", `{"operator":"equal","value":"192.0.2.4","case":"exact"}`, middleware.IssueInvalid},
		{"no operator", "ip", `{"value":"192.0.2.4"}`, middleware.IssueInvalid},
		{"unknown operator", "ip", `{"operator":"like","value":"192.0.2.4"}`, middleware.IssueInvalid},
		{"operator not a string", "ip", `{"operator":1,"value":"192.0.2.4"}`, middleware.IssueInvalid},
		{"in with value", "gpu_vendor", `{"operator":"in","value":"[\"a\"]"}`, middleware.IssueInvalid},
		{"in without values", "gpu_vendor", `{"operator":"in"}`, middleware.IssueInvalid},
		{"in with no value", "gpu_vendor", `{"operator":"in","values":[]}`, middleware.IssueOutOfRange},
		{"in with too many values", "gpu_vendor", `{"operator":"in","values":` + string(tooMany) + `}`, middleware.IssueOutOfRange},
		{"in with an empty value", "gpu_vendor", `{"operator":"in","values":["a",""]}`, middleware.IssueInvalid},
		{"in with a number", "gpu_vendor", `{"operator":"in","values":["a",1]}`, middleware.IssueInvalid},
		{"in values null", "gpu_vendor", `{"operator":"in","values":null}`, middleware.IssueInvalid},
		{"in values and value", "gpu_vendor", `{"operator":"in","values":["a"],"value":"a"}`, middleware.IssueInvalid},
		{"missing with value", "timezone", `{"operator":"missing","value":""}`, middleware.IssueInvalid},
		{"missing with values", "timezone", `{"operator":"missing","values":["x"]}`, middleware.IssueInvalid},
		{"equal with values", "timezone", `{"operator":"equal","values":["x"]}`, middleware.IssueInvalid},
		{"equal without value", "timezone", `{"operator":"equal"}`, middleware.IssueInvalid},
		{"equal with a number", "screen_width", `{"operator":"equal","value":1920}`, middleware.IssueInvalid},
		{"an empty value", "timezone", `{"operator":"equal","value":""}`, middleware.IssueInvalid},
		{"a NUL in a value", "timezone", `{"operator":"equal","value":"a\u0000b"}`, middleware.IssueInvalid},
		{"a NUL in an in value", "timezone", `{"operator":"in","values":["a\u0000b"]}`, middleware.IssueInvalid},
		{"a regex RE2 refuses", "gpu_renderer", `{"operator":"regex","value":"(a"}`, middleware.IssueInvalid},
		{"a backreference", "gpu_renderer", `{"operator":"regex","value":"(a)\\1"}`, middleware.IssueInvalid},
		{"gt not a number", "screen_width", `{"operator":"gt","value":"wide"}`, middleware.IssueInvalid},
		{"lt NaN", "screen_width", `{"operator":"lt","value":"NaN"}`, middleware.IssueInvalid},
		{"gt Inf", "screen_width", `{"operator":"gt","value":"+Inf"}`, middleware.IssueInvalid},
		{"mask not a prefix", "ip", `{"operator":"mask","value":"192.0.2.0"}`, middleware.IssueInvalid},
		{"mask with a zone", "ip", `{"operator":"mask","value":"fe80::1%eth0/64"}`, middleware.IssueInvalid},
		{"ip equal not an address", "ip", `{"operator":"equal","value":"example.test"}`, middleware.IssueInvalid},
		{"ip equal with a port", "ip", `{"operator":"equal","value":"192.0.2.4:80"}`, middleware.IssueInvalid},
		{"ip equal with a zone", "ip", `{"operator":"equal","value":"fe80::1%eth0"}`, middleware.IssueInvalid},
		{"ip in not an address", "ip", `{"operator":"in","values":["192.0.2.4","192.0.2.300"]}`, middleware.IssueInvalid},
	} {
		rec := h.do(http.MethodPost, "/admin/v1/tenants/acme/rules", manualRule(`{"`+tc.field+`":`+tc.pred+`}`))
		details := expectError(t, rec, http.StatusBadRequest, middleware.CodeInvalidPredicate)
		if !hasDetail(details, "predicates."+tc.field, tc.issue) {
			t.Errorf("%s: details %+v, want predicates.%s/%s", tc.name, details, tc.field, tc.issue)
		}
	}
	if len(h.rules.creates) != 0 {
		t.Errorf("a refused rule reached the store")
	}
	if _, _, partitions := h.publisher.published(); len(partitions) != 0 {
		t.Errorf("a refused rule published %v", partitions)
	}
}

// TestCreateRule_Validation: the other members: method, predicates, action,
// priority, expires_at, description and strict JSON. A body with both
// kinds of problem is VALIDATION_FAILED listing every one.
func TestCreateRule_Validation(t *testing.T) {
	h := flowsHarness(t)
	pred := `{"ip":{"operator":"equal","value":"192.0.2.4"}}`
	body := func(members string) string { return `{` + members + `}` }
	for _, tc := range []struct{ name, body, field, issue string }{
		{"no method", body(`"predicates":` + pred + `,"action":"block","description":"d"`), "method", middleware.IssueRequired},
		{"method too long", body(`"method":"` + strings.Repeat("m", MaxMethodLength+1) + `","predicates":` + pred + `,"action":"block","description":"d"`), "method", middleware.IssueOutOfRange},
		{"method with white space", body(`"method":" login","predicates":` + pred + `,"action":"block","description":"d"`), "method", middleware.IssueInvalid},
		{"method with a control character", body(`"method":"lo\u0000gin","predicates":` + pred + `,"action":"block","description":"d"`), "method", middleware.IssueInvalid},
		{"no predicates", body(`"method":"login","action":"block","description":"d"`), "predicates", middleware.IssueRequired},
		{"empty predicates", body(`"method":"login","predicates":{},"action":"block","description":"d"`), "predicates", middleware.IssueRequired},
		{"null predicates", body(`"method":"login","predicates":null,"action":"block","description":"d"`), "predicates", middleware.IssueInvalid},
		{"predicates not an object", body(`"method":"login","predicates":[1],"action":"block","description":"d"`), "predicates", middleware.IssueInvalid},
		{"no action", body(`"method":"login","predicates":` + pred + `,"description":"d"`), "action", middleware.IssueRequired},
		{"an unknown action", body(`"method":"login","predicates":` + pred + `,"action":"notify","description":"d"`), "action", middleware.IssueInvalid},
		{"priority too high", body(`"method":"login","predicates":` + pred + `,"action":"block","priority":10001,"description":"d"`), "priority", middleware.IssueOutOfRange},
		{"negative priority", body(`"method":"login","predicates":` + pred + `,"action":"block","priority":-1,"description":"d"`), "priority", middleware.IssueOutOfRange},
		{"fractional priority", body(`"method":"login","predicates":` + pred + `,"action":"block","priority":1.5,"description":"d"`), "priority", middleware.IssueInvalid},
		{"null priority", body(`"method":"login","predicates":` + pred + `,"action":"block","priority":null,"description":"d"`), "priority", middleware.IssueInvalid},
		{"expiry in the past", body(`"method":"login","predicates":` + pred + `,"action":"block","expires_at":"2020-01-01T00:00:00Z","description":"d"`), "expires_at", middleware.IssueOutOfRange},
		{"expiry not RFC 3339", body(`"method":"login","predicates":` + pred + `,"action":"block","expires_at":"tomorrow","description":"d"`), "expires_at", middleware.IssueInvalid},
		{"no description", body(`"method":"login","predicates":` + pred + `,"action":"block"`), "description", middleware.IssueRequired},
		{"description too long", body(`"method":"login","predicates":` + pred + `,"action":"block","description":"` + strings.Repeat("d", MaxDescriptionLength+1) + `"`), "description", middleware.IssueOutOfRange},
		{"unknown member", body(`"method":"login","predicates":` + pred + `,"action":"block","description":"d","enabled":true`), "enabled", middleware.IssueUnknownField},
		{"both kinds", body(`"method":"","predicates":{"nonsense":{"operator":"equal","value":"x"}},"action":"block","description":"d"`), "predicates.nonsense", middleware.IssueUnknownField},
	} {
		details := expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/rules", tc.body), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, tc.field, tc.issue) {
			t.Errorf("%s: details %+v, want %s/%s", tc.name, details, tc.field, tc.issue)
		}
	}
	if len(h.rules.creates) != 0 {
		t.Errorf("a refused rule reached the store")
	}
	// A null expires_at is no expiry.
	r := h.createRule(body(`"method":"login","predicates":` + pred + `,"action":"block","expires_at":null,"description":"d"`))
	if r.ExpiresAt != nil {
		t.Errorf("null expires_at: %+v", r)
	}
}

// TestCreateRule_StoreOutcomes: a tenant that is not there is 404, a store
// failure 500 without its text.
func TestCreateRule_StoreOutcomes(t *testing.T) {
	h := flowsHarness(t)
	body := manualRule(`{"ip":{"operator":"equal","value":"192.0.2.4"}}`)
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/nobody/rules", body), http.StatusNotFound, middleware.CodeNotFound)
	h.rules.err = errStore
	rec := h.do(http.MethodPost, "/admin/v1/tenants/acme/rules", body)
	expectError(t, rec, http.StatusInternalServerError, middleware.CodeInternalError)
	if strings.Contains(rec.Body.String(), "db.internal") {
		t.Errorf("the store's error reached the answer")
	}
	if _, _, partitions := h.publisher.published(); len(partitions) != 0 {
		t.Errorf("a failed create published %v", partitions)
	}
}

// TestListRules: auto and manual rules of the tenant only, in (created_at,
// id) order; the filters reach the store; a bad filter is 400; 404 for a
// tenant that is not there.
func TestListRules(t *testing.T) {
	h := flowsHarness(t)
	auto := h.rules.addAuto("acme", "signup", "signup", map[string]rule.Predicate{"timezone": {Operator: rule.OpEqual, Value: "tz-1"}}, rule.ActionDryRunBlock, 20)
	manual := h.createRule(manualRule(`{"ip":{"operator":"equal","value":"192.0.2.4"}}`))
	h.rules.addAuto("globex", "signup", "signup", map[string]rule.Predicate{"timezone": {Operator: rule.OpEqual, Value: "tz-2"}}, rule.ActionBlock, 20)

	var page listData[ruleData]
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/rules?limit=1", nil), http.StatusOK, &page)
	if len(page.Items) != 1 || page.Items[0].ID != auto.ID || page.NextCursor == nil {
		t.Fatalf("first page %+v", page)
	}
	if a := page.Items[0]; a.Type != "auto" || a.SourceFlow != "signup" || string(a.Predicates["timezone"]) != `{"operator":"equal","value":"tz-1"}` {
		t.Errorf("auto rule view %+v", a)
	}
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/rules?limit=1&cursor="+*page.NextCursor, nil), http.StatusOK, &page)
	if len(page.Items) != 1 || page.Items[0].ID != manual.ID || page.NextCursor != nil {
		t.Errorf("second page %+v", page)
	}

	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/rules?type=auto&flow=signup&method=signup&active=false", nil), http.StatusOK, &page)
	f := h.rules.filters[len(h.rules.filters)-1]
	if f.Type != "auto" || f.Flow != "signup" || f.Method != "signup" || f.Active == nil || *f.Active {
		t.Errorf("filter %+v", f)
	}
	for _, q := range []struct{ query, field string }{
		{"type=mined", "type"}, {"active=yes", "active"}, {"flow=Not%20A%20Flow", "flow"},
		{"method=", "method"}, {"cursor=x!", "cursor"}, {"limit=0", "limit"},
	} {
		details := expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/rules?"+q.query, nil), http.StatusBadRequest, middleware.CodeValidationFailed)
		if len(details) == 0 || details[0].Field != q.field {
			t.Errorf("?%s: details %+v", q.query, details)
		}
	}
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/nobody/rules", nil), http.StatusNotFound, middleware.CodeNotFound)
	h.rules.err = errStore
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/rules", nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestGetRule: a live rule of the tenant, auto or manual; another tenant's
// rule, a deleted one, an unknown id and a string that is no id are the
// same 404.
func TestGetRule(t *testing.T) {
	h := flowsHarness(t)
	manual := h.createRule(manualRule(`{"ip":{"operator":"equal","value":"192.0.2.4"}}`))
	auto := h.rules.addAuto("acme", "signup", "signup", map[string]rule.Predicate{"timezone": {Operator: rule.OpMissing}}, rule.ActionBlock, 20)
	other := h.rules.addAuto("globex", "signup", "signup", map[string]rule.Predicate{"timezone": {Operator: rule.OpMissing}}, rule.ActionBlock, 20)
	var r ruleData
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/rules/"+manual.ID, nil), http.StatusOK, &r)
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/rules/"+auto.ID, nil), http.StatusOK, &r)
	if string(r.Predicates["timezone"]) != `{"operator":"missing"}` {
		t.Errorf("missing predicate %s", r.Predicates["timezone"])
	}
	if rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/rules/"+manual.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	var bodies []string
	for _, id := range []string{other.ID, manual.ID, "00000000-0000-0000-0000-000000000009", "not-an-id"} {
		rec := h.do(http.MethodGet, "/admin/v1/tenants/acme/rules/"+id, nil)
		expectError(t, rec, http.StatusNotFound, middleware.CodeNotFound)
		bodies = append(bodies, rec.Body.String())
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Errorf("404 answers differ: %s vs %s", b, bodies[0])
		}
	}
}

// TestPatchRule: the five members change a manual rule (expires_at null
// removes the expiry) and publish its partition; an auto rule is 409
// RULE_AUTO_READONLY; the body needs one member and no null but expires_at.
func TestPatchRule(t *testing.T) {
	h := flowsHarness(t)
	exp := t0.Add(time.Hour).Format(time.RFC3339)
	r := h.createRule(`{"method":"login","predicates":{"ip":{"operator":"equal","value":"192.0.2.4"}},"action":"block","expires_at":"` + exp + `","description":"d"}`)
	h.publisher.published()
	path := "/admin/v1/tenants/acme/rules/" + r.ID

	var got ruleData
	expectData(t, h.do(http.MethodPatch, path, `{"enabled":false,"priority":7,"action":"allow","expires_at":null,"description":"now an allow"}`), http.StatusOK, &got)
	if got.Enabled || got.Active || got.Priority != 7 || got.Action != "allow" || got.ExpiresAt != nil || got.Description != "now an allow" {
		t.Errorf("patched %+v", got)
	}
	if _, _, partitions := h.publisher.published(); fmt.Sprint(partitions) != "[acme:login]" {
		t.Errorf("published %v", partitions)
	}
	later := t0.Add(72 * time.Hour).Format(time.RFC3339)
	expectData(t, h.do(http.MethodPatch, path, `{"expires_at":"`+later+`"}`), http.StatusOK, &got)
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(t0.Add(72*time.Hour)) || got.Action != "allow" {
		t.Errorf("patched expiry %+v", got)
	}

	h.publisher.published()
	auto := h.rules.addAuto("acme", "signup", "signup", map[string]rule.Predicate{"timezone": {Operator: rule.OpMissing}}, rule.ActionBlock, 20)
	rec := h.do(http.MethodPatch, "/admin/v1/tenants/acme/rules/"+auto.ID, `{"enabled":false}`)
	expectError(t, rec, http.StatusConflict, middleware.CodeRuleAutoReadonly)
	if !strings.Contains(decode(t, rec).Error.Message, "allow rule with a higher priority") {
		t.Errorf("auto message %q", decode(t, rec).Error.Message)
	}
	if _, _, partitions := h.publisher.published(); len(partitions) != 0 {
		t.Errorf("a refused patch published %v", partitions)
	}
	for _, tc := range []struct{ name, body, field, issue string }{
		{"empty", `{}`, "body", middleware.IssueRequired},
		{"null enabled", `{"enabled":null}`, "enabled", middleware.IssueInvalid},
		{"null priority", `{"priority":null}`, "priority", middleware.IssueInvalid},
		{"null action", `{"action":null}`, "action", middleware.IssueInvalid},
		{"null description", `{"description":null}`, "description", middleware.IssueInvalid},
		{"empty description", `{"description":""}`, "description", middleware.IssueRequired},
		{"bad action", `{"action":"notify"}`, "action", middleware.IssueInvalid},
		{"past expiry", `{"expires_at":"2001-01-01T00:00:00Z"}`, "expires_at", middleware.IssueOutOfRange},
		{"predicates are not changed", `{"predicates":{}}`, "predicates", middleware.IssueUnknownField},
		{"method is not changed", `{"method":"signup"}`, "method", middleware.IssueUnknownField},
	} {
		details := expectError(t, h.do(http.MethodPatch, path, tc.body), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, tc.field, tc.issue) {
			t.Errorf("%s: details %+v", tc.name, details)
		}
	}
	expectError(t, h.do(http.MethodPatch, "/admin/v1/tenants/globex/rules/"+r.ID, `{"enabled":true}`), http.StatusNotFound, middleware.CodeNotFound)
}

// TestDeleteRule: a manual rule is soft-deleted (204, its partition
// published; a second delete is 404); an auto rule is 409 and stays.
func TestDeleteRule(t *testing.T) {
	h := flowsHarness(t)
	r := h.createRule(manualRule(`{"ip":{"operator":"equal","value":"192.0.2.4"}}`))
	auto := h.rules.addAuto("acme", "signup", "signup", map[string]rule.Predicate{"timezone": {Operator: rule.OpMissing}}, rule.ActionBlock, 20)
	h.publisher.published()
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/globex/rules/"+r.ID, nil), http.StatusNotFound, middleware.CodeNotFound)
	rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/rules/"+r.ID, nil)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if _, _, partitions := h.publisher.published(); fmt.Sprint(partitions) != "[acme:login]" {
		t.Errorf("published %v", partitions)
	}
	if h.rules.rows[r.ID].DeletedAt == nil {
		t.Errorf("the rule was not soft-deleted")
	}
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/acme/rules/"+r.ID, nil), http.StatusNotFound, middleware.CodeNotFound)
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/acme/rules/"+auto.ID, nil), http.StatusConflict, middleware.CodeRuleAutoReadonly)
	if h.rules.rows[auto.ID].DeletedAt != nil {
		t.Errorf("an auto rule was deleted")
	}
	h.rules.err = errStore
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/acme/rules/"+auto.ID, nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestViewPredicate: the API shapes of every stored operator, and an in
// value the engine would drop shown as stored.
func TestViewPredicate(t *testing.T) {
	for _, tc := range []struct {
		p    rule.Predicate
		want string
	}{
		{rule.Predicate{Operator: rule.OpIn, Value: `["a","b"]`}, `{"operator":"in","values":["a","b"]}`},
		{rule.Predicate{Operator: rule.OpIn, Value: `a,b`}, `{"operator":"in","value":"a,b"}`},
		{rule.Predicate{Operator: rule.OpMissing}, `{"operator":"missing"}`},
		{rule.Predicate{Operator: rule.OpMask, Value: "192.0.2.0/24"}, `{"operator":"mask","value":"192.0.2.0/24"}`},
	} {
		b, err := json.Marshal(viewPredicate(tc.p))
		if err != nil || string(b) != tc.want {
			t.Errorf("%+v: %s (%v), want %s", tc.p, b, err, tc.want)
		}
	}
}

// TestCanonicalPrefix: a mask's value is masked, a mapped prefix of 96 bits
// or more is its IPv4 prefix, and anything else stays IPv6.
func TestCanonicalPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7/24":            "192.0.2.0/24",
		"::ffff:192.0.2.7/120":    "192.0.2.0/24",
		"::ffff:0:0/96":           "0.0.0.0/0",
		"::ffff:192.0.2.7/128":    "192.0.2.7/32",
		"2001:db8::1/32":          "2001:db8::/32",
		"::ffff:192.0.2.7/80":     "::/80",
		"2001:DB8:0:0:0:0:0:0/64": "2001:db8::/64",
	} {
		got, err := canonicalPrefix(in)
		if err != nil || got != want {
			t.Errorf("canonicalPrefix(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// TestRuleFilter_RulesListPassesTheTenant: the list reads the path's tenant
// only.
func TestRuleFilter_RulesListPassesTheTenant(t *testing.T) {
	h := flowsHarness(t)
	h.createRule(manualRule(`{"ip":{"operator":"equal","value":"192.0.2.4"}}`))
	var page listData[ruleData]
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/globex/rules", nil), http.StatusOK, &page)
	if len(page.Items) != 0 {
		t.Errorf("globex lists acme's rule: %+v", page.Items)
	}
}

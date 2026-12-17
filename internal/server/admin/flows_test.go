package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// minimalFlow is the minimal create body.
const minimalFlow = `{"name":"signup","method":"signup","target_method":"signup_verified"}`

// flowData is a flow answer's data.
type flowData struct {
	Name          string         `json:"name"`
	Enabled       bool           `json:"enabled"`
	Spec          map[string]any `json:"spec"`
	LastRunStatus *string        `json:"last_run_status"`
}

// flowsHarness is a harness with tenants acme and globex.
func flowsHarness(t *testing.T, opts ...harnessOption) *harness {
	t.Helper()
	h := newHarness(t, opts...)
	h.tenants.add("acme")
	h.tenants.add("globex")
	return h
}

// createFlow creates a flow and requires 201.
func (h *harness) createFlow(tenantID, body string) flowData {
	h.t.Helper()
	var f flowData
	expectData(h.t, h.do(http.MethodPost, "/admin/v1/tenants/"+tenantID+"/flows", body), http.StatusCreated, &f)
	return f
}

// TestCreateFlow_MinimalBody: the minimal body creates an enabled flow in
// shadow with every default stored, 201, and flows_changed is published for
// it.
func TestCreateFlow_MinimalBody(t *testing.T) {
	h := flowsHarness(t)
	f := h.createFlow("acme", minimalFlow)
	if f.Name != "signup" || !f.Enabled {
		t.Errorf("flow = %+v", f)
	}
	for key, want := range map[string]any{
		"tenant_id": "acme", "name": "signup", "method": "signup", "target_method": "signup_verified",
		"strategy": "eclat", "schedule": "20m0s", "wall_clock_budget": "15m0s", "action": "dry_run_block",
		"priority": float64(flowspec.DefaultPriority),
	} {
		if f.Spec[key] != want {
			t.Errorf("spec %s = %v, want %v", key, f.Spec[key], want)
		}
	}
	if got := len(f.Spec["included_fields"].([]any)); got != len(flowspec.DefaultIncludedFields()) {
		t.Errorf("included_fields has %d fields, want the default %d", got, len(flowspec.DefaultIncludedFields()))
	}
	if keys := sortedKeys(f.Spec); fmt.Sprint(keys) != fmt.Sprint(sortedCopy(flowspec.Keys())) {
		t.Errorf("stored spec keys %v, want every spec key %v", keys, flowspec.Keys())
	}
	_, flows, partitions := h.publisher.published()
	if fmt.Sprint(flows) != "[acme:signup]" || len(partitions) != 0 {
		t.Errorf("published flows %v partitions %v", flows, partitions)
	}
	// The store got the canonical spec.
	if len(h.flows.creates) != 1 || !json.Valid(h.flows.creates[0].Spec) || h.flows.creates[0].TenantID != "acme" {
		t.Errorf("creates = %+v", h.flows.creates)
	}
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

// TestCreateFlow_BodyShapes: the flat and nested forms, enabled, and the
// refusals of the body's shape (each 400 VALIDATION_FAILED naming its
// field; nothing reaches the store).
func TestCreateFlow_BodyShapes(t *testing.T) {
	h := flowsHarness(t)
	f := h.createFlow("acme", `{"name":"flat-fields","method":"checkout","target_method":"paid","included_fields":["timezone","gpu_renderer"],"enabled":false}`)
	if f.Enabled || fmt.Sprint(f.Spec["included_fields"]) != "[timezone gpu_renderer]" {
		t.Errorf("flat with fields: %+v", f)
	}
	f = h.createFlow("acme", `{"name":"nested","enabled":true,"spec":{"name":"nested","method":"login","target_method":"login_ok"}}`)
	if !f.Enabled || f.Spec["method"] != "login" {
		t.Errorf("nested: %+v", f)
	}
	h.createFlow("acme", `{"name":"nested-no-name","spec":{"method":"login","target_method":"login_ok"}}`)
	h.createFlow("acme", `{"name":"same-tenant","method":"login","target_method":"login_ok","tenant_id":"acme"}`)
	h.createFlow("globex", `{"name":"signup","method":"signup","target_method":"signup_verified"}`)
	h.createFlow("acme", minimalFlow) // the same name under another tenant

	before := len(h.flows.creates)
	for _, tc := range []struct {
		name, body, field, issue string
	}{
		{"empty body", ``, "body", middleware.IssueRequired},
		{"not an object", `["signup"]`, "body", middleware.IssueMalformed},
		{"bad JSON", `{"name":`, "body", middleware.IssueMalformed},
		{"no name", `{"method":"signup","target_method":"x"}`, "name", middleware.IssueRequired},
		{"null name", `{"name":null,"method":"signup","target_method":"x"}`, "name", middleware.IssueRequired},
		{"name not a string", `{"name":5,"method":"signup","target_method":"x"}`, "name", middleware.IssueInvalid},
		{"name too short", `{"name":"ab","method":"signup","target_method":"x"}`, "name", middleware.IssueInvalid},
		{"upper-case name", `{"name":"SignUp","method":"signup","target_method":"x"}`, "name", middleware.IssueInvalid},
		{"name with a slash", `{"name":"a/b/c","method":"signup","target_method":"x"}`, "name", middleware.IssueInvalid},
		{"enabled not a bool", `{"name":"signup2","enabled":"yes","method":"signup","target_method":"x"}`, "enabled", middleware.IssueInvalid},
		{"enabled null", `{"name":"signup2","enabled":null,"method":"signup","target_method":"x"}`, "enabled", middleware.IssueInvalid},
		{"another tenant in the spec", `{"name":"signup2","tenant_id":"globex","method":"signup","target_method":"x"}`, "tenant_id", middleware.IssueInvalid},
		{"spec.name differs", `{"name":"signup2","spec":{"name":"other","method":"signup","target_method":"x"}}`, "spec.name", middleware.IssueInvalid},
		{"flat and nested mixed", `{"name":"signup2","method":"signup","spec":{"method":"signup","target_method":"x"}}`, "method", middleware.IssueUnknownField},
	} {
		details := expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/flows", tc.body), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, tc.field, tc.issue) {
			t.Errorf("%s: details %+v, want %s/%s", tc.name, details, tc.field, tc.issue)
		}
	}
	if len(h.flows.creates) != before {
		t.Errorf("a refused body reached the store: %d creates", len(h.flows.creates)-before)
	}
}

// TestCreateFlow_ValidationDetails: a spec flowspec refuses is 400
// VALIDATION_FAILED (FIELD_NOT_MINABLE for a field flows may not mine) with
// one detail per issue, the analysis window bounded by the deployment's
// retention.
func TestCreateFlow_ValidationDetails(t *testing.T) {
	h := flowsHarness(t, withConfig(Config{Version: "0.1.0", FlowLimits: flowspec.Limits{RetentionDays: 3}}))
	wide, err := json.Marshal(fields.MinableNames()[:flowspec.MaxIncludedFields+1])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, extra, code, field, issue string
	}{
		{"unknown spec field", `"conversion_treshold":0.1`, middleware.CodeValidationFailed, "conversion_treshold", flowspec.IssueUnknownField},
		{"window over retention", `"analysis_window":"96h"`, middleware.CodeValidationFailed, "analysis_window", flowspec.IssueOutOfRange},
		{"bad action", `"action":"allow","analysis_window":"72h"`, middleware.CodeValidationFailed, "action", flowspec.IssueInvalid},
		{"unknown action", `"action":"notify","analysis_window":"72h"`, middleware.CodeValidationFailed, "action", flowspec.IssueInvalid},
		{"lifespan below schedule", `"rule_lifespan":"1m","analysis_window":"72h"`, middleware.CodeValidationFailed, "rule_lifespan", flowspec.IssueOutOfRange},
		{"one field over the limit", `"included_fields":` + string(wide) + `,"analysis_window":"72h"`, middleware.CodeValidationFailed, "included_fields", flowspec.IssueOutOfRange},
		{"cube without fields", `"strategy":"cube","included_fields":[],"analysis_window":"72h"`, middleware.CodeValidationFailed, "included_fields", flowspec.IssueRequired},
		{"a field not minable", `"included_fields":["languages"],"analysis_window":"72h"`, middleware.CodeFieldNotMinable, "included_fields[0]", flowspec.IssueNotMinable},
		{"a duration that is a number", `"schedule":60,"analysis_window":"72h"`, middleware.CodeValidationFailed, "schedule", flowspec.IssueInvalid},
	} {
		body := `{"name":"signup","method":"signup","target_method":"signup_verified",` + tc.extra + `}`
		rec := h.do(http.MethodPost, "/admin/v1/tenants/acme/flows", body)
		details := expectError(t, rec, http.StatusBadRequest, tc.code)
		if !hasDetail(details, tc.field, tc.issue) {
			t.Errorf("%s: details %+v, want %s/%s", tc.name, details, tc.field, tc.issue)
		}
		if !strings.Contains(decode(t, rec).Error.Message, "flow spec validation failed") {
			t.Errorf("%s: message %q", tc.name, decode(t, rec).Error.Message)
		}
	}
	if len(h.flows.creates) != 0 {
		t.Errorf("a refused spec reached the store")
	}
	h.createFlow("acme", `{"name":"signup","method":"signup","target_method":"signup_verified","analysis_window":"72h"}`)
}

// TestCreateFlow_StoreOutcomes: a name the tenant uses is 409 CONFLICT, a
// tenant that is not there is 404, a store failure is 500 without its text;
// nothing is published then.
func TestCreateFlow_StoreOutcomes(t *testing.T) {
	h := flowsHarness(t)
	h.createFlow("acme", minimalFlow)
	h.publisher.published()
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/flows", minimalFlow), http.StatusConflict, middleware.CodeConflict)
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/nobody/flows", minimalFlow), http.StatusNotFound, middleware.CodeNotFound)
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/bad%20id/flows", minimalFlow), http.StatusBadRequest, middleware.CodeValidationFailed)
	h.flows.err = errStore
	rec := h.do(http.MethodPost, "/admin/v1/tenants/acme/flows", `{"name":"other","method":"a","target_method":"b"}`)
	expectError(t, rec, http.StatusInternalServerError, middleware.CodeInternalError)
	if strings.Contains(rec.Body.String(), "db.internal") {
		t.Errorf("the store's error reached the answer: %s", rec.Body.String())
	}
	if full, flows, partitions := h.publisher.published(); full+len(flows)+len(partitions) != 0 {
		t.Errorf("a failed create published %d %v %v", full, flows, partitions)
	}
}

// TestListFlows: pages of the tenant's flows only, in (created_at, name)
// order; 404 for a tenant that is not there; a bad cursor is 400.
func TestListFlows(t *testing.T) {
	h := flowsHarness(t)
	for _, n := range []string{"one", "two", "three"} {
		h.createFlow("acme", `{"name":"`+n+`","method":"m-`+n+`","target_method":"t"}`)
	}
	h.createFlow("globex", `{"name":"other","method":"m","target_method":"t"}`)
	var page listData[flowView]
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/flows?limit=2", nil), http.StatusOK, &page)
	if len(page.Items) != 2 || page.Items[0].Name != "one" || page.Items[1].Name != "two" || page.NextCursor == nil {
		t.Fatalf("first page %+v", page)
	}
	var rest listData[flowView]
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/flows?limit=2&cursor="+*page.NextCursor, nil), http.StatusOK, &rest)
	if len(rest.Items) != 1 || rest.Items[0].Name != "three" || rest.NextCursor != nil {
		t.Errorf("second page %+v", rest)
	}
	var all listData[flowView]
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/globex/flows", nil), http.StatusOK, &all)
	if len(all.Items) != 1 || all.Items[0].Name != "other" {
		t.Errorf("globex's flows %+v", all.Items)
	}
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/nobody/flows", nil), http.StatusNotFound, middleware.CodeNotFound)
	details := expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/flows?cursor="+encodeCursorRaw(`["2030-01-02T03:04:05Z","Not A Name"]`), nil),
		http.StatusBadRequest, middleware.CodeValidationFailed)
	if !hasDetail(details, "cursor", middleware.IssueMalformed) {
		t.Errorf("details %+v", details)
	}
	h.flows.err = errStore
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/flows", nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestGetFlow: the tenant's flow; another tenant's flow, an unknown name
// and a string that is no flow name are the same 404.
func TestGetFlow(t *testing.T) {
	h := flowsHarness(t)
	h.createFlow("acme", minimalFlow)
	var f flowData
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/flows/signup", nil), http.StatusOK, &f)
	if f.Name != "signup" || f.Spec["method"] != "signup" {
		t.Errorf("flow %+v", f)
	}
	var bodies []string
	for _, path := range []string{"/admin/v1/tenants/globex/flows/signup", "/admin/v1/tenants/acme/flows/nope",
		"/admin/v1/tenants/acme/flows/NO", "/admin/v1/tenants/acme/flows/a%00b"} {
		rec := h.do(http.MethodGet, path, nil)
		expectError(t, rec, http.StatusNotFound, middleware.CodeNotFound)
		bodies = append(bodies, rec.Body.String())
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Errorf("404 answers differ: %s vs %s", b, bodies[0])
		}
	}
}

// TestReplaceFlow: a full replace through Defaults and Validate (a field
// left out goes back to its default), enabled required, name and method
// fixed, flows_changed published; an action change takes the PATCH path
// (invalidations for the rules' methods) and the guard refuses a go-live
// unless forced.
func TestReplaceFlow(t *testing.T) {
	h := flowsHarness(t)
	h.createFlow("acme", `{"name":"signup","method":"signup","target_method":"signup_verified","conversion_threshold":0.02}`)
	h.publisher.published()
	path := "/admin/v1/tenants/acme/flows/signup"

	var f flowData
	expectData(t, h.do(http.MethodPut, path, `{"enabled":false,"method":"signup","target_method":"signup_ok"}`), http.StatusOK, &f)
	if f.Enabled || f.Spec["target_method"] != "signup_ok" || f.Spec["conversion_threshold"] != flowspec.DefaultConversionThreshold {
		t.Errorf("replaced flow %+v", f)
	}
	if _, flows, partitions := h.publisher.published(); fmt.Sprint(flows) != "[acme:signup]" || len(partitions) != 0 {
		t.Errorf("published %v %v", flows, partitions)
	}
	expectData(t, h.do(http.MethodPut, path, `{"name":"signup","enabled":true,"spec":{"method":"signup","target_method":"signup_ok"}}`), http.StatusOK, &f)
	// The nested form with the path's name in spec.name alone is a replace.
	expectData(t, h.do(http.MethodPut, path, `{"enabled":true,"spec":{"name":"signup","method":"signup","target_method":"signup_ok"}}`), http.StatusOK, &f)

	for _, tc := range []struct{ name, body, code, field, issue string }{
		{"a changed method", `{"enabled":true,"method":"login","target_method":"x"}`, middleware.CodeValidationFailed, "method", flowspec.IssueImmutable},
		{"a changed name", `{"name":"other","enabled":true,"method":"signup","target_method":"x"}`, middleware.CodeValidationFailed, "name", flowspec.IssueImmutable},
		{"a changed nested name", `{"enabled":true,"spec":{"name":"other","method":"signup","target_method":"x"}}`, middleware.CodeValidationFailed, "spec.name", flowspec.IssueImmutable},
		{"a changed name in both members", `{"name":"other","enabled":true,"spec":{"name":"other","method":"signup","target_method":"x"}}`, middleware.CodeValidationFailed, "spec.name", flowspec.IssueImmutable},
		{"spec.name against name", `{"name":"signup","enabled":true,"spec":{"name":"other","method":"signup","target_method":"x"}}`, middleware.CodeValidationFailed, "spec.name", middleware.IssueInvalid},
		{"no enabled", `{"method":"signup","target_method":"x"}`, middleware.CodeValidationFailed, "enabled", middleware.IssueRequired},
		{"another tenant", `{"enabled":true,"tenant_id":"globex","method":"signup","target_method":"x"}`, middleware.CodeValidationFailed, "tenant_id", middleware.IssueInvalid},
		{"a bad spec", `{"enabled":true,"method":"signup","target_method":"x","max_blocked_fraction":5}`, middleware.CodeValidationFailed, "max_blocked_fraction", flowspec.IssueOutOfRange},
	} {
		details := expectError(t, h.do(http.MethodPut, path, tc.body), http.StatusBadRequest, tc.code)
		if !hasDetail(details, tc.field, tc.issue) {
			t.Errorf("%s: details %+v", tc.name, details)
		}
	}
	expectError(t, h.do(http.MethodPut, "/admin/v1/tenants/acme/flows/nope", `{"enabled":true,"method":"signup","target_method":"x"}`),
		http.StatusNotFound, middleware.CodeNotFound)
	expectError(t, h.do(http.MethodPut, "/admin/v1/tenants/globex/flows/signup", `{"enabled":true,"method":"signup","target_method":"x"}`),
		http.StatusNotFound, middleware.CodeNotFound)
	details := expectError(t, h.do(http.MethodPut, path+"?force=yes", `{"enabled":true,"method":"signup","target_method":"x"}`),
		http.StatusBadRequest, middleware.CodeValidationFailed)
	if !hasDetail(details, "force", middleware.IssueInvalid) {
		t.Errorf("force details %+v", details)
	}

	// The action change: the store rewrote rules of two methods.
	h.flows.ruleMethods = []string{"signup", "signup-b"}
	h.publisher.published()
	expectData(t, h.do(http.MethodPut, path, `{"enabled":true,"method":"signup","target_method":"signup_ok","action":"block"}`), http.StatusOK, &f)
	if _, flows, partitions := h.publisher.published(); fmt.Sprint(partitions) != "[acme:signup acme:signup-b]" || fmt.Sprint(flows) != "[acme:signup]" {
		t.Errorf("an action change published %v %v", flows, partitions)
	}
	// The guard: back to shadow, the last run tripped, then going live is
	// refused with the reason, and forced it passes.
	expectData(t, h.do(http.MethodPut, path, `{"enabled":true,"method":"signup","target_method":"signup_ok"}`), http.StatusOK, &f)
	tripGuard(h, "acme", "signup", "base_conversion 0 is below conversion_threshold 0.005")
	rec := h.do(http.MethodPut, path, `{"enabled":true,"method":"signup","target_method":"signup_ok","action":"block"}`)
	details = expectError(t, rec, http.StatusConflict, middleware.CodeGuardTripped)
	if len(details) != 1 || details[0].Field != "action" || details[0].Issue != "guard_tripped" || !strings.Contains(details[0].Message, "base_conversion 0") {
		t.Errorf("guard details %+v", details)
	}
	expectData(t, h.do(http.MethodPut, path+"?force=true", `{"enabled":true,"method":"signup","target_method":"signup_ok","action":"block"}`), http.StatusOK, &f)
	if f.Spec["action"] != "block" || h.flows.updates[len(h.flows.updates)-1] != true {
		t.Errorf("forced go-live: %+v, force %v", f, h.flows.updates)
	}
}

// tripGuard marks the flow's last run guard_tripped with reason.
func tripGuard(h *harness, tenantID, name, reason string) {
	h.flows.mu.Lock()
	defer h.flows.mu.Unlock()
	st := "guard_tripped"
	r := h.flows.rows[flowKey(tenantID, name)]
	r.LastRunStatus, r.LastError = &st, &reason
}

// TestPatchFlow: enabled and action, at least one, no null; an action takes
// effect at once (the rules' partitions published) and the guard refuses a
// go-live unless ?force=true, a rollback always passing.
func TestPatchFlow(t *testing.T) {
	h := flowsHarness(t)
	h.createFlow("acme", minimalFlow)
	h.publisher.published()
	path := "/admin/v1/tenants/acme/flows/signup"

	var f flowData
	expectData(t, h.do(http.MethodPatch, path, `{"enabled":false}`), http.StatusOK, &f)
	if f.Enabled {
		t.Errorf("paused flow %+v", f)
	}
	if _, flows, partitions := h.publisher.published(); fmt.Sprint(flows) != "[acme:signup]" || len(partitions) != 0 {
		t.Errorf("pause published %v %v", flows, partitions)
	}
	h.flows.ruleMethods = []string{"signup"}
	expectData(t, h.do(http.MethodPatch, path, `{"action":"block","enabled":true}`), http.StatusOK, &f)
	if !f.Enabled || f.Spec["action"] != "block" {
		t.Errorf("go-live %+v", f)
	}
	if _, flows, partitions := h.publisher.published(); fmt.Sprint(partitions) != "[acme:signup]" || fmt.Sprint(flows) != "[acme:signup]" {
		t.Errorf("go-live published %v %v", flows, partitions)
	}

	tripGuard(h, "acme", "signup", "blocked_fraction 0.9 is above max_blocked_fraction 0.2")
	expectError(t, h.do(http.MethodPatch, path, `{"action":"block"}`), http.StatusConflict, middleware.CodeGuardTripped)
	expectData(t, h.do(http.MethodPatch, path, `{"action":"dry_run_block"}`), http.StatusOK, &f)
	expectData(t, h.do(http.MethodPatch, path+"?force=true", `{"action":"block"}`), http.StatusOK, &f)
	if last := h.flows.patches[len(h.flows.patches)-1]; !last.Force || last.Action == nil || *last.Action != rule.ActionBlock {
		t.Errorf("forced patch %+v", last)
	}

	before := len(h.flows.patches)
	for _, tc := range []struct{ name, body, field, issue string }{
		{"empty object", `{}`, "body", middleware.IssueRequired},
		{"unknown member", `{"enable":false}`, "enable", middleware.IssueUnknownField},
		{"null enabled", `{"enabled":null}`, "enabled", middleware.IssueInvalid},
		{"null action", `{"action":null}`, "action", middleware.IssueInvalid},
		{"allow is no flow action", `{"action":"allow"}`, "action", middleware.IssueInvalid},
		{"an unknown action", `{"action":"notify"}`, "action", middleware.IssueInvalid},
		{"enabled not a bool", `{"enabled":"false"}`, "enabled", middleware.IssueInvalid},
		{"no body", ``, "body", middleware.IssueRequired},
	} {
		details := expectError(t, h.do(http.MethodPatch, path, tc.body), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, tc.field, tc.issue) {
			t.Errorf("%s: details %+v", tc.name, details)
		}
	}
	if len(h.flows.patches) != before {
		t.Errorf("a refused patch reached the store")
	}
	expectError(t, h.do(http.MethodPatch, "/admin/v1/tenants/acme/flows/nope", `{"enabled":false}`), http.StatusNotFound, middleware.CodeNotFound)
	expectError(t, h.do(http.MethodPatch, "/admin/v1/tenants/globex/flows/signup", `{"enabled":false}`), http.StatusNotFound, middleware.CodeNotFound)
	h.flows.err = errStore
	expectError(t, h.do(http.MethodPatch, path, `{"enabled":true}`), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestDeleteFlow: 204, the full rule reload and flows_changed published;
// another tenant's flow and an unknown one are 404 and nothing is
// published; a store failure is 500.
func TestDeleteFlow(t *testing.T) {
	h := flowsHarness(t)
	h.createFlow("acme", minimalFlow)
	h.createFlow("globex", minimalFlow)
	h.publisher.published()
	h.flows.autoDeleted = 4

	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/acme/flows/nope", nil), http.StatusNotFound, middleware.CodeNotFound)
	if full, flows, _ := h.publisher.published(); full != 0 || len(flows) != 0 {
		t.Errorf("a missing flow's delete published %d %v", full, flows)
	}
	rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/flows/signup", nil)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if full, flows, _ := h.publisher.published(); full != 1 || fmt.Sprint(flows) != "[acme:signup]" {
		t.Errorf("delete published %d %v", full, flows)
	}
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/flows/signup", nil), http.StatusNotFound, middleware.CodeNotFound)
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/globex/flows/signup", nil), http.StatusOK, nil)
	h.flows.err = errStore
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/globex/flows/signup", nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestFlowWrites_WithoutPublisher: without Valkey every write still
// succeeds; nothing is published.
func TestFlowWrites_WithoutPublisher(t *testing.T) {
	h := flowsHarness(t, withoutPublisher())
	h.createFlow("acme", minimalFlow)
	expectData(t, h.do(http.MethodPatch, "/admin/v1/tenants/acme/flows/signup", `{"action":"block"}`), http.StatusOK, nil)
	expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/flows/signup/preview", ``), http.StatusCreated, nil)
	if rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/flows/signup", nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if full, flows, partitions := h.publisher.published(); full+len(flows)+len(partitions) != 0 {
		t.Errorf("published without a publisher")
	}
}

// TestFlowView_JSONKeys pins the flow answer's members: the run fields are
// left out until the worker wrote them, and no tenant_id member (the path
// has it) or run trigger.
func TestFlowView_JSONKeys(t *testing.T) {
	keys := func(v any) []string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return sortedKeys(m)
	}
	never := model.FlowSpecRow{TenantID: "acme", Name: "f", Spec: []byte(`{}`)}
	if got, want := keys(viewFlow(never)), []string{"created_at", "enabled", "name", "spec", "updated_at"}; !reflect.DeepEqual(got, want) {
		t.Errorf("never-run keys = %v, want %v", got, want)
	}
	at := time.Now().UTC()
	status := "ok"
	ran := model.FlowSpecRow{TenantID: "acme", Name: "f", Spec: []byte(`{}`), LastRunAt: &at, LastRunStatus: &status, LastError: &status, LastRunMetrics: []byte(`{"rules_mined":3}`)}
	want := []string{"created_at", "enabled", "last_error", "last_run_at", "last_run_metrics", "last_run_status", "name", "spec", "updated_at"}
	if got := keys(viewFlow(ran)); !reflect.DeepEqual(got, want) {
		t.Errorf("after-run keys = %v, want %v", got, want)
	}
	if v := viewFlow(ran); string(v.LastRunMetrics) != `{"rules_mined":3}` || v.LastRunAt != &at {
		t.Errorf("view %+v", v)
	}
}

// TestFlowPosition_IsTheListOrder: the cursor of a flow page is the flow's
// (created_at, name).
func TestFlowPosition_IsTheListOrder(t *testing.T) {
	at := t0.Add(time.Minute)
	if p := flowPosition(model.FlowSpecRow{Name: "signup", CreatedAt: at}); p != (storage.Position{CreatedAt: at, ID: "signup"}) {
		t.Errorf("position %+v", p)
	}
}

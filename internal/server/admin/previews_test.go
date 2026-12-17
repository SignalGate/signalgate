package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// previewData is a preview answer's data.
type previewData struct {
	Name        string          `json:"name"`
	RequestedAt time.Time       `json:"requested_at"`
	Status      string          `json:"status"`
	Override    json.RawMessage `json:"override"`
	Spec        map[string]any  `json:"spec"`
	Result      json.RawMessage `json:"result"`
	Error       *string         `json:"error"`
	RanAt       *time.Time      `json:"ran_at"`
}

// TestRequestPreview: 201 with the pending request: the stored spec with
// the override applied (canonical), the override itself; an empty body, {}
// and a null override ask for a pass of the spec as it is. Each request
// replaces the previous one and publishes flows_changed; the flow itself
// is unchanged.
func TestRequestPreview(t *testing.T) {
	h := flowsHarness(t)
	h.createFlow("acme", `{"name":"signup","method":"signup","target_method":"signup_verified","enabled":false}`)
	h.publisher.published()
	path := "/admin/v1/tenants/acme/flows/signup/preview"

	var p previewData
	expectData(t, h.do(http.MethodPost, path, `{"override":{"conversion_threshold":0.01,"included_fields":["timezone","gpu_renderer"]}}`),
		http.StatusCreated, &p)
	if p.Status != preview.StatusPending.String() || p.Name != "signup" || p.Spec["conversion_threshold"] != 0.01 ||
		fmt.Sprint(p.Spec["included_fields"]) != "[timezone gpu_renderer]" || p.Result != nil || p.RanAt != nil {
		t.Errorf("preview %+v", p)
	}
	var override map[string]any
	if err := json.Unmarshal(p.Override, &override); err != nil || len(override) != 2 {
		t.Errorf("override %s", p.Override)
	}
	if _, flows, partitions := h.publisher.published(); fmt.Sprint(flows) != "[acme:signup]" || len(partitions) != 0 {
		t.Errorf("published %v %v", flows, partitions)
	}
	first := p.RequestedAt
	for _, body := range []string{``, `{}`, `{"override":null}`, `{"override":{}}`} {
		expectData(t, h.do(http.MethodPost, path, body), http.StatusCreated, &p)
		if p.Spec["conversion_threshold"] != flowspec.DefaultConversionThreshold || !p.RequestedAt.After(first) {
			t.Errorf("body %q: preview %+v", body, p)
		}
	}
	var got previewData
	expectData(t, h.do(http.MethodGet, path, nil), http.StatusOK, &got)
	if !got.RequestedAt.Equal(p.RequestedAt) {
		t.Errorf("GET returned %v, want the latest request %v", got.RequestedAt, p.RequestedAt)
	}
	var f flowData
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/flows/signup", nil), http.StatusOK, &f)
	if f.Enabled || f.Spec["conversion_threshold"] != flowspec.DefaultConversionThreshold {
		t.Errorf("the preview changed the flow: %+v", f)
	}
}

// TestRequestPreview_Refusals: an override flowspec refuses, a fixed key
// overridden, a body member other than override, a flow that is not there
// (or another tenant's): nothing is stored or published.
func TestRequestPreview_Refusals(t *testing.T) {
	h := flowsHarness(t)
	h.createFlow("acme", minimalFlow)
	h.publisher.published()
	path := "/admin/v1/tenants/acme/flows/signup/preview"
	for _, tc := range []struct{ name, body, code, field, issue string }{
		{"out of range", `{"override":{"conversion_threshold":2}}`, middleware.CodeValidationFailed, "conversion_threshold", flowspec.IssueOutOfRange},
		{"fixed keys", `{"override":{"name":"x","method":"login"}}`, middleware.CodeValidationFailed, "method", flowspec.IssueImmutable},
		{"unknown spec key", `{"override":{"conversion_treshold":0.1}}`, middleware.CodeValidationFailed, "conversion_treshold", flowspec.IssueUnknownField},
		{"not minable", `{"override":{"included_fields":["languages"]}}`, middleware.CodeFieldNotMinable, "included_fields[0]", flowspec.IssueNotMinable},
		{"unknown member", `{"overrides":{}}`, middleware.CodeValidationFailed, "overrides", middleware.IssueUnknownField},
		{"not an object", `[1]`, middleware.CodeValidationFailed, "body", middleware.IssueMalformed},
		{"override not an object", `{"override":[1]}`, middleware.CodeValidationFailed, "override", middleware.IssueInvalid},
		{"override a string", `{"override":"x"}`, middleware.CodeValidationFailed, "override", middleware.IssueInvalid},
	} {
		details := expectError(t, h.do(http.MethodPost, path, tc.body), http.StatusBadRequest, tc.code)
		if !hasDetail(details, tc.field, tc.issue) {
			t.Errorf("%s: details %+v", tc.name, details)
		}
	}
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/flows/nope/preview", ``), http.StatusNotFound, middleware.CodeNotFound)
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/globex/flows/signup/preview", ``), http.StatusNotFound, middleware.CodeNotFound)
	if full, flows, partitions := h.publisher.published(); full+len(flows)+len(partitions) != 0 {
		t.Errorf("a refused preview published %v %v", flows, partitions)
	}
	if len(h.previews.rows) != 0 {
		t.Errorf("a refused preview was stored")
	}
	h.previews.err = errStore
	expectError(t, h.do(http.MethodPost, path, ``), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestGetPreview: a flow without a preview and a flow that is not there are
// 404 NOT_FOUND with their own messages; a finished preview returns its
// outcome.
func TestGetPreview(t *testing.T) {
	h := flowsHarness(t)
	h.createFlow("acme", minimalFlow)
	path := "/admin/v1/tenants/acme/flows/signup/preview"
	rec := h.do(http.MethodGet, path, nil)
	expectError(t, rec, http.StatusNotFound, middleware.CodeNotFound)
	if msg := decode(t, rec).Error.Message; msg != msgPreviewNotFound {
		t.Errorf("no preview: %q", msg)
	}
	rec = h.do(http.MethodGet, "/admin/v1/tenants/acme/flows/nope/preview", nil)
	expectError(t, rec, http.StatusNotFound, middleware.CodeNotFound)
	if msg := decode(t, rec).Error.Message; msg != msgFlowNotFound {
		t.Errorf("no flow: %q", msg)
	}

	expectData(t, h.do(http.MethodPost, path, ``), http.StatusCreated, nil)
	h.previews.mu.Lock()
	row := h.previews.rows[flowKey("acme", "signup")]
	ran := t0.Add(time.Hour)
	// A result as the worker stores it (internal/core/preview Result).
	result := `{"metrics":{"computed_at":"2030-01-02T04:04:05Z","strategy":"eclat","prediction_method":"bitmap",` +
		`"analysis_window":"96h0m0s","rows_total":1200,"events_by_method":{"signup":1000,"signup_verified":200},` +
		`"base_conversion":0.2,"rules_mined":3,"prediction_if_block":{"blocked_events":90,"blocked_fraction":0.075,` +
		`"survivor_conversion":0.21,"conversion_uplift":0.01},"sample_rate":1,"capped":false},"budget_cut":false,` +
		`"guard":{"tripped":false,"reasons":[],"message":""},"candidates_total":3,"candidates":[{"method":"signup",` +
		`"predicates":{"timezone":{"operator":"equal","value":"UTC"}},"description":"d","support":90,"conversion":0.01}]}`
	row.Status, row.Result, row.RanAt = "ok", []byte(result), &ran
	h.previews.mu.Unlock()
	var p previewData
	expectData(t, h.do(http.MethodGet, path, nil), http.StatusOK, &p)
	if p.Status != "ok" || p.RanAt == nil || string(p.Result) != result {
		t.Errorf("finished preview %+v", p)
	}
	h.previews.err = errStore
	expectError(t, h.do(http.MethodGet, path, nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

package admin

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// tenantData is the data of a tenant answer, with its exact keys.
func tenantData(t *testing.T, raw json.RawMessage) tenantView {
	t.Helper()
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	for _, k := range []string{"id", "name", "collector_id", "invalid_envelope_action", "created_at"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("tenant answer lacks %q: %s", k, raw)
		}
	}
	if len(keys) != 5 {
		t.Errorf("tenant answer has the keys %v, want exactly five", names)
	}
	var v tenantView
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestCreateTenant: 201 with the tenant: the name defaults to the id, the
// action to dry_run_block, and a fresh collector id; given values are kept;
// an existing or deleted id is 409 CONFLICT.
func TestCreateTenant(t *testing.T) {
	h := newHarness(t)
	rec := h.do(http.MethodPost, "/admin/v1/tenants", `{"id":"acme"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	acme := tenantData(t, decode(t, rec).Data)
	if acme.ID != "acme" || acme.Name != "acme" || acme.InvalidEnvelopeAction != rule.ActionDryRunBlock ||
		!tenant.ValidCollectorID(acme.CollectorID) || acme.CreatedAt.IsZero() {
		t.Errorf("created tenant = %+v", acme)
	}

	rec = h.do(http.MethodPost, "/admin/v1/tenants", `{"id":"Beta_2","name":"Beta Inc.","invalid_envelope_action":"block"}`)
	var beta tenantView
	expectData(t, rec, http.StatusCreated, &beta)
	if beta.Name != "Beta Inc." || beta.InvalidEnvelopeAction != rule.ActionBlock || beta.CollectorID == acme.CollectorID {
		t.Errorf("created tenant = %+v", beta)
	}

	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants", `{"id":"acme","name":"again"}`), http.StatusConflict, middleware.CodeConflict)
	h.do(http.MethodDelete, "/admin/v1/tenants/acme", nil)
	rec = h.do(http.MethodPost, "/admin/v1/tenants", `{"id":"acme"}`)
	expectError(t, rec, http.StatusConflict, middleware.CodeConflict)
	if !strings.Contains(rec.Body.String(), "never reused") {
		t.Errorf("the conflict does not say why: %s", rec.Body.String())
	}
}

// TestCreateTenant_Validation: every bad member is reported at once with
// its field and issue (VALIDATION_FAILED), the body is strict JSON, and
// nothing is created.
func TestCreateTenant_Validation(t *testing.T) {
	for _, tc := range []struct {
		name, body, field, issue string
	}{
		{"no id", `{}`, "id", middleware.IssueRequired},
		{"empty id", `{"id":""}`, "id", middleware.IssueRequired},
		{"id with a colon", `{"id":"acme:login"}`, "id", middleware.IssueInvalid},
		{"id too long", `{"id":"` + strings.Repeat("a", 65) + `"}`, "id", middleware.IssueInvalid},
		{"id with a slash", `{"id":"a/b"}`, "id", middleware.IssueInvalid},
		{"id a number", `{"id":7}`, "id", middleware.IssueInvalid},
		{"name null", `{"id":"acme","name":null}`, "name", middleware.IssueInvalid},
		{"name a number", `{"id":"acme","name":5}`, "name", middleware.IssueInvalid},
		{"name too long", `{"id":"acme","name":"` + strings.Repeat("n", tenant.MaxNameLength+1) + `"}`, "name", middleware.IssueOutOfRange},
		{"name with a control character", `{"id":"acme","name":"a\u0007b"}`, "name", middleware.IssueInvalid},
		{"action allow", `{"id":"acme","invalid_envelope_action":"allow"}`, "invalid_envelope_action", middleware.IssueInvalid},
		{"action unknown", `{"id":"acme","invalid_envelope_action":"notify"}`, "invalid_envelope_action", middleware.IssueInvalid},
		{"action null", `{"id":"acme","invalid_envelope_action":null}`, "invalid_envelope_action", middleware.IssueInvalid},
		{"unknown member", `{"id":"acme","collector_id":"x"}`, "collector_id", middleware.IssueUnknownField},
		{"empty body", ``, "body", middleware.IssueRequired},
		{"an array", `[{"id":"acme"}]`, "body", middleware.IssueMalformed},
		{"null", `null`, "body", middleware.IssueMalformed},
		{"two objects", `{"id":"acme"}{"id":"beta"}`, "body", middleware.IssueMalformed},
		{"broken JSON", `{"id":"acme"`, "body", middleware.IssueMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			details := expectError(t, h.do(http.MethodPost, "/admin/v1/tenants", tc.body), http.StatusBadRequest, middleware.CodeValidationFailed)
			if !hasDetail(details, tc.field, tc.issue) {
				t.Errorf("details %+v, want %s/%s", details, tc.field, tc.issue)
			}
			if len(h.tenants.rows) != 0 {
				t.Error("a refused create stored a tenant")
			}
		})
	}
	h := newHarness(t)
	details := expectError(t, h.do(http.MethodPost, "/admin/v1/tenants", `{"id":"a b","name":null,"invalid_envelope_action":"x"}`),
		http.StatusBadRequest, middleware.CodeValidationFailed)
	if len(details) != 3 {
		t.Errorf("details %+v, want all three problems at once", details)
	}
}

// TestCreateTenant_StoreFailure: a store failure is 500 INTERNAL_ERROR with
// a message that names no internal detail.
func TestCreateTenant_StoreFailure(t *testing.T) {
	h := newHarness(t)
	h.tenants.err = errStore
	rec := h.do(http.MethodPost, "/admin/v1/tenants", `{"id":"acme"}`)
	expectError(t, rec, http.StatusInternalServerError, middleware.CodeInternalError)
	if strings.Contains(rec.Body.String(), "db.internal") {
		t.Errorf("the 500 leaks the store error: %s", rec.Body.String())
	}
	for _, path := range []string{"/admin/v1/tenants", "/admin/v1/tenants/acme"} {
		expectError(t, h.do(http.MethodGet, path, nil), http.StatusInternalServerError, middleware.CodeInternalError)
	}
	expectError(t, h.do(http.MethodPatch, "/admin/v1/tenants/acme", `{"name":"x"}`), http.StatusInternalServerError, middleware.CodeInternalError)
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/acme", nil), http.StatusInternalServerError, middleware.CodeInternalError)
	if h.publisher.full != 0 {
		t.Error("a failed delete published")
	}
}

// TestGetTenant: the live tenant; an unknown or deleted id is 404; a path
// that is not a tenant id is 400 on the field tenant.
func TestGetTenant(t *testing.T) {
	h := newHarness(t)
	acme := h.tenants.add("acme")
	var got tenantView
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme", nil), http.StatusOK, &got)
	if got.ID != "acme" || got.CollectorID != acme.CollectorID {
		t.Errorf("got %+v", got)
	}
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/ACME", nil), http.StatusNotFound, middleware.CodeNotFound)
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/nobody", nil), http.StatusNotFound, middleware.CodeNotFound)
	h.do(http.MethodDelete, "/admin/v1/tenants/acme", nil)
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme", nil), http.StatusNotFound, middleware.CodeNotFound)
	for _, bad := range []string{"a%20b", "a:b", strings.Repeat("x", 65), "%2e%2e"} {
		details := expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/"+bad, nil), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, "tenant", middleware.IssueInvalid) {
			t.Errorf("%s: details %+v", bad, details)
		}
	}
}

// TestPatchTenant: name and invalid_envelope_action change alone or
// together; an empty name is the id; an empty patch, null values and an
// unknown member are 400; an unknown or deleted tenant is 404.
func TestPatchTenant(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	var got tenantView
	expectData(t, h.do(http.MethodPatch, "/admin/v1/tenants/acme", `{"invalid_envelope_action":"block"}`), http.StatusOK, &got)
	if got.InvalidEnvelopeAction != rule.ActionBlock || got.Name != "acme" {
		t.Errorf("after the action patch: %+v", got)
	}
	expectData(t, h.do(http.MethodPatch, "/admin/v1/tenants/acme", `{"name":"Acme Corp","invalid_envelope_action":"dry_run_block"}`), http.StatusOK, &got)
	if got.InvalidEnvelopeAction != rule.ActionDryRunBlock || got.Name != "Acme Corp" {
		t.Errorf("after the patch of both: %+v", got)
	}
	expectData(t, h.do(http.MethodPatch, "/admin/v1/tenants/acme", `{"name":""}`), http.StatusOK, &got)
	if got.Name != "acme" {
		t.Errorf("an empty name: %+v, want the id", got)
	}
	for body, field := range map[string]string{
		`{}`:                                  "body",
		`{"name":null}`:                       "name",
		`{"invalid_envelope_action":null}`:    "invalid_envelope_action",
		`{"invalid_envelope_action":"allow"}`: "invalid_envelope_action",
		`{"id":"other"}`:                      "id",
		`{"collector_id":"x"}`:                "collector_id",
	} {
		details := expectError(t, h.do(http.MethodPatch, "/admin/v1/tenants/acme", body), http.StatusBadRequest, middleware.CodeValidationFailed)
		if len(details) == 0 || details[0].Field != field {
			t.Errorf("%s: details %+v, want the field %s", body, details, field)
		}
	}
	expectError(t, h.do(http.MethodPatch, "/admin/v1/tenants/nobody", `{"name":"x"}`), http.StatusNotFound, middleware.CodeNotFound)
	h.do(http.MethodDelete, "/admin/v1/tenants/acme", nil)
	expectError(t, h.do(http.MethodPatch, "/admin/v1/tenants/acme", `{"name":"x"}`), http.StatusNotFound, middleware.CodeNotFound)
}

// TestDeleteTenant: 204 without a body, then the full rule reload ("*") and
// the tenant's flows_changed message are published; a second delete and an
// unknown tenant are 404 and publish nothing; without Valkey the delete
// still succeeds; a failing publish does not fail the delete.
func TestDeleteTenant(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme", nil)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("delete: %d %q", rec.Code, rec.Body.String())
	}
	if h.publisher.full != 1 || fmt.Sprint(h.publisher.flows) != "[acme:*]" {
		t.Errorf("published %d full reloads and flows_changed %v, want 1 and [acme:*]", h.publisher.full, h.publisher.flows)
	}
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/acme", nil), http.StatusNotFound, middleware.CodeNotFound)
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/nobody", nil), http.StatusNotFound, middleware.CodeNotFound)
	if h.publisher.full != 1 {
		t.Errorf("a refused delete published")
	}

	quiet := newHarness(t, withoutPublisher())
	quiet.tenants.add("acme")
	if rec := quiet.do(http.MethodDelete, "/admin/v1/tenants/acme", nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete without a publisher: %d %s", rec.Code, rec.Body.String())
	}
	failing := newHarness(t)
	failing.publisher.err = errStore
	failing.tenants.add("acme")
	if rec := failing.do(http.MethodDelete, "/admin/v1/tenants/acme", nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete with a failing publisher: %d %s", rec.Code, rec.Body.String())
	}
}

// TestListTenants_Pages: pages of the live tenants in (created_at, id)
// order with next_cursor null on the last; a deleted tenant is not listed;
// limit defaults to 50 and is 1 to 500; a cursor that is not one this list
// returned is 400 on the field cursor.
func TestListTenants_Pages(t *testing.T) {
	h := newHarness(t)
	var data listData[tenantView]
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants", nil), http.StatusOK, &data)
	if len(data.Items) != 0 || data.NextCursor != nil {
		t.Errorf("empty list: %+v", data)
	}
	if rec := h.do(http.MethodGet, "/admin/v1/tenants", nil); !strings.Contains(rec.Body.String(), `"items":[]`) || !strings.Contains(rec.Body.String(), `"next_cursor":null`) {
		t.Errorf("an empty page is not {items: [], next_cursor: null}: %s", rec.Body.String())
	}
	ids := []string{"t1", "t2", "t3", "t4", "t5", "gone"}
	for _, id := range ids {
		h.tenants.add(id)
	}
	h.do(http.MethodDelete, "/admin/v1/tenants/gone", nil)

	for _, limit := range []int{1, 2, 4, 5, 50} {
		var got []string
		path := fmt.Sprintf("/admin/v1/tenants?limit=%d", limit)
		for pages := 0; ; pages++ {
			if pages > 10 {
				t.Fatalf("limit %d: the pages do not end", limit)
			}
			var page listData[tenantView]
			expectData(t, h.do(http.MethodGet, path, nil), http.StatusOK, &page)
			if len(page.Items) > limit {
				t.Fatalf("limit %d: a page of %d", limit, len(page.Items))
			}
			for _, it := range page.Items {
				got = append(got, it.ID)
			}
			if page.NextCursor == nil {
				break
			}
			path = fmt.Sprintf("/admin/v1/tenants?limit=%d&cursor=%s", limit, *page.NextCursor)
		}
		if fmt.Sprint(got) != "[t1 t2 t3 t4 t5]" {
			t.Errorf("limit %d: walked %v", limit, got)
		}
	}
	var five listData[tenantView]
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants?limit=5", nil), http.StatusOK, &five)
	if five.NextCursor != nil {
		t.Errorf("a page that holds the last item has next_cursor %q, want null", *five.NextCursor)
	}

	keyCursor := encodeCursor(apiKeyPosition(h.mustKey(t, "t1")))
	for query, field := range map[string]string{
		"limit=0": "limit", "limit=501": "limit", "limit=-1": "limit", "limit=abc": "limit", "limit=05": "limit",
		"limit=%2B5": "limit", "limit=": "limit", "cursor=": "cursor", "cursor=!!!": "cursor",
		"cursor=" + encodeCursorRaw(`["not a time","t1"]`):            "cursor",
		"cursor=" + encodeCursorRaw(`["2030-01-01T00:00:00Z"]`):       "cursor",
		"cursor=" + encodeCursorRaw(`{"a":1}`):                        "cursor",
		"cursor=" + encodeCursorRaw(`["2030-01-01T00:00:00Z","a b"]`): "cursor",
		"cursor=" + keyCursor + "%3D":                                 "cursor",
	} {
		details := expectError(t, h.do(http.MethodGet, "/admin/v1/tenants?"+query, nil), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, field, middleware.IssueOutOfRange) && !hasDetail(details, field, middleware.IssueInvalid) &&
			!hasDetail(details, field, middleware.IssueMalformed) {
			t.Errorf("%s: details %+v, want the field %s", query, details, field)
		}
	}
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants?limit=500", nil), http.StatusOK, nil)
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants?limit=1", nil), http.StatusOK, nil)
}

// encodeCursorRaw is the cursor encoding of any text.
func encodeCursorRaw(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// mustKey creates an API key of tenant through the store and returns it.
func (h *harness) mustKey(t *testing.T, tenantID string) model.APIKey {
	t.Helper()
	k, err := h.keys.Create(t.Context(), tenantID, "k", strings.Repeat("ab", 32), "sgk_abcdefgh", nil)
	if err != nil {
		t.Fatal(err)
	}
	return *k
}

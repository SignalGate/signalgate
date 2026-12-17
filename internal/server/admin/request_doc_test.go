package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// requiredCase is one documented request body with required members: a
// body the handler accepts, and the members the handler requires.
type requiredCase struct {
	method, path string
	body         string
	required     []string
	status       int // the answer to body
}

// adminRequiredCases are the admin plane's request bodies whose schema has
// a top-level required list (the flow bodies, flat or nested, have none:
// what a create or a replace needs is the handler's, stated in the schema's
// description).
var adminRequiredCases = []requiredCase{
	{http.MethodPost, "/admin/v1/tenants", `{"id":"initech"}`, []string{"id"}, http.StatusCreated},
	{http.MethodPost, "/admin/v1/tenants/acme/api-keys", `{"name":"backend"}`, []string{"name"}, http.StatusCreated},
	{http.MethodPost, "/admin/v1/tenants/acme/rules",
		`{"method":"login","predicates":{"ip":{"operator":"equal","value":"192.0.2.4"}},"action":"block","description":"by hand"}`,
		[]string{"action", "description", "method", "predicates"}, http.StatusCreated},
	{http.MethodPost, "/admin/v1/tenants/acme/evaluate", `{"method":"login","ip":"192.0.2.4"}`, []string{"method"}, http.StatusOK},
}

// requestSchema is the JSON schema of the request body the document gives
// method and path on plane.
func requestSchema(t *testing.T, plane apitest.Plane, method, path string) *openapi3.Schema {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if !apitest.Documented(t, plane, req) {
		t.Fatalf("%s %s is not documented", method, path)
	}
	for template, item := range apitest.Doc(t).Paths.Map() {
		if apitest.PlaneOf(template) != plane || !samePath(template, path) {
			continue
		}
		op := item.GetOperation(method)
		if op == nil || op.RequestBody == nil || op.RequestBody.Value == nil {
			t.Fatalf("%s %s has no request body", method, template)
		}
		mt := op.RequestBody.Value.Content.Get("application/json")
		if mt == nil || mt.Schema == nil || mt.Schema.Value == nil {
			t.Fatalf("%s %s has no JSON body schema", method, template)
		}
		return mt.Schema.Value
	}
	t.Fatalf("no path of the document matches %s", path)
	return nil
}

// samePath reports whether a concrete path fits a template, segment by
// segment ({x} matches one segment).
func samePath(template, path string) bool {
	ts, ps := strings.Split(template, "/"), strings.Split(path, "/")
	if len(ts) != len(ps) {
		return false
	}
	for i := range ts {
		if !strings.HasPrefix(ts[i], "{") && ts[i] != ps[i] {
			return false
		}
	}
	return true
}

// without returns the JSON object body without its member key.
func without(t *testing.T, body, key string) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m[key]; !ok {
		t.Fatalf("the body %s has no %s", body, key)
	}
	delete(m, key)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestRequests_RequiredMembersAgreeWithTheDocument: for every admin request
// body whose schema lists required members, the document requires exactly
// the members the handler requires, and declares each one. The full body
// is accepted by both (the harness checks the request and the 2xx
// answer); a body without one required member is refused by both: 400
// VALIDATION_FAILED with that member's required detail, and
// apitest.CheckRequest's error. A member dropped from the document's
// required list or properties fails here.
func TestRequests_RequiredMembersAgreeWithTheDocument(t *testing.T) {
	documented := map[string]bool{}
	for template, item := range apitest.Doc(t).Paths.Map() {
		if apitest.PlaneOf(template) != apitest.AdminPlane {
			continue
		}
		for method, op := range item.Operations() {
			if op.RequestBody == nil || op.RequestBody.Value == nil {
				continue
			}
			if mt := op.RequestBody.Value.Content.Get("application/json"); mt != nil && mt.Schema != nil && mt.Schema.Value != nil &&
				len(mt.Schema.Value.Required) > 0 {
				documented[method+" "+template] = true
			}
		}
	}
	covered := map[string]bool{}
	for _, tc := range adminRequiredCases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			schema := requestSchema(t, apitest.AdminPlane, tc.method, tc.path)
			for template := range documented {
				if m, p, _ := strings.Cut(template, " "); m == tc.method && samePath(p, tc.path) {
					covered[template] = true
				}
			}
			got := slices.Clone(schema.Required)
			sort.Strings(got)
			if !slices.Equal(got, tc.required) {
				t.Errorf("the document requires %v, the handler %v", got, tc.required)
			}
			for _, m := range tc.required {
				if schema.Properties[m] == nil {
					t.Errorf("the document does not declare the required member %s", m)
				}
			}

			h := flowsHarness(t)
			if rec := h.do(tc.method, tc.path, tc.body); rec.Code != tc.status {
				t.Fatalf("the full body: %d %s, want %d", rec.Code, rec.Body.String(), tc.status)
			}
			for _, m := range tc.required {
				body := without(t, tc.body, m)
				details := expectError(t, h.do(tc.method, tc.path, body), http.StatusBadRequest, middleware.CodeValidationFailed)
				if !hasDetail(details, m, middleware.IssueRequired) {
					t.Errorf("without %s: details %+v, want %s required", m, details, m)
				}
				req := httptest.NewRequest(tc.method, tc.path, bytes.NewReader([]byte(body)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+h.token)
				if err := apitest.CheckRequest(apitest.AdminPlane, req, []byte(body)); err == nil {
					t.Errorf("without %s: the API document accepts the body the handler refuses: %s", m, body)
				}
			}
		})
	}
	for template := range documented {
		if !covered[template] {
			t.Errorf("%s has a required list and no case here", template)
		}
	}
}

// TestRequests_MediaTypeAgreesWithTheDocument: every admin request body
// of the document is application/json, and no handler reads a body under
// another media type. For each documented admin operation with a request
// body (walked from the document, so a new one is covered), on a tenant,
// a flow and a manual rule that exist: a body sent with no Content-Type,
// as curl -d's form type or as text/plain is refused by both, 415
// UNSUPPORTED_MEDIA_TYPE and apitest.CheckRequest's error, and the store
// sees no write; the same body sent as application/json with a charset is
// read (whatever the handler then answers, it is not 415).
func TestRequests_MediaTypeAgreesWithTheDocument(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/flows",
		`{"name":"signup","method":"signup","target_method":"signup_verified"}`), http.StatusCreated, nil)
	var created struct {
		ID string `json:"id"`
	}
	expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/rules", adminRequiredCases[2].body), http.StatusCreated, &created)
	concrete := strings.NewReplacer("{tenant}", "acme", "{name}", "signup", "{id}", created.ID)

	ops := 0
	for template, item := range apitest.Doc(t).Paths.Map() {
		if apitest.PlaneOf(template) != apitest.AdminPlane {
			continue
		}
		for method, op := range item.Operations() {
			if op.RequestBody == nil || op.RequestBody.Value == nil {
				continue
			}
			ops++
			path := concrete.Replace(template)
			send := func(contentType string) (*httptest.ResponseRecorder, error) {
				t.Helper()
				const raw = `{}`
				req := httptest.NewRequest(method, path, strings.NewReader(raw))
				req.Header.Set("Authorization", "Bearer "+h.token)
				req.Header.Set(middleware.RequestIDHeader, "req-admin")
				if contentType != "" {
					req.Header.Set("Content-Type", contentType)
				}
				refused := apitest.CheckRequest(apitest.AdminPlane, req, []byte(raw))
				return h.serve(req), refused
			}
			writes := len(h.rules.creates)
			for _, ct := range []string{"", "application/x-www-form-urlencoded", "text/plain"} {
				rec, refused := send(ct)
				if refused == nil {
					t.Errorf("%s %s with Content-Type %q: the document accepts the body", method, template, ct)
				}
				expectError(t, rec, http.StatusUnsupportedMediaType, middleware.CodeUnsupportedMediaType)
			}
			if len(h.rules.creates) != writes {
				t.Errorf("%s %s: a refused media type reached the store", method, template)
			}
			if rec, _ := send("application/json; charset=utf-8"); rec.Code == http.StatusUnsupportedMediaType {
				t.Errorf("%s %s: application/json with a charset answered 415", method, template)
			}
		}
	}
	if ops < 10 {
		t.Errorf("%d admin operations with a request body, want at least 10", ops)
	}
	t.Logf("%d admin operations with a request body refuse a non-JSON media type", ops)
}

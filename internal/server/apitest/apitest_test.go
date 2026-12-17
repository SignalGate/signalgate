package apitest

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// TestDoc_LoadsAndValidates: the API document is OpenAPI 3.1, loads and
// passes kin-openapi's validation.
func TestDoc_LoadsAndValidates(t *testing.T) {
	d := Doc(t)
	if !strings.HasPrefix(d.OpenAPI, "3.1") || !d.IsOpenAPI31OrLater() {
		t.Errorf("openapi = %q, want 3.1", d.OpenAPI)
	}
	if d.Paths.Value("/v1/check") == nil || d.Paths.Value("/v1/log") == nil {
		t.Error("the data-plane routes are not documented")
	}
}

// TestValidate_CatchesAnUndocumentedAnswer: a response that breaks the
// document fails the check (a wrong code for the status, an undocumented
// status, an undocumented route, an answer without X-Request-Id or with
// one the header's pattern refuses), and a conforming one passes.
func TestValidate_CatchesAnUndocumentedAnswer(t *testing.T) {
	ok := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	v0 := httptest.NewRequest(http.MethodPost, "/v0/a/b/c", nil)
	const v0Body = `{"ok":false,"error":{"code":"API_VERSION_UNSUPPORTED","message":"m","request_id":"r"}}`
	for name, tc := range map[string]struct {
		req       *http.Request
		status    int
		body      string
		requestID string
		fails     bool
	}{
		"conforming":            {ok, 200, `{"status":"ok"}`, "r", false},
		"extra key":             {ok, 200, `{"status":"ok","rules":3}`, "r", true},
		"undocumented status":   {ok, 500, `{"status":"ok"}`, "r", true},
		"no request id":         {ok, 200, `{"status":"ok"}`, "", true},
		"bad request id":        {ok, 200, `{"status":"ok"}`, "a b", true},
		"v0 at depth":           {v0, 404, v0Body, "r", false},
		"v0 without request id": {v0, 404, v0Body, "", true},
		"v0 wrong code":         {httptest.NewRequest(http.MethodGet, "/v0/check", nil), 404, `{"ok":false,"error":{"code":"NOT_FOUND","message":"m","request_id":"r"}}`, "r", true},
		"undocumented route":    {httptest.NewRequest(http.MethodGet, "/v2/check", nil), 404, `{}`, "r", true},
	} {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json; charset=utf-8")
		if tc.requestID != "" {
			rec.Header().Set("X-Request-Id", tc.requestID)
		}
		rec.WriteHeader(tc.status)
		rec.WriteString(tc.body)
		if err := Check(tc.req, rec); (err != nil) != tc.fails {
			t.Errorf("%s: Check = %v, want a failure %v", name, err, tc.fails)
		}
	}
}

// TestDoc_Planes: every admin path is under /admin/v1 and names the admin
// listener as its only server; no data-plane path names a server of its
// own (the document's server, the data listener, applies).
func TestDoc_Planes(t *testing.T) {
	admin := 0
	for path, item := range Doc(t).Paths.Map() {
		switch PlaneOf(path) {
		case AdminPlane:
			admin++
			if !strings.HasPrefix(path, "/admin/v1/") || len(item.Servers) != 1 || item.Servers[0].URL != "http://127.0.0.1:8081" {
				t.Errorf("%s: an admin path with servers %v", path, item.Servers)
			}
		default:
			if len(item.Servers) != 0 {
				t.Errorf("%s: a data-plane path with its own servers", path)
			}
		}
	}
	if admin != 16 {
		t.Errorf("%d admin paths, want 16", admin)
	}
}

// TestCheck_IsPerPlane: a request is looked up among its own listener's
// paths only, so the admin listener's NoRoute answer to a data-plane path
// is not documented there, and the reverse.
func TestCheck_IsPerPlane(t *testing.T) {
	for _, tc := range []struct {
		plane  Plane
		method string
		path   string
		want   bool
	}{
		{AdminPlane, http.MethodGet, "/admin/v1/status", true},
		{AdminPlane, http.MethodDelete, "/admin/v1/tenants/acme/rules/00000000-0000-0000-0000-000000000001", true},
		{AdminPlane, http.MethodPost, "/v1/check", false},
		{AdminPlane, http.MethodGet, "/v0/flows", false},
		{AdminPlane, http.MethodPut, "/admin/v1/tenants/acme", false},
		{AdminPlane, http.MethodGet, "/admin/v1/tenants/", false},
		{DataPlane, http.MethodGet, "/admin/v1/status", false},
		{DataPlane, http.MethodPost, "/v1/check", true},
		{DataPlane, http.MethodGet, "/v0/a/b", true},
	} {
		if got := Documented(t, tc.plane, httptest.NewRequest(tc.method, tc.path, nil)); got != tc.want {
			t.Errorf("%s %s %s: documented %v, want %v", tc.plane, tc.method, tc.path, got, tc.want)
		}
	}
}

// adminAnswer records an admin answer for CheckAdmin, with the request id
// header every answer carries.
func adminAnswer(status int, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json; charset=utf-8")
	rec.Header().Set("X-Request-Id", "r")
	rec.WriteHeader(status)
	rec.WriteString(body)
	return rec
}

// TestCheckAdmin_CatchesAnUndocumentedAnswer: on the admin plane, a code the
// status does not document, a member the answer does not have, a spec key
// the flow spec does not have (unevaluatedProperties through allOf), a
// missing spec key and a status the operation does not list all fail; the
// conforming answers pass.
func TestCheckAdmin_CatchesAnUndocumentedAnswer(t *testing.T) {
	_, spec, err := flowspec.DecodeAndValidate(flowspec.FlowKey{TenantID: "acme", Name: "signup"},
		[]byte(`{"method":"signup","target_method":"signup_verified"}`), flowspec.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	flow := func(spec string) string {
		return `{"ok":true,"data":{"name":"signup","enabled":true,"spec":` + spec +
			`,"created_at":"2030-01-02T03:04:05Z","updated_at":"2030-01-02T03:04:05Z"}}`
	}
	withExtra := strings.Replace(string(spec), `{`, `{"heavy":true,`, 1)
	withoutAction := strings.Replace(string(spec), `"action":"dry_run_block",`, ``, 1)
	if withoutAction == string(spec) {
		t.Fatalf("the canonical spec has no action member: %s", spec)
	}
	get := httptest.NewRequest(http.MethodGet, "/admin/v1/tenants/acme/flows/signup", nil)
	errBody := func(code string) string {
		return `{"ok":false,"error":{"code":"` + code + `","message":"m","request_id":"r"}}`
	}
	for name, tc := range map[string]struct {
		req    *http.Request
		status int
		body   string
		fails  bool
	}{
		"flow":                   {get, 200, flow(string(spec)), false},
		"flow spec extra key":    {get, 200, flow(withExtra), true},
		"flow spec missing key":  {get, 200, flow(withoutAction), true},
		"flow extra member":      {get, 200, strings.Replace(flow(string(spec)), `"enabled":true`, `"enabled":true,"tenant_id":"acme"`, 1), true},
		"not found":              {get, 404, errBody("NOT_FOUND"), false},
		"wrong code for 404":     {get, 404, errBody("NOT_YET_VISIBLE"), true},
		"undocumented status":    {get, 409, errBody("CONFLICT"), true},
		"guard tripped on patch": {httptest.NewRequest(http.MethodPatch, "/admin/v1/tenants/acme/flows/signup", nil), 409, errBody("GUARD_TRIPPED"), false},
		"admin issue":            {get, 400, `{"ok":false,"error":{"code":"VALIDATION_FAILED","message":"m","request_id":"r","details":[{"field":"name","issue":"immutable"}]}}`, false},
		"unknown issue":          {get, 400, `{"ok":false,"error":{"code":"VALIDATION_FAILED","message":"m","request_id":"r","details":[{"field":"name","issue":"bad"}]}}`, true},
		"deleted tenant":         {httptest.NewRequest(http.MethodDelete, "/admin/v1/tenants/acme", nil), 204, ``, false},
	} {
		if err := CheckAdmin(tc.req, adminAnswer(tc.status, tc.body)); (err != nil) != tc.fails {
			t.Errorf("%s: CheckAdmin = %v, want a failure %v", name, err, tc.fails)
		}
	}
	for _, status := range []int{200, 204, 404} {
		rec := adminAnswer(status, map[int]string{200: flow(string(spec)), 404: errBody("NOT_FOUND")}[status])
		rec.Header().Del("X-Request-Id")
		req := get
		if status == 204 {
			req = httptest.NewRequest(http.MethodDelete, "/admin/v1/tenants/acme", nil)
		}
		if err := CheckAdmin(req, rec); err == nil || !strings.Contains(err.Error(), `"X-Request-Id" missing`) {
			t.Errorf("%d without X-Request-Id: CheckAdmin = %v, want the missing header", status, err)
		}
	}
}

// testHelperDirs are the test-helper packages whose non-test files may
// import apitest: each is itself imported by tests only (its own
// TestImportedByTestsOnly), so apitest still never reaches a binary.
var testHelperDirs = []string{filepath.Join("internal", "adminclient", "adminclienttest")}

// TestImportedByTestsOnly: no package but a test, or a test helper of
// testHelperDirs, imports apitest.
func TestImportedByTestsOnly(t *testing.T) {
	const path = `"github.com/SignalGate/signalgate/internal/server/apitest"`
	root := moduleRoot()
	helper := func(p string) bool {
		rel, err := filepath.Rel(root, filepath.Dir(p))
		return err == nil && slices.Contains(testHelperDirs, rel)
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "dist", ".venv":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), path) && !helper(p) {
			rel, _ := filepath.Rel(root, p)
			t.Errorf("%s imports apitest outside a test", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestCheckRequest: a documented request passes; an unknown body member,
// a missing required member, a bad query value, a missing or wrong-kind
// bearer, an undocumented route and a request of the other plane fail.
func TestCheckRequest(t *testing.T) {
	req := func(method, target, bearer string) *http.Request {
		r := httptest.NewRequest(method, target, nil)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	const admin, apiKey = "sga_x", "sgk_x"
	if err := CheckRequest(AdminPlane, req("POST", "/admin/v1/tenants", admin), []byte(`{"id":"acme","name":"Acme"}`)); err != nil {
		t.Errorf("a documented create: %v", err)
	}
	if err := CheckRequest(AdminPlane, req("GET", "/admin/v1/tenants/acme/rules?type=auto&limit=10", admin), nil); err != nil {
		t.Errorf("a documented list: %v", err)
	}
	if err := CheckRequest(DataPlane, req("POST", "/v1/check", apiKey), []byte(`{"user_id":"u","ip":"192.0.2.1","method":"login","timestamp":"2030-01-01T00:00:00Z"}`)); err != nil {
		t.Errorf("a documented check: %v", err)
	}
	for name, tc := range map[string]struct {
		plane  Plane
		r      *http.Request
		body   string
		reason string
	}{
		"unknown member":  {AdminPlane, req("POST", "/admin/v1/tenants", admin), `{"id":"acme","colour":"red"}`, "colour"},
		"missing member":  {AdminPlane, req("POST", "/admin/v1/tenants/acme/api-keys", admin), `{}`, "name"},
		"bad query":       {AdminPlane, req("GET", "/admin/v1/tenants/acme/rules?type=mined", admin), ``, "type"},
		"no bearer":       {AdminPlane, req("GET", "/admin/v1/keys", ""), ``, "security"},
		"an API key":      {AdminPlane, req("GET", "/admin/v1/keys", apiKey), ``, "security"},
		"undocumented":    {AdminPlane, req("GET", "/admin/v1/stats", admin), ``, "not documented"},
		"the other plane": {DataPlane, req("GET", "/admin/v1/keys", admin), ``, "not documented"},
	} {
		err := CheckRequest(tc.plane, tc.r, []byte(tc.body))
		if err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("%s: %v, want an error naming %q", name, err, tc.reason)
		}
	}
}

package dataplane

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// TestHealthz: a bare 200 {"status":"ok"} whatever the readiness.
func TestHealthz(t *testing.T) {
	hs := newHarness(t)
	hs.ready.set(NotReady)
	rec := get(hs, "/healthz")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"status":"ok"}` || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
}

// TestReadyz: ok and degraded are 200, not ready (and any other state)
// 503, each with the state alone as the body.
func TestReadyz(t *testing.T) {
	hs := newHarness(t)
	for state, want := range map[ReadyState]struct {
		code int
		body string
	}{
		Ready:            {200, `{"status":"ok"}`},
		Degraded:         {200, `{"status":"degraded"}`},
		NotReady:         {503, `{"status":"not_ready"}`},
		ReadyState("??"): {503, `{"status":"not_ready"}`},
	} {
		hs.ready.set(state)
		rec := get(hs, "/readyz")
		if rec.Code != want.code || strings.TrimSpace(rec.Body.String()) != want.body {
			t.Errorf("state %q: %d %s, want %d %s", state, rec.Code, rec.Body.String(), want.code, want.body)
		}
	}
}

// TestNoRoute: every /v0 path, at any depth and with any method, is 404
// API_VERSION_UNSUPPORTED with the integration hint; any other unknown path
// or method is 404 NOT_FOUND, and no path is redirected.
func TestNoRoute(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	for _, tc := range []struct {
		method, path, code string
		documented         bool
	}{
		{http.MethodPost, "/v0/check", middleware.CodeAPIVersionUnsupported, true},
		{http.MethodPost, "/v0/log", middleware.CodeAPIVersionUnsupported, true},
		{http.MethodGet, "/v0/health", middleware.CodeAPIVersionUnsupported, true},
		{http.MethodDelete, "/v0/a/b/c", middleware.CodeAPIVersionUnsupported, true},
		{http.MethodGet, "/v0", middleware.CodeAPIVersionUnsupported, false},
		{http.MethodGet, "/v1/check", middleware.CodeNotFound, false},
		{http.MethodPost, "/v1/check/", middleware.CodeNotFound, false},
		{http.MethodGet, "/v2/check", middleware.CodeNotFound, false},
		{http.MethodGet, "/", middleware.CodeNotFound, false},
		{http.MethodGet, "/v0x/check", middleware.CodeNotFound, false},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+acme.key)
		rec := hs.serve(req, tc.documented)
		e := errorAnswer(t, rec)
		if rec.Code != http.StatusNotFound || e.Code != tc.code || e.RequestID == "" {
			t.Errorf("%s %s: %d %+v, want 404 %s", tc.method, tc.path, rec.Code, e, tc.code)
		}
		if tc.code == middleware.CodeAPIVersionUnsupported && e.Message != MsgAPIVersionUnsupported {
			t.Errorf("%s %s: message %q", tc.method, tc.path, e.Message)
		}
	}
}

// TestRoutes_AreTheDocumentedOnes: the routes Register mounts are exactly
// the data-plane paths of docs/api/openapi.yaml with their methods (the
// document's /v0/{path} stands for NoRoute; the admin plane's paths belong
// to the other listener), and each route whose operation has a security
// requirement answers a request without an API key 401.
func TestRoutes_AreTheDocumentedOnes(t *testing.T) {
	hs := newHarness(t)
	doc := apitest.Doc(t)
	var mounted []string
	for _, r := range hs.r.Routes() {
		path := r.Path
		if i := strings.Index(path, ":"); i >= 0 {
			path = path[:i] + "{" + path[i+1:] + "}"
		}
		mounted = append(mounted, r.Method+" "+path)
		var op *openapi3.Operation
		if item := doc.Paths.Value(path); item != nil {
			op = item.GetOperation(r.Method)
		}
		if op == nil {
			continue // undocumented: the comparison below fails
		}
		security := doc.Security
		if op.Security != nil {
			security = *op.Security
		}
		if len(security) == 0 {
			continue // no security requirement: open to any caller
		}
		if rec := hs.serve(httptest.NewRequest(r.Method, r.Path, nil), true); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: a request without an API key is answered %d %s, want 401", r.Method, r.Path, rec.Code, rec.Body.String())
		}
	}
	var documented []string
	for path, item := range doc.Paths.Map() {
		if strings.HasPrefix(path, "/v0/") || apitest.PlaneOf(path) != apitest.DataPlane {
			continue
		}
		for method := range item.Operations() {
			documented = append(documented, method+" "+path)
		}
	}
	slices.Sort(mounted)
	slices.Sort(documented)
	if !slices.Equal(mounted, documented) {
		t.Errorf("routes:\n mounted    %v\n documented %v", mounted, documented)
	}
}

package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// adminRoutes is every route of the admin plane, with a body for the
// writes, as one request each.
var adminRoutes = []struct {
	method, path string
	body         string
	tenantScoped bool
}{
	{http.MethodGet, "/admin/v1/tenants", "", false},
	{http.MethodPost, "/admin/v1/tenants", `{"id":"newco"}`, false},
	{http.MethodGet, "/admin/v1/tenants/acme", "", true},
	{http.MethodPatch, "/admin/v1/tenants/acme", `{"name":"Acme"}`, true},
	{http.MethodPost, "/admin/v1/tenants/acme/api-keys", `{"name":"ci"}`, true},
	{http.MethodGet, "/admin/v1/tenants/acme/api-keys", "", true},
	{http.MethodDelete, "/admin/v1/tenants/acme/api-keys/00000000-0000-0000-0000-000000000001", "", true},
	{http.MethodGet, "/admin/v1/tenants/acme/collector-config", "", true},
	{http.MethodPost, "/admin/v1/tenants/acme/flows", `{"name":"signup","method":"signup","target_method":"signup_verified"}`, true},
	{http.MethodGet, "/admin/v1/tenants/acme/flows", "", true},
	{http.MethodGet, "/admin/v1/tenants/acme/flows/signup", "", true},
	{http.MethodPut, "/admin/v1/tenants/acme/flows/signup", `{"enabled":true,"method":"signup","target_method":"signup_verified"}`, true},
	{http.MethodPatch, "/admin/v1/tenants/acme/flows/signup", `{"enabled":false}`, true},
	{http.MethodDelete, "/admin/v1/tenants/acme/flows/signup", "", true},
	{http.MethodPost, "/admin/v1/tenants/acme/flows/signup/preview", `{}`, true},
	{http.MethodGet, "/admin/v1/tenants/acme/flows/signup/preview", "", true},
	{http.MethodGet, "/admin/v1/tenants/acme/rules", "", true},
	{http.MethodPost, "/admin/v1/tenants/acme/rules", `{"method":"login","predicates":{"ip":{"operator":"equal","value":"192.0.2.4"}},"action":"block","description":"d"}`, true},
	{http.MethodGet, "/admin/v1/tenants/acme/rules/00000000-0000-0000-0000-000000000001", "", true},
	{http.MethodPatch, "/admin/v1/tenants/acme/rules/00000000-0000-0000-0000-000000000001", `{"enabled":false}`, true},
	{http.MethodDelete, "/admin/v1/tenants/acme/rules/00000000-0000-0000-0000-000000000001", "", true},
	{http.MethodGet, "/admin/v1/tenants/acme/checks/0190a000-0000-7000-8000-000000000001", "", true},
	{http.MethodPost, "/admin/v1/tenants/acme/evaluate", `{"method":"login"}`, true},
	{http.MethodGet, "/admin/v1/tenants/acme/export", "", true},
	{http.MethodGet, "/admin/v1/keys", "", false},
	{http.MethodGet, "/admin/v1/schema/fields", "", false},
	{http.MethodGet, "/admin/v1/status", "", false},
	// Last: the tenant delete removes what the routes above read.
	{http.MethodDelete, "/admin/v1/tenants/acme", "", true},
}

// TestRegister_Routes pins the HTTP surface of the admin plane: exactly the
// tenant routes (API keys, collector config, flows and previews, rules,
// explain, evaluate, export), the keyring, the field table and the status,
// all under /admin/v1; no data-plane route and no /v0 route. They are
// exactly the admin paths of docs/api/openapi.yaml with their methods.
func TestRegister_Routes(t *testing.T) {
	h := newHarness(t)
	var got, mounted, documented []string
	for _, r := range h.r.Routes() {
		got = append(got, r.Method+" "+r.Path)
		mounted = append(mounted, r.Method+" "+apitest.DocPath(r.Path))
		if !strings.HasPrefix(r.Path, "/admin/v1/") {
			t.Errorf("route %s %s is outside /admin/v1", r.Method, r.Path)
		}
	}
	for path, item := range apitest.Doc(t).Paths.Map() {
		for method := range item.Operations() {
			if apitest.PlaneOf(path) == apitest.AdminPlane {
				documented = append(documented, method+" "+path)
			}
		}
	}
	sort.Strings(mounted)
	sort.Strings(documented)
	if fmt.Sprint(mounted) != fmt.Sprint(documented) {
		t.Errorf("routes:\n mounted    %v\n documented %v", mounted, documented)
	}
	sort.Strings(got)
	want := []string{
		"DELETE /admin/v1/tenants/:tenant",
		"DELETE /admin/v1/tenants/:tenant/api-keys/:id",
		"DELETE /admin/v1/tenants/:tenant/flows/:name",
		"DELETE /admin/v1/tenants/:tenant/rules/:id",
		"GET /admin/v1/keys",
		"GET /admin/v1/schema/fields",
		"GET /admin/v1/status",
		"GET /admin/v1/tenants",
		"GET /admin/v1/tenants/:tenant",
		"GET /admin/v1/tenants/:tenant/api-keys",
		"GET /admin/v1/tenants/:tenant/checks/:check_id",
		"GET /admin/v1/tenants/:tenant/collector-config",
		"GET /admin/v1/tenants/:tenant/export",
		"GET /admin/v1/tenants/:tenant/flows",
		"GET /admin/v1/tenants/:tenant/flows/:name",
		"GET /admin/v1/tenants/:tenant/flows/:name/preview",
		"GET /admin/v1/tenants/:tenant/rules",
		"GET /admin/v1/tenants/:tenant/rules/:id",
		"PATCH /admin/v1/tenants/:tenant",
		"PATCH /admin/v1/tenants/:tenant/flows/:name",
		"PATCH /admin/v1/tenants/:tenant/rules/:id",
		"POST /admin/v1/tenants",
		"POST /admin/v1/tenants/:tenant/api-keys",
		"POST /admin/v1/tenants/:tenant/evaluate",
		"POST /admin/v1/tenants/:tenant/flows",
		"POST /admin/v1/tenants/:tenant/flows/:name/preview",
		"POST /admin/v1/tenants/:tenant/rules",
		"PUT /admin/v1/tenants/:tenant/flows/:name",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("routes:\n got %v\nwant %v", got, want)
	}
	if len(adminRoutes) != len(want) {
		t.Errorf("adminRoutes lists %d routes, the plane has %d", len(adminRoutes), len(want))
	}
}

// TestRoutes_RequireTheAdminToken: every route refuses a request without the
// deployment's admin token with 401 UNAUTHORIZED before any store is read:
// no header, another scheme, an API key, a malformed or mistyped token, the
// documented example and a valid admin token of another deployment.
func TestRoutes_RequireTheAdminToken(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	other, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	apiKey, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	last := byte('A')
	if h.token[len(h.token)-1] == last {
		last = 'B'
	}
	bearers := map[string]string{
		"no header":               "",
		"an API key":              apiKey,
		"a truncated token":       h.token[:len(h.token)-1],
		"a mistyped token":        h.token[:len(h.token)-1] + string(last),
		"the documented example":  credential.Example(credential.AdminToken),
		"another deployment's":    other,
		"the token in lower case": strings.ToLower(h.token),
	}
	for _, route := range adminRoutes {
		for name, bearer := range bearers {
			var body any
			if route.body != "" {
				body = route.body
			}
			rec := h.doAs(bearer, route.method, route.path, body)
			expectError(t, rec, http.StatusUnauthorized, middleware.CodeUnauthorized)
			_ = name
		}
		// Another scheme.
		req := httptest.NewRequest(route.method, route.path, strings.NewReader(route.body))
		req.Header.Set("Authorization", "Basic "+h.token)
		req.Header.Set(middleware.RequestIDHeader, "req-admin")
		expectError(t, h.serve(req), http.StatusUnauthorized, middleware.CodeUnauthorized)
	}
	if h.tenants.calls != 0 || h.keys.calls != 0 || h.usage.calls != 0 || h.health.calls != 0 ||
		h.flows.calls != 0 || h.previews.calls != 0 || h.rules.calls != 0 || len(h.checks.reads) != 0 {
		t.Errorf("a refused request reached a store: tenants %d, keys %d, usage %d, health %d, flows %d, previews %d, rules %d, checks %d",
			h.tenants.calls, h.keys.calls, h.usage.calls, h.health.calls, h.flows.calls, h.previews.calls, h.rules.calls, len(h.checks.reads))
	}
	// The right token passes.
	if rec := h.do(http.MethodGet, "/admin/v1/tenants", nil); rec.Code != http.StatusOK {
		t.Errorf("the admin token: %d %s", rec.Code, rec.Body.String())
	}
}

// TestRoutes_CallAuthorize: with a principal that covers nothing, every
// route is refused before it touches a store: a tenant route with the same
// 404 NOT_FOUND as an unknown tenant, a deployment-wide route with 401.
// The superuser principal passes the same routes.
func TestRoutes_CallAuthorize(t *testing.T) {
	nobody := func(c *gin.Context) { middleware.SetPrincipal(c, middleware.Principal{}); c.Next() }
	h := newHarness(t, withAuth(nobody))
	h.tenants.add("acme")
	for _, route := range adminRoutes {
		var body any
		if route.body != "" {
			body = route.body
		}
		rec := h.do(route.method, route.path, body)
		if route.tenantScoped {
			expectError(t, rec, http.StatusNotFound, middleware.CodeNotFound)
		} else {
			expectError(t, rec, http.StatusUnauthorized, middleware.CodeUnauthorized)
		}
	}
	if full, flows, partitions := h.publisher.published(); h.tenants.calls != 0 || h.keys.calls != 0 || h.usage.calls != 0 ||
		h.health.calls != 0 || h.flows.calls != 0 || h.previews.calls != 0 || h.rules.calls != 0 || len(h.checks.reads) != 0 ||
		full != 0 || len(flows) != 0 || len(partitions) != 0 {
		t.Errorf("an unauthorized request reached a store: tenants %d, keys %d, usage %d, health %d, flows %d, previews %d, rules %d, checks %d, publishes %d %v %v",
			h.tenants.calls, h.keys.calls, h.usage.calls, h.health.calls, h.flows.calls, h.previews.calls, h.rules.calls, len(h.checks.reads),
			full, flows, partitions)
	}
	unknown := h.do(http.MethodGet, "/admin/v1/tenants/acme", nil)
	super := func(c *gin.Context) { middleware.SetPrincipal(c, middleware.Principal{Superuser: true}); c.Next() }
	s := newHarness(t, withAuth(super))
	if rec := s.do(http.MethodGet, "/admin/v1/tenants/acme", nil); rec.Body.String() != unknown.Body.String() {
		t.Errorf("a refused tenant (%s) answers unlike an unknown one (%s)", unknown.Body.String(), rec.Body.String())
	}
	s.tenants.add("acme")
	for _, route := range adminRoutes {
		var body any
		if route.body != "" {
			body = route.body
		}
		if rec := s.do(route.method, route.path, body); rec.Code == http.StatusUnauthorized {
			t.Errorf("superuser %s %s: %d %s", route.method, route.path, rec.Code, rec.Body.String())
		}
	}
	if s.tenants.calls == 0 || s.keys.calls == 0 || s.usage.calls == 0 || s.health.calls == 0 ||
		s.flows.calls == 0 || s.previews.calls == 0 || s.rules.calls == 0 || len(s.checks.reads) == 0 {
		t.Errorf("the superuser's requests did not reach the stores: tenants %d, keys %d, usage %d, health %d, flows %d, previews %d, rules %d, checks %d",
			s.tenants.calls, s.keys.calls, s.usage.calls, s.health.calls, s.flows.calls, s.previews.calls, s.rules.calls, len(s.checks.reads))
	}
}

// TestRoutes_BodyLimit: a body over 1 MiB is 413 PAYLOAD_TOO_LARGE, whether
// it declares its length or not; 1 MiB itself is read.
func TestRoutes_BodyLimit(t *testing.T) {
	h := newHarness(t)
	padded := func(n int) []byte {
		body := []byte(`{"id":"big"}`)
		return append(body, []byte(strings.Repeat(" ", n-len(body)))...)
	}
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants", padded(middleware.AdminBodyLimit+1)),
		http.StatusRequestEntityTooLarge, middleware.CodePayloadTooLarge)

	req := httptest.NewRequest(http.MethodPost, "/admin/v1/tenants", strings.NewReader(string(padded(middleware.AdminBodyLimit+1))))
	req.ContentLength = -1 // chunked: no declared length
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set(middleware.RequestIDHeader, "req-admin")
	expectError(t, h.serve(req), http.StatusRequestEntityTooLarge, middleware.CodePayloadTooLarge)

	if rec := h.do(http.MethodPost, "/admin/v1/tenants", padded(middleware.AdminBodyLimit)); rec.Code != http.StatusCreated {
		t.Errorf("a body of exactly 1 MiB: %d %s", rec.Code, rec.Body.String())
	}
}

// TestNoRoute: any other path or method on the admin listener is 404
// NOT_FOUND, the data plane's paths included.
func TestNoRoute(t *testing.T) {
	h := newHarness(t)
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/check"}, {http.MethodGet, "/healthz"}, {http.MethodGet, "/v0/api-keys"},
		{http.MethodGet, "/admin/v1"}, {http.MethodGet, "/admin/v1/tenants/"}, {http.MethodPut, "/admin/v1/tenants/acme"},
		{http.MethodGet, "/admin/v2/tenants"}, {http.MethodGet, "/admin/v1/tenants/acme/webhooks"},
		{http.MethodGet, "/v0/flows/acme"}, {http.MethodPost, "/admin/v1/tenants/acme/rules/x"},
	} {
		expectError(t, h.do(tc.method, tc.path, nil), http.StatusNotFound, middleware.CodeNotFound)
	}
}

// TestNew_PortsAreRequired: New panics on every missing port, Checks and
// Publisher included (ports are never nil: serve wires sink.NoChecks and
// storage.NoPublisher for a missing ClickHouse or Valkey), and takes the
// harness's ports, the no-ops included.
func TestNew_PortsAreRequired(t *testing.T) {
	h := newHarness(t, withoutPublisher(), withoutChecks())
	if _, ok := h.h.deps.Publisher.(storage.NoPublisher); !ok {
		t.Fatalf("withoutPublisher wired %T", h.h.deps.Publisher)
	}
	if _, ok := h.h.deps.Checks.(sink.NoChecks); !ok {
		t.Fatalf("withoutChecks wired %T", h.h.deps.Checks)
	}
	typ := reflect.TypeOf(Deps{})
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i).Name
		t.Run(field, func(t *testing.T) {
			deps := h.h.deps
			reflect.ValueOf(&deps).Elem().Field(i).Set(reflect.Zero(typ.Field(i).Type))
			defer func() {
				if recover() == nil {
					t.Errorf("New without %s did not panic", field)
				}
			}()
			New(deps, Config{})
		})
	}
}

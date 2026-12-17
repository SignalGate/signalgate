// Package apitest checks the responses of handler tests against the API
// document, docs/api/openapi.yaml, with kin-openapi: the route and method
// are documented, the status is one of the operation's, and the documented
// headers and the JSON body match their schemas. The document covers both
// listeners of signalgate serve; each check looks a request up among the
// paths of one listener (Validate and Check the data plane, ValidateAdmin
// and CheckAdmin the admin plane). It also reads which answers each
// operation documents (DocumentedAnswers), and it loads the contract
// fixtures of testdata/contract: one file per data-plane error row
// (Fixtures) and the clients' contract (LoadClientRequests,
// LoadClientResponses, LoadClientT1). Only tests import it (a test of
// this package checks that).
package apitest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

// modulePath is the module whose root holds the document.
const modulePath = "github.com/SignalGate/signalgate"

// DocFile is the API document: docs/api/openapi.yaml under the module
// root, the nearest directory from the working directory up whose go.mod
// declares the module (go test runs in the package directory; this also
// holds under -trimpath).
func DocFile() string {
	return filepath.Join(moduleRoot(), "docs", "api", "openapi.yaml")
}

func moduleRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return "."
	}
	for {
		if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if f := strings.Fields(line); len(f) == 2 && f[0] == "module" && strings.Trim(f[1], `"`) == modulePath {
					return dir
				}
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "."
		}
		dir = parent
	}
}

// Plane is a listener of signalgate serve. The document lists both
// listeners' paths; a path of the admin plane is one under AdminPrefix,
// and its path item names the admin listener as its server.
type Plane string

// The planes.
const (
	DataPlane  Plane = "data"
	AdminPlane Plane = "admin"
)

// AdminPrefix starts every path of the admin plane.
const AdminPrefix = "/admin/"

// PlaneOf is the plane a documented path belongs to.
func PlaneOf(path string) Plane {
	if strings.HasPrefix(path, AdminPrefix) {
		return AdminPlane
	}
	return DataPlane
}

var (
	once         sync.Once
	doc          *openapi3.T
	planeRouters map[Plane]routers.Router
	loadErr      error
)

func load() {
	loader := openapi3.NewLoader()
	doc, loadErr = loader.LoadFromFile(DocFile())
	if loadErr != nil {
		return
	}
	if loadErr = doc.Validate(loader.Context); loadErr != nil {
		return
	}
	planeRouters = map[Plane]routers.Router{}
	for _, plane := range []Plane{DataPlane, AdminPlane} {
		if planeRouters[plane], loadErr = planeRouter(doc, plane); loadErr != nil {
			return
		}
	}
}

// planeRouter matches the paths of one plane on any host: the document's
// servers (and the admin path items' own) are examples.
func planeRouter(d *openapi3.T, plane Plane) (routers.Router, error) {
	sub := *d
	sub.Servers = nil
	sub.Paths = openapi3.NewPaths()
	for path, item := range d.Paths.Map() {
		if PlaneOf(path) != plane {
			continue
		}
		clone := *item
		clone.Servers = nil
		sub.Paths.Set(path, &clone)
	}
	return gorillamux.NewRouter(&sub)
}

// Doc returns the loaded, validated document.
func Doc(tb testing.TB) *openapi3.T {
	tb.Helper()
	once.Do(load)
	if loadErr != nil {
		tb.Fatalf("apitest: %s: %v", DocFile(), loadErr)
	}
	return doc
}

// Validate checks the response a data-plane handler wrote to rec for req
// and reports a mismatch as a test error.
func Validate(tb testing.TB, req *http.Request, rec *httptest.ResponseRecorder) {
	tb.Helper()
	validate(tb, DataPlane, req, rec)
}

// ValidateAdmin is Validate for the admin plane.
func ValidateAdmin(tb testing.TB, req *http.Request, rec *httptest.ResponseRecorder) {
	tb.Helper()
	validate(tb, AdminPlane, req, rec)
}

func validate(tb testing.TB, plane Plane, req *http.Request, rec *httptest.ResponseRecorder) {
	tb.Helper()
	Doc(tb)
	if err := CheckOn(plane, req, rec.Code, rec.Header(), rec.Body.Bytes()); err != nil {
		tb.Errorf("apitest: %v\nbody: %s", err, rec.Body.String())
	}
}

// ValidateResponse checks a real server's answer (its status, headers and
// the body already read) on plane and reports a mismatch as a test error.
func ValidateResponse(tb testing.TB, plane Plane, req *http.Request, resp *http.Response, body []byte) {
	tb.Helper()
	Doc(tb)
	if err := CheckOn(plane, req, resp.StatusCode, resp.Header, body); err != nil {
		tb.Errorf("apitest: %v\nbody: %s", err, body)
	}
}

// Check is Validate returning the mismatch. Any /v0 path is looked up as
// the documented /v0/{path}, which stands for every depth.
func Check(req *http.Request, rec *httptest.ResponseRecorder) error {
	return CheckOn(DataPlane, req, rec.Code, rec.Header(), rec.Body.Bytes())
}

// CheckAdmin is ValidateAdmin returning the mismatch.
func CheckAdmin(req *http.Request, rec *httptest.ResponseRecorder) error {
	return CheckOn(AdminPlane, req, rec.Code, rec.Header(), rec.Body.Bytes())
}

// Documented reports whether plane's paths document req's method and path:
// a request that only the listener's NoRoute answers (an unknown path, a
// wrong method) is not. A document that does not load or validate fails
// the test (Doc), so a harness that validates only documented answers
// never skips them because of a broken document.
func Documented(tb testing.TB, plane Plane, req *http.Request) bool {
	tb.Helper()
	Doc(tb)
	_, _, err := planeRouters[plane].FindRoute(lookupOf(req))
	return err == nil
}

// lookupOf is the request the document's router looks up: req itself, or
// for a /v0 path at any depth the documented /v0/{path}.
func lookupOf(req *http.Request) *http.Request {
	lookup := req.Clone(context.Background())
	if p := req.URL.Path; strings.HasPrefix(p, "/v0/") {
		u := *req.URL
		u.Path, u.RawPath = "/v0/"+url.PathEscape(strings.ReplaceAll(strings.TrimPrefix(p, "/v0/"), "/", "_")), ""
		lookup.URL = &u
	}
	return lookup
}

// CheckOn checks one answer (status, headers, body) to req against the
// operation of plane's paths that req's method and path match.
func CheckOn(plane Plane, req *http.Request, status int, header http.Header, body []byte) error {
	once.Do(load)
	if loadErr != nil {
		return fmt.Errorf("%s: %w", DocFile(), loadErr)
	}
	lookup := lookupOf(req)
	route, params, err := planeRouters[plane].FindRoute(lookup)
	if err != nil {
		return fmt.Errorf("%s %s is not documented on the %s plane: %w", req.Method, req.URL.Path, plane, err)
	}
	// kin-openapi passes 301, 304, 307 and 308 without looking them up:
	// an operation that does not document such a status refuses it here.
	if unvalidatedStatus[status] && route.Operation.Responses.Status(status) == nil && route.Operation.Responses.Default() == nil {
		return fmt.Errorf("%s %s answered %d, a status the API document does not list for it", req.Method, req.URL.Path, status)
	}
	input := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{
			Request:    lookup,
			PathParams: params,
			Route:      route,
		},
		Status: status,
		Header: header,
		Body:   io.NopCloser(bytes.NewReader(body)),
		Options: &openapi3filter.Options{
			IncludeResponseStatus: true,
			MultiError:            true,
		},
	}
	if err := openapi3filter.ValidateResponse(context.Background(), input); err != nil {
		return fmt.Errorf("%s %s answered %d against the API document: %w", req.Method, req.URL.Path, status, err)
	}
	return nil
}

// unvalidatedStatus are the statuses openapi3filter.ValidateResponse
// accepts without looking at the operation.
var unvalidatedStatus = map[int]bool{
	http.StatusMovedPermanently:  true,
	http.StatusNotModified:       true,
	http.StatusTemporaryRedirect: true,
	http.StatusPermanentRedirect: true,
}

// CheckRequest checks a request a client sends (its path and query
// parameters, its headers and its JSON body, given apart because a
// server's handler reads it first) against the operation of plane's paths
// that its method and path match. The security requirement passes when
// the request carries a bearer of the scheme's kind (sga_ for the admin
// token, sgk_ for an API key); its value is not checked. The CLI's tests
// check every request they send this way.
func CheckRequest(plane Plane, req *http.Request, body []byte) error {
	once.Do(load)
	if loadErr != nil {
		return fmt.Errorf("%s: %w", DocFile(), loadErr)
	}
	lookup := lookupOf(req)
	lookup.Body = io.NopCloser(bytes.NewReader(body))
	route, params, err := planeRouters[plane].FindRoute(lookup)
	if err != nil {
		return fmt.Errorf("%s %s is not documented on the %s plane: %w", req.Method, req.URL.Path, plane, err)
	}
	input := &openapi3filter.RequestValidationInput{
		Request:    lookup,
		PathParams: params,
		Route:      route,
		Options: &openapi3filter.Options{
			MultiError:          true,
			SkipSettingDefaults: true,
			AuthenticationFunc:  bearerOfScheme,
		},
	}
	if err := openapi3filter.ValidateRequest(context.Background(), input); err != nil {
		return fmt.Errorf("%s %s breaks the API document: %w", req.Method, req.URL.Path, err)
	}
	return nil
}

// bearerOfScheme passes a security requirement when the request carries a
// bearer with the prefix of the scheme's credential.
func bearerOfScheme(_ context.Context, in *openapi3filter.AuthenticationInput) error {
	prefix := map[string]string{"adminToken": "sga_", "apiKey": "sgk_"}[in.SecuritySchemeName]
	auth := in.RequestValidationInput.Request.Header.Get("Authorization")
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || prefix == "" || !strings.HasPrefix(token, prefix) {
		return fmt.Errorf("no %s bearer for the security scheme %s", prefix, in.SecuritySchemeName)
	}
	return nil
}

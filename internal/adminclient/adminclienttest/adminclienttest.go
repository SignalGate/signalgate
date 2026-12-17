// Package adminclienttest is a fake server of either plane for the tests of
// the operator commands and anything else that speaks to the server through
// internal/adminclient. Each route answers what the test set (the last
// answer of a route repeats); every request is recorded and checked against
// the API document (docs/api/openapi.yaml, through internal/server/apitest),
// and so is every answer unless it is marked Undocumented, so a client is
// tested against the documented contract on both sides: a test cannot make
// the fake give an answer the real server would not give, and the client
// cannot send a request the real server would refuse without the test
// failing.
//
// It is a test helper: only tests import it (TestImportedByTestsOnly).
package adminclienttest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// Server is the fake server of one plane.
type Server struct {
	tb     testing.TB
	plane  apitest.Plane
	srv    *httptest.Server
	mu     sync.Mutex
	routes map[string][]Answer
	served map[string]int
	reqs   []Request
}

// Answer is one answer of a route.
type Answer struct {
	Status int
	// Body is sent as it is, with Content-Type application/json when it is
	// not empty.
	Body string
	// Undocumented skips the check of the answer against the API document:
	// an answer a real server never gives, such as a proxy's redirect or a
	// broken body.
	Undocumented bool
}

// Request is one request the server received.
type Request struct {
	Method string
	Path   string // escaped
	Query  string
	Auth   string
	Body   string
}

// New starts a fake of one plane; it closes when the test ends. The API
// document is loaded (and the test fails) before the first request.
func New(tb testing.TB, plane apitest.Plane) *Server {
	tb.Helper()
	apitest.Doc(tb)
	s := &Server{tb: tb, plane: plane, routes: map[string][]Answer{}, served: map[string]int{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	tb.Cleanup(s.srv.Close)
	return s
}

// URL is the server's base URL (http://127.0.0.1:<port>).
func (s *Server) URL() string { return s.srv.URL }

// AdminToken returns a fresh sga_ admin token (a valid checksum, not an
// example value), the bearer a client of the fake admin plane sends. The
// fake does not check bearers beyond the document's security scheme.
func AdminToken(tb testing.TB) string {
	tb.Helper()
	tok, err := credential.New(credential.AdminToken)
	if err != nil {
		tb.Fatal(err)
	}
	return tok
}

// On sets the answers of "METHOD /path" (the escaped path, no query): the
// n-th request gets the n-th answer, and the last one repeats.
func (s *Server) On(method, path string, answers ...Answer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes[method+" "+path] = answers
	s.served[method+" "+path] = 0
}

// OK is a 200 answer with data (a JSON text).
func OK(data string) Answer {
	return Answer{Status: http.StatusOK, Body: `{"ok":true,"data":` + data + `}`}
}

// Created is a 201 answer with data.
func Created(data string) Answer {
	return Answer{Status: http.StatusCreated, Body: `{"ok":true,"data":` + data + `}`}
}

// Accepted is the 202 answer of /v1/log.
func Accepted() Answer {
	return Answer{Status: http.StatusAccepted, Body: `{"ok":true}`}
}

// NoContent is a 204 answer.
var NoContent = Answer{Status: http.StatusNoContent}

// Error is an error answer with request id req-1 and the details given as
// JSON objects ({"field":…,"issue":…}).
func Error(status int, code, message string, details ...string) Answer {
	d := ""
	if len(details) > 0 {
		d = `,"details":[` + strings.Join(details, ",") + `]`
	}
	return Answer{Status: status, Body: `{"ok":false,"error":{"code":"` + code + `","message":"` + message + `","request_id":"req-1"` + d + `}}`}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery,
		Auth: r.Header.Get("Authorization"), Body: string(body)})
	key := r.Method + " " + r.URL.EscapedPath()
	answers, ok := s.routes[key]
	i := s.served[key]
	s.served[key] = i + 1
	s.mu.Unlock()
	if err := apitest.CheckRequest(s.plane, r, body); err != nil {
		s.tb.Errorf("the client sent a request the API document refuses: %v\nbody: %s", err, body)
	}
	if !ok || len(answers) == 0 {
		s.tb.Errorf("the client sent %s, which the test did not expect", key)
		w.WriteHeader(http.StatusTeapot)
		return
	}
	a := answers[min(i, len(answers)-1)]
	if a.Body != "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.Header().Set("X-Request-Id", "req-1")
	w.WriteHeader(a.Status)
	_, _ = io.WriteString(w, a.Body)
	if a.Undocumented {
		return
	}
	if err := apitest.CheckOn(s.plane, r, a.Status, w.Header(), []byte(a.Body)); err != nil {
		s.tb.Errorf("the test's answer breaks the API document: %v", err)
	}
}

// Requests returns the requests received so far, in order.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

// Only returns the one request received, failing the test otherwise.
func (s *Server) Only(tb testing.TB) Request {
	tb.Helper()
	reqs := s.Requests()
	if len(reqs) != 1 {
		tb.Fatalf("%d requests, want 1: %+v", len(reqs), reqs)
	}
	return reqs[0]
}

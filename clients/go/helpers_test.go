package signalgate_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// testAPIKey is the API key of every test client: a short placeholder, never
// a full-length credential.
const testAPIKey = "sgk_test-placeholder"

// ---------------------------------------------------------------------------
// Stub server: a real httptest.Server, so every test drives the client's real
// HTTP transport. It records every request and answers through handle.
// ---------------------------------------------------------------------------

type stubRequest struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

type stub struct {
	srv    *httptest.Server
	quit   chan struct{}
	mu     sync.Mutex
	reqs   []stubRequest
	handle func(w http.ResponseWriter, r *http.Request, n int)
}

// newStub starts a stub answering with handle (n is the 1-based number of the
// request). It is closed when the test ends; a handler that waits uses hold.
func newStub(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, n int)) *stub {
	t.Helper()
	s := &stub{quit: make(chan struct{}), handle: handle}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body)) // handle may read it again
		s.mu.Lock()
		s.reqs = append(s.reqs, stubRequest{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: body})
		n := len(s.reqs)
		h := s.handle
		s.mu.Unlock()
		h(w, r.WithContext(context.WithValue(r.Context(), quitKey{}, s.quit)), n)
	}))
	t.Cleanup(s.srv.Close)
	t.Cleanup(func() { close(s.quit) }) // runs first: releases waiting handlers
	return s
}

func (s *stub) URL() string { return s.srv.URL }

func (s *stub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func (s *stub) requests() []stubRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]stubRequest(nil), s.reqs...)
}

type quitKey struct{}

// hold blocks a stub handler until the client gives up on the request or the
// test ends.
func hold(r *http.Request) {
	quit, _ := r.Context().Value(quitKey{}).(chan struct{})
	select {
	case <-r.Context().Done():
	case <-quit:
	}
}

// answer writes status with exactly the given headers (no Date, no sniffed
// Content-Type) and body.
func answer(w http.ResponseWriter, status int, headers map[string]string, body string) {
	h := w.Header()
	h["Date"] = nil
	h["Content-Type"] = nil
	for k, v := range headers {
		h.Set(k, v)
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

const testCheckID = "019a7c2e-5b1f-7d3a-9c4e-2f6b8a1d3e57"

// verdict answers a check with action (and envelopeError when not empty),
// echoing the request's X-Request-Id.
func verdict(w http.ResponseWriter, r *http.Request, action, envelopeError string) {
	data := fmt.Sprintf(`"check_id":%q,"action":%q,"processing_time_us":812`, testCheckID, action)
	if envelopeError != "" {
		data += fmt.Sprintf(`,"envelope_error":%q`, envelopeError)
	}
	answer(w, http.StatusOK, map[string]string{
		"Content-Type": "application/json; charset=utf-8",
		"X-Request-Id": r.Header.Get("X-Request-Id"),
	}, `{"ok":true,"data":{`+data+`}}`)
}

// accepted answers a log with 202.
func accepted(w http.ResponseWriter, r *http.Request) {
	answer(w, http.StatusAccepted, map[string]string{
		"Content-Type": "application/json; charset=utf-8",
		"X-Request-Id": r.Header.Get("X-Request-Id"),
	}, `{"ok":true}`)
}

// errorAnswer answers status with a SignalGate error body.
func errorAnswer(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	answer(w, status, map[string]string{
		"Content-Type": "application/json; charset=utf-8",
		"X-Request-Id": r.Header.Get("X-Request-Id"),
	}, fmt.Sprintf(`{"ok":false,"error":{"code":%q,"message":%q,"request_id":%q}}`, code, message, r.Header.Get("X-Request-Id")))
}

// serverBodyCap is the server's bound on a data-plane request body (64 KiB).
const serverBodyCap = 64 << 10

// withBodyCap answers a body over serverBodyCap with the server's 413
// PAYLOAD_TOO_LARGE and hands any other request to handle.
func withBodyCap(handle func(w http.ResponseWriter, r *http.Request, n int)) func(w http.ResponseWriter, r *http.Request, n int) {
	return func(w http.ResponseWriter, r *http.Request, n int) {
		body, _ := io.ReadAll(r.Body)
		if len(body) > serverBodyCap {
			errorAnswer(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "the request body is larger than 64 KiB")
			return
		}
		handle(w, r, n)
	}
}

// checkOrLog answers a check with block and a log with 202.
func checkOrLog(w http.ResponseWriter, r *http.Request, _ int) {
	if strings.HasSuffix(r.URL.Path, "/check") {
		verdict(w, r, "block", "")
		return
	}
	accepted(w, r)
}

// closedPortURL is an http URL on loopback where nothing listens.
func closedPortURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return "http://" + addr
}

// ---------------------------------------------------------------------------
// Capturing logger
// ---------------------------------------------------------------------------

type logRecord struct {
	Level slog.Level
	Msg   string
	Attrs map[string]string
}

// text renders the record as one line, for substring checks.
func (r logRecord) text() string {
	var b strings.Builder
	b.WriteString(r.Level.String() + " " + r.Msg)
	for k, v := range r.Attrs {
		b.WriteString(" " + k + "=" + v)
	}
	return b.String()
}

type capture struct {
	mu   sync.Mutex
	recs []logRecord
}

type captureHandler struct{ c *capture }

func (h captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h captureHandler) Handle(_ context.Context, r slog.Record) error {
	rec := logRecord{Level: r.Level, Msg: r.Message, Attrs: map[string]string{}}
	r.Attrs(func(a slog.Attr) bool {
		rec.Attrs[a.Key] = a.Value.String()
		return true
	})
	h.c.mu.Lock()
	h.c.recs = append(h.c.recs, rec)
	h.c.mu.Unlock()
	return nil
}
func (h captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h captureHandler) WithGroup(string) slog.Handler      { return h }

func newCapture() (*slog.Logger, *capture) {
	c := &capture{}
	return slog.New(captureHandler{c: c}), c
}

func (c *capture) records() []logRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]logRecord(nil), c.recs...)
}

// count is the number of records at level.
func (c *capture) count(level slog.Level) int {
	n := 0
	for _, r := range c.records() {
		if r.Level == level {
			n++
		}
	}
	return n
}

// assertFailedOpenType fails t unless exactly one "check failed open" DEBUG
// line was logged, and its error_type is want.
func assertFailedOpenType(t *testing.T, c *capture, want string) {
	t.Helper()
	var types []string
	for _, r := range c.records() {
		if r.Level == slog.LevelDebug && r.Msg == "signalgate: check failed open" {
			types = append(types, r.Attrs["error_type"])
		}
	}
	if len(types) != 1 || types[0] != want {
		t.Errorf("check failed open DEBUG lines with error_type %q, want one with %q", types, want)
	}
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------

// newClient builds a client for baseURL with a capturing logger, closed when
// the test ends.
func newClient(t *testing.T, baseURL string, opts ...signalgate.Option) (*signalgate.Client, *capture) {
	t.Helper()
	logger, logs := newCapture()
	client, err := signalgate.New(baseURL, testAPIKey, append([]signalgate.Option{signalgate.WithLogger(logger)}, opts...)...)
	if err != nil {
		t.Fatalf("New(%q): %v", baseURL, err)
	}
	t.Cleanup(func() { _ = client.Close(time.Second) })
	return client, logs
}

// sampleEvent is a valid event with an envelope and a custom object.
func sampleEvent() signalgate.Event {
	return signalgate.Event{
		UserID:   "u_123",
		IP:       "203.0.113.42",
		Method:   "login",
		Envelope: "sgo1.opaque-test-envelope",
		Custom:   map[string]any{"plan": "pro"},
	}
}

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

// waitFor polls predicate until true or the timeout elapses.
func waitFor(timeout time.Duration, predicate func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if predicate() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return predicate()
}

// labels builds a label set from alternating key/value strings.
func labels(kv ...string) map[string]string {
	m := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// dropReasons are the five reasons of log_dropped_total.
var dropReasons = []string{"queue_full", "closed", "retry_exhausted", "rejected", "invalid_event"}

// dropped is the number of log events dropped, summed over the five reasons.
func dropped(m *signalgate.Metrics) int64 {
	var n int64
	for _, reason := range dropReasons {
		n += m.Get("log_dropped_total", labels("reason", reason))
	}
	return n
}

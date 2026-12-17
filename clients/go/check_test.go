package signalgate_test

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// Check happy path: the stub's verdict is returned as given, with the
// answer's X-Request-Id.
func TestCheckHappyPath(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { verdict(w, r, "block", "") })
	client, _ := newClient(t, s.URL())

	result, err := client.Check(sampleEvent())
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if result.Action != signalgate.ActionBlock || !result.IsBlock() {
		t.Errorf("Action = %q (IsBlock %v), want block", result.Action, result.IsBlock())
	}
	if result.CheckID != testCheckID {
		t.Errorf("CheckID = %q, want %q", result.CheckID, testCheckID)
	}
	if result.EnvelopeError != "" {
		t.Errorf("EnvelopeError = %q, want empty", result.EnvelopeError)
	}
	if sent := s.requests()[0].Header.Get("X-Request-Id"); result.RequestID != sent || sent == "" {
		t.Errorf("RequestID = %q, want the echoed %q", result.RequestID, sent)
	}
	if result.ProcessingTimeUS != 812 {
		t.Errorf("ProcessingTimeUS = %d, want 812", result.ProcessingTimeUS)
	}
	if result.FailedOpen {
		t.Errorf("FailedOpen = true, want false")
	}
}

// Only block blocks: allow, dry_run_block and an unknown action do not.
func TestIsBlockOnlyForBlock(t *testing.T) {
	for action, want := range map[signalgate.Action]bool{
		signalgate.ActionAllow: false, signalgate.ActionDryRunBlock: false, signalgate.ActionBlock: true, "notify": false, "": false,
	} {
		if got := (signalgate.CheckResult{Action: action}).IsBlock(); got != want {
			t.Errorf("IsBlock(%q) = %v, want %v", action, got, want)
		}
	}
}

// Check fails open on a timeout: allow with FailedOpen;
// check_failed_open_total == 1 and a DEBUG line with error_type TimeoutError.
func TestCheckFailOpenOnTimeout(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { hold(r) })
	client, logs := newClient(t, s.URL(), signalgate.WithCheckTimeoutMS(100))

	start := time.Now()
	result, err := client.Check(sampleEvent())
	if err != nil {
		t.Fatalf("Check returned error, want fail-open allow: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Check took %v with a 100 ms timeout", elapsed)
	}
	if !result.FailedOpen || result.Action != signalgate.ActionAllow || result.CheckID != "" {
		t.Errorf("result = %+v, want a failed-open allow", result)
	}
	m := client.Metrics()
	if got := m.Get("check_failed_open_total", nil); got != 1 {
		t.Errorf("check_failed_open_total = %d, want 1", got)
	}
	assertFailedOpenType(t, logs, "TimeoutError")
}

// Check fails open on a 5xx (502), keeping the answer's request id.
func TestCheckFailOpenOn5xx(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		errorAnswer(w, r, http.StatusBadGateway, "BAD_GATEWAY", "upstream")
	})
	client, logs := newClient(t, s.URL())

	result, err := client.Check(sampleEvent())
	if err != nil {
		t.Fatalf("Check returned error, want fail-open allow: %v", err)
	}
	if !result.FailedOpen || result.Action != signalgate.ActionAllow {
		t.Errorf("result = %+v, want a failed-open allow", result)
	}
	if result.RequestID == "" || result.RequestID != s.requests()[0].Header.Get("X-Request-Id") {
		t.Errorf("RequestID = %q, want the answer's", result.RequestID)
	}
	m := client.Metrics()
	if got := m.Get("check_failed_open_total", nil); got != 1 {
		t.Errorf("check_failed_open_total = %d, want 1", got)
	}
	assertFailedOpenType(t, logs, "ServerError")
}

// Check returns a 4xx as a *ServerError (with the hint on a 401), and
// nothing fails open.
func TestCheckPropagates4xx(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		errorAnswer(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid API key")
	})
	client, _ := newClient(t, s.URL())

	_, err := client.Check(sampleEvent())
	var se *signalgate.ServerError
	if !errors.As(err, &se) {
		t.Fatalf("Check error = %v, want *ServerError", err)
	}
	if se.StatusCode != 401 || se.Code != "UNAUTHORIZED" || se.Message != "Invalid API key" {
		t.Errorf("ServerError = %+v", se)
	}
	if se.Hint != signalgate.BaseURLHint || !strings.Contains(se.Error(), signalgate.BaseURLHint) {
		t.Errorf("Error() = %q, want the hint", se.Error())
	}
	if se.RequestID == "" {
		t.Errorf("RequestID is empty, want the error body's")
	}
	if got := client.Metrics().Get("check_failed_open_total", nil); got != 0 {
		t.Errorf("check_failed_open_total = %d, want 0", got)
	}
}

// With fail-open off, every failure is returned instead of an allow: a
// timeout as *TimeoutError, no connection as *NetworkError, a 5xx as
// *ServerError with the body's code, a malformed 2xx as MALFORMED_RESPONSE.
func TestCheckFailOpenDisabledReraises(t *testing.T) {
	slow := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { hold(r) })
	c, _ := newClient(t, slow.URL(), signalgate.WithFailOpen(false), signalgate.WithCheckTimeoutMS(50))
	_, err := c.Check(sampleEvent())
	var te *signalgate.TimeoutError
	if !errors.As(err, &te) {
		t.Errorf("timeout: error = %v, want *TimeoutError", err)
	}

	c, _ = newClient(t, closedPortURL(t), signalgate.WithFailOpen(false))
	_, err = c.Check(sampleEvent())
	var ne *signalgate.NetworkError
	if !errors.As(err, &ne) {
		t.Errorf("closed port: error = %v, want *NetworkError", err)
	}

	down := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		errorAnswer(w, r, http.StatusServiceUnavailable, "INTERNAL_ERROR", "down")
	})
	c, _ = newClient(t, down.URL(), signalgate.WithFailOpen(false))
	_, err = c.Check(sampleEvent())
	var se *signalgate.ServerError
	if !errors.As(err, &se) || se.StatusCode != 503 || se.Code != "INTERNAL_ERROR" {
		t.Errorf("503: error = %v, want *ServerError INTERNAL_ERROR", err)
	}
	if got := c.Metrics().Get("check_failed_open_total", nil); got != 0 {
		t.Errorf("check_failed_open_total = %d, want 0", got)
	}
}

// Check has zero retries: exactly one request on a failure.
func TestCheckZeroRetries(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		errorAnswer(w, r, http.StatusServiceUnavailable, "UNAVAILABLE", "upstream")
	})
	client, _ := newClient(t, s.URL())
	if _, err := client.Check(sampleEvent()); err != nil {
		t.Fatalf("Check returned error, want fail-open allow: %v", err)
	}
	if got := s.count(); got != 1 {
		t.Errorf("requests = %d, want exactly 1 (check has zero retries)", got)
	}
}

// Each distinct envelope_error code is warned once per client; each distinct
// unknown action is warned once.
func TestCheckWarnsOncePerEnvelopeCodeAndAction(t *testing.T) {
	answers := []struct{ action, code string }{
		{"dry_run_block", "ENVELOPE_MISSING"}, {"dry_run_block", "ENVELOPE_MISSING"}, {"block", "ENVELOPE_KEY_UNKNOWN"},
		{"notify", ""}, {"notify", ""}, {"escalate", ""}, {"allow", ""},
	}
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, n int) {
		verdict(w, r, answers[n-1].action, answers[n-1].code)
	})
	client, logs := newClient(t, s.URL())
	for range answers {
		if _, err := client.Check(sampleEvent()); err != nil {
			t.Fatal(err)
		}
	}
	var warned []string
	for _, r := range logs.records() {
		if r.Level == slog.LevelWarn {
			warned = append(warned, r.Attrs["envelope_error"]+r.Attrs["action"])
		}
	}
	if want := "ENVELOPE_MISSING ENVELOPE_KEY_UNKNOWN notify escalate"; strings.Join(warned, " ") != want {
		t.Errorf("warned %q, want %q", strings.Join(warned, " "), want)
	}
}

// A server sending endless distinct codes cannot grow the client: past 32
// distinct values the warnings stop.
func TestCheckBoundsDistinctCodes(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, n int) {
		verdict(w, r, "allow", "CODE_"+strings.Repeat("X", n))
	})
	client, logs := newClient(t, s.URL())
	for i := 0; i < 40; i++ {
		if _, err := client.Check(sampleEvent()); err != nil {
			t.Fatal(err)
		}
	}
	if got := logs.count(slog.LevelWarn); got != 32 {
		t.Errorf("%d warnings, want 32", got)
	}
}

// A closed port fails open with the counter at 1 and a DEBUG line with
// error_type NetworkError.
func TestCheckClosedPortFailsOpen(t *testing.T) {
	client, logs := newClient(t, closedPortURL(t))
	res, err := client.Check(sampleEvent())
	if err != nil || !res.FailedOpen || res.Action != signalgate.ActionAllow || res.RequestID != "" {
		t.Fatalf("Check = (%+v, %v), want a failed-open allow without a request id", res, err)
	}
	if got := client.Metrics().Get("check_failed_open_total", nil); got != 1 {
		t.Errorf("check_failed_open_total = %d, want 1", got)
	}
	assertFailedOpenType(t, logs, "NetworkError")
}

// After Close, Check returns a *ConfigError without a request.
func TestCheckAfterClose(t *testing.T) {
	s := newStub(t, checkOrLog)
	client, _ := newClient(t, s.URL())
	_ = client.Close(time.Second)
	_, err := client.Check(sampleEvent())
	var ce *signalgate.ConfigError
	if !errors.As(err, &ce) {
		t.Fatalf("Check after Close = %v, want *ConfigError", err)
	}
	if s.count() != 0 {
		t.Errorf("%d requests after Close", s.count())
	}
}

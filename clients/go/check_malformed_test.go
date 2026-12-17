package signalgate_test

import (
	"errors"
	"net/http"
	"testing"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// malformed answers a 200 whose data has no check_id.
func malformed(w http.ResponseWriter, r *http.Request, _ int) {
	answer(w, http.StatusOK, map[string]string{
		"Content-Type": "application/json",
		"X-Request-Id": r.Header.Get("X-Request-Id"),
	}, `{"ok":true,"data":{"action":"block"}}`)
}

// A malformed 2xx (here a verdict without a check_id) fails open by default:
// the made-up allow, check_failed_open_total == 1 and a DEBUG line with
// error_type MalformedResponse.
func TestCheckMalformedResponseFailsOpen(t *testing.T) {
	s := newStub(t, malformed)
	client, logs := newClient(t, s.URL())

	result, err := client.Check(sampleEvent())
	if err != nil {
		t.Fatalf("Check returned error, want fail-open allow: %v", err)
	}
	if !result.FailedOpen || result.Action != signalgate.ActionAllow || result.IsBlock() {
		t.Errorf("result = %+v, want a failed-open allow", result)
	}
	if got := client.Metrics().Get("check_failed_open_total", nil); got != 1 {
		t.Errorf("check_failed_open_total = %d, want 1", got)
	}
	assertFailedOpenType(t, logs, "MalformedResponse")
}

// A malformed 2xx with fail-open off: a *ServerError with Code
// MALFORMED_RESPONSE, and nothing failed open.
func TestCheckMalformedResponseRaisesWhenFailOpenDisabled(t *testing.T) {
	s := newStub(t, malformed)
	client, _ := newClient(t, s.URL(), signalgate.WithFailOpen(false))

	_, err := client.Check(sampleEvent())
	var se *signalgate.ServerError
	if !errors.As(err, &se) {
		t.Fatalf("Check error = %v, want *ServerError (malformed answer, fail-open off)", err)
	}
	if se.Code != "MALFORMED_RESPONSE" || se.StatusCode != 200 || se.RequestID == "" {
		t.Errorf("ServerError = %+v, want MALFORMED_RESPONSE with the answer's request id", se)
	}
	if got := client.Metrics().Get("check_failed_open_total", nil); got != 0 {
		t.Errorf("check_failed_open_total = %d, want 0", got)
	}
}

// Data after the answer's object makes it malformed too.
func TestCheckTrailingDataIsMalformed(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		answer(w, http.StatusOK, map[string]string{"Content-Type": "application/json"},
			`{"ok":true,"data":{"check_id":"`+testCheckID+`","action":"block"}} {"action":"allow"}`)
	})
	client, _ := newClient(t, s.URL())
	result, err := client.Check(sampleEvent())
	if err != nil || !result.FailedOpen {
		t.Fatalf("Check = (%+v, %v), want a failed-open allow", result, err)
	}
}

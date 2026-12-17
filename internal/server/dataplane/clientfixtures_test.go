package dataplane

// The client contract fixtures of testdata/contract/clients against this
// server: every golden request is accepted by the real handler on both
// routes and stored as sent (ip canonical), and every answer marked
// documented is one the API document allows and every other one is not.
// testdata/contract/dataplane is a separate contract (fixtures_test.go).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// resolveHeader replaces the directives of a request header value.
func resolveHeader(v, key, requestID string) string {
	return strings.NewReplacer("$api_key", key, "$lang", "go", "$version", "0.0.0", "$request_id", requestID).Replace(v)
}

// jsonValue decodes JSON keeping numbers as their text.
func jsonValue(t *testing.T, data []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, data)
	}
	return v
}

// TestClientFixture_RequestsReachTheServer: every golden request's wire
// body follows the API document's request schema and is accepted by the
// real handler with the fixture's headers: 200 on /v1/check, 202 on /v1/log (never a 413: an
// oversized envelope is replaced, so every body stays under the cap), the
// answer checked against the document and its X-Request-Id the one sent.
// Both rows keep the request fields as sent (user_id, method, timestamp,
// custom with its numbers' text), the ip canonical, and the envelope code
// of what was sent: the case's stored_envelope_error when it names one,
// else ENVELOPE_MISSING without an envelope and ENVELOPE_TENANT_MISMATCH
// with the golden vector (sealed for another collector_id than the harness
// tenant's); the check answers its public code.
func TestClientFixture_RequestsReachTheServer(t *testing.T) {
	f := apitest.LoadClientRequests(t)
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	sent := 0
	for i, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			now := time.Now()
			wire, err := c.ResolveWire(now)
			if err != nil {
				t.Fatal(err)
			}
			want := jsonValue(t, wire).(map[string]any)
			storedIP := c.StoredIP
			if storedIP == "" {
				storedIP = want["ip"].(string)
			}
			code := envelope.CodeMissing
			if _, ok := want["envelope"]; ok {
				code = envelope.CodeTenantMismatch
			}
			if c.StoredEnvelopeError != "" {
				code = c.StoredEnvelopeError
			}
			if len(wire) > middleware.DataPlaneBodyLimit {
				t.Fatalf("the wire body is %d bytes, over the %d-byte cap", len(wire), middleware.DataPlaneBodyLimit)
			}
			var custom map[string]any
			if m, ok := want["custom"].(map[string]any); ok && len(m) > 0 {
				custom = m
			}
			for _, path := range []string{f.Paths.Check, f.Paths.Log} {
				requestID := fmt.Sprintf("req-client-fixture-%d", i)
				req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(wire))
				for k, v := range f.Headers {
					req.Header.Set(k, resolveHeader(v, acme.key, requestID))
				}
				for _, h := range f.ForbiddenHeaders {
					if req.Header.Get(h) != "" {
						t.Fatalf("the fixture headers send %s", h)
					}
				}
				if err := apitest.CheckRequest(apitest.DataPlane, req, wire); err != nil {
					t.Errorf("%s: %v", path, err)
				}
				rec := hs.serve(req, true)
				if got := rec.Header().Get("X-Request-Id"); got != requestID {
					t.Errorf("%s: X-Request-Id %q, want the one sent", path, got)
				}
				checks, events := hs.sink.rows()
				var row = struct {
					UserID, IP, Method, Timestamp, EnvelopeError string
					Custom                                       map[string]any
				}{}
				switch path {
				case f.Paths.Check:
					got := checkAnswer(t, rec)
					if public := envelope.PublicCode(code); got.EnvelopeError != public {
						t.Errorf("envelope_error %q, want %q (%s)", got.EnvelopeError, public, code)
					}
					e := checks[len(checks)-1]
					row.UserID, row.IP, row.Method, row.Timestamp, row.EnvelopeError, row.Custom = e.UserID, e.IP, e.Method, e.Timestamp, e.EnvelopeError, e.Custom
				default:
					if rec.Code != http.StatusAccepted {
						t.Fatalf("/v1/log answered %d, want 202: %s", rec.Code, rec.Body.String())
					}
					e := events[len(events)-1]
					row.UserID, row.IP, row.Method, row.Timestamp, row.EnvelopeError, row.Custom = e.UserID, e.IP, e.Method, e.Timestamp, e.EnvelopeError, e.Custom
				}
				if row.UserID != want["user_id"] || row.Method != want["method"] || row.Timestamp != want["timestamp"] || row.IP != storedIP || row.EnvelopeError != code {
					t.Errorf("%s stored %+v, want user_id %v, method %v, timestamp %v, ip %s, envelope_error %s",
						path, row, want["user_id"], want["method"], want["timestamp"], storedIP, code)
				}
				if !reflect.DeepEqual(row.Custom, custom) {
					t.Errorf("%s stored custom %v, want %v", path, row.Custom, custom)
				}
				sent++
			}
		})
	}
	if sent != 2*len(f.Cases) {
		t.Errorf("sent %d requests, want %d", sent, 2*len(f.Cases))
	}
}

// TestClientFixture_ResponsesAgainstTheDocument: every answer marked
// documented is one docs/api/openapi.yaml allows for its request, every
// other one is an answer the document does not allow (so the flag cannot
// drift), and every documented error answer is one of this server's: its
// status, code, message and details are those of a data-plane fixture's
// example answer.
func TestClientFixture_ResponsesAgainstTheDocument(t *testing.T) {
	type errorKey struct {
		status        int
		code, message string
		details       string
	}
	errorOf := func(status int, body []byte) (errorKey, bool) {
		var b struct {
			Error *struct {
				Code    string          `json:"code"`
				Message string          `json:"message"`
				Details json.RawMessage `json:"details"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &b) != nil || b.Error == nil {
			return errorKey{}, false
		}
		var details bytes.Buffer
		if len(b.Error.Details) > 0 {
			_ = json.Compact(&details, b.Error.Details)
		}
		return errorKey{status, b.Error.Code, b.Error.Message, details.String()}, true
	}
	known := map[errorKey]bool{}
	for _, fx := range apitest.Fixtures(t) {
		if k, ok := errorOf(fx.Example.Status, fx.Example.Body); ok {
			known[k] = true
		}
	}
	documented := 0
	for _, c := range apitest.LoadClientResponses(t).Cases {
		req := httptest.NewRequest(http.MethodPost, c.RequestPath(), nil)
		err := apitest.CheckOn(apitest.DataPlane, req, c.Status, c.AnswerHeader(), c.AnswerBody())
		switch {
		case c.Documented && err != nil:
			t.Errorf("%s: marked documented, but %v", c.Name, err)
		case !c.Documented && err == nil:
			t.Errorf("%s: marked undocumented, but the API document allows it", c.Name)
		}
		if !c.Documented {
			continue
		}
		documented++
		if c.Status >= 400 {
			k, ok := errorOf(c.Status, c.AnswerBody())
			if !ok || !known[k] {
				t.Errorf("%s: the error answer %+v is no data-plane fixture's example", c.Name, k)
			}
		}
	}
	if documented == 0 {
		t.Error("no documented answer")
	}
}

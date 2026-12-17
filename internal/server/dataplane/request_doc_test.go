package dataplane

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"testing"

	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// TestRequests_RequiredMembersAgreeWithTheDocument: for /v1/check and
// /v1/log the document requires exactly the members the handler requires
// (user_id, ip, method, timestamp), and declares each one. The full body
// is accepted by both (the harness checks the request and the 2xx
// answer); a body without one of them is refused by both: 400
// VALIDATION_FAILED with that member's required detail, and
// apitest.CheckRequest's error. The schema ignores unknown members, so a
// member dropped from the document's properties and required list would
// still pass every other request check: this one fails then.
func TestRequests_RequiredMembersAgreeWithTheDocument(t *testing.T) {
	want := []string{"ip", "method", "timestamp", "user_id"}
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	for _, path := range []string{"/v1/check", "/v1/log"} {
		t.Run(path, func(t *testing.T) {
			op := apitest.Doc(t).Paths.Value(path).GetOperation(http.MethodPost)
			if op == nil || op.RequestBody == nil || op.RequestBody.Value == nil {
				t.Fatalf("POST %s has no documented body", path)
			}
			schema := op.RequestBody.Value.Content.Get("application/json").Schema.Value
			got := slices.Clone(schema.Required)
			sort.Strings(got)
			if !slices.Equal(got, want) {
				t.Errorf("the document requires %v, the handler %v", got, want)
			}
			for _, m := range want {
				if schema.Properties[m] == nil {
					t.Errorf("the document does not declare the required member %s", m)
				}
			}

			full := body("u1", "")
			if rec := hs.post(path, acme, full); rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
				t.Fatalf("the full body: %d %s", rec.Code, rec.Body.String())
			}
			for _, m := range want {
				short := map[string]any{}
				for k, v := range full {
					if k != m {
						short[k] = v
					}
				}
				e := errorAnswer(t, hs.post(path, acme, short))
				found := false
				for _, d := range e.Details {
					found = found || (d.Field == m && d.Issue == middleware.IssueRequired)
				}
				if e.Code != middleware.CodeValidationFailed || !found {
					t.Errorf("without %s: %+v, want VALIDATION_FAILED with %s required", m, e, m)
				}
				raw, err := json.Marshal(short)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+acme.key)
				if err := apitest.CheckRequest(apitest.DataPlane, req, raw); err == nil {
					t.Errorf("without %s: the API document accepts the body the handler refuses: %s", m, raw)
				}
			}
		})
	}
}

// TestRequests_MediaTypeAgreesWithTheDocument: the document's request
// bodies are application/json, and the handler reads a body under no other
// media type. For /v1/check and /v1/log, a valid body sent as
// application/json, in any letter case and with a charset, is accepted by
// both (200 or 202); the same body sent with no Content-Type, as curl -d's
// form type, as text/plain or as a wildcard is refused by both: 415
// UNSUPPORTED_MEDIA_TYPE, and apitest.CheckRequest's error. The harness
// checks each request and answer as well (a 2xx to a refused request
// fails it).
func TestRequests_MediaTypeAgreesWithTheDocument(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	for _, path := range []string{"/v1/check", "/v1/log"} {
		t.Run(path, func(t *testing.T) {
			send := func(contentType string) (*httptest.ResponseRecorder, error) {
				t.Helper()
				raw, err := json.Marshal(body("u1", ""))
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
				req.Header.Set("Authorization", "Bearer "+acme.key)
				if contentType != "" {
					req.Header.Set("Content-Type", contentType)
				}
				refused := apitest.CheckRequest(apitest.DataPlane, req, raw)
				return hs.serve(req, true), refused
			}
			for _, ct := range []string{"application/json", "Application/JSON", "application/json; charset=utf-8"} {
				rec, refused := send(ct)
				if refused != nil || (rec.Code != http.StatusOK && rec.Code != http.StatusAccepted) {
					t.Errorf("Content-Type %q: the document refuses it: %v; answered %d %s, want a 2xx", ct, refused, rec.Code, rec.Body.String())
				}
			}
			for _, ct := range []string{"", "application/x-www-form-urlencoded", "text/plain", "*/*"} {
				rec, refused := send(ct)
				if refused == nil {
					t.Errorf("Content-Type %q: the document accepts the body", ct)
				}
				if e := errorAnswer(t, rec); rec.Code != http.StatusUnsupportedMediaType || e.Code != middleware.CodeUnsupportedMediaType {
					t.Errorf("Content-Type %q: %d %+v, want 415 %s", ct, rec.Code, e, middleware.CodeUnsupportedMediaType)
				}
			}
		})
	}
}

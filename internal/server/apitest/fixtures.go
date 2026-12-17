package apitest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/envelope"
)

// FixtureDir holds the data-plane contract fixtures: one file per row of
// the data-plane error table and of the integration-error table
// (ARCHITECTURE 10.2, 10.3), read by the handler tests and the server
// tests. Its README.md states the directives of every file.
func FixtureDir() string {
	return filepath.Join(moduleRoot(), "testdata", "contract", "dataplane")
}

// Fixture is one fixture file.
type Fixture struct {
	// File is the file name.
	File        string `json:"-"`
	Contract    string `json:"contract"`
	Version     int    `json:"version"`
	Table       string `json:"table"`
	Row         string `json:"row"`
	Description string `json:"description"`
	Cases       []Case `json:"cases"`
	// Example is a whole answer of the row as the server writes it, with
	// fixed ids: each documented error answer of the clients'
	// responses.v1.json is one of them.
	Example struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	} `json:"example"`
}

// Case is one request of a fixture and what the server answers.
type Case struct {
	Name string `json:"name"`
	// RunsOn names the harnesses that run the case ("handler", "server");
	// empty means both.
	RunsOn  []string `json:"runs_on"`
	Request struct {
		Method        string          `json:"method"`
		Path          string          `json:"path"`
		Authorization string          `json:"authorization"`
		Body          json.RawMessage `json:"body"`
		RawBody       *string         `json:"raw_body"`
		BodyBytes     int             `json:"body_bytes"`
		// ContentType, when set, is sent in place of application/json with
		// the body; the empty string sends no Content-Type.
		ContentType *string `json:"content_type"`
	} `json:"request"`
	Response struct {
		Status  int    `json:"status"`
		Code    string `json:"code"`
		Message string `json:"message"`
		Details []struct {
			Field string `json:"field"`
			Issue string `json:"issue"`
		} `json:"details"`
		Action        string `json:"action"`
		EnvelopeError string `json:"envelope_error"`
		// Raw is the raw envelope code stored with the row.
		Raw string `json:"raw"`
	} `json:"response"`
}

// The harnesses of Case.RunsOn.
const (
	Handler = "handler"
	Server  = "server"
)

// RunsOnHarness reports whether the harness runs the case.
func (c Case) RunsOnHarness(harness string) bool {
	if len(c.RunsOn) == 0 {
		return true
	}
	for _, h := range c.RunsOn {
		if h == harness {
			return true
		}
	}
	return false
}

// Fixtures reads every fixture file, by name.
func Fixtures(tb testing.TB) []Fixture {
	tb.Helper()
	paths, err := filepath.Glob(filepath.Join(FixtureDir(), "*.v1.json"))
	if err != nil || len(paths) == 0 {
		tb.Fatalf("apitest: no fixture under %s (%v)", FixtureDir(), err)
	}
	sort.Strings(paths)
	var out []Fixture
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			tb.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		var f Fixture
		if err := dec.Decode(&f); err != nil {
			tb.Fatalf("apitest: %s: %v", filepath.Base(p), err)
		}
		f.File = filepath.Base(p)
		out = append(out, f)
	}
	return out
}

// ExampleRecorder is the fixture's example answer as a recorded response,
// for Check against the document, with the X-Request-Id header every
// answer carries (the error body's request_id, else exampleRequestIDValue).
func (f Fixture) ExampleRecorder() *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json; charset=utf-8")
	rec.Header().Set("X-Request-Id", exampleRequestID(f.Example.Body))
	rec.WriteHeader(f.Example.Status)
	_, _ = rec.Write(f.Example.Body)
	return rec
}

// exampleRequestIDValue is the request id of an example answer whose body
// names none (a verdict).
const exampleRequestIDValue = "req-example"

// exampleRequestID is the request_id of an example's error body, else
// exampleRequestIDValue.
func exampleRequestID(body []byte) string {
	var b struct {
		Error *struct {
			RequestID string `json:"request_id"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &b) == nil && b.Error != nil && b.Error.RequestID != "" {
		return b.Error.RequestID
	}
	return exampleRequestIDValue
}

// Sealers seal the envelopes of the $envelope directives.
type Sealers struct {
	// Own seals for the server's key and the fixture tenant's collector id.
	Own *envelope.Sealer
	// OtherKey seals for a key the server does not hold.
	OtherKey *envelope.Sealer
	// OtherTenant seals for the server's key and another collector id.
	OtherTenant *envelope.Sealer
}

// Keys are the API keys of the authorization directives.
type Keys struct {
	// Valid authenticates as the fixture tenant.
	Valid string
	// Unknown is well-formed and held by no tenant.
	Unknown string
	// LookupFailure is well-formed; the harness's lookup fails for it.
	LookupFailure string
}

// FixtureFP is the fingerprint every sealed envelope of the fixtures
// carries.
var FixtureFP = map[string]any{"gpu_renderer": "ANGLE (fixture)", "screen_width": 1280}

// Prepared is a case ready to send: Prime, when set, goes first (the
// envelope a "reused" case sends a second time).
type Prepared struct {
	Req   *http.Request
	Prime *http.Request
}

// Prepare builds the case's request against base ("" for a handler under
// test, else the server's URL), with every directive resolved at now.
func (c Case) Prepare(tb testing.TB, base string, s Sealers, k Keys, now time.Time) Prepared {
	tb.Helper()
	r := c.Request
	method, path := r.Method, r.Path
	if method == "" {
		method = http.MethodPost
	}
	if path == "" {
		path = "/v1/check"
	}
	var body []byte
	var reused string
	switch {
	case r.RawBody != nil:
		body = []byte(*r.RawBody)
	case r.BodyBytes > 0:
		const head, tail = `{"pad":"`, `"}`
		body = []byte(head + strings.Repeat("x", r.BodyBytes-len(head)-len(tail)) + tail)
	case len(r.Body) > 0:
		var v any
		if err := json.Unmarshal(r.Body, &v); err != nil {
			tb.Fatalf("%s: body: %v", c.Name, err)
		}
		v = resolve(tb, c.Name, v, s, now, &reused)
		var err error
		if body, err = json.Marshal(v); err != nil {
			tb.Fatal(err)
		}
	}
	build := func(b []byte) *http.Request {
		var rd *bytes.Reader
		if b != nil {
			rd = bytes.NewReader(b)
		}
		var req *http.Request
		var err error
		if rd != nil {
			req, err = http.NewRequest(method, base+path, rd)
		} else {
			req, err = http.NewRequest(method, base+path, nil)
		}
		if err != nil {
			tb.Fatal(err)
		}
		if b != nil {
			ct := "application/json"
			if r.ContentType != nil {
				ct = *r.ContentType
			}
			if ct != "" {
				req.Header.Set("Content-Type", ct)
			}
		}
		switch r.Authorization {
		case "":
		case "$api_key":
			req.Header.Set("Authorization", "Bearer "+k.Valid)
		case "$unknown_api_key":
			req.Header.Set("Authorization", "Bearer "+k.Unknown)
		case "$lookup_failure":
			req.Header.Set("Authorization", "Bearer "+k.LookupFailure)
		default:
			req.Header.Set("Authorization", r.Authorization)
		}
		return req
	}
	p := Prepared{Req: build(body)}
	if reused != "" {
		p.Prime = build(body)
	}
	return p
}

// resolve replaces the string directives of a body.
func resolve(tb testing.TB, name string, v any, s Sealers, now time.Time, reused *string) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = resolve(tb, name, e, s, now, reused)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = resolve(tb, name, e, s, now, reused)
		}
		return x
	case string:
		switch {
		case x == "$now":
			return now.UTC().Format(time.RFC3339Nano)
		case x == "$now-11m":
			return now.Add(-11 * time.Minute).UTC().Format(time.RFC3339)
		case x == "$now+11m":
			return now.Add(11 * time.Minute).UTC().Format(time.RFC3339)
		case strings.HasPrefix(x, "$envelope:"):
			env := Seal(tb, strings.TrimPrefix(x, "$envelope:"), s, now)
			if x == "$envelope:reused" {
				*reused = env
			}
			return env
		case strings.HasPrefix(x, "$"):
			tb.Fatalf("%s: unknown directive %q", name, x)
		}
	}
	return v
}

// Seal seals the envelope of a $envelope:<kind> directive at now.
func Seal(tb testing.TB, kind string, s Sealers, now time.Time) string {
	tb.Helper()
	seal := func(sealer *envelope.Sealer, ts time.Time) string {
		env, err := sealer.Seal(FixtureFP, envelope.SealOptions{TS: ts.UnixMilli()})
		if err != nil {
			tb.Fatalf("seal %s: %v", kind, err)
		}
		return env
	}
	switch kind {
	case "valid", "reused":
		return seal(s.Own, now)
	case "other_deployment":
		return seal(s.OtherKey, now)
	case "other_tenant":
		return seal(s.OtherTenant, now)
	case "expired":
		return seal(s.Own, now.Add(-10*time.Minute))
	case "future":
		return seal(s.Own, now.Add(10*time.Minute))
	case "tampered":
		env := seal(s.Own, now)
		blob, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(env, envelope.Tag))
		if err != nil {
			tb.Fatal(err)
		}
		blob[envelope.HeaderLength] ^= 0x01
		return envelope.Tag + base64.RawURLEncoding.EncodeToString(blob)
	}
	tb.Fatalf("unknown envelope kind %q", kind)
	return ""
}

// Expect checks an answer against the case: the status; for an error its
// code, exact message when the case names one, and the details' fields and
// issues in order; for a verdict its action (invalidAction for
// "$invalid_envelope_action") and envelope_error.
func (c Case) Expect(status int, body []byte, invalidAction string) error {
	want := c.Response
	if status != want.Status {
		return fmt.Errorf("status %d, want %d (%s)", status, want.Status, body)
	}
	var resp struct {
		OK   bool `json:"ok"`
		Data *struct {
			Action        string `json:"action"`
			EnvelopeError string `json:"envelope_error"`
		} `json:"data"`
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Details []struct {
				Field string `json:"field"`
				Issue string `json:"issue"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("answer is not JSON: %v (%s)", err, body)
	}
	if want.Code != "" {
		if resp.Error == nil || resp.Error.Code != want.Code {
			return fmt.Errorf("answer %s, want error %s", body, want.Code)
		}
		if want.Message != "" && resp.Error.Message != want.Message {
			return fmt.Errorf("message %q, want %q", resp.Error.Message, want.Message)
		}
		if want.Details != nil {
			got, _ := json.Marshal(resp.Error.Details)
			exp, _ := json.Marshal(want.Details)
			if !bytes.Equal(got, exp) {
				return fmt.Errorf("details %s, want %s", got, exp)
			}
		}
		return nil
	}
	if !resp.OK || resp.Error != nil {
		return fmt.Errorf("answer %s, want ok", body)
	}
	if want.Action == "" && want.EnvelopeError == "" {
		return nil
	}
	if resp.Data == nil {
		return fmt.Errorf("answer %s has no data", body)
	}
	action := want.Action
	if action == "$invalid_envelope_action" {
		action = invalidAction
	}
	if resp.Data.Action != action || resp.Data.EnvelopeError != want.EnvelopeError {
		return fmt.Errorf("verdict (%s, %q), want (%s, %q)", resp.Data.Action, resp.Data.EnvelopeError, action, want.EnvelopeError)
	}
	return nil
}

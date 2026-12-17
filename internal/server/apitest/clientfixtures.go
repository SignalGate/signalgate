package apitest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// ClientFixtureDir holds the contract of the clients (clients/go,
// clients/node, clients/python, clients/java, clients/php, clients/dotnet)
// with the data plane, read in place by the server's tests and by every
// client's tests:
//   - requests.v1.json (ClientRequestsFile): each event a client is given,
//     the exact body it sends to /v1/check and /v1/log, and the headers of
//     every call;
//   - responses.v1.json (ClientResponsesFile): each answer a client can get,
//     with what it must do (the result it returns, the error it raises, the
//     log it sends or drops);
//   - t1-scenarios.v1.json (ClientT1File): the scenarios each client runs
//     against a real signalgate serve.
//
// It is a contract of its own, apart from the one file per error row of
// FixtureDir, and it has its own strict loaders (LoadClientRequests,
// LoadClientResponses, LoadClientT1).
func ClientFixtureDir() string {
	return filepath.Join(moduleRoot(), "testdata", "contract", "clients")
}

// The files of ClientFixtureDir.
const (
	ClientRequestsFile  = "requests.v1.json"
	ClientResponsesFile = "responses.v1.json"
	ClientT1File        = "t1-scenarios.v1.json"
)

// ClientTimeLayout is the form of every timestamp a client writes: UTC
// RFC 3339 with exactly three fractional digits and Z.
const ClientTimeLayout = "2006-01-02T15:04:05.000Z07:00"

// ClientTime is t in ClientTimeLayout.
func ClientTime(t time.Time) string { return t.UTC().Format(ClientTimeLayout) }

// ClientMaxEnvelopeBytes is the longest envelope a client sends as given
// (48 KiB, the server's bound), measured as the client's own JSON encoder
// writes the string's content: escapes included, quotes excluded, in UTF-8
// bytes. A longer one is replaced by a fixed envelope one byte over it.
const ClientMaxEnvelopeBytes = 48 << 10

// FillDirective starts a sized string of requests.v1.json:
// "$fill:<length>:<prefix>:<char>" is prefix followed by char repeated,
// length characters in all.
const FillDirective = "$fill:"

// ResolveFill is the string a FillDirective stands for; ok is false for a
// string that is not one, and err names what is wrong with a malformed one.
func ResolveFill(s string) (out string, ok bool, err error) {
	rest, ok := strings.CutPrefix(s, FillDirective)
	if !ok {
		return "", false, nil
	}
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) != 3 {
		return "", true, fmt.Errorf("%.40q is not $fill:<length>:<prefix>:<char>", s)
	}
	n, err := strconv.Atoi(parts[0])
	prefix, char := parts[1], parts[2]
	if err != nil || strings.TrimLeft(parts[0], "0123456789") != "" || utf8.RuneCountInString(char) != 1 || n < utf8.RuneCountInString(prefix) {
		return "", true, fmt.Errorf("%.40q is not $fill:<length>:<prefix>:<char> with one char and a length of at least the prefix's", s)
	}
	return prefix + strings.Repeat(char, n-utf8.RuneCountInString(prefix)), true, nil
}

// RouteCheck is the call of a check in the client fixtures.
const RouteCheck = "check"

// Opt is a member of a client fixture that may be absent (Set false: not
// fixed), null (Null: empty, a client's None, undefined or zero value) or a
// value.
type Opt[T any] struct {
	Set   bool
	Null  bool
	Value T
}

// Val is an Opt holding v.
func Val[T any](v T) Opt[T] { return Opt[T]{Set: true, Value: v} }

// UnmarshalJSON records that the member is present, and null or its value.
func (o *Opt[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		o.Null = true
		return nil
	}
	return json.Unmarshal(b, &o.Value)
}

// MarshalJSON writes null for a null member and the value otherwise.
func (o Opt[T]) MarshalJSON() ([]byte, error) {
	if o.Null || !o.Set {
		return []byte("null"), nil
	}
	return json.Marshal(o.Value)
}

// IsZero is true for an absent member, which omitzero leaves out.
func (o Opt[T]) IsZero() bool { return !o.Set }

// Present reports a member given with a value (not absent, not null).
func (o Opt[T]) Present() bool { return o.Set && !o.Null }

// ClientEvent is a client's input event in the shared field names.
type ClientEvent struct {
	UserID    string               `json:"user_id"`
	IP        string               `json:"ip"`
	Method    string               `json:"method"`
	Timestamp Opt[string]          `json:"timestamp,omitzero"`
	Envelope  Opt[string]          `json:"envelope,omitzero"`
	Custom    Opt[json.RawMessage] `json:"custom,omitzero"`
}

// ClientRequests is requests.v1.json.
type ClientRequests struct {
	Contract    string `json:"contract"`
	Version     int    `json:"version"`
	Description string `json:"description"`
	Directives  string `json:"directives"`
	// Paths are the routes, appended to the client's base_url.
	Paths struct {
		Check string `json:"check"`
		Log   string `json:"log"`
	} `json:"paths"`
	// Headers are sent on every attempt, with directive values ($api_key,
	// $lang, $version, $request_id).
	Headers map[string]string `json:"headers"`
	// ForbiddenHeaders are never sent.
	ForbiddenHeaders []string            `json:"forbidden_headers"`
	Cases            []ClientRequestCase `json:"cases"`
}

// ClientRequestCase pairs an event with the body a client sends for it.
type ClientRequestCase struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Event       ClientEvent `json:"event"`
	// Wire is the exact body, compared as JSON; "$now" is the case's time
	// and "$client_now" the client's own clock.
	Wire json.RawMessage `json:"wire"`
	// StoredIP is the canonical ip the server stores ("": the wire's).
	StoredIP string `json:"stored_ip"`
	// StoredEnvelopeError is the raw envelope_error the server stores for
	// the case ("": not fixed by the case).
	StoredEnvelopeError string `json:"stored_envelope_error"`
}

// ResolveWire is the case's wire body with "$now" and "$client_now" at now
// and every FillDirective string as the string it stands for; numbers keep
// their text.
func (c ClientRequestCase) ResolveWire(now time.Time) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(c.Wire))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var walk func(any) (any, error)
	walk = func(v any) (any, error) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				r, err := walk(e)
				if err != nil {
					return nil, err
				}
				x[k] = r
			}
		case []any:
			for i, e := range x {
				r, err := walk(e)
				if err != nil {
					return nil, err
				}
				x[i] = r
			}
		case string:
			if s, ok, err := ResolveFill(x); ok {
				return s, err
			}
			switch {
			case x == "$now" || x == "$client_now":
				return ClientTime(now), nil
			case strings.HasPrefix(x, "$"):
				return nil, fmt.Errorf("unknown directive %q in wire", x)
			}
		}
		return v, nil
	}
	v, err := walk(v)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// ClientExpect is what a client does with an answer (responses.v1.json) or
// over a scenario's calls (t1-scenarios.v1.json). A member left out is not
// fixed.
type ClientExpect struct {
	// Result is the CheckResult check returns; Raises the error it raises.
	Result *ClientResult `json:"result,omitempty"`
	Raises *ClientRaise  `json:"raises,omitempty"`
	// Log is the outcome of a log: "sent" or "dropped", with Reason the
	// log_dropped_total reason of a drop.
	Log    string `json:"log,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Attempts is the number of requests the client makes for one call.
	Attempts int `json:"attempts,omitempty"`
	// Warn is "none", "once" or "yes".
	Warn string `json:"warn,omitempty"`
}

// ClientResult is a CheckResult. CheckID and EnvelopeError are null when
// empty; in a T1 scenario CheckID may be "$uuidv7", any UUIDv7.
type ClientResult struct {
	Action           Opt[string] `json:"action"`
	IsBlock          Opt[bool]   `json:"is_block"`
	CheckID          Opt[string] `json:"check_id"`
	EnvelopeError    Opt[string] `json:"envelope_error"`
	ProcessingTimeUS Opt[int64]  `json:"processing_time_us,omitzero"`
	RequestID        Opt[string] `json:"request_id,omitzero"`
	FailedOpen       Opt[bool]   `json:"failed_open"`
}

// ClientRaise is an error a client raises.
type ClientRaise struct {
	Class  string `json:"class"`
	Status int    `json:"status"`
	// Code is "" when the answer carries none.
	Code            Opt[string] `json:"code"`
	MessageContains []string    `json:"message_contains"`
	// Hint: the error carries the hint text, also in its message.
	Hint      bool           `json:"hint"`
	Details   []ClientDetail `json:"details"`
	RequestID Opt[string]    `json:"request_id,omitzero"`
}

// ClientDetail is one detail of a ServerError.
type ClientDetail struct {
	Field   string      `json:"field"`
	Issue   string      `json:"issue"`
	Message Opt[string] `json:"message,omitzero"`
}

// ClientResponses is responses.v1.json.
type ClientResponses struct {
	Contract     string `json:"contract"`
	Version      int    `json:"version"`
	Description  string `json:"description"`
	Directives   string `json:"directives"`
	Expectations string `json:"expectations"`
	// Hint is the text a client adds to a 401, a 404 and a refused
	// redirect.
	Hint           string               `json:"hint"`
	MaxAnswerBytes int                  `json:"max_answer_bytes"`
	Cases          []ClientResponseCase `json:"cases"`
}

// ClientResponseCase is one answer and what the client does with it.
type ClientResponseCase struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Route is "check" or "log"; Path the request path when it is not
	// /v1/<route> (a base_url with a prefix).
	Route   string            `json:"route"`
	Path    string            `json:"path"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	// Body is a JSON value; RawBody the exact text, in which BodyBytes,
	// when set, pads the one "$pad" to that total length.
	Body      json.RawMessage `json:"body"`
	RawBody   *string         `json:"raw_body"`
	BodyBytes int             `json:"body_bytes"`
	// Documented: the API document allows this answer to the request.
	Documented bool         `json:"documented"`
	Expect     ClientExpect `json:"expect"`
}

// RequestPath is the path of the call the case answers.
func (c ClientResponseCase) RequestPath() string {
	if c.Path != "" {
		return c.Path
	}
	return "/v1/" + c.Route
}

// AnswerBody is the exact body the stub writes.
func (c ClientResponseCase) AnswerBody() []byte {
	if c.RawBody == nil {
		var b bytes.Buffer
		_ = json.Compact(&b, c.Body)
		return b.Bytes()
	}
	raw := *c.RawBody
	if c.BodyBytes > 0 {
		raw = strings.Replace(raw, "$pad", strings.Repeat("x", c.BodyBytes-(len(raw)-len("$pad"))), 1)
	}
	return []byte(raw)
}

// AnswerHeader is the case's headers.
func (c ClientResponseCase) AnswerHeader() http.Header {
	h := http.Header{}
	for k, v := range c.Headers {
		h.Set(k, v)
	}
	return h
}

// ClientT1 is t1-scenarios.v1.json.
type ClientT1 struct {
	Contract     string `json:"contract"`
	Version      int    `json:"version"`
	Description  string `json:"description"`
	Directives   string `json:"directives"`
	Expectations string `json:"expectations"`
	// Setup is made through the admin API first: Tenant is a create-tenant
	// body, Rules create-rule bodies of manual rules for it.
	Setup struct {
		Tenant json.RawMessage   `json:"tenant"`
		Rules  []json.RawMessage `json:"rules"`
	} `json:"setup"`
	Scenarios []ClientScenario `json:"scenarios"`
}

// SetupTenant is the setup tenant's id and invalid_envelope_action.
func (f ClientT1) SetupTenant() (id, invalidEnvelopeAction string) {
	var t struct {
		ID     string `json:"id"`
		Action string `json:"invalid_envelope_action"`
	}
	_ = json.Unmarshal(f.Setup.Tenant, &t)
	if t.Action == "" {
		t.Action = "dry_run_block"
	}
	return t.ID, t.Action
}

// The directives of a scenario's client.
const (
	T1BaseURL = "$base_url"
	T1APIKey  = "$api_key"
)

// ClientLangs are the clients' languages, the values of "$lang".
var ClientLangs = []string{"go", "node", "python", "java", "php", "dotnet"}

// ClientScenario is one T1 scenario.
type ClientScenario struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// BaseURL and APIKey build the scenario's fresh client.
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key"`
	// Call is "check" or "log", made Calls times (once when calls is
	// absent).
	Call   string       `json:"call"`
	Calls  int          `json:"calls"`
	Event  ClientEvent  `json:"event"`
	Expect ClientExpect `json:"expect"`
	Stored ClientStored `json:"stored"`
}

// ClientStored is what the server stores for a scenario's user_id.
type ClientStored struct {
	Checks Opt[int] `json:"checks"`
	Events Opt[int] `json:"events"`
	// EnvelopeError is the raw code of every stored row ("" for none).
	EnvelopeError Opt[string] `json:"envelope_error"`
}

// ResolveEvent is the scenario's event for one language at now: $lang
// replaced in user_id and an $envelope:<kind> sealed through Seal with
// sealers.
func (s ClientScenario) ResolveEvent(tb testing.TB, lang string, sealers Sealers, now time.Time) ClientEvent {
	tb.Helper()
	e := s.Event
	e.UserID = strings.ReplaceAll(e.UserID, "$lang", lang)
	if kind, ok := strings.CutPrefix(e.Envelope.Value, "$envelope:"); ok && e.Envelope.Present() {
		e.Envelope = Val(Seal(tb, kind, sealers, now))
	}
	return e
}

// ResolveClient is the base URL and API key of the scenario's client: url
// is "" unless base_url is $base_url, and an api_key other than $api_key is
// sent as it is.
func (s ClientScenario) ResolveClient(baseURL, apiKey string) (url, key string) {
	if s.BaseURL == T1BaseURL {
		url = baseURL
	}
	key = s.APIKey
	if key == T1APIKey {
		key = apiKey
	}
	return url, key
}

// LoadClientRequests reads requests.v1.json strictly; a missing file or an
// unknown member fails the test.
func LoadClientRequests(tb testing.TB) ClientRequests {
	tb.Helper()
	var f ClientRequests
	loadClientFixture(tb, ClientRequestsFile, &f)
	return f
}

// LoadClientResponses reads responses.v1.json strictly.
func LoadClientResponses(tb testing.TB) ClientResponses {
	tb.Helper()
	var f ClientResponses
	loadClientFixture(tb, ClientResponsesFile, &f)
	return f
}

// LoadClientT1 reads t1-scenarios.v1.json strictly.
func LoadClientT1(tb testing.TB) ClientT1 {
	tb.Helper()
	var f ClientT1
	loadClientFixture(tb, ClientT1File, &f)
	return f
}

// loadClientFixture decodes one file of ClientFixtureDir into v strictly
// (DecodeClientFixture).
func loadClientFixture(tb testing.TB, name string, v any) {
	tb.Helper()
	data, err := os.ReadFile(filepath.Join(ClientFixtureDir(), name))
	if err != nil {
		tb.Fatalf("apitest: the client fixture %s: %v", name, err)
	}
	if err := DecodeClientFixture(data, v); err != nil {
		tb.Fatalf("apitest: %s: %v", name, err)
	}
}

// DecodeClientFixture decodes one client fixture strictly: one JSON object
// with no member the type does not name and nothing after it.
func DecodeClientFixture(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the fixture object")
	}
	return nil
}

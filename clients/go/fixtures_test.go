package signalgate_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// The shared contract fixtures live in the repository's testdata/contract,
// read in place: the tests walk up from the working directory to the go.mod
// that declares the repository's module (this client's own go.mod declares a
// nested module and is passed over). A missing directory or file fails the
// test; nothing is skipped.

const rootModule = "github.com/SignalGate/signalgate"

// clientTimeLayout is the form of every timestamp a client writes.
const clientTimeLayout = "2006-01-02T15:04:05.000Z07:00"

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil && modulePath(b) == rootModule {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod declaring %s above the working directory: the contract fixtures cannot be read", rootModule)
		}
		dir = parent
	}
}

// modulePath is the module path a go.mod declares.
func modulePath(gomod []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(gomod))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "module" {
			return strings.Trim(f[1], `"`)
		}
	}
	return ""
}

// contractDir is testdata/contract/<sub>, which must exist.
func contractDir(t *testing.T, sub string) string {
	t.Helper()
	dir := filepath.Join(repoRoot(t), "testdata", "contract", sub)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("contract fixture directory %s is missing", dir)
	}
	return dir
}

// decodeStrict decodes a fixture file into v: an unknown member at any depth
// of v's types or data after the value fails.
func decodeStrict(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if err := decodeStrictBytes(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func decodeStrictBytes(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if len(bytes.TrimSpace(b[dec.InputOffset():])) != 0 {
		return errors.New("data after the value")
	}
	return nil
}

// opt is a fixture member that may be absent (Set false: not fixed), null
// (Null: empty) or a value.
type opt[T any] struct {
	Set   bool
	Null  bool
	Value T
}

func (o *opt[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		o.Null = true
		return nil
	}
	return json.Unmarshal(b, &o.Value)
}

// ---------------------------------------------------------------------------
// requests.v1.json
// ---------------------------------------------------------------------------

type requestsFixture struct {
	Contract    string `json:"contract"`
	Version     int    `json:"version"`
	Description string `json:"description"`
	Directives  string `json:"directives"`
	Paths       struct {
		Check string `json:"check"`
		Log   string `json:"log"`
	} `json:"paths"`
	Headers          map[string]string `json:"headers"`
	ForbiddenHeaders []string          `json:"forbidden_headers"`
	Cases            []requestCase     `json:"cases"`
}

type requestCase struct {
	Name                string          `json:"name"`
	Description         string          `json:"description"`
	Event               json.RawMessage `json:"event"`
	Wire                json.RawMessage `json:"wire"`
	StoredIP            string          `json:"stored_ip"`
	StoredEnvelopeError string          `json:"stored_envelope_error"`
}

// fillDirective starts a sized string of requests.v1.json:
// "$fill:<length>:<prefix>:<char>" is prefix followed by char repeated,
// length characters in all.
const fillDirective = "$fill:"

// resolveFill is the string a fillDirective stands for, or s itself when it
// is no directive; a malformed one fails the test.
func resolveFill(t *testing.T, s string) string {
	t.Helper()
	rest, ok := strings.CutPrefix(s, fillDirective)
	if !ok {
		return s
	}
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) != 3 {
		t.Fatalf("%.40q is not $fill:<length>:<prefix>:<char>", s)
	}
	n, err := strconv.Atoi(parts[0])
	prefix, char := parts[1], parts[2]
	if err != nil || utf8.RuneCountInString(char) != 1 || n < utf8.RuneCountInString(prefix) {
		t.Fatalf("%.40q is not $fill:<length>:<prefix>:<char>", s)
	}
	return prefix + strings.Repeat(char, n-utf8.RuneCountInString(prefix))
}

func loadRequests(t *testing.T) requestsFixture {
	t.Helper()
	var f requestsFixture
	decodeStrict(t, filepath.Join(contractDir(t, "clients"), "requests.v1.json"), &f)
	if f.Contract != "client-request" || f.Version != 1 || len(f.Cases) == 0 {
		t.Fatalf("requests.v1.json: contract %q version %d with %d cases", f.Contract, f.Version, len(f.Cases))
	}
	return f
}

// fixtureEvent turns a fixture event (the shared member names) into an Event.
// A member that is absent or null is left at Go's zero value. "$now" is now;
// resolve maps other strings (for example a "$fill:" directive).
func fixtureEvent(t *testing.T, raw json.RawMessage, now time.Time, resolve func(string) string) signalgate.Event {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("event: %v", err)
	}
	null := func(k string) bool {
		v, ok := m[k]
		return !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null"))
	}
	str := func(k string) string {
		if null(k) {
			return ""
		}
		var s string
		if err := json.Unmarshal(m[k], &s); err != nil {
			t.Fatalf("event.%s: %v", k, err)
		}
		return resolve(s)
	}
	for k := range m {
		switch k {
		case "user_id", "ip", "method", "timestamp", "envelope", "custom":
		default:
			t.Fatalf("event: unknown member %q", k)
		}
	}
	ev := signalgate.Event{UserID: str("user_id"), IP: str("ip"), Method: str("method"), Envelope: str("envelope")}
	if !null("timestamp") {
		var s string
		if err := json.Unmarshal(m["timestamp"], &s); err != nil {
			t.Fatalf("event.timestamp: %v", err)
		}
		switch s {
		case "$now":
			ev.Timestamp = now
		default:
			ts, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				t.Fatalf("event.timestamp %q: %v", s, err)
			}
			ev.Timestamp = ts
		}
	}
	if !null("custom") {
		dec := json.NewDecoder(bytes.NewReader(m["custom"]))
		dec.UseNumber()
		if err := dec.Decode(&ev.Custom); err != nil {
			t.Fatalf("event.custom: %v", err)
		}
	}
	return ev
}

// ---------------------------------------------------------------------------
// responses.v1.json and the shared expectations
// ---------------------------------------------------------------------------

type responsesFixture struct {
	Contract       string         `json:"contract"`
	Version        int            `json:"version"`
	Description    string         `json:"description"`
	Directives     string         `json:"directives"`
	Expectations   string         `json:"expectations"`
	Hint           string         `json:"hint"`
	MaxAnswerBytes int            `json:"max_answer_bytes"`
	Cases          []responseCase `json:"cases"`
}

type responseCase struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Route       string            `json:"route"`
	Path        string            `json:"path"`
	Status      int               `json:"status"`
	Headers     map[string]string `json:"headers"`
	Body        json.RawMessage   `json:"body"`
	RawBody     *string           `json:"raw_body"`
	BodyBytes   int               `json:"body_bytes"`
	Documented  bool              `json:"documented"`
	Expect      clientExpect      `json:"expect"`
}

type clientExpect struct {
	Result   *expectResult `json:"result"`
	Raises   *expectRaise  `json:"raises"`
	Log      string        `json:"log"`
	Reason   string        `json:"reason"`
	Attempts int           `json:"attempts"`
	Warn     string        `json:"warn"`
}

type expectResult struct {
	Action           opt[string] `json:"action"`
	IsBlock          opt[bool]   `json:"is_block"`
	CheckID          opt[string] `json:"check_id"`
	EnvelopeError    opt[string] `json:"envelope_error"`
	ProcessingTimeUS opt[int64]  `json:"processing_time_us"`
	RequestID        opt[string] `json:"request_id"`
	FailedOpen       opt[bool]   `json:"failed_open"`
}

type expectRaise struct {
	Class           string         `json:"class"`
	Status          int            `json:"status"`
	Code            opt[string]    `json:"code"`
	MessageContains []string       `json:"message_contains"`
	Hint            opt[bool]      `json:"hint"`
	Details         []expectDetail `json:"details"`
	RequestID       opt[string]    `json:"request_id"`
}

type expectDetail struct {
	Field   string      `json:"field"`
	Issue   string      `json:"issue"`
	Message opt[string] `json:"message"`
}

func loadResponses(t *testing.T) responsesFixture {
	t.Helper()
	var f responsesFixture
	decodeStrict(t, filepath.Join(contractDir(t, "clients"), "responses.v1.json"), &f)
	if f.Contract != "client-response" || f.Version != 1 || len(f.Cases) == 0 {
		t.Fatalf("responses.v1.json: contract %q version %d with %d cases", f.Contract, f.Version, len(f.Cases))
	}
	if f.Hint != signalgate.BaseURLHint {
		t.Fatalf("responses.v1.json hint %q, the client's BaseURLHint %q", f.Hint, signalgate.BaseURLHint)
	}
	if f.MaxAnswerBytes != signalgate.MaxAnswerBytes {
		t.Fatalf("responses.v1.json max_answer_bytes %d, the client's MaxAnswerBytes %d", f.MaxAnswerBytes, signalgate.MaxAnswerBytes)
	}
	return f
}

// answerBody is the exact body the stub writes for c.
func (c responseCase) answerBody(t *testing.T) string {
	t.Helper()
	if c.RawBody == nil {
		if c.Body == nil {
			t.Fatalf("%s: neither body nor raw_body", c.Name)
		}
		return string(c.Body)
	}
	s := *c.RawBody
	if c.BodyBytes > 0 {
		if strings.Count(s, "$pad") != 1 {
			t.Fatalf("%s: body_bytes needs exactly one $pad", c.Name)
		}
		n := c.BodyBytes - (len(s) - len("$pad"))
		if n < 0 {
			t.Fatalf("%s: body_bytes %d is shorter than the raw body", c.Name, c.BodyBytes)
		}
		s = strings.Replace(s, "$pad", strings.Repeat("x", n), 1)
	}
	return s
}

// prefix is the base path c's client is built with: its path minus the
// route's own /v1/<route>.
func (c responseCase) prefix(t *testing.T) string {
	t.Helper()
	route := "/v1/" + c.Route
	if c.Path == "" {
		return ""
	}
	if !strings.HasSuffix(c.Path, route) {
		t.Fatalf("%s: path %q does not end in %s", c.Name, c.Path, route)
	}
	return strings.TrimSuffix(c.Path, route)
}

// ---------------------------------------------------------------------------
// t1-scenarios.v1.json
// ---------------------------------------------------------------------------

type t1Fixture struct {
	Contract     string          `json:"contract"`
	Version      int             `json:"version"`
	Description  string          `json:"description"`
	Directives   string          `json:"directives"`
	Expectations string          `json:"expectations"`
	Setup        json.RawMessage `json:"setup"`
	Scenarios    []t1Scenario    `json:"scenarios"`
}

type t1Scenario struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	BaseURL     string          `json:"base_url"`
	APIKey      string          `json:"api_key"`
	Call        string          `json:"call"`
	Calls       int             `json:"calls"`
	Event       json.RawMessage `json:"event"`
	Expect      clientExpect    `json:"expect"`
	Stored      json.RawMessage `json:"stored"`
}

func loadT1(t *testing.T) t1Fixture {
	t.Helper()
	var f t1Fixture
	decodeStrict(t, filepath.Join(contractDir(t, "clients"), "t1-scenarios.v1.json"), &f)
	if f.Contract != "client-t1" || f.Version != 1 || len(f.Scenarios) == 0 {
		t.Fatalf("t1-scenarios.v1.json: contract %q version %d with %d scenarios", f.Contract, f.Version, len(f.Scenarios))
	}
	return f
}

// ---------------------------------------------------------------------------
// JSON comparison: members in any order, strings exactly, numbers as the
// same double.
// ---------------------------------------------------------------------------

// decodeNumbers decodes b keeping every number as json.Number.
func decodeNumbers(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b[dec.InputOffset():])) != 0 {
		return nil, errors.New("data after the value")
	}
	return v, nil
}

// jsonEqual compares two decodeNumbers values; the error names the first
// difference.
func jsonEqual(path string, want, got any) error {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: want an object, got %T", path, got)
		}
		keys := map[string]bool{}
		for k := range w {
			keys[k] = true
		}
		for k := range g {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			wv, wok := w[k]
			gv, gok := g[k]
			if !wok {
				return fmt.Errorf("%s.%s: unexpected member", path, k)
			}
			if !gok {
				return fmt.Errorf("%s.%s: missing member", path, k)
			}
			if err := jsonEqual(path+"."+k, wv, gv); err != nil {
				return err
			}
		}
		return nil
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return fmt.Errorf("%s: want an array of %d, got %v", path, len(w), got)
		}
		for i := range w {
			if err := jsonEqual(fmt.Sprintf("%s[%d]", path, i), w[i], g[i]); err != nil {
				return err
			}
		}
		return nil
	case json.Number:
		g, ok := got.(json.Number)
		if !ok {
			return fmt.Errorf("%s: want the number %s, got %v", path, w, got)
		}
		wf, err1 := w.Float64()
		gf, err2 := g.Float64()
		if err1 != nil || err2 != nil || wf != gf {
			return fmt.Errorf("%s: want the number %s, got %s", path, w, g)
		}
		return nil
	default:
		if want != got {
			return fmt.Errorf("%s: want %#v, got %#v", path, want, got)
		}
		return nil
	}
}

// ---------------------------------------------------------------------------
// Outcomes
// ---------------------------------------------------------------------------

var uuidv7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// checkResultOutcome compares a Check outcome with exp (result or raises).
func checkResultOutcome(exp clientExpect, hint string, res signalgate.CheckResult, err error) []string {
	var errs []string
	bad := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }
	str := func(name string, o opt[string], got string) {
		switch {
		case !o.Set:
		case o.Null && got != "":
			bad("%s = %q, want empty", name, got)
		case !o.Null && o.Value == "$uuidv7" && !uuidv7.MatchString(got):
			bad("%s = %q, want a UUIDv7", name, got)
		case !o.Null && o.Value != "$uuidv7" && got != o.Value:
			bad("%s = %q, want %q", name, got, o.Value)
		}
	}
	switch {
	case exp.Result != nil:
		if err != nil {
			return []string{fmt.Sprintf("Check returned the error %v, want a result", err)}
		}
		r := exp.Result
		str("Action", r.Action, string(res.Action))
		if r.IsBlock.Set && res.IsBlock() != r.IsBlock.Value {
			bad("IsBlock() = %v, want %v", res.IsBlock(), r.IsBlock.Value)
		}
		str("CheckID", r.CheckID, res.CheckID)
		str("EnvelopeError", r.EnvelopeError, res.EnvelopeError)
		if p := r.ProcessingTimeUS; p.Set && ((p.Null && res.ProcessingTimeUS != 0) || (!p.Null && res.ProcessingTimeUS != p.Value)) {
			bad("ProcessingTimeUS = %d, want %v", res.ProcessingTimeUS, p.Value)
		}
		str("RequestID", r.RequestID, res.RequestID)
		if r.FailedOpen.Set && res.FailedOpen != r.FailedOpen.Value {
			bad("FailedOpen = %v, want %v", res.FailedOpen, r.FailedOpen.Value)
		}
	case exp.Raises != nil:
		x := exp.Raises
		if x.Class != "ServerError" {
			return []string{fmt.Sprintf("unknown error class %q in the fixture", x.Class)}
		}
		var se *signalgate.ServerError
		if !errors.As(err, &se) {
			return []string{fmt.Sprintf("Check = (%+v, %v), want a *ServerError", res, err)}
		}
		if res != (signalgate.CheckResult{}) {
			bad("the result next to the error is %+v, want the zero CheckResult", res)
		}
		if se.StatusCode != x.Status {
			bad("StatusCode = %d, want %d", se.StatusCode, x.Status)
		}
		str("Code", x.Code, se.Code)
		for _, sub := range x.MessageContains {
			if !strings.Contains(se.Error(), sub) || !strings.Contains(se.Message, sub) {
				bad("Message %q / Error() %q lacks %q", se.Message, se.Error(), sub)
			}
		}
		if x.Hint.Set {
			has := se.Hint == hint && strings.HasSuffix(se.Error(), "; "+hint)
			if x.Hint.Value != has || (!x.Hint.Value && se.Hint != "") {
				bad("Hint = %q in %q, want the hint %v", se.Hint, se.Error(), x.Hint.Value)
			}
		}
		if x.Details != nil {
			if len(se.Details) != len(x.Details) {
				bad("Details = %+v, want %+v", se.Details, x.Details)
			} else {
				for i, d := range x.Details {
					g := se.Details[i]
					if g.Field != d.Field || g.Issue != d.Issue || (d.Message.Set && g.Message != d.Message.Value) {
						bad("Details[%d] = %+v, want %+v", i, g, d)
					}
				}
			}
		}
		str("RequestID", x.RequestID, se.RequestID)
	default:
		return []string{"the fixture expects neither a result nor an error for a check"}
	}
	return errs
}

// failedOpenOutcome compares check_failed_open_total after calls checks with
// what exp implies: one per call when the result failed open, else 0 (an
// error included).
func failedOpenOutcome(exp clientExpect, calls int64, m *signalgate.Metrics) []string {
	want := int64(0)
	if exp.Result != nil && exp.Result.FailedOpen.Value {
		want = calls
	}
	if got := m.Get("check_failed_open_total", nil); got != want {
		return []string{fmt.Sprintf("check_failed_open_total = %d, want %d", got, want)}
	}
	return nil
}

// logOutcome compares the drops of calls Log events, read after Close, with
// exp: a sent event is dropped under none of the five reasons, and a dropped
// one is counted under exp.Reason and under no other reason. The send itself
// is proven elsewhere: by the requests the stub received, or in T1 by the
// rows the server stored.
func logOutcome(exp clientExpect, calls int64, m *signalgate.Metrics) []string {
	if exp.Log != "sent" && exp.Log != "dropped" {
		return []string{fmt.Sprintf("unknown log outcome %q in the fixture", exp.Log)}
	}
	if exp.Log == "dropped" && !slices.Contains(dropReasons, exp.Reason) {
		return []string{fmt.Sprintf("unknown drop reason %q in the fixture", exp.Reason)}
	}
	var errs []string
	for _, reason := range dropReasons {
		var want int64
		if exp.Log == "dropped" && reason == exp.Reason {
			want = calls
		}
		if got := m.Get("log_dropped_total", labels("reason", reason)); got != want {
			errs = append(errs, fmt.Sprintf("log_dropped_total{reason=%q} = %d, want %d (snapshot %v)", reason, got, want, m.Snapshot()))
		}
	}
	return errs
}

// warnOutcome compares the WARN count with exp.Warn after the first call
// (first) and after every call (final).
func warnOutcome(want string, first, final int) []string {
	switch want {
	case "":
		return nil
	case "none":
		if final != 0 {
			return []string{fmt.Sprintf("%d WARN lines, want none", final)}
		}
	case "once":
		if first != 1 || final != 1 {
			return []string{fmt.Sprintf("%d WARN lines after the first call and %d after the last, want exactly one", first, final)}
		}
	case "yes":
		if final < 1 {
			return []string{"no WARN line, want one"}
		}
	default:
		return []string{fmt.Sprintf("unknown warn expectation %q", want)}
	}
	return nil
}

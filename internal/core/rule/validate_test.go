package rule

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type predicateCase struct {
	Name      string    `json:"name"`
	Field     string    `json:"field"`
	Predicate Predicate `json:"predicate"`
	Valid     bool      `json:"valid"`
	Reason    Reason    `json:"reason"`
	Values    []string  `json:"values"`
}

type ruleCase struct {
	Name   string `json:"name"`
	Rule   Rule   `json:"rule"`
	Valid  bool   `json:"valid"`
	Reason Reason `json:"reason"`
}

type rowCase struct {
	Name       string `json:"name"`
	Predicates string `json:"predicates"`
	Valid      bool   `json:"valid"`
	Count      int    `json:"count"`
	Reason     Reason `json:"reason"`
}

type validateFixture struct {
	Contract      string          `json:"contract"`
	Version       int             `json:"version"`
	UnknownFields []string        `json:"unknown_fields"`
	Predicates    []predicateCase `json:"predicates"`
	Rules         []ruleCase      `json:"rules"`
	Rows          []rowCase       `json:"rows"`
}

func loadValidateFixture(t *testing.T) validateFixture {
	t.Helper()
	var fx validateFixture
	loadFixture(t, "predicate-validate.v1.json", &fx)
	if fx.Contract != "rule-predicate-validate" || fx.Version != 1 {
		t.Fatalf("wrong fixture loaded: contract = %q, version = %d", fx.Contract, fx.Version)
	}
	if len(fx.Predicates) == 0 || len(fx.Rules) == 0 || len(fx.Rows) == 0 {
		t.Fatal("fixture has no cases")
	}
	return fx
}

// fixtureFieldSet knows every field except the fixture's unknown_fields.
func fixtureFieldSet(fx validateFixture) func(string) bool {
	return func(name string) bool { return !slices.Contains(fx.UnknownFields, name) }
}

// TestParsePredicate_FixtureVerdicts: every predicate case of
// testdata/predicate-validate.v1.json gets its verdict and reason, the error
// names the field and operator, and a valid `in` case parses to its values.
func TestParsePredicate_FixtureVerdicts(t *testing.T) {
	fx := loadValidateFixture(t)
	names := map[string]bool{}
	for _, c := range fx.Predicates {
		if names[c.Name] {
			t.Fatalf("duplicate case name %q", c.Name)
		}
		names[c.Name] = true
		t.Run(c.Name, func(t *testing.T) {
			parsed, err := ParsePredicate(c.Field, c.Predicate)
			if c.Valid {
				if err != nil {
					t.Fatalf("ParsePredicate(%s, %+v) = %v, want valid", c.Field, c.Predicate, err)
				}
				if parsed.Field != c.Field || parsed.Operator != c.Predicate.Operator {
					t.Errorf("parsed = %+v, want field %q operator %q", parsed, c.Field, c.Predicate.Operator)
				}
				if c.Predicate.Operator == OpIn && !reflect.DeepEqual(parsed.Values, c.Values) {
					t.Errorf("in values = %q, want %q", parsed.Values, c.Values)
				}
				if err := ValidatePredicate(c.Field, c.Predicate); err != nil {
					t.Errorf("ValidatePredicate = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ParsePredicate(%s, %+v) = valid, want %s", c.Field, c.Predicate, c.Reason)
			}
			var ie *InvalidError
			if !errors.As(err, &ie) {
				t.Fatalf("error %v is not an *InvalidError", err)
			}
			if ie.Reason != c.Reason || ReasonOf(err) != c.Reason {
				t.Errorf("reason = %q, want %q (%v)", ie.Reason, c.Reason, err)
			}
			if ie.Field != c.Field || ie.Operator != c.Predicate.Operator {
				t.Errorf("error names %q/%q, want %q/%q", ie.Field, ie.Operator, c.Field, c.Predicate.Operator)
			}
			if !reflect.DeepEqual(parsed, Parsed{}) {
				t.Errorf("an invalid predicate returned a parsed form: %+v", parsed)
			}
			if got := ReasonOf(ValidatePredicate(c.Field, c.Predicate)); got != c.Reason {
				t.Errorf("ValidatePredicate reason = %q, want %q", got, c.Reason)
			}
		})
	}
}

// TestParseRule_FixtureVerdicts: every rule case gets its verdict and the
// reason of the first failing check (action, then predicate count, then the
// predicates in field-name order).
func TestParseRule_FixtureVerdicts(t *testing.T) {
	fx := loadValidateFixture(t)
	known := fixtureFieldSet(fx)
	for _, c := range fx.Rules {
		t.Run(c.Name, func(t *testing.T) {
			r := c.Rule
			parsed, err := ParseRule(&r, known)
			if c.Valid {
				if err != nil {
					t.Fatalf("ParseRule = %v, want valid", err)
				}
				if len(parsed) != len(r.Predicates) {
					t.Errorf("parsed %d predicates, want %d", len(parsed), len(r.Predicates))
				}
				if !slices.IsSortedFunc(parsed, func(a, b Parsed) int { return strings.Compare(a.Field, b.Field) }) {
					t.Errorf("parsed predicates are not in field order: %+v", parsed)
				}
				if err := ValidateRule(&r, known); err != nil {
					t.Errorf("ValidateRule = %v, want nil", err)
				}
				return
			}
			if got := ReasonOf(err); got != c.Reason {
				t.Fatalf("ParseRule reason = %q, want %q (%v)", got, c.Reason, err)
			}
			if parsed != nil {
				t.Errorf("an invalid rule returned parsed predicates: %+v", parsed)
			}
			if got := ReasonOf(ValidateRule(&r, known)); got != c.Reason {
				t.Errorf("ValidateRule reason = %q, want %q", got, c.Reason)
			}
		})
	}
}

// TestDecodePredicates_FixtureRows: the stored predicates column decodes
// to its predicate count, or is malformed (a predicate that is not an
// object, a member that is not a string, anything but an object or null).
func TestDecodePredicates_FixtureRows(t *testing.T) {
	fx := loadValidateFixture(t)
	for _, c := range fx.Rows {
		t.Run(c.Name, func(t *testing.T) {
			preds, err := DecodePredicates([]byte(c.Predicates))
			if c.Valid {
				if err != nil || len(preds) != c.Count {
					t.Errorf("DecodePredicates = %d predicates, %v; want %d", len(preds), err, c.Count)
				}
				return
			}
			if got := ReasonOf(err); got != c.Reason || preds != nil {
				t.Errorf("DecodePredicates = %v, reason %q; want nil and %q", preds, got, c.Reason)
			}
		})
	}
}

// TestParseRule_NilFieldSetAcceptsAnyField: without a field set the field
// name is not checked (the worker passes none until the field table exists);
// every other check still runs.
func TestParseRule_NilFieldSetAcceptsAnyField(t *testing.T) {
	r := Rule{Action: ActionBlock, Predicates: map[string]Predicate{"gpu_rendrer": {Operator: OpMissing}}}
	if err := ValidateRule(&r, nil); err != nil {
		t.Errorf("ValidateRule(nil field set) = %v, want nil", err)
	}
	r.Predicates["gpu_rendrer"] = Predicate{Operator: OpMissing, Value: "x"}
	if got := ReasonOf(ValidateRule(&r, nil)); got != ReasonUnexpectedValue {
		t.Errorf("reason = %q, want %q", got, ReasonUnexpectedValue)
	}
}

// TestReasons_FixtureCoversEveryReason: the fixture uses only declared
// reasons, and every declared reason has at least one case, so the table is
// the full vocabulary of rules_invalid_total{reason}.
func TestReasons_FixtureCoversEveryReason(t *testing.T) {
	fx := loadValidateFixture(t)
	declared := map[Reason]bool{}
	for _, r := range Reasons() {
		if declared[r] {
			t.Fatalf("Reasons() lists %q twice", r)
		}
		declared[r] = true
	}
	used := map[Reason]bool{}
	for _, c := range fx.Predicates {
		if !c.Valid {
			used[c.Reason] = true
		}
	}
	for _, c := range fx.Rules {
		if !c.Valid {
			used[c.Reason] = true
		}
	}
	for _, c := range fx.Rows {
		if !c.Valid {
			used[c.Reason] = true
		}
	}
	for r := range used {
		if !declared[r] {
			t.Errorf("fixture uses undeclared reason %q", r)
		}
	}
	for r := range declared {
		if !used[r] {
			t.Errorf("reason %q has no fixture case", r)
		}
	}
}

// TestParsePredicate_ParsedForms: each operator fills its own member, and
// stored values are kept as written (lower-casing is the engine's business).
func TestParsePredicate_ParsedForms(t *testing.T) {
	p, err := ParsePredicate("ip", Predicate{Operator: OpMask, Value: "192.0.2.0/24"})
	if err != nil || p.Prefix.String() != "192.0.2.0/24" {
		t.Errorf("mask = %+v, %v", p, err)
	}
	p, err = ParsePredicate("hardware_concurrency", Predicate{Operator: OpLT, Value: "-1.5"})
	if err != nil || p.Number != -1.5 {
		t.Errorf("lt = %+v, %v", p, err)
	}
	p, err = ParsePredicate("user_agent_platform", Predicate{Operator: OpRegex, Value: "^Headless"})
	if err != nil || p.Regexp == nil || !p.Regexp.MatchString("HeadlessChrome") || p.Value != "^Headless" {
		t.Errorf("regex = %+v, %v", p, err)
	}
	p, err = ParsePredicate("gpu_vendor", Predicate{Operator: OpEqual, Value: "Google Inc."})
	if err != nil || p.Value != "Google Inc." {
		t.Errorf("equal = %+v, %v", p, err)
	}
	p, err = ParsePredicate("timezone", Predicate{Operator: OpIn, Value: `["Asia/Tokyo","UTC"]`})
	if err != nil || !reflect.DeepEqual(p.Values, []string{"Asia/Tokyo", "UTC"}) {
		t.Errorf("in = %+v, %v", p, err)
	}
	p, err = ParsePredicate("gpu_renderer", Predicate{Operator: OpMissing})
	if err != nil || p.Value != "" || p.Values != nil || p.Regexp != nil {
		t.Errorf("missing = %+v, %v", p, err)
	}
}

// TestPredicate_MissingStoredWithoutValueKey: a `missing` predicate is
// stored as {"operator":"missing"} (no value key) and reads back unchanged;
// other operators keep their value key.
func TestPredicate_MissingStoredWithoutValueKey(t *testing.T) {
	b, err := json.Marshal(Predicate{Operator: OpMissing})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"operator":"missing"}` {
		t.Errorf("missing marshals to %s, want {\"operator\":\"missing\"}", b)
	}
	var p Predicate
	if err := json.Unmarshal([]byte(`{"operator":"missing"}`), &p); err != nil {
		t.Fatal(err)
	}
	if p != (Predicate{Operator: OpMissing}) {
		t.Errorf("unmarshal = %+v", p)
	}
	b, _ = json.Marshal(Predicate{Operator: OpEqual, Value: "x"})
	if string(b) != `{"operator":"equal","value":"x"}` {
		t.Errorf("equal marshals to %s", b)
	}
}

// TestFormatInValues_RoundTrip: the encoder writes compact JSON without HTML
// escaping, keeps the given order, drops exact duplicates, and its output
// parses back to the same strings for values with commas, quotes,
// backslashes, HTML characters, non-ASCII and line separators.
func TestFormatInValues_RoundTrip(t *testing.T) {
	values := []string{
		"ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
		`quote"d`, `back\slash`, "a<b>&c", "naïve", "line\u2028sep", "tab\there", "x",
	}
	got, err := FormatInValues(values)
	if err != nil {
		t.Fatal(err)
	}
	want := `["ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)","quote\"d","back\\slash","a<b>&c","naïve","line\u2028sep","tab\there","x"]`
	if got != want {
		t.Errorf("FormatInValues =\n  %s\nwant\n  %s", got, want)
	}
	back, err := ParseInValues(got)
	if err != nil {
		t.Fatalf("ParseInValues(FormatInValues(v)) = %v", err)
	}
	if !reflect.DeepEqual(back, values) {
		t.Errorf("round trip = %q, want %q", back, values)
	}
	again, _ := FormatInValues(values)
	if again != got {
		t.Errorf("FormatInValues is not deterministic: %s vs %s", got, again)
	}

	dedup, err := FormatInValues([]string{"b", "a", "b", "A", "a"})
	if err != nil || dedup != `["b","a","A"]` {
		t.Errorf("FormatInValues with duplicates = %s, %v; want [\"b\",\"a\",\"A\"]", dedup, err)
	}
}

// TestFormatInValues_Refuses: no empty list, no empty element (a missing
// value is the operator missing), no invalid UTF-8 (it would not round-trip).
func TestFormatInValues_Refuses(t *testing.T) {
	for name, values := range map[string][]string{
		"nil":           nil,
		"empty list":    {},
		"empty element": {"a", ""},
		"invalid utf-8": {"a", "\xff\xfe"},
	} {
		if got, err := FormatInValues(values); err == nil {
			t.Errorf("%s: FormatInValues = %q, want an error", name, got)
		}
	}
}

// TestInvalidError_Message: the error text names where and why, and unwraps
// to the parse error.
func TestInvalidError_Message(t *testing.T) {
	err := ValidatePredicate("ip", Predicate{Operator: OpMask, Value: "not-a-cidr"})
	msg := err.Error()
	for _, want := range []string{"predicate ip (mask)", "invalid_cidr"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not contain %q", msg, want)
		}
	}
	if errors.Unwrap(err) == nil {
		t.Error("an invalid CIDR error must wrap the parse error")
	}

	r := Rule{Action: "throttle", Predicates: map[string]Predicate{"ip": {Operator: OpEqual, Value: "x"}}}
	if msg := ValidateRule(&r, nil).Error(); !strings.HasPrefix(msg, "rule: unknown_action") {
		t.Errorf("rule-level error = %q", msg)
	}
	if got := ReasonOf(errors.New("plain")); got != "" {
		t.Errorf("ReasonOf(plain error) = %q, want empty", got)
	}
	if got := ReasonOf(nil); got != "" {
		t.Errorf("ReasonOf(nil) = %q, want empty", got)
	}
}

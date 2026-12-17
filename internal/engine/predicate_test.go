package engine

import (
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

func TestCompilePredicate_Equal(t *testing.T) {
	p, err := CompilePredicate(rule.OpEqual, "Windows")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("Windows") {
		t.Error("should match exact value")
	}
	if !p.Match("windows") {
		t.Error("should match case-insensitively")
	}
	if !p.Match("WINDOWS") {
		t.Error("should match uppercase")
	}
	if p.Match("Linux") {
		t.Error("should not match different value")
	}
	if p.Match("") {
		t.Error("should not match empty string")
	}
}

func TestCompilePredicate_Prefix(t *testing.T) {
	p, err := CompilePredicate(rule.OpPrefix, "ANGLE")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("ANGLE (Google, Vulkan 1.3)") {
		t.Error("should match prefix")
	}
	if !p.Match("angle") {
		t.Error("should match case-insensitively")
	}
	if !p.Match("ANGLE") {
		t.Error("should match exact prefix")
	}
	if p.Match("Mesa ANGLE") {
		t.Error("should not match if prefix is in the middle")
	}
}

func TestCompilePredicate_Mask(t *testing.T) {
	p, err := CompilePredicate(rule.OpMask, "198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("198.51.100.1") {
		t.Error("should match IP in range")
	}
	if !p.Match("198.51.100.255") {
		t.Error("should match IP at end of range")
	}
	if p.Match("203.0.113.1") {
		t.Error("should not match IP outside range")
	}
	if p.Match("not-an-ip") {
		t.Error("should not match invalid IP")
	}
}

func TestCompilePredicate_Mask_InvalidCIDR(t *testing.T) {
	_, err := CompilePredicate(rule.OpMask, "not-a-cidr")
	if err == nil {
		t.Error("should return error for invalid CIDR")
	}
}

func TestCompilePredicate_In(t *testing.T) {
	p, err := CompilePredicate(rule.OpIn, `["RU","UA","BY"]`)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("RU") {
		t.Error("should match first value")
	}
	if !p.Match("ua") {
		t.Error("should match case-insensitively")
	}
	if !p.Match("BY") {
		t.Error("should match last value")
	}
	if p.Match("US") {
		t.Error("should not match value not in list")
	}
}

// TestCompilePredicate_In_WithSpaces: JSON whitespace between the elements
// is allowed; spaces inside an element are part of the value (nothing is
// trimmed), and the old comma-separated form is not an `in` value.
func TestCompilePredicate_In_WithSpaces(t *testing.T) {
	p, err := CompilePredicate(rule.OpIn, `[ "RU", "UA", " BY" ]`)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("UA") {
		t.Error("should handle spaces after commas")
	}
	if p.Match("BY") || !p.Match(" by") {
		t.Error("spaces inside an element are part of the value")
	}
	if _, err := CompilePredicate(rule.OpIn, "RU, UA, BY"); rule.ReasonOf(err) != rule.ReasonInvalidIn {
		t.Errorf("comma-separated in value: err = %v, want %s", err, rule.ReasonInvalidIn)
	}
}

// TestCompilePredicate_In_ValueWithCommas: an element may contain commas (a
// WebGL renderer string does); it matches only the whole string.
func TestCompilePredicate_In_ValueWithCommas(t *testing.T) {
	renderer := "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"
	value, err := rule.FormatInValues([]string{renderer, "x"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompilePredicate(rule.OpIn, value)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match(renderer) || !p.Match(strings.ToUpper(renderer)) || !p.Match("X") {
		t.Error("should match each whole element, ignoring case")
	}
	for _, fragment := range []string{"ANGLE (Apple", "ANGLE Metal Renderer: Apple M1", "Unspecified Version)"} {
		if p.Match(fragment) {
			t.Errorf("must not match the fragment %q", fragment)
		}
	}
}

// TestCompilePredicate_InvalidValues: each failure is a *rule.InvalidError
// with the reason the shared validation gives.
func TestCompilePredicate_InvalidValues(t *testing.T) {
	cases := []struct {
		op     rule.Operator
		value  string
		reason rule.Reason
	}{
		{rule.OpIn, "a,b", rule.ReasonInvalidIn},
		{rule.OpIn, `['a','b']`, rule.ReasonInvalidIn},
		{rule.OpIn, `["a",`, rule.ReasonInvalidIn},
		{rule.OpIn, `[]`, rule.ReasonInvalidIn},
		{rule.OpIn, `["a",""]`, rule.ReasonInvalidIn},
		{rule.OpMask, "not-a-cidr", rule.ReasonInvalidCIDR},
		{rule.OpRegex, "[invalid", rule.ReasonInvalidRegex},
		{rule.OpGT, "abc", rule.ReasonInvalidNumber},
		{rule.OpLT, "NaN", rule.ReasonInvalidNumber},
		{rule.OpEqual, "", rule.ReasonEmptyValue},
		{rule.OpMissing, "x", rule.ReasonUnexpectedValue},
		{"foo", "x", rule.ReasonUnknownOperator},
	}
	for _, c := range cases {
		p, err := CompilePredicate(c.op, c.value)
		if p != nil || rule.ReasonOf(err) != c.reason {
			t.Errorf("CompilePredicate(%s, %q) = %v, %v; want reason %s", c.op, c.value, p, err, c.reason)
		}
	}
}

// TestCompilePredicate_Missing: a compiled `missing` never matches a present
// value (absent fields are matched by the missing index class).
func TestCompilePredicate_Missing(t *testing.T) {
	p, err := CompilePredicate(rule.OpMissing, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"x", "0", "false", "[]"} {
		if p.Match(v) {
			t.Errorf("missing.Match(%q) = true, want false", v)
		}
	}
}

func TestCompilePredicate_Regex(t *testing.T) {
	p, err := CompilePredicate(rule.OpRegex, "HeadlessChrome")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("Mozilla/5.0 HeadlessChrome/91.0") {
		t.Error("should match substring")
	}
	if p.Match("Mozilla/5.0 Chrome/91.0") {
		t.Error("should not match when pattern absent")
	}
}

func TestCompilePredicate_Regex_Invalid(t *testing.T) {
	_, err := CompilePredicate(rule.OpRegex, "[invalid")
	if err == nil {
		t.Error("should return error for invalid regex")
	}
}

func TestCompilePredicate_GT(t *testing.T) {
	p, err := CompilePredicate(rule.OpGT, "1920")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("2560") {
		t.Error("should match value greater than threshold")
	}
	if p.Match("1920") {
		t.Error("should not match equal value (strict greater)")
	}
	if p.Match("1080") {
		t.Error("should not match value less than threshold")
	}
	if p.Match("not-a-number") {
		t.Error("should not match non-numeric value")
	}
}

func TestCompilePredicate_LT(t *testing.T) {
	p, err := CompilePredicate(rule.OpLT, "2")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match("1") {
		t.Error("should match value less than threshold")
	}
	if p.Match("2") {
		t.Error("should not match equal value (strict less)")
	}
	if p.Match("4") {
		t.Error("should not match value greater than threshold")
	}
}

func TestCompilePredicate_UnknownOperator(t *testing.T) {
	_, err := CompilePredicate("unknown", "value")
	if err == nil {
		t.Error("should return error for unknown operator")
	}
}

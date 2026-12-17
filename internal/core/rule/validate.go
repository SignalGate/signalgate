package rule

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Reason names why a stored rule is invalid. The values are the `reason`
// label of rules_invalid_total and the verdicts of
// testdata/predicate-validate.v1.json.
type Reason string

// The reasons a stored rule is rejected. An invalid rule is dropped whole:
// it is never indexed on its remaining predicates, so a broken predicate
// cannot widen a rule into matching on fewer fields.
const (
	// ReasonUnknownAction: the action is not allow, dry_run_block or block.
	ReasonUnknownAction Reason = "unknown_action"
	// ReasonNoPredicates: the rule has no predicate at all.
	ReasonNoPredicates Reason = "no_predicates"
	// ReasonUnknownField: the field is not one the caller's field set knows.
	ReasonUnknownField Reason = "unknown_field"
	// ReasonUnknownOperator: the operator is not one of Operators().
	ReasonUnknownOperator Reason = "unknown_operator"
	// ReasonEmptyValue: a value-taking operator other than `in` has an empty
	// value. The engine reads '' as a missing field, so such a predicate could
	// never match; a missing value is the operator `missing`.
	ReasonEmptyValue Reason = "empty_value"
	// ReasonUnexpectedValue: a `missing` predicate carries a value.
	ReasonUnexpectedValue Reason = "unexpected_value"
	// ReasonInvalidIn: an `in` value is not a JSON array of one or more
	// non-empty strings.
	ReasonInvalidIn Reason = "invalid_in"
	// ReasonInvalidCIDR: a `mask` value is not a CIDR prefix.
	ReasonInvalidCIDR Reason = "invalid_cidr"
	// ReasonInvalidRegex: a `regex` value is not a valid RE2 pattern.
	ReasonInvalidRegex Reason = "invalid_regex"
	// ReasonInvalidNumber: a `gt` or `lt` value is not a finite number.
	ReasonInvalidNumber Reason = "invalid_number"
	// ReasonMalformed: the stored predicates column does not decode as a
	// map of field name to {operator, value} with string members.
	ReasonMalformed Reason = "malformed"
)

// Reasons returns every invalid-rule reason, in a fixed order.
func Reasons() []Reason {
	return []Reason{
		ReasonUnknownAction, ReasonNoPredicates, ReasonUnknownField,
		ReasonUnknownOperator, ReasonEmptyValue, ReasonUnexpectedValue,
		ReasonInvalidIn, ReasonInvalidCIDR, ReasonInvalidRegex, ReasonInvalidNumber,
		ReasonMalformed,
	}
}

// InvalidError reports why a rule or one of its predicates is invalid.
// Field and Operator are empty for a rule-level reason (unknown_action,
// no_predicates, malformed).
type InvalidError struct {
	Field    string
	Operator Operator
	Reason   Reason
	Err      error // the underlying parse error, if any
}

func (e *InvalidError) Error() string {
	where := "rule"
	if e.Field != "" || e.Operator != "" {
		where = fmt.Sprintf("predicate %s (%s)", e.Field, e.Operator)
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", where, e.Reason, e.Err)
	}
	return fmt.Sprintf("%s: %s", where, e.Reason)
}

func (e *InvalidError) Unwrap() error { return e.Err }

// ReasonOf returns the Reason of an *InvalidError anywhere in err's chain,
// or "" when err is nil or not one.
func ReasonOf(err error) Reason {
	var ie *InvalidError
	if errors.As(err, &ie) {
		return ie.Reason
	}
	return ""
}

// Parsed is the checked form of one stored predicate, ready to index. Only
// the member that belongs to the operator is set.
type Parsed struct {
	Field    string
	Operator Operator
	// Value is the stored value of equal, prefix and regex (as stored, not
	// lower-cased).
	Value string
	// Values are the elements of an `in` value, in stored order.
	Values []string
	// Prefix is the CIDR of a `mask`.
	Prefix netip.Prefix
	// Number is the threshold of `gt` and `lt`.
	Number float64
	// Regexp is the compiled pattern of a `regex` (safe for concurrent use).
	Regexp *regexp.Regexp
}

// ParsePredicate checks one stored predicate and returns its parsed form.
// The rules are the same for the server's engine (at load) and the worker's
// write-time check:
//   - the operator is one of Operators();
//   - `missing` takes no value;
//   - `in` takes a JSON array of one or more non-empty strings (ParseInValues);
//     there is no comma-separated form;
//   - every other operator takes a non-empty value: `mask` a CIDR prefix
//     (netip.ParsePrefix, no zone), `regex` an RE2 pattern, `gt` and `lt` a
//     finite number.
//
// The error is an *InvalidError naming field, operator and Reason.
func ParsePredicate(field string, p Predicate) (Parsed, error) {
	out := Parsed{Field: field, Operator: p.Operator}
	fail := func(reason Reason, err error) (Parsed, error) {
		return Parsed{}, &InvalidError{Field: field, Operator: p.Operator, Reason: reason, Err: err}
	}

	switch p.Operator {
	case OpMissing:
		if p.Value != "" {
			return fail(ReasonUnexpectedValue, errors.New("missing takes no value"))
		}
		return out, nil
	case OpIn:
		values, err := ParseInValues(p.Value)
		if err != nil {
			return fail(ReasonInvalidIn, err)
		}
		out.Values = values
		return out, nil
	case OpEqual, OpPrefix, OpMask, OpRegex, OpGT, OpLT:
		// handled below
	default:
		return fail(ReasonUnknownOperator, nil)
	}

	if p.Value == "" {
		return fail(ReasonEmptyValue, nil)
	}
	switch p.Operator {
	case OpEqual, OpPrefix:
		out.Value = p.Value
	case OpMask:
		prefix, err := netip.ParsePrefix(p.Value)
		if err != nil {
			return fail(ReasonInvalidCIDR, err)
		}
		out.Prefix = prefix
	case OpRegex:
		re, err := regexp.Compile(p.Value)
		if err != nil {
			return fail(ReasonInvalidRegex, err)
		}
		out.Value = p.Value
		out.Regexp = re
	case OpGT, OpLT:
		n, err := strconv.ParseFloat(p.Value, 64)
		if err != nil {
			return fail(ReasonInvalidNumber, err)
		}
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return fail(ReasonInvalidNumber, errors.New("threshold is not a finite number"))
		}
		out.Number = n
	}
	return out, nil
}

// ValidatePredicate reports whether one stored predicate is valid (see
// ParsePredicate). The error is an *InvalidError.
func ValidatePredicate(field string, p Predicate) error {
	_, err := ParsePredicate(field, p)
	return err
}

// ParseRule checks a stored rule and returns its parsed predicates, sorted by
// field name. A rule is valid when its action is one of Actions(), it has at
// least one predicate, every field passes knownField (nil accepts any field)
// and every predicate passes ParsePredicate. The checks run in that order,
// fields in sorted order, so the reported reason is deterministic.
//
// The error is the first *InvalidError found; the whole rule is invalid.
func ParseRule(r *Rule, knownField func(name string) bool) ([]Parsed, error) {
	if !r.Action.Valid() {
		return nil, &InvalidError{Reason: ReasonUnknownAction,
			Err: fmt.Errorf("action %q is not one of allow, dry_run_block, block", r.Action)}
	}
	if len(r.Predicates) == 0 {
		return nil, &InvalidError{Reason: ReasonNoPredicates}
	}

	fields := make([]string, 0, len(r.Predicates))
	for f := range r.Predicates {
		fields = append(fields, f)
	}
	slices.Sort(fields)

	out := make([]Parsed, 0, len(fields))
	for _, f := range fields {
		p := r.Predicates[f]
		if knownField != nil && !knownField(f) {
			return nil, &InvalidError{Field: f, Operator: p.Operator, Reason: ReasonUnknownField}
		}
		parsed, err := ParsePredicate(f, p)
		if err != nil {
			return nil, err
		}
		out = append(out, parsed)
	}
	return out, nil
}

// ValidateRule reports whether a stored rule is valid (see ParseRule).
func ValidateRule(r *Rule, knownField func(name string) bool) error {
	_, err := ParseRule(r, knownField)
	return err
}

// DecodePredicates decodes the stored predicates column of a rule (the
// JSONB object `{"<field>": {"operator": "...", "value": "..."}}`). Anything
// else, a predicate that is not an object or a member that is not a string
// included, is a ReasonMalformed *InvalidError: the rule cannot be read and
// is dropped. JSON null decodes to no predicates (ParseRule then reports
// ReasonNoPredicates). Unknown keys inside a predicate are ignored.
func DecodePredicates(raw []byte) (map[string]Predicate, error) {
	var preds map[string]Predicate
	if err := json.Unmarshal(raw, &preds); err != nil {
		return nil, &InvalidError{Reason: ReasonMalformed, Err: err}
	}
	return preds, nil
}

// ParseInValues parses the stored value of an `in` predicate: a JSON array of
// one or more strings, none of them empty (for example
// `["ANGLE (Apple, ANGLE Metal Renderer: Apple M1)","x"]`). Elements are
// returned as stored, in order; exact duplicates are tolerated. A value that
// is not such an array (a comma-separated list, `['a','b']`, `[]`, `[""]`,
// numbers, `null`, trailing text) is an error.
func ParseInValues(v string) ([]string, error) {
	// Only JSON whitespace may precede the array.
	if trimmed := strings.TrimLeft(v, " \t\r\n"); trimmed == "" || trimmed[0] != '[' {
		return nil, errors.New(`in value is not a JSON array of strings (["a","b"])`)
	}
	var raw []*string
	if err := json.Unmarshal([]byte(v), &raw); err != nil {
		return nil, fmt.Errorf("in value is not a JSON array of strings: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("in value is an empty array")
	}
	out := make([]string, len(raw))
	for i, s := range raw {
		if s == nil {
			return nil, fmt.Errorf("in value element %d is null", i)
		}
		if *s == "" {
			return nil, fmt.Errorf("in value element %d is empty (a missing value is the operator missing)", i)
		}
		out[i] = *s
	}
	return out, nil
}

// FormatInValues encodes values as the stored value of an `in` predicate: a
// compact JSON array with HTML characters left as they are (`<`, `>`, `&`
// unescaped), in the given order, exact duplicates removed (the first one
// kept). It refuses an empty list, an empty element and invalid UTF-8, so its
// output always parses back through ParseInValues to the same strings.
func FormatInValues(values []string) (string, error) {
	if len(values) == 0 {
		return "", errors.New("in needs at least one value")
	}
	seen := make(map[string]struct{}, len(values))
	uniq := make([]string, 0, len(values))
	for i, v := range values {
		if v == "" {
			return "", fmt.Errorf("in value %d is empty (a missing value is the operator missing)", i)
		}
		if !utf8.ValidString(v) {
			return "", fmt.Errorf("in value %d is not valid UTF-8", i)
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		uniq = append(uniq, v)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(uniq); err != nil {
		return "", err
	}
	return string(bytes.TrimRight(buf.Bytes(), "\n")), nil
}

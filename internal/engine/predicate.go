package engine

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// CompiledPredicate is the interface for pre-compiled predicate matching.
// Implementations are created once at rule load time and used on the hot path.
// Match is called only with the value of a present field: an absent field
// (NULL, an empty string or an empty array) never reaches it, and only the
// `missing` index class matches absent fields.
type CompiledPredicate interface {
	Match(value string) bool
}

// CompilePredicate creates a compiled predicate from operator and value.
// The value is checked with the shared rule validation (rule.ParsePredicate):
// an `in` value must be a JSON array of non-empty strings, a `mask` a CIDR,
// a `regex` an RE2 pattern, `gt`/`lt` a finite number, every value-taking
// operator a non-empty value, and `missing` no value. The error is a
// *rule.InvalidError.
//
// A `missing` predicate compiles to one that never matches a present value;
// BuildRuleSet indexes `missing` in its own class instead.
func CompilePredicate(op rule.Operator, value string) (CompiledPredicate, error) {
	parsed, err := rule.ParsePredicate("", rule.Predicate{Operator: op, Value: value})
	if err != nil {
		return nil, err
	}
	return compileParsed(parsed), nil
}

// compileParsed builds the matcher for a checked predicate.
func compileParsed(p rule.Parsed) CompiledPredicate {
	switch p.Operator {
	case rule.OpEqual:
		return &equalPred{target: strings.ToLower(p.Value)}
	case rule.OpPrefix:
		return &prefixPred{prefix: strings.ToLower(p.Value)}
	case rule.OpMask:
		return &maskPred{prefix: p.Prefix}
	case rule.OpIn:
		set := make(map[string]struct{}, len(p.Values))
		for _, v := range p.Values {
			set[strings.ToLower(v)] = struct{}{}
		}
		return &inPred{set: set}
	case rule.OpRegex:
		return &regexPred{re: p.Regexp}
	case rule.OpGT:
		return &gtPred{threshold: p.Number}
	case rule.OpLT:
		return &ltPred{threshold: p.Number}
	default: // rule.OpMissing: ParsePredicate admits no other operator
		return missingPred{}
	}
}

type equalPred struct {
	target string
}

func (p *equalPred) Match(value string) bool {
	return strings.EqualFold(value, p.target)
}

type prefixPred struct {
	prefix string
}

func (p *prefixPred) Match(value string) bool {
	return strings.HasPrefix(strings.ToLower(value), p.prefix)
}

type maskPred struct {
	prefix netip.Prefix
}

func (p *maskPred) Match(value string) bool {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	return p.prefix.Contains(addr)
}

type inPred struct {
	set map[string]struct{}
}

func (p *inPred) Match(value string) bool {
	_, ok := p.set[strings.ToLower(value)]
	return ok
}

type regexPred struct {
	re *regexp.Regexp
}

func (p *regexPred) Match(value string) bool {
	return p.re.MatchString(value)
}

type gtPred struct {
	threshold float64
}

func (p *gtPred) Match(value string) bool {
	v, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return false
	}
	return v > p.threshold
}

type ltPred struct {
	threshold float64
}

func (p *ltPred) Match(value string) bool {
	v, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return false
	}
	return v < p.threshold
}

// missingPred is `missing` as a CompiledPredicate: a present value is never
// missing. The engine matches absent fields in the missing index class.
type missingPred struct{}

func (missingPred) Match(string) bool { return false }

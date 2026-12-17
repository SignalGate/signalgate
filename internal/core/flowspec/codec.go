package flowspec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// wire is the stored JSON shape of a spec, with durations as strings. Its
// field order is the order Canonical writes the keys in.
type wire struct {
	Name                 string   `json:"name"`
	TenantID             string   `json:"tenant_id"`
	Method               string   `json:"method"`
	TargetMethod         string   `json:"target_method"`
	Strategy             string   `json:"strategy"`
	Schedule             string   `json:"schedule"`
	WallClockBudget      string   `json:"wall_clock_budget"`
	IncludedFields       []string `json:"included_fields"`
	RuleLifespan         string   `json:"rule_lifespan"`
	AnalysisWindow       string   `json:"analysis_window"`
	ConversionThreshold  float64  `json:"conversion_threshold"`
	MinNumElInGroup      int      `json:"min_num_el_in_group"`
	MaxItemsetSize       int      `json:"max_itemset_size"`
	MaxDivisionsPerField int      `json:"max_divisions_per_field"`
	InnerPoolSize        int      `json:"inner_pool_size"`
	MaxNumRulesFlow      int      `json:"max_num_rules_flow"`
	MaxBlockedFraction   float64  `json:"max_blocked_fraction"`
	Action               string   `json:"action"`
	Priority             int      `json:"priority"`
}

// Keys returns every key of the stored spec JSON, in the order Canonical
// writes them. ParsePartial refuses any other key.
func Keys() []string {
	return append([]string(nil), wireKeys...)
}

var wireKeys = func() []string {
	typ := reflect.TypeOf(wire{})
	out := make([]string, typ.NumField())
	for i := range out {
		out[i] = typ.Field(i).Tag.Get("json")
	}
	return out
}()

// ParsePartial reads a spec JSON object (a request body's spec, or a stored
// `flow_specs.spec`) without applying defaults. Every key is optional and a
// JSON null counts as absent. It returns a *ValidationError listing every
// problem: a body that is not a JSON object (malformed), a key the spec does
// not have (unknown_field, so a misspelt key never silently takes its
// default), and a value of the wrong type or a malformed duration (invalid).
// Durations are Go duration strings ("96h", "20m", "90s").
func ParsePartial(raw []byte) (Partial, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		msg := "must be a JSON object"
		if err != nil {
			msg = fmt.Sprintf("must be a JSON object: %v", err)
		}
		return Partial{}, &ValidationError{Issues: []Issue{{Code: IssueMalformed, Message: msg}}}
	}

	var p Partial
	var v issues
	for _, key := range wireKeys {
		val, ok := obj[key]
		if !ok || isNull(val) {
			continue
		}
		parseKey(&p, key, val, &v)
	}

	var unknown []string
	for key := range obj {
		if !isWireKey(key) {
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	for _, key := range unknown {
		v.add(key, IssueUnknownField, "is not a flow spec field")
	}
	if err := v.err(); err != nil {
		return Partial{}, err
	}
	return p, nil
}

// parseKey decodes one present, non-null key into p.
func parseKey(p *Partial, key string, val json.RawMessage, v *issues) {
	switch key {
	case "name":
		p.Name = parseString(key, val, v)
	case "tenant_id":
		p.TenantID = parseString(key, val, v)
	case "method":
		p.Method = parseString(key, val, v)
	case "target_method":
		p.TargetMethod = parseString(key, val, v)
	case "strategy":
		if s := parseString(key, val, v); s != nil {
			k := StrategyKind(*s)
			p.Strategy = &k
		}
	case "schedule":
		p.Schedule = parseDuration(key, val, v)
	case "wall_clock_budget":
		p.WallClockBudget = parseDuration(key, val, v)
	case "included_fields":
		var names []string
		if err := json.Unmarshal(val, &names); err != nil {
			v.add(key, IssueInvalid, "must be an array of field names")
			return
		}
		p.IncludedFields = &names
	case "rule_lifespan":
		p.RuleLifespan = parseDuration(key, val, v)
	case "analysis_window":
		p.AnalysisWindow = parseDuration(key, val, v)
	case "conversion_threshold":
		p.ConversionThreshold = parseFloat(key, val, v)
	case "min_num_el_in_group":
		p.MinNumElInGroup = parseInt(key, val, v)
	case "max_itemset_size":
		p.MaxItemsetSize = parseInt(key, val, v)
	case "max_divisions_per_field":
		p.MaxDivisionsPerField = parseInt(key, val, v)
	case "inner_pool_size":
		p.InnerPoolSize = parseInt(key, val, v)
	case "max_num_rules_flow":
		p.MaxNumRulesFlow = parseInt(key, val, v)
	case "max_blocked_fraction":
		p.MaxBlockedFraction = parseFloat(key, val, v)
	case "action":
		if s := parseString(key, val, v); s != nil {
			a := rule.Action(*s)
			p.Action = &a
		}
	case "priority":
		p.Priority = parseInt(key, val, v)
	}
}

func parseString(key string, val json.RawMessage, v *issues) *string {
	var s string
	if err := json.Unmarshal(val, &s); err != nil {
		v.add(key, IssueInvalid, "must be a string")
		return nil
	}
	return &s
}

func parseDuration(key string, val json.RawMessage, v *issues) *time.Duration {
	var s string
	if err := json.Unmarshal(val, &s); err != nil {
		v.add(key, IssueInvalid, "must be a duration string such as \"20m\" or \"96h\"")
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		v.add(key, IssueInvalid, "invalid duration %q (use a Go duration such as \"20m\" or \"96h\")", s)
		return nil
	}
	return &d
}

func parseInt(key string, val json.RawMessage, v *issues) *int {
	var n int
	if err := json.Unmarshal(val, &n); err != nil {
		v.add(key, IssueInvalid, "must be an integer")
		return nil
	}
	return &n
}

func parseFloat(key string, val json.RawMessage, v *issues) *float64 {
	var f float64
	if err := json.Unmarshal(val, &f); err != nil {
		v.add(key, IssueInvalid, "must be a number")
		return nil
	}
	return &f
}

func isNull(val json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(val), []byte("null"))
}

func isWireKey(key string) bool {
	for _, k := range wireKeys {
		if k == key {
			return true
		}
	}
	return false
}

// Decode parses a spec JSON object and applies Defaults: ParsePartial, then
// Defaults(key, …). The key's tenant and name, the row's primary key, win over
// whatever the JSON carries. Decode does not validate: call Validate on the
// result. Its errors are *ValidationError, returned to admin clients as is.
func Decode(key FlowKey, raw []byte) (FlowSpec, error) {
	p, err := ParsePartial(raw)
	if err != nil {
		return FlowSpec{}, err
	}
	return Defaults(key, p), nil
}

// Canonical returns the stored JSON form of s, the bytes written to
// `flow_specs.spec`: every key of Keys() in that order, durations as Go
// duration strings, the field set as an array (never null). name and
// tenant_id are included for readability; on read the row's key columns win.
func Canonical(s FlowSpec) ([]byte, error) {
	included := s.IncludedFields
	if included == nil {
		included = []string{}
	}
	b, err := json.Marshal(wire{
		Name:                 s.Name,
		TenantID:             s.TenantID,
		Method:               s.Method,
		TargetMethod:         s.TargetMethod,
		Strategy:             string(s.Strategy),
		Schedule:             s.Schedule.String(),
		WallClockBudget:      s.WallClockBudget.String(),
		IncludedFields:       included,
		RuleLifespan:         s.RuleLifespan.String(),
		AnalysisWindow:       s.AnalysisWindow.String(),
		ConversionThreshold:  s.ConversionThreshold,
		MinNumElInGroup:      s.MinNumElInGroup,
		MaxItemsetSize:       s.MaxItemsetSize,
		MaxDivisionsPerField: s.MaxDivisionsPerField,
		InnerPoolSize:        s.InnerPoolSize,
		MaxNumRulesFlow:      s.MaxNumRulesFlow,
		MaxBlockedFraction:   s.MaxBlockedFraction,
		Action:               string(s.Action),
		Priority:             s.Priority,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal canonical spec: %w", err)
	}
	return b, nil
}

// DecodeAndValidate runs Decode (with Defaults), Validate under l and
// Canonical: it returns the spec and the canonical bytes to store. The admin
// write path uses it; the worker loader runs the same Decode and Validate.
func DecodeAndValidate(key FlowKey, raw []byte, l Limits) (FlowSpec, []byte, error) {
	spec, err := Decode(key, raw)
	if err != nil {
		return FlowSpec{}, nil, err
	}
	if err := spec.Validate(l); err != nil {
		return FlowSpec{}, nil, err
	}
	canonical, err := Canonical(spec)
	if err != nil {
		return FlowSpec{}, nil, err
	}
	return spec, canonical, nil
}

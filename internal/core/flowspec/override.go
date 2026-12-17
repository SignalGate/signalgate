package flowspec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// OverrideKeys returns the spec keys a preview override may set: every key of
// Keys() but `name`, `tenant_id` and `method`, which name the flow (the
// method is fixed at create, so a pass for another method would not be a
// preview of this flow).
func OverrideKeys() []string {
	out := make([]string, 0, len(wireKeys))
	for _, k := range wireKeys {
		if !fixedInOverride(k) {
			out = append(out, k)
		}
	}
	return out
}

// fixedInOverride reports whether a preview override may not set key.
func fixedInOverride(key string) bool {
	return key == "name" || key == "tenant_id" || key == "method"
}

// ParseOverride reads the partial spec override of a preview request: a JSON
// object with any of OverrideKeys(), every one optional (null is absent),
// read as ParsePartial reads a spec. It returns a *ValidationError that also
// lists, with issue `immutable`, each of `name`, `tenant_id` and `method` the
// override sets. An empty object is a preview of the flow as stored.
func ParseOverride(raw []byte) (Partial, error) {
	p, err := ParsePartial(raw)
	var v issues
	if ve, ok := AsValidationError(err); ok {
		v = append(v, ve.Issues...)
	} else if err != nil {
		return Partial{}, err
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) == nil {
		for _, k := range wireKeys {
			if val, ok := obj[k]; ok && fixedInOverride(k) && !isNull(val) {
				v.add(k, IssueImmutable, "%s", fixedMessage(k))
			}
		}
	}
	if err := v.err(); err != nil {
		return Partial{}, err
	}
	return p, nil
}

// fixedMessage explains why a preview override may not set key.
func fixedMessage(key string) string {
	switch key {
	case "name":
		return "cannot be overridden in a preview (the URL names the flow)"
	case "tenant_id":
		return "cannot be overridden in a preview (the URL names the tenant)"
	default:
		return "cannot be overridden in a preview: method is fixed when the flow is created"
	}
}

// Override returns base with every field p sets replaced by p's value; every
// other field keeps base's value, and nothing is derived again: an override
// of `schedule` alone keeps base's wall_clock_budget and rule_lifespan, and an
// override of `strategy` keeps base's field set (a cube preview of an eclat
// flow must list its own included_fields). The key, method and row metadata
// of base always stay. Override does not validate: call Validate on the
// result, which is what a preview runs.
func Override(base FlowSpec, p Partial) FlowSpec {
	s := base
	s.IncludedFields = append([]string(nil), base.IncludedFields...)
	if p.TargetMethod != nil {
		s.TargetMethod = strings.TrimSpace(*p.TargetMethod)
	}
	set(&s.Strategy, p.Strategy)
	set(&s.Schedule, p.Schedule)
	set(&s.WallClockBudget, p.WallClockBudget)
	if p.IncludedFields != nil {
		s.IncludedFields = append([]string{}, (*p.IncludedFields)...)
	}
	set(&s.RuleLifespan, p.RuleLifespan)
	set(&s.AnalysisWindow, p.AnalysisWindow)
	set(&s.ConversionThreshold, p.ConversionThreshold)
	set(&s.MinNumElInGroup, p.MinNumElInGroup)
	set(&s.MaxItemsetSize, p.MaxItemsetSize)
	set(&s.MaxDivisionsPerField, p.MaxDivisionsPerField)
	set(&s.InnerPoolSize, p.InnerPoolSize)
	set(&s.MaxNumRulesFlow, p.MaxNumRulesFlow)
	set(&s.MaxBlockedFraction, p.MaxBlockedFraction)
	set(&s.Action, p.Action)
	set(&s.Priority, p.Priority)
	return s
}

// set stores *p in *dst when p is not nil.
func set[T any](dst *T, p *T) {
	if p != nil {
		*dst = *p
	}
}

// PreviewSpec builds the spec a preview of one flow runs: the stored spec
// JSON decoded with Defaults (as the worker's loader does), overrideRaw
// applied (ParseOverride, Override; nil or empty means no override), then
// Validate under l. It returns the spec, its canonical JSON (what
// `flow_previews.spec` stores) and the canonical override (the override's
// keys only, in Keys() order). Every error is a *ValidationError: a problem
// of the override, or of a stored spec that no longer validates and that the
// override does not fix.
func PreviewSpec(key FlowKey, storedRaw, overrideRaw []byte, l Limits) (FlowSpec, []byte, []byte, error) {
	if len(overrideRaw) == 0 {
		overrideRaw = []byte("{}")
	}
	p, err := ParseOverride(overrideRaw)
	if err != nil {
		return FlowSpec{}, nil, nil, err
	}
	base, err := Decode(key, storedRaw)
	if err != nil {
		return FlowSpec{}, nil, nil, err
	}
	spec := Override(base, p)
	if err := spec.Validate(l); err != nil {
		return FlowSpec{}, nil, nil, err
	}
	canonical, err := Canonical(spec)
	if err != nil {
		return FlowSpec{}, nil, nil, err
	}
	override, err := CanonicalPartial(p)
	if err != nil {
		return FlowSpec{}, nil, nil, err
	}
	return spec, canonical, override, nil
}

// CanonicalPartial returns the JSON object of the keys p sets, in Keys()
// order, with the value types of the stored spec (durations as Go duration
// strings): the stored form of a preview's override. A Partial with no key
// set gives {}.
func CanonicalPartial(p Partial) ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	first := true
	add := func(key string, v any) error {
		val, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("marshal override key %s: %w", key, err)
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		k, _ := json.Marshal(key)
		b.Write(k)
		b.WriteByte(':')
		b.Write(val)
		return nil
	}
	dur := func(d *time.Duration) any { return d.String() }
	entries := []struct {
		key string
		set bool
		val func() any
	}{
		{"name", p.Name != nil, func() any { return *p.Name }},
		{"tenant_id", p.TenantID != nil, func() any { return *p.TenantID }},
		{"method", p.Method != nil, func() any { return *p.Method }},
		{"target_method", p.TargetMethod != nil, func() any { return *p.TargetMethod }},
		{"strategy", p.Strategy != nil, func() any { return string(*p.Strategy) }},
		{"schedule", p.Schedule != nil, func() any { return dur(p.Schedule) }},
		{"wall_clock_budget", p.WallClockBudget != nil, func() any { return dur(p.WallClockBudget) }},
		{"included_fields", p.IncludedFields != nil, func() any { return append([]string{}, (*p.IncludedFields)...) }},
		{"rule_lifespan", p.RuleLifespan != nil, func() any { return dur(p.RuleLifespan) }},
		{"analysis_window", p.AnalysisWindow != nil, func() any { return dur(p.AnalysisWindow) }},
		{"conversion_threshold", p.ConversionThreshold != nil, func() any { return *p.ConversionThreshold }},
		{"min_num_el_in_group", p.MinNumElInGroup != nil, func() any { return *p.MinNumElInGroup }},
		{"max_itemset_size", p.MaxItemsetSize != nil, func() any { return *p.MaxItemsetSize }},
		{"max_divisions_per_field", p.MaxDivisionsPerField != nil, func() any { return *p.MaxDivisionsPerField }},
		{"inner_pool_size", p.InnerPoolSize != nil, func() any { return *p.InnerPoolSize }},
		{"max_num_rules_flow", p.MaxNumRulesFlow != nil, func() any { return *p.MaxNumRulesFlow }},
		{"max_blocked_fraction", p.MaxBlockedFraction != nil, func() any { return *p.MaxBlockedFraction }},
		{"action", p.Action != nil, func() any { return string(*p.Action) }},
		{"priority", p.Priority != nil, func() any { return *p.Priority }},
	}
	for _, e := range entries {
		if !e.set {
			continue
		}
		if err := add(e.key, e.val()); err != nil {
			return nil, err
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

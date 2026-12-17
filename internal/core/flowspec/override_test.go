package flowspec

import (
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// TestOverrideKeys: a preview override may set every spec key but the three
// that name the flow.
func TestOverrideKeys(t *testing.T) {
	keys := OverrideKeys()
	assert.Len(t, keys, len(Keys())-3)
	for _, fixed := range []string{"name", "tenant_id", "method"} {
		assert.NotContains(t, keys, fixed)
	}
	assert.Contains(t, keys, "target_method")
	assert.Contains(t, keys, "conversion_threshold")
}

// TestParseOverride: an override is read like a spec, every key optional;
// the keys that name the flow are immutable, an unknown key and a wrong type
// are refused, all issues reported together.
func TestParseOverride(t *testing.T) {
	p, err := ParseOverride([]byte(`{}`))
	require.NoError(t, err)
	assert.Equal(t, Partial{}, p)

	p, err = ParseOverride([]byte(`{"conversion_threshold":0.01,"included_fields":["timezone"],"schedule":null}`))
	require.NoError(t, err)
	require.NotNil(t, p.ConversionThreshold)
	assert.Equal(t, 0.01, *p.ConversionThreshold)
	assert.Equal(t, []string{"timezone"}, *p.IncludedFields)
	assert.Nil(t, p.Schedule, "null is absent")

	_, err = ParseOverride([]byte(`{"name":"x","tenant_id":"t","method":"login","conversion_treshold":1,"priority":"high"}`))
	assert.ElementsMatch(t, []string{
		"priority/invalid", "conversion_treshold/unknown_field",
		"name/immutable", "tenant_id/immutable", "method/immutable",
	}, issuesOf(t, err))

	_, err = ParseOverride([]byte(`[1]`))
	assert.Equal(t, []string{"/malformed"}, issuesOf(t, err))
}

// TestOverride_ReplacesOnlyTheGivenFields: every field the override sets
// replaces the base's, the others stay (nothing is derived again), and the
// key, method and row metadata never change; the base is not modified.
func TestOverride_ReplacesOnlyTheGivenFields(t *testing.T) {
	base := validSpec()
	base.UpdatedAt = time.Unix(100, 0)
	baseCopy := base
	baseCopy.IncludedFields = append([]string(nil), base.IncludedFields...)

	assert.Equal(t, base, Override(base, Partial{}), "an empty override is the base")

	strat := StrategyCube
	action := rule.ActionBlock
	p := Partial{
		TargetMethod:        ptr("  paid "),
		Strategy:            &strat,
		Schedule:            ptr(2 * time.Hour),
		IncludedFields:      &[]string{"timezone"},
		ConversionThreshold: ptr(0.01),
		MaxBlockedFraction:  ptr(0.5),
		Action:              &action,
		Priority:            ptr(7),
	}
	got := Override(base, p)
	assert.Equal(t, "paid", got.TargetMethod, "trimmed like Defaults")
	assert.Equal(t, StrategyCube, got.Strategy)
	assert.Equal(t, 2*time.Hour, got.Schedule)
	assert.Equal(t, base.WallClockBudget, got.WallClockBudget, "not derived again from the new schedule")
	assert.Equal(t, base.RuleLifespan, got.RuleLifespan)
	assert.Equal(t, []string{"timezone"}, got.IncludedFields)
	assert.Equal(t, 0.01, got.ConversionThreshold)
	assert.Equal(t, 0.5, got.MaxBlockedFraction)
	assert.Equal(t, rule.ActionBlock, got.Action)
	assert.Equal(t, 7, got.Priority)
	assert.Equal(t, base.Key(), got.Key())
	assert.Equal(t, base.Method, got.Method)
	assert.Equal(t, base.UpdatedAt, got.UpdatedAt)
	assert.Equal(t, baseCopy, base, "the base is unchanged")

	// Every Partial field but the three fixed ones reaches the spec: a
	// field added to Partial must be added to Override too.
	full := Partial{
		TargetMethod: ptr("t2"), Strategy: &strat, Schedule: ptr(time.Minute),
		WallClockBudget: ptr(time.Second), IncludedFields: &[]string{"a"},
		RuleLifespan: ptr(time.Hour), AnalysisWindow: ptr(time.Hour),
		ConversionThreshold: ptr(0.9), MinNumElInGroup: ptr(11), MaxItemsetSize: ptr(2),
		MaxDivisionsPerField: ptr(3), InnerPoolSize: ptr(5), MaxNumRulesFlow: ptr(6),
		MaxBlockedFraction: ptr(0.3), Action: &action, Priority: ptr(9),
	}
	pv := reflect.ValueOf(full)
	for i := 0; i < pv.NumField(); i++ {
		name := pv.Type().Field(i).Name
		switch name {
		case "Name", "TenantID", "Method":
			continue
		}
		assert.Falsef(t, pv.Field(i).IsNil(), "the test sets Partial.%s", name)
	}
	over := Override(base, full)
	ov, bv := reflect.ValueOf(over), reflect.ValueOf(base)
	for i := 0; i < pv.NumField(); i++ {
		name := pv.Type().Field(i).Name
		switch name {
		case "Name", "TenantID", "Method":
			continue
		}
		assert.NotEqualf(t, bv.FieldByName(name).Interface(), ov.FieldByName(name).Interface(),
			"Override applies Partial.%s", name)
	}
}

// TestPreviewSpec: the stored spec with the override applied, validated; the
// canonical override holds the given keys only; an override can fix a
// stored spec the current limits refuse, and an override that breaks the
// spec is refused with its issues.
func TestPreviewSpec(t *testing.T) {
	key := FlowKey{TenantID: "acme", Name: "signup"}
	stored := []byte(`{"method":"signup","target_method":"signup_verified"}`)

	spec, canonical, override, err := PreviewSpec(key, stored, nil, testLimits)
	require.NoError(t, err)
	assert.Equal(t, DefaultConversionThreshold, spec.ConversionThreshold)
	assert.JSONEq(t, `{}`, string(override))
	again, err := Decode(key, canonical)
	require.NoError(t, err)
	assert.Equal(t, spec, again, "the canonical spec decodes to the previewed spec")

	spec, _, override, err = PreviewSpec(key, stored,
		[]byte(`{"priority":5,"conversion_threshold":0.01,"analysis_window":"48h","included_fields":["timezone","gpu_renderer"]}`), testLimits)
	require.NoError(t, err)
	assert.Equal(t, 0.01, spec.ConversionThreshold)
	assert.Equal(t, 48*time.Hour, spec.AnalysisWindow)
	assert.Equal(t, []string{"timezone", "gpu_renderer"}, spec.IncludedFields)
	assert.Equal(t, `{"included_fields":["timezone","gpu_renderer"],"analysis_window":"48h0m0s","conversion_threshold":0.01,"priority":5}`,
		string(override), "the given keys only, in Keys() order, durations canonical")

	// The stored 96h window is beyond a 3-day retention: refused as stored,
	// fixed by the override.
	short := Limits{RetentionDays: 3}
	_, _, _, err = PreviewSpec(key, stored, nil, short)
	assert.Equal(t, []string{"analysis_window/out_of_range"}, issuesOf(t, err))
	_, _, _, err = PreviewSpec(key, stored, []byte(`{"analysis_window":"72h"}`), short)
	assert.NoError(t, err)

	// An override that breaks the spec: every issue, the not-minable one
	// included; a cube override must list at most 8 fields.
	_, _, _, err = PreviewSpec(key, stored, []byte(`{"conversion_threshold":2,"included_fields":["languages"]}`), testLimits)
	assert.ElementsMatch(t, []string{"included_fields[0]/not_minable", "conversion_threshold/out_of_range"}, issuesOf(t, err))
	_, _, _, err = PreviewSpec(key, stored, []byte(`{"strategy":"cube"}`), testLimits)
	assert.Contains(t, issuesOf(t, err), "included_fields/out_of_range", "the default 14 fields are too many for cube")
	_, _, _, err = PreviewSpec(key, stored, []byte(`{"method":"login"}`), testLimits)
	assert.Equal(t, []string{"method/immutable"}, issuesOf(t, err))

	// A stored spec that does not decode is reported as such.
	_, _, _, err = PreviewSpec(key, []byte(`{"method":"signup","bogus":1}`), nil, testLimits)
	assert.Equal(t, []string{"bogus/unknown_field"}, issuesOf(t, err))
}

// TestCanonicalPartial_RoundTrips: the canonical override parses back to the
// same Partial.
func TestCanonicalPartial_RoundTrips(t *testing.T) {
	raw := []byte(`{"action":"block","schedule":"90m","wall_clock_budget":"1h","included_fields":[],` +
		`"rule_lifespan":"2h","target_method":"x","strategy":"eclat","min_num_el_in_group":10,` +
		`"max_itemset_size":3,"max_divisions_per_field":4,"inner_pool_size":2,"max_num_rules_flow":5,` +
		`"max_blocked_fraction":0.5,"conversion_threshold":0,"priority":0,"analysis_window":"1h"}`)
	p, err := ParseOverride(raw)
	require.NoError(t, err)
	b, err := CanonicalPartial(p)
	require.NoError(t, err)
	again, err := ParseOverride(b)
	require.NoError(t, err)
	assert.Equal(t, p, again)
	empty, err := CanonicalPartial(Partial{})
	require.NoError(t, err)
	assert.Equal(t, `{}`, string(empty))
}

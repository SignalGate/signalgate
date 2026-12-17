package flowspec

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// The defaults of an omitted field (ARCHITECTURE 3.21): the minimal create
// body is {name, method, target_method}, and every other field takes its
// default on the shared decode path, so the server stores and the worker runs
// the same complete spec.

// TestDecodeAndValidate_MinimalBody: {method, target_method} alone decodes to
// a valid spec whose every other field is its default: the medium flow.
func TestDecodeAndValidate_MinimalBody(t *testing.T) {
	key := FlowKey{TenantID: "acme", Name: "signup"}
	spec, canonical, err := DecodeAndValidate(key, []byte(`{"method":"signup","target_method":"signup_verified"}`), testLimits)
	require.NoError(t, err)

	want := FlowSpec{
		Name:                 "signup",
		TenantID:             "acme",
		Method:               "signup",
		TargetMethod:         "signup_verified",
		Strategy:             StrategyEclat,
		Schedule:             20 * time.Minute,
		WallClockBudget:      15 * time.Minute,
		IncludedFields:       DefaultIncludedFields(),
		RuleLifespan:         time.Hour,
		AnalysisWindow:       96 * time.Hour,
		ConversionThreshold:  0.05,
		MinNumElInGroup:      50,
		MaxItemsetSize:       7,
		MaxDivisionsPerField: 100,
		InnerPoolSize:        4,
		MaxNumRulesFlow:      1000,
		MaxBlockedFraction:   0.2,
		Action:               rule.ActionDryRunBlock,
		Priority:             20,
	}
	assert.Equal(t, want, spec)
	assert.True(t, DefaultEnabled, "a flow created without `enabled` is enabled (in shadow mode)")

	// The stored form carries every default explicitly, so a later change
	// of a default never changes a stored flow.
	var stored map[string]any
	require.NoError(t, json.Unmarshal(canonical, &stored))
	assert.Len(t, stored, len(Keys()))
	assert.Equal(t, "15m0s", stored["wall_clock_budget"])
	assert.Equal(t, "dry_run_block", stored["action"])
}

// TestDefaultIncludedFields: the default field set is the 14 fields of the
// medium flow, every one a minable field-table row, returned as a copy.
func TestDefaultIncludedFields(t *testing.T) {
	got := DefaultIncludedFields()
	assert.Equal(t, []string{
		"gpu_renderer", "hardware_concurrency", "device_memory", "webrtc_supported",
		"gpu_vendor", "fonts_count", "main_language", "user_agent_platform",
		"screen_width", "timezone", "gpu_webgl2_supported", "languages_length",
		"screen_height", "connection_rtt",
	}, got)
	for _, f := range got {
		assert.True(t, fields.Minable(f), "%s must be a minable field", f)
	}
	got[0] = "mutated"
	assert.Equal(t, "gpu_renderer", DefaultIncludedFields()[0], "callers get a copy")
}

// TestDefaults_CubeGetsNoFieldSet: a cube flow that names no fields gets
// none (the 14-field default is above cube's cap of 8), so it is refused.
func TestDefaults_CubeGetsNoFieldSet(t *testing.T) {
	key := FlowKey{TenantID: "acme", Name: "light"}
	spec, err := Decode(key, []byte(`{"method":"signup","target_method":"signup_verified","strategy":"cube"}`))
	require.NoError(t, err)
	assert.Empty(t, spec.IncludedFields)
	assert.Equal(t, []string{"included_fields/required"}, issuesOf(t, spec.Validate(testLimits)))
}

// TestDefaults_DerivedAfterSchedule: a stated schedule moves the derived
// budget and lifespan; a stated budget or lifespan is kept as stated.
func TestDefaults_DerivedAfterSchedule(t *testing.T) {
	key := FlowKey{TenantID: "acme", Name: "f"}
	spec, err := Decode(key, []byte(`{"method":"a","target_method":"b","schedule":"2h"}`))
	require.NoError(t, err)
	assert.Equal(t, 90*time.Minute, spec.WallClockBudget, "0.75 × 2h")
	assert.Equal(t, 3*time.Hour, spec.RuleLifespan, "1.5 × 2h")

	spec, err = Decode(key, []byte(`{"method":"a","target_method":"b","schedule":"2h","wall_clock_budget":"10m","rule_lifespan":"5h"}`))
	require.NoError(t, err)
	assert.Equal(t, 10*time.Minute, spec.WallClockBudget)
	assert.Equal(t, 5*time.Hour, spec.RuleLifespan)
}

// TestDefaults_ZeroIsAValue: an explicit 0 is kept, not replaced by the
// default: priority 0 and conversion_threshold 0 are in their bounds.
func TestDefaults_ZeroIsAValue(t *testing.T) {
	spec, err := Decode(FlowKey{TenantID: "acme", Name: "f"},
		[]byte(`{"method":"a","target_method":"b","priority":0,"conversion_threshold":0}`))
	require.NoError(t, err)
	assert.Equal(t, 0, spec.Priority)
	assert.Equal(t, 0.0, spec.ConversionThreshold)
	require.NoError(t, spec.Validate(testLimits))
}

// TestDefaults_EveryScheduleYieldsAValidSpec: for every schedule in
// [1m, 24h] the derived budget and lifespan pass Validate, on a minute grid
// plus the bounds and the odd seconds around them.
func TestDefaults_EveryScheduleYieldsAValidSpec(t *testing.T) {
	var schedules []time.Duration
	for d := MinSchedule; d <= MaxSchedule; d += time.Minute {
		schedules = append(schedules, d)
	}
	schedules = append(schedules, 61*time.Second, 119*time.Second, 2*time.Hour+40*time.Minute+time.Second, MaxSchedule-time.Second)
	for _, schedule := range schedules {
		p := Partial{Method: ptr("login"), TargetMethod: ptr("signup_verified"), Schedule: ptr(schedule)}
		spec := Defaults(FlowKey{TenantID: "acme", Name: "f"}, p)
		if err := spec.Validate(testLimits); err != nil {
			t.Fatalf("schedule %s: derived spec (budget %s, lifespan %s) fails: %v",
				schedule, spec.WallClockBudget, spec.RuleLifespan, err)
		}
	}
}

// TestDefaultRuleLifespan_FormulaAndClamps: the default is 1.5 × schedule,
// clamped to [1h, 30d].
func TestDefaultRuleLifespan_FormulaAndClamps(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name     string
		schedule time.Duration
		want     time.Duration
	}{
		{"one_hour", time.Hour, 90 * time.Minute},
		{"two_hours", 2 * time.Hour, 3 * time.Hour},
		{"day", day, 36 * time.Hour},
		{"floor_clamp", 10 * time.Minute, time.Hour},
		{"zero_schedule_floor", 0, time.Hour},
		{"ceiling_clamp", 21 * day, 30 * day},
		{"exactly_ceiling", 20 * day, 30 * day},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, DefaultRuleLifespan(tc.schedule))
		})
	}
}

// TestDefaultWallClockBudget_FormulaAndClamps: min(0.75 × schedule,
// schedule − 30s), clamped to [10s, 2h].
func TestDefaultWallClockBudget_FormulaAndClamps(t *testing.T) {
	cases := []struct {
		schedule, want time.Duration
	}{
		{time.Minute, 30 * time.Second},
		{2 * time.Minute, 90 * time.Second},
		{20 * time.Minute, 15 * time.Minute},
		{time.Hour, 45 * time.Minute},
		{2*time.Hour + 40*time.Minute, 2 * time.Hour},
		{24 * time.Hour, 2 * time.Hour},
		{20 * time.Second, 10 * time.Second},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, DefaultWallClockBudget(tc.schedule), "schedule %s", tc.schedule)
	}
}

// TestParsePartial_PresenceIsTracked: a present key is set, an absent or null
// key is nil, and the copy of included_fields is the caller's own.
func TestParsePartial_PresenceIsTracked(t *testing.T) {
	p, err := ParsePartial([]byte(`{"method":"login","priority":null,"included_fields":["timezone"],"strategy":"cube"}`))
	require.NoError(t, err)
	require.NotNil(t, p.Method)
	assert.Equal(t, "login", *p.Method)
	assert.Nil(t, p.Priority, "null counts as absent")
	assert.Nil(t, p.TargetMethod, "absent")
	require.NotNil(t, p.Strategy)
	assert.Equal(t, StrategyCube, *p.Strategy)
	require.NotNil(t, p.IncludedFields)
	assert.Equal(t, []string{"timezone"}, *p.IncludedFields)

	spec := Defaults(FlowKey{TenantID: "acme", Name: "f"}, p)
	(*p.IncludedFields)[0] = "mutated"
	assert.Equal(t, []string{"timezone"}, spec.IncludedFields, "Defaults copies the field set")
}

// TestParsePartial_WrongTypes: each value of the wrong JSON type is its own
// `invalid` issue.
func TestParsePartial_WrongTypes(t *testing.T) {
	_, err := ParsePartial([]byte(`{"method":7,"included_fields":"gpu_renderer","conversion_threshold":"0.1","max_itemset_size":"3","schedule":20}`))
	assert.Equal(t, []string{
		"method/invalid", "schedule/invalid", "included_fields/invalid",
		"conversion_threshold/invalid", "max_itemset_size/invalid",
	}, issuesOf(t, err), "issues in key order")
}

// TestParsePartial_NotAnObject: anything but a JSON object is malformed.
func TestParsePartial_NotAnObject(t *testing.T) {
	for _, raw := range []string{``, `null`, `[]`, `"spec"`, `{"method":`} {
		_, err := ParsePartial([]byte(raw))
		assert.Equal(t, []string{"/" + IssueMalformed}, issuesOf(t, err), "raw %q", raw)
	}
}

// TestDefaults_KeepsTheKey: Defaults takes the tenant and name from the key,
// whatever the Partial carries.
func TestDefaults_KeepsTheKey(t *testing.T) {
	p := Partial{Name: ptr("other"), TenantID: ptr("zeta")}
	spec := Defaults(FlowKey{TenantID: "acme", Name: "f"}, p)
	assert.Equal(t, FlowKey{TenantID: "acme", Name: "f"}, spec.Key())
	assert.True(t, reflect.DeepEqual(spec.IncludedFields, DefaultIncludedFields()))
}

func ptr[T any](v T) *T { return &v }

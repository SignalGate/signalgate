package recipes

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// expandedSpecs expands the light-medium-high recipe for signup /
// signup_verified and decodes each body as the flow API's create does (the
// URL key wins), with the defaults applied.
func expandedSpecs(t *testing.T) []flowspec.FlowSpec {
	t.Helper()
	r, err := Load(LightMediumHigh)
	require.NoError(t, err)
	bodies, err := r.Expand("", "signup", "signup_verified")
	require.NoError(t, err)
	specs := make([]flowspec.FlowSpec, 0, len(bodies))
	for _, b := range bodies {
		spec, err := flowspec.Decode(flowspec.FlowKey{TenantID: "acme", Name: b.Name}, b.Body)
		require.NoError(t, err, "%s: %s", b.Name, b.Body)
		specs = append(specs, spec)
	}
	return specs
}

// TestNames_EmbedsTheRecipes: the package embeds every recipe file of
// docs/recipes; today the one recommended setup.
func TestNames_EmbedsTheRecipes(t *testing.T) {
	names, err := Names()
	require.NoError(t, err)
	assert.Equal(t, []string{LightMediumHigh}, names)
	for _, n := range names {
		_, err := Load(n)
		assert.NoError(t, err, n)
	}
}

// TestLightMediumHigh_EveryRowValidates: every expanded flow of the recipe
// passes the flow-spec validation the flow API and the worker's loader run,
// under the default CH_RETENTION_DAYS (30) and with retention unset (0, the
// 90d bound), so a recipe expansion is never refused by a default deployment.
func TestLightMediumHigh_EveryRowValidates(t *testing.T) {
	for _, days := range []int{30, 0} {
		for _, spec := range expandedSpecs(t) {
			assert.NoError(t, spec.Validate(flowspec.Limits{RetentionDays: days}),
				"%s with CH_RETENTION_DAYS=%d", spec.Name, days)
			// The canonical form round-trips to the same spec.
			canonical, err := flowspec.Canonical(spec)
			require.NoError(t, err)
			again, err := flowspec.Decode(spec.Key(), canonical)
			require.NoError(t, err)
			assert.Equal(t, spec, again, spec.Name)
		}
	}
}

// TestLightMediumHigh_IsTheDocumentedSetup pins the recipe to the
// recommended setup: three flows named <method>-light, -medium and -high,
// with these strategies, schedules, budgets and field sets, nested field sets
// (light within medium within high), medium equal to a single flow's
// defaults, rule_lifespan 1.5 x schedule clamped to [1h, 30d], and one
// priority and one action for all three.
func TestLightMediumHigh_IsTheDocumentedSetup(t *testing.T) {
	light := []string{"gpu_renderer", "hardware_concurrency", "device_memory", "user_agent_platform", "timezone"}
	medium := append(append([]string(nil), light...),
		"webrtc_supported", "gpu_vendor", "fonts_count", "main_language", "screen_width",
		"gpu_webgl2_supported", "languages_length", "screen_height", "connection_rtt")
	high := append(append([]string(nil), medium...),
		"battery_charging", "color_depth", "max_touch_points", "ua_data_platform", "cookie_enabled",
		"connection_effective_type")
	want := []struct {
		name     string
		strategy flowspec.StrategyKind
		schedule time.Duration
		budget   time.Duration
		lifespan time.Duration
		fields   []string
	}{
		{"signup-light", flowspec.StrategyCube, 2 * time.Minute, 90 * time.Second, time.Hour, light},
		{"signup-medium", flowspec.StrategyEclat, 20 * time.Minute, 15 * time.Minute, time.Hour, medium},
		{"signup-high", flowspec.StrategyEclat, time.Hour, 40 * time.Minute, 90 * time.Minute, high},
	}
	specs := expandedSpecs(t)
	require.Len(t, specs, len(want))
	for i, w := range want {
		s := specs[i]
		assert.Equal(t, w.name, s.Name)
		assert.Equal(t, "signup", s.Method, w.name)
		assert.Equal(t, "signup_verified", s.TargetMethod, w.name)
		assert.Equal(t, w.strategy, s.Strategy, w.name)
		assert.Equal(t, w.schedule, s.Schedule, w.name)
		assert.Equal(t, w.budget, s.WallClockBudget, w.name)
		assert.Equal(t, w.lifespan, s.RuleLifespan, w.name)
		assert.Equal(t, flowspec.DefaultRuleLifespan(s.Schedule), s.RuleLifespan, "%s: the default lifespan", w.name)
		assert.Equal(t, w.fields, s.IncludedFields, w.name)
		assert.Less(t, s.WallClockBudget+flowspec.PersistWindow, s.Schedule, "%s: budget + 20s < schedule", w.name)
		for _, f := range s.IncludedFields {
			assert.True(t, fields.Minable(f), "%s: %s is a minable field", w.name, f)
		}

		// One priority and one action (the defaults: shadow mode first),
		// and every other knob at its default.
		assert.Equal(t, flowspec.DefaultPriority, s.Priority, w.name)
		assert.Equal(t, flowspec.DefaultAction, s.Action, w.name)
		assert.Equal(t, flowspec.DefaultAnalysisWindow, s.AnalysisWindow, w.name)
		assert.Equal(t, flowspec.DefaultConversionThreshold, s.ConversionThreshold, w.name)
		assert.Equal(t, flowspec.DefaultMinNumElInGroup, s.MinNumElInGroup, w.name)
		assert.Equal(t, flowspec.DefaultMaxBlockedFraction, s.MaxBlockedFraction, w.name)
	}
	assert.LessOrEqual(t, len(specs[0].IncludedFields), flowspec.MaxCubeFields, "the cube flow's field cap")
	assert.ElementsMatch(t, flowspec.DefaultIncludedFields(), specs[1].IncludedFields,
		"the medium flow's fields are a single flow's defaults")
	assert.Equal(t, flowspec.DefaultSchedule, specs[1].Schedule)
	assert.Equal(t, flowspec.DefaultWallClockBudget(flowspec.DefaultSchedule), specs[1].WallClockBudget)
}

// TestExpand_Bodies: an expanded body is the flat create body of the flow
// API, with the name, the method pair and the recipe's keys only; the
// prefix defaults to a flow-name form of the method and can be given.
func TestExpand_Bodies(t *testing.T) {
	r, err := Load(LightMediumHigh)
	require.NoError(t, err)

	bodies, err := r.Expand("", "Checkout.Pay", "checkout_paid")
	require.NoError(t, err)
	var names []string
	for _, b := range bodies {
		names = append(names, b.Name)
	}
	assert.Equal(t, []string{"checkout-pay-light", "checkout-pay-medium", "checkout-pay-high"}, names)
	var body map[string]any
	require.NoError(t, json.Unmarshal(bodies[0].Body, &body))
	assert.Equal(t, "checkout-pay-light", body["name"])
	assert.Equal(t, "Checkout.Pay", body["method"], "the method is sent as given")
	assert.Equal(t, "checkout_paid", body["target_method"])
	assert.Equal(t, "cube", body["strategy"])
	for k := range body {
		assert.Contains(t, append(flowspec.Keys(), "name"), k, "only flow-spec keys")
	}

	bodies, err = r.Expand("login", "login", "login_ok")
	require.NoError(t, err)
	assert.Equal(t, "login-high", bodies[2].Name)

	_, err = r.Expand("", "", "x")
	assert.Error(t, err, "a method is required")
	_, err = r.Expand("", "signup", " ")
	assert.Error(t, err, "a target is required")
	_, err = r.Expand("", "..", "x")
	assert.ErrorContains(t, err, "pass a prefix", "a method with no name characters needs a prefix")
	_, err = r.Expand(strings.Repeat("a", 60), "signup", "x")
	assert.ErrorContains(t, err, "flow name", "a name longer than 64 characters")
}

// TestRecipe_Names: the names alone are Expand's, in the recipe's order,
// for a step's prefix (protect's step, otp_send's otp-send).
func TestRecipe_Names(t *testing.T) {
	r, err := Load(LightMediumHigh)
	require.NoError(t, err)
	assert.Equal(t, []string{"otp-send-light", "otp-send-medium", "otp-send-high"}, r.Names(Prefix("otp_send")))
	bodies, err := r.Expand("", "otp_send", "otp_verified")
	require.NoError(t, err)
	for i, b := range bodies {
		assert.Equal(t, b.Name, r.Names("otp-send")[i])
	}
}

// TestPrefix: the default prefix is the method in flow-name form.
func TestPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"signup":       "signup",
		"Checkout.Pay": "checkout-pay",
		"otp_send":     "otp-send",
		"--a__b--":     "a-b",
		"":             "",
	} {
		assert.Equal(t, want, Prefix(in), in)
	}
}

// TestParse_Strict: a recipe file is read strictly.
func TestParse_Strict(t *testing.T) {
	const ok = "name: r\nversion: 1\nflows:\n  - suffix: a\n    spec: {schedule: 5m}\n"
	_, err := Parse([]byte(ok))
	require.NoError(t, err)

	for name, raw := range map[string]string{
		"unknown key":       "name: r\nversion: 1\nextra: 1\nflows:\n  - suffix: a\n    spec: {}\n",
		"unknown flow key":  "name: r\nversion: 1\nflows:\n  - suffix: a\n    priority: 1\n    spec: {}\n",
		"version":           "name: r\nversion: 2\nflows:\n  - suffix: a\n    spec: {}\n",
		"no flows":          "name: r\nversion: 1\nflows: []\n",
		"bad name":          "name: R_1\nversion: 1\nflows:\n  - suffix: a\n    spec: {}\n",
		"empty suffix":      "name: r\nversion: 1\nflows:\n  - suffix: ''\n    spec: {}\n",
		"repeated suffix":   "name: r\nversion: 1\nflows:\n  - suffix: a\n    spec: {}\n  - suffix: a\n    spec: {}\n",
		"no spec":           "name: r\nversion: 1\nflows:\n  - suffix: a\n",
		"spec sets method":  "name: r\nversion: 1\nflows:\n  - suffix: a\n    spec: {method: signup}\n",
		"spec sets target":  "name: r\nversion: 1\nflows:\n  - suffix: a\n    spec: {target_method: x}\n",
		"spec sets name":    "name: r\nversion: 1\nflows:\n  - suffix: a\n    spec: {name: x}\n",
		"two documents":     ok + "---\n" + ok,
		"not a mapping":     "- a\n",
		"spec not a object": "name: r\nversion: 1\nflows:\n  - suffix: a\n    spec: [1]\n",
	} {
		_, err := Parse([]byte(raw))
		assert.Error(t, err, name)
	}
	_, err = Load("Not_A_Name")
	assert.Error(t, err)
	_, err = Load("missing")
	assert.Error(t, err)
}

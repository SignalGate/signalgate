package flowspec

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// testLimits is the deployment setting of the unit tests: the default
// CH_RETENTION_DAYS (30).
var testLimits = Limits{RetentionDays: 30}

// validSpec is a spec that passes Validate(testLimits), with every field set
// away from its bounds.
func validSpec() FlowSpec {
	return FlowSpec{
		Name:                 "acme-login",
		TenantID:             "acme",
		Method:               "login",
		TargetMethod:         "signup_verified",
		Strategy:             StrategyEclat,
		Schedule:             time.Hour,
		WallClockBudget:      40 * time.Minute,
		IncludedFields:       []string{"gpu_renderer", "timezone"},
		RuleLifespan:         90 * time.Minute,
		AnalysisWindow:       96 * time.Hour,
		ConversionThreshold:  0.05,
		MinNumElInGroup:      50,
		MaxItemsetSize:       4,
		MaxDivisionsPerField: 100,
		InnerPoolSize:        4,
		MaxNumRulesFlow:      200,
		MaxBlockedFraction:   0.2,
		Action:               rule.ActionDryRunBlock,
		Priority:             20,
	}
}

// issueOf returns the (field, code) pairs of a Validate error.
func issuesOf(t *testing.T, err error) []string {
	t.Helper()
	ve, ok := AsValidationError(err)
	require.Truef(t, ok, "want a *ValidationError, got %T %v", err, err)
	out := make([]string, 0, len(ve.Issues))
	for _, is := range ve.Issues {
		out = append(out, is.Field+"/"+is.Code)
	}
	return out
}

func TestFlowSpec_ValidateOK(t *testing.T) {
	s := validSpec()
	require.NoError(t, s.Validate(testLimits))
}

// TestValidate_FlowActions: a flow mines block or dry_run_block rules. allow
// is a rule action but never a flow action; notify and the empty string
// are not actions at all.
func TestValidate_FlowActions(t *testing.T) {
	for _, a := range FlowActions() {
		s := validSpec()
		s.Action = a
		require.NoErrorf(t, s.Validate(testLimits), "action %q must be accepted", a)
	}
	for _, a := range []rule.Action{rule.ActionAllow, "notify", "", "score", "throttle"} {
		s := validSpec()
		s.Action = a
		err := s.Validate(testLimits)
		require.Errorf(t, err, "action %q must be rejected", a)
		assert.Equal(t, []string{"action/invalid"}, issuesOf(t, err))
		assert.Contains(t, err.Error(), "action: must be one of block|dry_run_block")
	}
}

// TestValidate_Strategies: the strategy is one of Strategies(); an unknown or
// empty value is refused.
func TestValidate_Strategies(t *testing.T) {
	assert.Equal(t, []StrategyKind{StrategyEclat, StrategyCube}, Strategies())
	for _, k := range Strategies() {
		assert.True(t, k.Valid(), "%s", k)
		s := validSpec()
		s.Strategy = k
		require.NoErrorf(t, s.Validate(testLimits), "strategy %q", k)
	}
	for _, k := range []StrategyKind{"", "kmeans", "ECLAT"} {
		assert.False(t, k.Valid(), "%q", k)
		s := validSpec()
		s.Strategy = k
		assert.Equal(t, []string{"strategy/invalid"}, issuesOf(t, s.Validate(testLimits)), "strategy %q", k)
	}
}

// TestValidate_Bounds pins every range bound: the value at each end passes,
// one step outside fails with out_of_range on that field.
func TestValidate_Bounds(t *testing.T) {
	cases := []struct {
		field    string
		inLow    func(*FlowSpec)
		inHigh   func(*FlowSpec)
		outLow   func(*FlowSpec)
		outHigh  func(*FlowSpec)
		noOutLow bool
	}{
		{
			field: "schedule",
			inLow: func(s *FlowSpec) {
				s.Schedule, s.WallClockBudget, s.RuleLifespan = time.Minute, 10*time.Second, time.Hour
			},
			inHigh:  func(s *FlowSpec) { s.Schedule, s.RuleLifespan = 24*time.Hour, 36*time.Hour },
			outLow:  func(s *FlowSpec) { s.Schedule, s.WallClockBudget = 59*time.Second, 10*time.Second },
			outHigh: func(s *FlowSpec) { s.Schedule, s.RuleLifespan = 24*time.Hour+time.Second, 36*time.Hour },
		},
		{
			field: "wall_clock_budget",
			inLow: func(s *FlowSpec) { s.WallClockBudget = 10 * time.Second },
			inHigh: func(s *FlowSpec) {
				s.Schedule, s.WallClockBudget, s.RuleLifespan = 24*time.Hour, 2*time.Hour, 36*time.Hour
			},
			outLow: func(s *FlowSpec) { s.WallClockBudget = 10*time.Second - time.Nanosecond },
			outHigh: func(s *FlowSpec) {
				s.Schedule, s.WallClockBudget, s.RuleLifespan = 24*time.Hour, 2*time.Hour+time.Second, 36*time.Hour
			},
		},
		{
			field:   "rule_lifespan",
			inLow:   func(s *FlowSpec) { s.RuleLifespan = s.Schedule },
			inHigh:  func(s *FlowSpec) { s.RuleLifespan = 30 * 24 * time.Hour },
			outLow:  func(s *FlowSpec) { s.RuleLifespan = s.Schedule - time.Nanosecond },
			outHigh: func(s *FlowSpec) { s.RuleLifespan = 30*24*time.Hour + time.Nanosecond },
		},
		{
			field:   "analysis_window",
			inLow:   func(s *FlowSpec) { s.AnalysisWindow = time.Nanosecond },
			inHigh:  func(s *FlowSpec) { s.AnalysisWindow = 30 * 24 * time.Hour },
			outLow:  func(s *FlowSpec) { s.AnalysisWindow = 0 },
			outHigh: func(s *FlowSpec) { s.AnalysisWindow = 30*24*time.Hour + time.Nanosecond },
		},
		{
			field:   "conversion_threshold",
			inLow:   func(s *FlowSpec) { s.ConversionThreshold = 0 },
			inHigh:  func(s *FlowSpec) { s.ConversionThreshold = 1 },
			outLow:  func(s *FlowSpec) { s.ConversionThreshold = -1e-9 },
			outHigh: func(s *FlowSpec) { s.ConversionThreshold = 1 + 1e-9 },
		},
		{
			field:   "min_num_el_in_group",
			inLow:   func(s *FlowSpec) { s.MinNumElInGroup = 10 },
			inHigh:  func(s *FlowSpec) { s.MinNumElInGroup = 1_000_000 },
			outLow:  func(s *FlowSpec) { s.MinNumElInGroup = 9 },
			outHigh: func(s *FlowSpec) { s.MinNumElInGroup = 1_000_001 },
		},
		{
			field:   "max_itemset_size",
			inLow:   func(s *FlowSpec) { s.MaxItemsetSize = 1 },
			inHigh:  func(s *FlowSpec) { s.MaxItemsetSize = 20 },
			outLow:  func(s *FlowSpec) { s.MaxItemsetSize = 0 },
			outHigh: func(s *FlowSpec) { s.MaxItemsetSize = 21 },
		},
		{
			field:   "max_divisions_per_field",
			inLow:   func(s *FlowSpec) { s.MaxDivisionsPerField = 1 },
			inHigh:  func(s *FlowSpec) { s.MaxDivisionsPerField = 100 },
			outLow:  func(s *FlowSpec) { s.MaxDivisionsPerField = 0 },
			outHigh: func(s *FlowSpec) { s.MaxDivisionsPerField = 101 },
		},
		{
			field:   "inner_pool_size",
			inLow:   func(s *FlowSpec) { s.InnerPoolSize = 1 },
			inHigh:  func(s *FlowSpec) { s.InnerPoolSize = 64 },
			outLow:  func(s *FlowSpec) { s.InnerPoolSize = 0 },
			outHigh: func(s *FlowSpec) { s.InnerPoolSize = 65 },
		},
		{
			field:   "max_num_rules_flow",
			inLow:   func(s *FlowSpec) { s.MaxNumRulesFlow = 1 },
			inHigh:  func(s *FlowSpec) { s.MaxNumRulesFlow = 10_000 },
			outLow:  func(s *FlowSpec) { s.MaxNumRulesFlow = 0 },
			outHigh: func(s *FlowSpec) { s.MaxNumRulesFlow = 10_001 },
		},
		{
			field:   "max_blocked_fraction",
			inLow:   func(s *FlowSpec) { s.MaxBlockedFraction = 0.01 },
			inHigh:  func(s *FlowSpec) { s.MaxBlockedFraction = 1 },
			outLow:  func(s *FlowSpec) { s.MaxBlockedFraction = 0.0099 },
			outHigh: func(s *FlowSpec) { s.MaxBlockedFraction = 1.0001 },
		},
		{
			field:   "priority",
			inLow:   func(s *FlowSpec) { s.Priority = 0 },
			inHigh:  func(s *FlowSpec) { s.Priority = 1000 },
			outLow:  func(s *FlowSpec) { s.Priority = -1 },
			outHigh: func(s *FlowSpec) { s.Priority = 1001 },
		},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			for name, ok := range map[string]func(*FlowSpec){"low": tc.inLow, "high": tc.inHigh} {
				s := validSpec()
				ok(&s)
				require.NoErrorf(t, s.Validate(testLimits), "%s at its %s bound must pass", tc.field, name)
			}
			for name, bad := range map[string]func(*FlowSpec){"below": tc.outLow, "above": tc.outHigh} {
				s := validSpec()
				bad(&s)
				assert.Equalf(t, []string{tc.field + "/" + IssueOutOfRange}, issuesOf(t, s.Validate(testLimits)),
					"%s %s its bound", tc.field, name)
			}
		})
	}
}

// TestValidate_NaNIsOutOfRange: a NaN threshold or fraction (possible in a
// spec built in code, never in JSON) is refused, not compared as false.
func TestValidate_NaNIsOutOfRange(t *testing.T) {
	s := validSpec()
	s.ConversionThreshold = math.NaN()
	s.MaxBlockedFraction = math.NaN()
	assert.Equal(t, []string{"conversion_threshold/out_of_range", "max_blocked_fraction/out_of_range"},
		issuesOf(t, s.Validate(testLimits)))
}

// TestValidate_BudgetPlusPersistUnderSchedule: wall_clock_budget plus the
// 20s persist window must stay strictly below the schedule, so a run that
// uses its whole budget still saves before the next tick.
func TestValidate_BudgetPlusPersistUnderSchedule(t *testing.T) {
	assert.Equal(t, 20*time.Second, PersistWindow)
	s := validSpec()
	s.Schedule, s.RuleLifespan = 20*time.Minute, time.Hour

	s.WallClockBudget = 20*time.Minute - PersistWindow - time.Nanosecond
	require.NoError(t, s.Validate(testLimits), "budget + persist just under the schedule")

	s.WallClockBudget = 20*time.Minute - PersistWindow
	err := s.Validate(testLimits)
	assert.Equal(t, []string{"wall_clock_budget/conflict"}, issuesOf(t, err), "budget + persist equal to the schedule")
	assert.Contains(t, err.Error(), "persist window")
}

// TestValidate_AnalysisWindowFollowsRetention: the window bound is
// CH_RETENTION_DAYS days, or 90 days when it is 0.
func TestValidate_AnalysisWindowFollowsRetention(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct {
		days int
		max  time.Duration
	}{{0, 90 * day}, {1, day}, {30, 30 * day}, {365, 365 * day}} {
		l := Limits{RetentionDays: tc.days}
		assert.Equal(t, tc.max, l.MaxAnalysisWindow(), "days %d", tc.days)

		s := validSpec()
		s.AnalysisWindow = tc.max
		require.NoErrorf(t, s.Validate(l), "days %d: window at the bound", tc.days)
		s.AnalysisWindow = tc.max + time.Second
		err := s.Validate(l)
		assert.Equalf(t, []string{"analysis_window/out_of_range"}, issuesOf(t, err), "days %d: window above the bound", tc.days)
		if tc.days > 0 {
			assert.Contains(t, err.Error(), "CH_RETENTION_DAYS")
		}
	}
}

// TestValidate_IncludedFields: the field set is non-empty, at most 20 (8 for
// cube), every name a minable field-table row, no name twice.
func TestValidate_IncludedFields(t *testing.T) {
	minable := fields.MinableNames()
	require.GreaterOrEqual(t, len(minable), MaxIncludedFields+1, "enough minable fields to cross the cap")

	cases := []struct {
		name     string
		strategy StrategyKind
		fields   []string
		want     []string // nil = valid
	}{
		{"eclat one field", StrategyEclat, minable[:1], nil},
		{"eclat 20 fields", StrategyEclat, minable[:20], nil},
		{"eclat 21 fields", StrategyEclat, minable[:21], []string{"included_fields/out_of_range"}},
		{"eclat empty", StrategyEclat, nil, []string{"included_fields/required"}},
		{"cube 8 fields", StrategyCube, minable[:8], nil},
		{"cube 9 fields", StrategyCube, minable[:9], []string{"included_fields/out_of_range"}},
		{"cube empty", StrategyCube, []string{}, []string{"included_fields/required"}},
		{"not minable row", StrategyEclat, []string{"gpu_renderer", "webrtc_local_ips"}, []string{"included_fields[1]/not_minable"}},
		{"request field", StrategyEclat, []string{"user_id"}, []string{"included_fields[0]/not_minable"}},
		{"unknown name", StrategyEclat, []string{"f1", "gpu_renderer", "asn"}, []string{"included_fields[0]/not_minable", "included_fields[2]/not_minable"}},
		{"duplicate", StrategyEclat, []string{"timezone", "gpu_renderer", "timezone"}, []string{"included_fields[2]/duplicate"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validSpec()
			s.Strategy = tc.strategy
			s.IncludedFields = tc.fields
			err := s.Validate(testLimits)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			assert.Equal(t, tc.want, issuesOf(t, err))
		})
	}

	s := validSpec()
	s.IncludedFields = []string{"languages"}
	ve, _ := AsValidationError(s.Validate(testLimits))
	require.NotNil(t, ve)
	assert.True(t, ve.Has(IssueNotMinable), "Has finds the not_minable issue behind FIELD_NOT_MINABLE")
	assert.Equal(t, IssueNotMinable, ve.Reason())
}

// TestValidate_MethodPair: method and target_method are required, trimmed,
// valid UTF-8, at most 128 characters and different from each other.
func TestValidate_MethodPair(t *testing.T) {
	long := strings.Repeat("é", MaxMethodLength)
	cases := []struct {
		name           string
		method, target string
		want           []string
	}{
		{"ok", "login", "signup_verified", nil},
		{"128 characters", long, "signup_verified", nil},
		{"129 characters", long + "x", "signup_verified", []string{"method/out_of_range"}},
		{"missing method", "", "signup_verified", []string{"method/required"}},
		{"missing target", "login", "", []string{"target_method/required"}},
		{"untrimmed", " login", "signup_verified", []string{"method/invalid"}},
		{"invalid UTF-8", "log\xffin", "signup_verified", []string{"method/invalid"}},
		{"equal", "login", "login", []string{"target_method/conflict"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validSpec()
			s.Method, s.TargetMethod = tc.method, tc.target
			err := s.Validate(testLimits)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			assert.Equal(t, tc.want, issuesOf(t, err))
		})
	}
}

// TestValidate_ReportsEveryIssueInFieldOrder: Validate does not stop at the
// first problem.
func TestValidate_ReportsEveryIssueInFieldOrder(t *testing.T) {
	s := FlowSpec{}
	got := issuesOf(t, s.Validate(testLimits))
	assert.Equal(t, []string{
		"name/required", "tenant_id/required", "method/required", "target_method/required",
		"strategy/invalid", "schedule/out_of_range", "wall_clock_budget/out_of_range",
		"included_fields/required", "rule_lifespan/out_of_range", "analysis_window/out_of_range",
		"min_num_el_in_group/out_of_range", "max_itemset_size/out_of_range",
		"max_divisions_per_field/out_of_range", "inner_pool_size/out_of_range",
		"max_num_rules_flow/out_of_range", "max_blocked_fraction/out_of_range", "action/invalid",
	}, got, "the zero spec fails on every field that has no zero in its bound")
}

// TestMethodChanged: the PUT-time refusal of a changed method is one
// `immutable` issue on method.
func TestMethodChanged(t *testing.T) {
	err := MethodChanged("signup", "login")
	assert.Equal(t, []string{"method/immutable"}, issuesOf(t, err))
	assert.Contains(t, err.Error(), `"signup"`)
	assert.Contains(t, err.Error(), `"login"`)
}

// TestIssueCodes pins the issue vocabulary (the rejected-spec counter's
// reason labels).
func TestIssueCodes(t *testing.T) {
	assert.Equal(t, []string{
		"required", "invalid", "out_of_range", "not_minable", "duplicate",
		"conflict", "immutable", "unknown_field", "malformed",
	}, IssueCodes())
}

// TestFlowKey_String pins the composite key's string form, used in log
// labels and the flows_changed message.
func TestFlowKey_String(t *testing.T) {
	k := FlowKey{TenantID: "acme", Name: "login-conversion"}
	assert.Equal(t, "acme:login-conversion", k.String())
	assert.Equal(t, "acme:login-conversion", FormatFlowsChanged(k))
	assert.Equal(t, "acme:*", FormatFlowsChanged(AllFlowsOf("acme")))
	assert.Equal(t, "flows_changed", FlowsChangedChannel)
}

// TestFlowSpec_Key: the helper returns the (tenant, name) composite.
func TestFlowSpec_Key(t *testing.T) {
	s := validSpec()
	assert.Equal(t, FlowKey{TenantID: "acme", Name: "acme-login"}, s.Key())
}

// TestFlowKey_MapKey_TwoTenantsSameName: two specs that share a name but not
// a tenant have different keys, so both fit in one map. The worker keeps one
// runner per key.
func TestFlowKey_MapKey_TwoTenantsSameName(t *testing.T) {
	a := FlowSpec{TenantID: "acme", Name: "login-conversion"}
	b := FlowSpec{TenantID: "zeta", Name: "login-conversion"}

	m := map[FlowKey]int{a.Key(): 1, b.Key(): 2}
	assert.Len(t, m, 2, "two tenants' same-name flows must occupy distinct map slots")
	assert.Equal(t, 1, m[a.Key()])
	assert.Equal(t, 2, m[b.Key()])
}

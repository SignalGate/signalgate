package flowspec

import (
	"strings"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// The defaults Defaults applies to a field the spec JSON leaves out. A single
// flow with these defaults is the medium flow of the light/medium/high recipe.
const (
	DefaultStrategy             = StrategyEclat
	DefaultSchedule             = 20 * time.Minute
	DefaultAnalysisWindow       = 96 * time.Hour
	DefaultConversionThreshold  = 0.05
	DefaultMinNumElInGroup      = 50
	DefaultMaxItemsetSize       = 7
	DefaultMaxDivisionsPerField = 100
	DefaultInnerPoolSize        = 4
	DefaultMaxNumRulesFlow      = 1000
	DefaultMaxBlockedFraction   = 0.2
	DefaultAction               = rule.ActionDryRunBlock
	DefaultPriority             = 20
	// DefaultEnabled is the `flow_specs.enabled` value of a flow created
	// without one (a row column, not a spec key).
	DefaultEnabled = true
)

// defaultIncludedFields is the field set of a flow that names none (and is
// not a cube flow): the 14 fields of the medium flow.
var defaultIncludedFields = []string{
	"gpu_renderer",
	"hardware_concurrency",
	"device_memory",
	"webrtc_supported",
	"gpu_vendor",
	"fonts_count",
	"main_language",
	"user_agent_platform",
	"screen_width",
	"timezone",
	"gpu_webgl2_supported",
	"languages_length",
	"screen_height",
	"connection_rtt",
}

// DefaultIncludedFields returns a copy of the default field set (14 fields).
// A cube flow gets no default field set: it must list its own.
func DefaultIncludedFields() []string {
	return append([]string(nil), defaultIncludedFields...)
}

// DefaultWallClockBudget returns the budget of a flow that names a schedule
// but no budget: min(0.75 × schedule, schedule − 30s), clamped to
// [MinWallClockBudget, MaxWallClockBudget]. At the default schedule (20m) it
// is 15m. For every schedule in [MinSchedule, MaxSchedule] the result passes
// Validate: it is in bounds and leaves more than PersistWindow before the next
// tick.
func DefaultWallClockBudget(schedule time.Duration) time.Duration {
	d := schedule - schedule/4 // 0.75 × schedule, integer-safe
	if alt := schedule - 30*time.Second; alt < d {
		d = alt
	}
	if d > MaxWallClockBudget {
		d = MaxWallClockBudget
	}
	if d < MinWallClockBudget {
		d = MinWallClockBudget
	}
	return d
}

// DefaultRuleLifespan returns the lifespan of a flow that names a schedule but
// no lifespan: 1.5 × schedule, clamped to [1h, MaxRuleLifespan]. For every
// schedule in [MinSchedule, MaxSchedule] the result is at least the schedule,
// so mined rules never expire before the next run can refresh them.
func DefaultRuleLifespan(schedule time.Duration) time.Duration {
	d := schedule + schedule/2 // 1.5 × schedule, integer-safe
	if d < minDefaultRuleLifespan {
		d = minDefaultRuleLifespan
	}
	if d > MaxRuleLifespan {
		d = MaxRuleLifespan
	}
	return d
}

// minDefaultRuleLifespan is the floor of DefaultRuleLifespan.
const minDefaultRuleLifespan = time.Hour

// Partial is a flow spec in which every field is optional: what a request
// body or a stored `flow_specs.spec` JSON object says, before defaults. A nil
// field was absent (or JSON null). ParsePartial reads one; Defaults turns it
// into a FlowSpec.
type Partial struct {
	Name         *string
	TenantID     *string
	Method       *string
	TargetMethod *string

	Strategy        *StrategyKind
	Schedule        *time.Duration
	WallClockBudget *time.Duration
	IncludedFields  *[]string
	RuleLifespan    *time.Duration
	AnalysisWindow  *time.Duration

	ConversionThreshold  *float64
	MinNumElInGroup      *int
	MaxItemsetSize       *int
	MaxDivisionsPerField *int
	InnerPoolSize        *int
	MaxNumRulesFlow      *int
	MaxBlockedFraction   *float64

	Action   *rule.Action
	Priority *int
}

// Defaults returns the spec p describes, every absent field filled with its
// default. The key's tenant and name, the row's primary key, win over whatever
// p carries. method and target_method are trimmed of surrounding white space.
//
// Derived defaults follow the stated fields: wall_clock_budget and
// rule_lifespan derive from the schedule (DefaultWallClockBudget,
// DefaultRuleLifespan), and included_fields is DefaultIncludedFields() unless
// the strategy is cube, which gets none. Defaults never validates; call
// Validate on the result.
func Defaults(key FlowKey, p Partial) FlowSpec {
	s := FlowSpec{
		Name:                 key.Name,
		TenantID:             key.TenantID,
		Method:               strings.TrimSpace(deref(p.Method, "")),
		TargetMethod:         strings.TrimSpace(deref(p.TargetMethod, "")),
		Strategy:             deref(p.Strategy, DefaultStrategy),
		Schedule:             deref(p.Schedule, DefaultSchedule),
		AnalysisWindow:       deref(p.AnalysisWindow, DefaultAnalysisWindow),
		ConversionThreshold:  deref(p.ConversionThreshold, DefaultConversionThreshold),
		MinNumElInGroup:      deref(p.MinNumElInGroup, DefaultMinNumElInGroup),
		MaxItemsetSize:       deref(p.MaxItemsetSize, DefaultMaxItemsetSize),
		MaxDivisionsPerField: deref(p.MaxDivisionsPerField, DefaultMaxDivisionsPerField),
		InnerPoolSize:        deref(p.InnerPoolSize, DefaultInnerPoolSize),
		MaxNumRulesFlow:      deref(p.MaxNumRulesFlow, DefaultMaxNumRulesFlow),
		MaxBlockedFraction:   deref(p.MaxBlockedFraction, DefaultMaxBlockedFraction),
		Action:               deref(p.Action, DefaultAction),
		Priority:             deref(p.Priority, DefaultPriority),
	}
	s.WallClockBudget = deref(p.WallClockBudget, DefaultWallClockBudget(s.Schedule))
	s.RuleLifespan = deref(p.RuleLifespan, DefaultRuleLifespan(s.Schedule))
	switch {
	case p.IncludedFields != nil:
		s.IncludedFields = append([]string{}, (*p.IncludedFields)...)
	case s.Strategy != StrategyCube:
		s.IncludedFields = DefaultIncludedFields()
	}
	return s
}

// deref returns *p, or def when p is nil.
func deref[T any](p *T, def T) T {
	if p == nil {
		return def
	}
	return *p
}

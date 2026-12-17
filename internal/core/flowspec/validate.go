package flowspec

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// The bounds Validate enforces. Every bound is final from the first release:
// tightening one later would make stored flows fail validation, and the
// worker skips such a flow as invalid.
const (
	MinSchedule = time.Minute
	MaxSchedule = 24 * time.Hour

	MinWallClockBudget = 10 * time.Second
	MaxWallClockBudget = 2 * time.Hour
	// PersistWindow is the time saving and publishing get after mining, on
	// their own context: wall_clock_budget + PersistWindow must stay below
	// schedule, so a run that uses its whole budget still saves before the
	// next tick is due.
	PersistWindow = 20 * time.Second

	// MaxIncludedFields caps an eclat flow's field set at the width the
	// worker's derived row cap is sized for (dataset.RowCapFields): each
	// field adds to a loaded row's memory and to ECLAT's search.
	MaxIncludedFields = 20
	// MaxCubeFields caps a cube flow's field set: GROUP BY CUBE over N fields
	// evaluates 2^N grouping sets.
	MaxCubeFields = 8

	// MaxRuleLifespan is the ceiling of rule_lifespan; its floor is the
	// flow's schedule.
	MaxRuleLifespan = 30 * 24 * time.Hour

	// MaxAnalysisWindowWithoutRetention bounds analysis_window when
	// CH_RETENTION_DAYS is 0 (the TTL is left alone).
	MaxAnalysisWindowWithoutRetention = 90 * 24 * time.Hour

	MinConversionThreshold = 0.0
	MaxConversionThreshold = 1.0

	MinMinNumElInGroup = 10
	MaxMinNumElInGroup = 1_000_000

	MinMaxItemsetSize = 1
	MaxMaxItemsetSize = 20

	MinMaxDivisionsPerField = 1
	MaxMaxDivisionsPerField = 100

	MinInnerPoolSize = 1
	MaxInnerPoolSize = 64

	MinMaxNumRulesFlow = 1
	MaxMaxNumRulesFlow = 10_000

	MinMaxBlockedFraction = 0.01
	MaxMaxBlockedFraction = 1.0

	MinPriority = 0
	MaxPriority = 1000

	// MaxMethodLength bounds method and target_method, in characters, after
	// trimming.
	MaxMethodLength = 128
)

// Limits carries the deployment settings Validate depends on. The server and
// the worker build it from the same configuration, so they apply the same
// bound.
type Limits struct {
	// RetentionDays is CH_RETENTION_DAYS: analysis_window may not exceed that
	// many days. 0 means the TTL is not managed, and the bound is
	// MaxAnalysisWindowWithoutRetention (90 days).
	RetentionDays int
}

// MaxAnalysisWindow returns the upper bound of analysis_window under l.
func (l Limits) MaxAnalysisWindow() time.Duration {
	if l.RetentionDays <= 0 {
		return MaxAnalysisWindowWithoutRetention
	}
	return time.Duration(l.RetentionDays) * 24 * time.Hour
}

// Issue codes: the `issue` of each entry of a validation error's details.
const (
	IssueRequired     = "required"      // the field is missing or empty
	IssueInvalid      = "invalid"       // wrong type, malformed duration, unknown enum value
	IssueOutOfRange   = "out_of_range"  // outside its bound (numbers, durations, lengths, counts)
	IssueNotMinable   = "not_minable"   // an included field that is not a minable field of the field table
	IssueDuplicate    = "duplicate"     // an included field listed twice
	IssueConflict     = "conflict"      // a cross-field rule (method = target_method, budget + persist >= schedule)
	IssueImmutable    = "immutable"     // a field that cannot change after create (method)
	IssueUnknownField = "unknown_field" // a key the spec does not have
	IssueMalformed    = "malformed"     // the spec is not a JSON object
)

// IssueCodes returns every issue code, in a fixed order. They are also the
// `reason` label values of the worker's rejected-spec counter.
func IssueCodes() []string {
	return []string{
		IssueRequired, IssueInvalid, IssueOutOfRange, IssueNotMinable, IssueDuplicate,
		IssueConflict, IssueImmutable, IssueUnknownField, IssueMalformed,
	}
}

// Issue is one problem with one field of a spec.
type Issue struct {
	// Field is the spec key, or "included_fields[i]" for one entry of the
	// field set; empty for the spec as a whole (IssueMalformed).
	Field   string `json:"field"`
	Code    string `json:"issue"`
	Message string `json:"message"`
}

// ValidationError lists every problem found with a spec, in field order.
// ParsePartial, Decode, Validate and DecodeAndValidate return it; the admin
// API answers it as 400 VALIDATION_FAILED (FIELD_NOT_MINABLE when an issue is
// not_minable) with the issues as details.
type ValidationError struct {
	Issues []Issue
}

// Error joins the issues as "field: message; field: message".
func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Issues))
	for _, is := range e.Issues {
		if is.Field == "" {
			parts = append(parts, is.Message)
			continue
		}
		parts = append(parts, is.Field+": "+is.Message)
	}
	return strings.Join(parts, "; ")
}

// Reason is the code of the first issue (the label of a rejected-spec count).
func (e *ValidationError) Reason() string {
	if len(e.Issues) == 0 {
		return IssueInvalid
	}
	return e.Issues[0].Code
}

// Has reports whether any issue has the given code.
func (e *ValidationError) Has(code string) bool {
	for _, is := range e.Issues {
		if is.Code == code {
			return true
		}
	}
	return false
}

// AsValidationError returns the *ValidationError inside err, if any.
func AsValidationError(err error) (*ValidationError, bool) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		return ve, true
	}
	return nil, false
}

// MethodChanged is the error of a replace whose method differs from the
// stored one: method is fixed at create, because auto rules belong to their
// tenant:method partition.
func MethodChanged(stored, requested string) *ValidationError {
	return &ValidationError{Issues: []Issue{{
		Field: "method",
		Code:  IssueImmutable,
		Message: fmt.Sprintf("cannot change after create (stored %q, requested %q): create a new flow and delete this one",
			stored, requested),
	}}}
}

// issues collects the problems found by one Validate or ParsePartial call.
type issues []Issue

func (v *issues) add(field, code, format string, args ...any) {
	*v = append(*v, Issue{Field: field, Code: code, Message: fmt.Sprintf(format, args...)})
}

func (v issues) err() error {
	if len(v) == 0 {
		return nil
	}
	return &ValidationError{Issues: append([]Issue(nil), v...)}
}

// Validate checks every field of s against the bounds, with the deployment
// settings l. It returns nil or a *ValidationError listing every problem in
// field order. The server calls it on every write and the worker on every
// stored spec it loads, after Defaults.
func (s *FlowSpec) Validate(l Limits) error {
	var v issues

	if s.Name == "" {
		v.add("name", IssueRequired, "is required")
	}
	if s.TenantID == "" {
		v.add("tenant_id", IssueRequired, "is required")
	}
	validMethod("method", s.Method, &v)
	validMethod("target_method", s.TargetMethod, &v)
	if s.Method != "" && s.Method == s.TargetMethod {
		v.add("target_method", IssueConflict, "must differ from method (both are %q)", s.Method)
	}

	if !s.Strategy.Valid() {
		v.add("strategy", IssueInvalid, "must be one of %s (got %q)", strategyList(), s.Strategy)
	}
	scheduleOK := inDuration("schedule", s.Schedule, MinSchedule, MaxSchedule, &v)
	budgetOK := inDuration("wall_clock_budget", s.WallClockBudget, MinWallClockBudget, MaxWallClockBudget, &v)
	if scheduleOK && budgetOK && s.WallClockBudget+PersistWindow >= s.Schedule {
		v.add("wall_clock_budget", IssueConflict,
			"plus the %s persist window must stay below schedule (%s + %s >= %s)",
			PersistWindow, s.WallClockBudget, PersistWindow, s.Schedule)
	}
	validIncludedFields(s.Strategy, s.IncludedFields, &v)
	lifespanFloor := MinSchedule
	if scheduleOK {
		lifespanFloor = s.Schedule
	}
	if s.RuleLifespan < lifespanFloor || s.RuleLifespan > MaxRuleLifespan {
		v.add("rule_lifespan", IssueOutOfRange, "must be in [schedule (%s), %s] (got %s)",
			lifespanFloor, MaxRuleLifespan, s.RuleLifespan)
	}
	if maxWindow := l.MaxAnalysisWindow(); s.AnalysisWindow <= 0 || s.AnalysisWindow > maxWindow {
		v.add("analysis_window", IssueOutOfRange, "must be in (0, %s] (got %s)%s",
			maxWindow, s.AnalysisWindow, retentionNote(l))
	}

	inFloat("conversion_threshold", s.ConversionThreshold, MinConversionThreshold, MaxConversionThreshold, &v)
	inInt("min_num_el_in_group", s.MinNumElInGroup, MinMinNumElInGroup, MaxMinNumElInGroup, &v)
	inInt("max_itemset_size", s.MaxItemsetSize, MinMaxItemsetSize, MaxMaxItemsetSize, &v)
	inInt("max_divisions_per_field", s.MaxDivisionsPerField, MinMaxDivisionsPerField, MaxMaxDivisionsPerField, &v)
	inInt("inner_pool_size", s.InnerPoolSize, MinInnerPoolSize, MaxInnerPoolSize, &v)
	inInt("max_num_rules_flow", s.MaxNumRulesFlow, MinMaxNumRulesFlow, MaxMaxNumRulesFlow, &v)
	inFloat("max_blocked_fraction", s.MaxBlockedFraction, MinMaxBlockedFraction, MaxMaxBlockedFraction, &v)

	validAction(s.Action, &v)
	inInt("priority", s.Priority, MinPriority, MaxPriority, &v)

	return v.err()
}

// ValidateAction checks a flow action on its own, as the immediate action
// change (PATCH {action}) needs it: nil for block and dry_run_block, else a
// *ValidationError with the same `action` issue Validate reports.
func ValidateAction(a rule.Action) error {
	var v issues
	validAction(a, &v)
	return v.err()
}

// validAction adds the `action` issue unless a is one of FlowActions().
func validAction(a rule.Action, v *issues) {
	switch a {
	case rule.ActionBlock, rule.ActionDryRunBlock:
	default:
		v.add("action", IssueInvalid, "must be one of block|dry_run_block (got %q)", a)
	}
}

// validMethod checks method or target_method: present, trimmed, at most
// MaxMethodLength characters of valid UTF-8.
func validMethod(field, m string, v *issues) {
	switch {
	case m == "":
		v.add(field, IssueRequired, "is required")
	case !utf8.ValidString(m):
		v.add(field, IssueInvalid, "must be valid UTF-8")
	case strings.TrimSpace(m) != m:
		v.add(field, IssueInvalid, "must not start or end with white space")
	case utf8.RuneCountInString(m) > MaxMethodLength:
		v.add(field, IssueOutOfRange, "must be at most %d characters (got %d)", MaxMethodLength, utf8.RuneCountInString(m))
	}
}

// validIncludedFields checks the field set: non-empty, at most
// MaxIncludedFields (MaxCubeFields for cube), every name a minable field of
// the field table, no name twice.
func validIncludedFields(strategy StrategyKind, names []string, v *issues) {
	limit, label := MaxIncludedFields, "a flow"
	if strategy == StrategyCube {
		limit, label = MaxCubeFields, "a cube flow"
	}
	switch {
	case len(names) == 0 && strategy == StrategyCube:
		v.add("included_fields", IssueRequired, "a cube flow must list its fields (1 to %d)", MaxCubeFields)
		return
	case len(names) == 0:
		v.add("included_fields", IssueRequired, "must list at least one field")
		return
	case len(names) > limit:
		v.add("included_fields", IssueOutOfRange, "%s lists at most %d fields (got %d)", label, limit, len(names))
	}
	seen := make(map[string]bool, len(names))
	for i, name := range names {
		key := fmt.Sprintf("included_fields[%d]", i)
		switch {
		case seen[name]:
			v.add(key, IssueDuplicate, "%q is listed more than once", name)
		case !fields.Minable(name):
			v.add(key, IssueNotMinable, "%q is not a minable field of the field table", name)
		}
		seen[name] = true
	}
}

func inDuration(field string, d, lo, hi time.Duration, v *issues) bool {
	if d < lo || d > hi {
		v.add(field, IssueOutOfRange, "must be in [%s, %s] (got %s)", lo, hi, d)
		return false
	}
	return true
}

func inInt(field string, n, lo, hi int, v *issues) {
	if n < lo || n > hi {
		v.add(field, IssueOutOfRange, "must be in [%d, %d] (got %d)", lo, hi, n)
	}
}

func inFloat(field string, f, lo, hi float64, v *issues) {
	if math.IsNaN(f) || f < lo || f > hi {
		v.add(field, IssueOutOfRange, "must be in [%g, %g] (got %g)", lo, hi, f)
	}
}

func strategyList() string {
	names := make([]string, 0, len(Strategies()))
	for _, s := range Strategies() {
		names = append(names, string(s))
	}
	return strings.Join(names, "|")
}

func retentionNote(l Limits) string {
	if l.RetentionDays <= 0 {
		return ""
	}
	return fmt.Sprintf("; the bound is CH_RETENTION_DAYS=%d", l.RetentionDays)
}

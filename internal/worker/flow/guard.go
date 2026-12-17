package flow

import (
	"fmt"
	"strings"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
)

// GuardReason names one condition of the blast-radius guard. The values are
// the reason label of obs.M.GuardTripped.
type GuardReason string

const (
	// GuardBaseConversion: the whole loaded population converts below the
	// flow's conversion_threshold, which usually means a misspelled
	// target_method or target events that are never stored: not logged, or
	// logged with a reused, expired or future-dated envelope, which /v1/log
	// accepts but does not store. Every cohort is then "below the
	// threshold", and the mined rules would block nearly everyone.
	GuardBaseConversion GuardReason = "base_conversion"
	// GuardBlockedFraction: the mined rules would block more than
	// max_blocked_fraction of the events the run loaded (rows_total, both
	// methods together).
	GuardBlockedFraction GuardReason = "blocked_fraction"
)

// GuardReasons returns every guard reason, in the order CheckGuard tests
// them.
func GuardReasons() []GuardReason {
	return []GuardReason{GuardBaseConversion, GuardBlockedFraction}
}

// GuardError is the blast-radius guard's refusal of one run: the run stores
// none of its rules, and its status is guard_tripped with Error() as
// last_error. It lists every condition that held. When blocked_fraction is
// the only one, the run still extends the expiry of the flow's live rules
// it mined again, for at most 24 hours after their last save, and publishes
// when one changed (Runner.extendOnTrip); otherwise it writes and publishes
// nothing.
type GuardError struct {
	// Reasons are the conditions that held, in GuardReasons() order; never
	// empty.
	Reasons []GuardReason
	details []string
}

// Error names each condition with the run's value and the flow's bound,
// for example "blast-radius guard: base_conversion 0 is below
// conversion_threshold 0.05 (check target_method ...)".
func (e *GuardError) Error() string {
	return "blast-radius guard: " + strings.Join(e.details, "; ")
}

// Reason is the first condition that held (the counter's reason label).
func (e *GuardError) Reason() GuardReason { return e.Reasons[0] }

// onlyBlockedFraction reports whether blocked_fraction is the one condition
// that held: the only trip that extends the rules the run mined again.
func (e *GuardError) onlyBlockedFraction() bool {
	return len(e.Reasons) == 1 && e.Reasons[0] == GuardBlockedFraction
}

// CheckGuard applies the blast-radius guard to one run's metrics under the
// spec the run mined with. It returns nil when the run may write its rules,
// else a *GuardError, when either condition holds:
//
//   - base_conversion < conversion_threshold. A null base_conversion (no
//     method events, so no defined ratio) never trips; neither does a
//     threshold of 0;
//   - prediction_if_block.blocked_fraction > max_blocked_fraction.
//
// Both comparisons are strict: a value equal to its bound passes. The ratios
// of a sampled run (sample_rate < 1) are the sample's estimates and are
// compared as they are. The guard does not depend on the rule count: a run
// with no rules whose base conversion is below the threshold trips too, so a
// misspelled target_method is reported before anyone switches the flow to
// block.
func CheckGuard(spec flowspec.FlowSpec, m runmetrics.RunMetrics) *GuardError {
	var e GuardError
	if m.BaseConversion != nil && *m.BaseConversion < spec.ConversionThreshold {
		e.Reasons = append(e.Reasons, GuardBaseConversion)
		e.details = append(e.details, fmt.Sprintf(
			"base_conversion %g is below conversion_threshold %g (check target_method, and that target events are logged and stored: /v1/log stores no event with a reused, expired or future-dated envelope; if the step converts this low by nature, set conversion_threshold below its conversion)",
			*m.BaseConversion, spec.ConversionThreshold))
	}
	if f := m.PredictionIfBlock.BlockedFraction; f > spec.MaxBlockedFraction {
		e.Reasons = append(e.Reasons, GuardBlockedFraction)
		e.details = append(e.details, fmt.Sprintf(
			"the mined rules would block %g of the loaded events (%d of %d), above max_blocked_fraction %g",
			f, m.PredictionIfBlock.BlockedEvents, m.RowsTotal, spec.MaxBlockedFraction))
	}
	if len(e.Reasons) == 0 {
		return nil
	}
	return &e
}

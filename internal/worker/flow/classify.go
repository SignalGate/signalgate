package flow

import (
	"context"
	"errors"

	"github.com/SignalGate/signalgate/internal/core/runmetrics"
)

// classifyRunOutcome is the one run-status classification of a mining run
// that was not discarded. The status strings are the run-status vocabulary of
// flow_specs, so they live in one place rather than in hand-copied switches.
//
//	err == nil, rulesMined == 0 → RunStatusZeroRules (a success)
//	err == nil                  → RunStatusOK
//	DeadlineExceeded            → RunStatusTimeout
//	anything else               → RunStatusError
//
// rulesMined is metrics.RulesMined of the run; the strategies fill it from
// the same emitted-rule set they return. The scheduled runner writes the
// classified status as is: a budget that ran out inside the strategy's own
// I/O is "timeout", not "error". A failed save is always "error" (runCycle
// does not classify it here, so a save that hits its own deadline is not
// mistaken for a mining timeout).
func classifyRunOutcome(err error, rulesMined int) runmetrics.RunStatus {
	switch {
	case err == nil && rulesMined == 0:
		return runmetrics.RunStatusZeroRules
	case err == nil:
		return runmetrics.RunStatusOK
	case errors.Is(err, context.DeadlineExceeded):
		return runmetrics.RunStatusTimeout
	default:
		return runmetrics.RunStatusError
	}
}

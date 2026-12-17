package flow

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/SignalGate/signalgate/internal/core/runmetrics"
)

// TestClassifyRunOutcome pins the ONE run-status classification. The strings
// it produces are the run-status vocabulary of flow_specs; see
// runmetrics.RunStatus.
func TestClassifyRunOutcome(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		rulesMined int
		want       runmetrics.RunStatus
	}{
		{"success_with_rules", nil, 3, runmetrics.RunStatusOK},
		{"success_zero_rules", nil, 0, runmetrics.RunStatusZeroRules},
		{"deadline_exceeded", context.DeadlineExceeded, 0, runmetrics.RunStatusTimeout},
		{"wrapped_deadline_exceeded", fmt.Errorf("mine: %w", context.DeadlineExceeded), 0, runmetrics.RunStatusTimeout},
		{"plain_error", errors.New("ch unreachable"), 0, runmetrics.RunStatusError},
		{"ctx_canceled_is_error_not_timeout", context.Canceled, 0, runmetrics.RunStatusError},
		{"error_with_rules_still_error", errors.New("pg upsert failed"), 5, runmetrics.RunStatusError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, classifyRunOutcome(tc.err, tc.rulesMined))
		})
	}

	// Pin the wire values themselves: these strings live in the shared
	// Postgres column flow_specs.last_run_status.
	assert.Equal(t, "ok", runmetrics.RunStatusOK.String())
	assert.Equal(t, "zero_rules", runmetrics.RunStatusZeroRules.String())
	assert.Equal(t, "timeout", runmetrics.RunStatusTimeout.String())
	assert.Equal(t, "error", runmetrics.RunStatusError.String())
}

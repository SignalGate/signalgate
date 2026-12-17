package flowspec

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// TestValidateAction: the immediate action change accepts exactly the flow
// actions and reports anything else with the issue Validate reports for the
// same value inside a spec, so PATCH {action} and PUT answer alike.
func TestValidateAction(t *testing.T) {
	for _, a := range FlowActions() {
		assert.NoError(t, ValidateAction(a), "%s is a flow action", a)
	}
	for _, a := range []rule.Action{"", rule.ActionAllow, "alert", "Block", " block"} {
		err := ValidateAction(a)
		require.Error(t, err, "%q is not a flow action", a)
		assert.Equal(t, []string{"action/invalid"}, issuesOf(t, err))

		s := validSpec()
		s.Action = a
		specErr := s.Validate(testLimits)
		require.Error(t, specErr)
		ve, _ := AsValidationError(specErr)
		single, _ := AsValidationError(err)
		assert.Equal(t, ve.Issues, single.Issues, "Validate reports the same issue for %q", a)
	}
}

package runmetrics

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestRunStatus_Vocabulary pins the six last_run_status values, the set the
// flow_specs CHECK constraint allows, and which of them replace
// last_run_metrics: ok, zero_rules and guard_tripped do; error, timeout and
// invalid keep the previous metrics.
func TestRunStatus_Vocabulary(t *testing.T) {
	want := map[RunStatus]bool{
		"ok":            true,
		"zero_rules":    true,
		"timeout":       false,
		"error":         false,
		"guard_tripped": true,
		"invalid":       false,
	}
	got := map[RunStatus]bool{}
	for _, s := range Statuses() {
		got[s] = s.WritesMetrics()
		assert.Equal(t, string(s), s.String())
	}
	assert.Equal(t, want, got)
	assert.Len(t, Statuses(), len(want), "no status twice")
	assert.False(t, RunStatus("partial").WritesMetrics(), "an unknown status writes no metrics")
}

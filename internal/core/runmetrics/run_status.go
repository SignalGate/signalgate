package runmetrics

// RunStatus is the typed vocabulary for a mining run's outcome as written to
// flow_specs.last_run_status. Every write site uses these constants, never a
// raw string, so a typo cannot silently create a new status.
//
// Vocabulary:
//   - "ok"            the strategy ran, the write path succeeded, at least one
//     rule (a run its budget cut short that still found rules is "ok" too).
//   - "zero_rules"    the run succeeded but the strategy emitted zero rules;
//     the metrics are still valid.
//   - "timeout"       the budget ran out before any rule was found, or inside
//     the strategy's own ClickHouse I/O (an error wrapping
//     context.DeadlineExceeded); nothing is saved.
//   - "error"         any other failure (mine or write).
//   - "guard_tripped" the blast-radius guard refused the run's rules; none of
//     them is saved, the metrics are written. A trip on blocked_fraction
//     alone still extends the expiry of the flow's rules the run mined
//     again (internal/worker/flow).
//   - "invalid"       the stored spec no longer validates; the worker skips
//     the flow (written by the orchestrator, not by a run).
//
// A run discarded because its runner stopped (pause, delete, respawn,
// shutdown) writes no status at all.
type RunStatus string

const (
	RunStatusOK           RunStatus = "ok"
	RunStatusZeroRules    RunStatus = "zero_rules"
	RunStatusTimeout      RunStatus = "timeout"
	RunStatusError        RunStatus = "error"
	RunStatusGuardTripped RunStatus = "guard_tripped"
	RunStatusInvalid      RunStatus = "invalid"
)

// Statuses returns every run status, in a fixed order (the values the
// flow_specs.last_run_status CHECK constraint allows).
func Statuses() []RunStatus {
	return []RunStatus{
		RunStatusOK, RunStatusZeroRules, RunStatusTimeout, RunStatusError,
		RunStatusGuardTripped, RunStatusInvalid,
	}
}

// String returns the wire value written to the last_run_status column.
func (s RunStatus) String() string { return string(s) }

// WritesMetrics reports whether a status write with s replaces
// flow_specs.last_run_metrics: ok, zero_rules and guard_tripped do; error,
// timeout and invalid keep the previous value, so compare its computed_at with
// last_run_at.
func (s RunStatus) WritesMetrics() bool {
	switch s {
	case RunStatusOK, RunStatusZeroRules, RunStatusGuardTripped:
		return true
	default:
		return false
	}
}

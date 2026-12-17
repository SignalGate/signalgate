// Package flow holds the per-flow lifecycle of the worker: schedule, mine,
// write, notify. The Orchestrator keeps the set of Runners equal to the
// enabled, valid rows of flow_specs (one Runner per flow, honouring the
// flow's stored strategy, schedule, budget, field set and rule lifespan) and
// shuts them all down cleanly on context cancel.
package flow

import (
	"context"
	"time"
)

// withBudget wraps ctx with a deadline equal to the flow's wall-clock
// budget. The returned cancel must be called when the run finishes, win
// or lose.
//
// Kept separate from runner.go so it stays a single sentence to read.
func withBudget(parent context.Context, budget time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, budget)
}

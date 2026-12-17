// Package strategy defines the algorithm-level interface that flow runners
// use to mine rules. Multiple implementations live in sibling packages:
//
//   - internal/worker/eclat — in-memory ECLAT search with bucketing,
//     subsumption pruning, and push-side gating. Loads the slice via
//     dataset.DataSource.
//
//   - internal/worker/cube — pushes the search into ClickHouse via GROUP BY
//     CUBE, no in-RAM dataset. Filters (min_num_el_in_group,
//     max_itemset_size, conversion_threshold) live in SQL HAVING.
//
// All implementations consume the same FlowSpec and produce rule.Rule
// values that can be written to Postgres unchanged. Strategy-specific
// knobs on FlowSpec (e.g. MaxDivisionsPerField, InnerPoolSize) are
// silently ignored by strategies that don't use them.
package strategy

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
)

// RunResult bundles the mined rules with the metrics describing that run.
//
// Metrics is ALWAYS populated (even when Rules is empty / nil) so the
// runner can write last_run_metrics for every run. Keeping the rules and
// the metrics that describe them in one value keeps them atomic — they
// cannot drift.
//
// Stats, when not nil, holds one entry per rule of Rules, in the same order:
// the size and conversion of the cluster each rule was mined from. Both
// strategies fill it; the preview reports it with each candidate rule, and
// the scheduled runner ignores it. A strategy that cannot report it leaves it
// nil.
type RunResult struct {
	Rules   []rule.Rule
	Metrics runmetrics.RunMetrics
	Stats   []RuleStats
}

// RuleStats describes the cluster a mined rule matches in the events the run
// loaded (of the sample, when the load was sampled).
type RuleStats struct {
	// Support is the number of events of both methods in the cluster.
	Support int64
	// Conversion is the cluster's target ÷ method events, the ratio the
	// strategy compared with conversion_threshold; nil when the cluster has no
	// method events (no defined ratio).
	Conversion *float64
}

// NewRuleStats returns the stats of a cluster of support events, target of
// them target_method events.
func NewRuleStats(support, target int64) RuleStats {
	st := RuleStats{Support: support}
	if method := support - target; method > 0 {
		c := float64(target) / float64(method)
		st.Conversion = &c
	}
	return st
}

// Strategy mines rules for one flow cycle.
//
// Run is called once per Runner.tick. It owns its data access — the
// caller does NOT pre-load a Dataset. Implementations may issue queries,
// allocate memory, spawn goroutines, etc.; whatever happens between Run
// entry and Run return is bounded by the caller's context (typically
// derived from spec.WallClockBudget).
//
// Implementations should be safe to call concurrently from multiple
// goroutines for *different* FlowSpecs (different tenants/methods).
// Concurrent calls on the same FlowSpec are not expected — the runner
// serialises them.
type Strategy interface {
	Run(ctx context.Context, spec flowspec.FlowSpec) (RunResult, error)
}

// Registry maps StrategyKind → Strategy implementation. The orchestrator
// holds one of these and looks up the right strategy per FlowSpec.
//
// Its keys must be exactly flowspec.Strategies(), the strategy names a flow
// spec may carry (core declares them because it never imports the worker);
// Check enforces that, and the worker refuses to start otherwise. A new
// strategy is one package, one registry entry and one name in
// flowspec.Strategies().
type Registry map[flowspec.StrategyKind]Strategy

// Check reports an error unless r holds exactly flowspec.Strategies(), each
// with a non-nil implementation: a spec that passes validation must always
// find its strategy, and no strategy may run that a spec cannot name.
func (r Registry) Check() error {
	var problems []string
	for _, name := range flowspec.Strategies() {
		if s, ok := r[name]; !ok || s == nil {
			problems = append(problems, fmt.Sprintf("%q has no implementation", name))
		}
	}
	var extra []string
	for name := range r {
		if !name.Valid() {
			extra = append(extra, string(name))
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		problems = append(problems, fmt.Sprintf("%q is not a flow-spec strategy name", name))
	}
	if len(problems) > 0 {
		return fmt.Errorf("strategy registry: %s", strings.Join(problems, "; "))
	}
	return nil
}

// Keys returns the registered strategy names, sorted.
func (r Registry) Keys() []flowspec.StrategyKind {
	out := make([]flowspec.StrategyKind, 0, len(r))
	for name := range r {
		out = append(out, name)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

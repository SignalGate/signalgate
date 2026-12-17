package eclat

import (
	"sort"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// dedupMinimal removes any rule whose itemset is a strict superset of
// another emitted rule's itemset (same flow run only).
//
// With subsumption pruning (stopping the canonical subtree) and the
// emit-time superset guard (rejecting cross-branch supersets), the rule
// set produced by Miner.Run is minimal by construction WITHIN a single
// worker or single-threaded execution. However, dedupMinimal is a
// REQUIRED backstop, not a dormant no-op: when multiple workers execute
// LIFO pop concurrently, a superset can be emitted BEFORE its subset is
// discovered (reverse-order cross-branch leak). The guard can only reject
// against already-emitted rules and cannot retroactively remove one.
// dedupMinimal catches exactly this case and ensures the final emitted
// set is strictly minimal.
//
// Algorithm: sort rules by predicate count ascending; for each rule R
// after the first, drop it if any earlier rule's predicates are a
// (proper or improper) subset of R's predicates. O(n²) — fine for
// max_num_rules_flow in the low thousands.
func dedupMinimal(rules []rule.Rule) []rule.Rule {
	if len(rules) <= 1 {
		return rules
	}
	keep := dedupMinimalIndices(rules)
	kept := make([]rule.Rule, len(keep))
	for i, j := range keep {
		kept[i] = rules[j]
	}
	return kept
}

// dedupMinimalWithStats is dedupMinimal for rules with a parallel stats
// slice (one entry per rule, the pool's p.stats): both come back in the same
// kept order. A stats slice of another length is dropped (nil), so a caller
// never pairs a rule with another rule's stats.
func dedupMinimalWithStats(rules []rule.Rule, stats []strategy.RuleStats) ([]rule.Rule, []strategy.RuleStats) {
	if len(stats) != len(rules) {
		return dedupMinimal(rules), nil
	}
	keep := dedupMinimalIndices(rules)
	keptRules := make([]rule.Rule, len(keep))
	keptStats := make([]strategy.RuleStats, len(keep))
	for i, j := range keep {
		keptRules[i], keptStats[i] = rules[j], stats[j]
	}
	return keptRules, keptStats
}

// dedupMinimalIndices returns the indices of the rules dedupMinimal keeps,
// in its order: by predicate count ascending (stable), each rule kept unless
// an earlier kept rule's predicates are a subset of its own.
func dedupMinimalIndices(rules []rule.Rule) []int {
	order := make([]int, len(rules))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return len(rules[order[a]].Predicates) < len(rules[order[b]].Predicates)
	})
	keep := make([]int, 0, len(rules))
	kept := make([]rule.Rule, 0, len(rules))
	for _, i := range order {
		if covered := isCoveredByAny(rules[i].Predicates, kept); covered {
			continue
		}
		keep = append(keep, i)
		kept = append(kept, rules[i])
	}
	return keep
}

// isCoveredByAny reports whether some rule in `kept` has predicates that
// are a subset of `target`. If yes, `target` is redundant.
func isCoveredByAny(target map[string]rule.Predicate, kept []rule.Rule) bool {
	for _, k := range kept {
		if isSubset(k.Predicates, target) {
			return true
		}
	}
	return false
}

// isSubset reports whether every (field, predicate) in `small` exists in
// `big` with an identical operator+value.
func isSubset(small, big map[string]rule.Predicate) bool {
	if len(small) > len(big) {
		return false
	}
	for f, sp := range small {
		bp, ok := big[f]
		if !ok || bp.Operator != sp.Operator || bp.Value != sp.Value {
			return false
		}
	}
	return true
}

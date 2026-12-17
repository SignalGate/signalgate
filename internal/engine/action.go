package engine

import "github.com/SignalGate/signalgate/internal/core/rule"

// actionStrictness maps actions to their strictness level.
// Higher value = more strict.
var actionStrictness = map[rule.Action]int{
	rule.ActionAllow:       0,
	rule.ActionDryRunBlock: 1,
	rule.ActionBlock:       2,
}

// MatchedRule represents a rule that matched an event.
type MatchedRule struct {
	RuleID   string
	Action   rule.Action
	Priority int
	// RequestOnly is true when every predicate of the rule names a request
	// field (fields.IsRequestField: ip, method, tenant_id, user_id). Such a
	// rule needs no fingerprint field, so the data plane still applies it
	// to a check whose envelope is missing or did not open.
	RequestOnly bool
}

// Stricter returns the stricter of two actions, in the order allow <
// dry_run_block < block; on a tie it returns a.
func Stricter(a, b rule.Action) rule.Action {
	if actionStrictness[b] > actionStrictness[a] {
		return b
	}
	return a
}

// ResolveAction picks the winning action from matched rules.
// Strategy: highest priority wins; on tie, most strict action wins.
// If no rules matched, returns "allow".
func ResolveAction(matches []MatchedRule) rule.Action {
	if len(matches) == 0 {
		return rule.ActionAllow
	}

	best := matches[0]
	for _, m := range matches[1:] {
		if m.Priority > best.Priority {
			best = m
		} else if m.Priority == best.Priority && actionStrictness[m.Action] > actionStrictness[best.Action] {
			best = m
		}
	}
	return best.Action
}

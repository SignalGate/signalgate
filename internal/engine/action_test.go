package engine

import (
	"testing"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

func TestResolveAction_NoMatches(t *testing.T) {
	action := ResolveAction(nil)
	if action != rule.ActionAllow {
		t.Errorf("expected allow, got %s", action)
	}

	action = ResolveAction([]MatchedRule{})
	if action != rule.ActionAllow {
		t.Errorf("expected allow for empty slice, got %s", action)
	}
}

func TestResolveAction_SingleMatch(t *testing.T) {
	matches := []MatchedRule{
		{RuleID: "1", Action: rule.ActionBlock, Priority: 100},
	}
	action := ResolveAction(matches)
	if action != rule.ActionBlock {
		t.Errorf("expected block, got %s", action)
	}
}

func TestResolveAction_HighestPriorityWins(t *testing.T) {
	matches := []MatchedRule{
		{RuleID: "1", Action: rule.ActionBlock, Priority: 50},
		{RuleID: "2", Action: rule.ActionDryRunBlock, Priority: 100},
	}
	action := ResolveAction(matches)
	if action != rule.ActionDryRunBlock {
		t.Errorf("expected dry_run_block (higher priority), got %s", action)
	}
}

func TestResolveAction_SamePriority_StricterWins(t *testing.T) {
	matches := []MatchedRule{
		{RuleID: "1", Action: rule.ActionAllow, Priority: 100},
		{RuleID: "2", Action: rule.ActionBlock, Priority: 100},
		{RuleID: "3", Action: rule.ActionDryRunBlock, Priority: 100},
	}
	action := ResolveAction(matches)
	if action != rule.ActionBlock {
		t.Errorf("expected block (strictest at same priority), got %s", action)
	}
}

// TestResolveAction_AllowRule_HigherPriority_BeatsBlock pins whitelist
// semantics: a stored allow-rule with higher priority overrides any
// matching block-rule. Priority-first ordering produces this verdict with
// no special case for allow.
func TestResolveAction_AllowRule_HigherPriority_BeatsBlock(t *testing.T) {
	matches := []MatchedRule{
		{RuleID: "block-1", Action: rule.ActionBlock, Priority: 50},
		{RuleID: "allow-1", Action: rule.ActionAllow, Priority: 100},
	}
	action := ResolveAction(matches)
	if action != rule.ActionAllow {
		t.Errorf("expected allow (higher priority wins), got %s", action)
	}
}

// TestResolveAction_AllowRule_SamePriority_BlockWins documents the
// deliberate tiebreak: when an allow-rule and a block-rule match at the
// same priority, the strictness map (Block=2, Allow=0) makes block win.
// Tenants who want allow to win must give it higher priority. If we ever
// decide allow should beat block at equal priority, that's a separate
// change to actionStrictness.
func TestResolveAction_AllowRule_SamePriority_BlockWins(t *testing.T) {
	matches := []MatchedRule{
		{RuleID: "allow-1", Action: rule.ActionAllow, Priority: 100},
		{RuleID: "block-1", Action: rule.ActionBlock, Priority: 100},
	}
	action := ResolveAction(matches)
	if action != rule.ActionBlock {
		t.Errorf("expected block (strictest at same priority), got %s", action)
	}
}

// TestResolveAction_AllowRule_Alone returns the rule's action.
func TestResolveAction_AllowRule_Alone(t *testing.T) {
	matches := []MatchedRule{
		{RuleID: "allow-only", Action: rule.ActionAllow, Priority: 10},
	}
	action := ResolveAction(matches)
	if action != rule.ActionAllow {
		t.Errorf("expected allow, got %s", action)
	}
}

// TestResolveAction_AllowRule_BeatsAllNonBlock — an allow-rule with the
// highest priority overrides dry_run_block, not just block.
func TestResolveAction_AllowRule_BeatsAllNonBlock(t *testing.T) {
	matches := []MatchedRule{
		{RuleID: "allow", Action: rule.ActionAllow, Priority: 200},
		{RuleID: "block", Action: rule.ActionBlock, Priority: 100},
		{RuleID: "dry", Action: rule.ActionDryRunBlock, Priority: 100},
	}
	action := ResolveAction(matches)
	if action != rule.ActionAllow {
		t.Errorf("expected allow (highest priority), got %s", action)
	}
}

// TestStricter orders the three actions allow < dry_run_block < block,
// whichever side each comes from.
func TestStricter(t *testing.T) {
	order := []rule.Action{rule.ActionAllow, rule.ActionDryRunBlock, rule.ActionBlock}
	for i, a := range order {
		for j, b := range order {
			want := order[max(i, j)]
			if got := Stricter(a, b); got != want {
				t.Errorf("Stricter(%s, %s) = %s, want %s", a, b, got, want)
			}
		}
	}
}

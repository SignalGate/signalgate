package engine

import (
	"fmt"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
)

func TestNewEngine_Empty(t *testing.T) {
	eng := NewEngine()
	if eng.IsLoaded() {
		t.Error("new engine should not be loaded")
	}
	if eng.TotalRuleCount() != 0 {
		t.Errorf("expected 0 rules, got %d", eng.TotalRuleCount())
	}
}

func TestEngine_Evaluate_NoRules(t *testing.T) {
	eng := NewEngine()
	event := &model.Event{
		TenantID:          "acme",
		Method:            "login",
		UserAgentPlatform: "Windows",
	}

	action, matches := eng.Evaluate("acme", "login", event)
	if action != rule.ActionAllow {
		t.Errorf("expected allow when no rules, got %s", action)
	}
	if len(matches) != 0 {
		t.Errorf("expected no matches, got %d", len(matches))
	}
}

func TestEngine_ReloadAll_And_Evaluate(t *testing.T) {
	eng := NewEngine()

	rules := map[string][]rule.Rule{
		"acme:login": {
			{
				ID:       "r1",
				Action:   rule.ActionBlock,
				Priority: 100,
				Predicates: map[string]rule.Predicate{
					"user_agent_platform": {Operator: rule.OpEqual, Value: "Windows"},
				},
			},
		},
	}
	eng.ReloadAll(rules)

	if !eng.IsLoaded() {
		t.Error("engine should be loaded after ReloadAll")
	}
	if eng.TotalRuleCount() != 1 {
		t.Errorf("expected 1 rule, got %d", eng.TotalRuleCount())
	}

	// Matching event
	event := &model.Event{UserAgentPlatform: "Windows"}
	action, matches := eng.Evaluate("acme", "login", event)
	if action != rule.ActionBlock {
		t.Errorf("expected block, got %s", action)
	}
	if len(matches) != 1 {
		t.Errorf("expected 1 match, got %d", len(matches))
	}

	// Non-matching event
	event = &model.Event{UserAgentPlatform: "MacOS"}
	action, _ = eng.Evaluate("acme", "login", event)
	if action != rule.ActionAllow {
		t.Errorf("expected allow, got %s", action)
	}

	// Wrong partition
	event = &model.Event{UserAgentPlatform: "Windows"}
	action, _ = eng.Evaluate("acme", "payment", event)
	if action != rule.ActionAllow {
		t.Errorf("expected allow for non-existent partition, got %s", action)
	}
}

func TestEngine_Reload_SinglePartition(t *testing.T) {
	eng := NewEngine()

	// Load initial rules
	eng.ReloadAll(map[string][]rule.Rule{
		"acme:login": {
			{
				ID:       "r1",
				Action:   rule.ActionBlock,
				Priority: 100,
				Predicates: map[string]rule.Predicate{
					"user_agent_platform": {Operator: rule.OpEqual, Value: "Windows"},
				},
			},
		},
	})

	// Reload just the login partition with new rules
	eng.Reload("acme:login", []rule.Rule{
		{
			ID:       "r2",
			Action:   rule.ActionDryRunBlock,
			Priority: 50,
			Predicates: map[string]rule.Predicate{
				"user_agent_platform": {Operator: rule.OpEqual, Value: "Linux"},
			},
		},
	})

	// Old rule should no longer match
	event := &model.Event{UserAgentPlatform: "Windows"}
	action, _ := eng.Evaluate("acme", "login", event)
	if action != rule.ActionAllow {
		t.Errorf("expected allow (old rule gone), got %s", action)
	}

	// New rule should match
	event = &model.Event{UserAgentPlatform: "Linux"}
	action, _ = eng.Evaluate("acme", "login", event)
	if action != rule.ActionDryRunBlock {
		t.Errorf("expected dry_run_block, got %s", action)
	}
}

func TestEngine_LastUpdate(t *testing.T) {
	eng := NewEngine()
	if eng.LastUpdate.Load() != nil {
		t.Error("LastUpdate should be nil before any reload")
	}

	eng.ReloadAll(map[string][]rule.Rule{})
	if eng.LastUpdate.Load() == nil {
		t.Error("LastUpdate should be set after reload")
	}
}

// TestEngine_AllowRule_OverridesBlock pins whitelist semantics end-to-end:
// when a tenant has both a block-rule and a higher-priority allow-rule
// matching the same event, the engine resolves to ActionAllow.
//
// The allow-rule has a tighter predicate set (more specific) — it represents
// "trust this fingerprint" — and a higher priority (200 vs 100) so the
// resolver picks it. This is the recommended way to express whitelist intent.
func TestEngine_AllowRule_OverridesBlock(t *testing.T) {
	eng := NewEngine()

	eng.ReloadAll(map[string][]rule.Rule{
		"acme:login": {
			{
				ID:       "block-swiftshader",
				Action:   rule.ActionBlock,
				Priority: 100,
				Predicates: map[string]rule.Predicate{
					"gpu_renderer": {Operator: rule.OpEqual, Value: "SwiftShader"},
				},
			},
			{
				ID:       "allow-trusted-ip",
				Action:   rule.ActionAllow,
				Priority: 200,
				Predicates: map[string]rule.Predicate{
					"gpu_renderer": {Operator: rule.OpEqual, Value: "SwiftShader"},
					"ip":           {Operator: rule.OpEqual, Value: "198.51.100.4"},
				},
			},
		},
	})

	// Event matches both rules: block by gpu, allow by gpu+ip.
	event := &model.Event{
		IP:          "198.51.100.4",
		GPURenderer: "SwiftShader",
	}
	action, matches := eng.Evaluate("acme", "login", event)
	if len(matches) != 2 {
		t.Fatalf("expected 2 matched rules, got %d", len(matches))
	}
	if action != rule.ActionAllow {
		t.Errorf("expected allow (higher-priority allow-rule wins), got %s", action)
	}

	// Same fingerprint, different IP: only the block-rule matches → block wins.
	event = &model.Event{
		IP:          "203.0.113.8",
		GPURenderer: "SwiftShader",
	}
	action, _ = eng.Evaluate("acme", "login", event)
	if action != rule.ActionBlock {
		t.Errorf("expected block (allow-rule's IP predicate didn't match), got %s", action)
	}
}

// TestEngine_PartitionKeyIsTheCoreKey pins the wiring to the shared
// partition key: rules grouped by rule.Rule.PartitionKey (as the rule sync
// groups them) are found by Evaluate(tenant, method).
func TestEngine_PartitionKeyIsTheCoreKey(t *testing.T) {
	r := rule.Rule{
		ID:       "r1",
		TenantID: "acme",
		Method:   "signup",
		Action:   rule.ActionBlock,
		Priority: 10,
		Predicates: map[string]rule.Predicate{
			"timezone": {Operator: rule.OpEqual, Value: "UTC"},
		},
	}
	eng := NewEngine()
	eng.ReloadAll(map[string][]rule.Rule{r.PartitionKey(): {r}})

	if action, _ := eng.Evaluate("acme", "signup", &model.Event{Timezone: "UTC"}); action != rule.ActionBlock {
		t.Errorf("Evaluate(acme, signup) = %s, want block", action)
	}
	if action, _ := eng.Evaluate("acme", "login", &model.Event{Timezone: "UTC"}); action != rule.ActionAllow {
		t.Errorf("Evaluate(acme, login) = %s, want allow (other partition)", action)
	}

	eng.Reload(rule.PartitionKey("acme", "signup"), nil)
	if action, _ := eng.Evaluate("acme", "signup", &model.Event{Timezone: "UTC"}); action != rule.ActionAllow {
		t.Errorf("after an empty Reload, Evaluate = %s, want allow", action)
	}
}

// TestEngine_PartitionCounts: every loaded partition with its valid rule
// count, ordered by key (an invalid rule is not counted, an empty partition
// is listed with 0); LastReload is false before the first load and then the
// time of the last rebuild.
func TestEngine_PartitionCounts(t *testing.T) {
	eng := NewEngine()
	if got := eng.PartitionCounts(); len(got) != 0 {
		t.Errorf("a new engine: %v", got)
	}
	if _, ok := eng.LastReload(); ok {
		t.Error("LastReload before any load")
	}
	block := func(id, ua string) rule.Rule {
		return rule.Rule{ID: id, Action: rule.ActionBlock, Priority: 10,
			Predicates: map[string]rule.Predicate{"user_agent_platform": {Operator: rule.OpEqual, Value: ua}}}
	}
	invalid := rule.Rule{ID: "bad", Action: rule.ActionBlock,
		Predicates: map[string]rule.Predicate{"ip": {Operator: rule.OpMask, Value: "not-a-cidr"}}}
	eng.ReloadAll(map[string][]rule.Rule{
		"globex:login": {block("g1", "Windows")},
		"acme:signup":  {block("a1", "Windows"), block("a2", "Linux"), invalid},
		"acme:login":   {},
	})
	first, ok := eng.LastReload()
	if !ok || first.IsZero() {
		t.Fatalf("LastReload after ReloadAll = %v, %v", first, ok)
	}
	want := []PartitionCount{{"acme:login", 0}, {"acme:signup", 2}, {"globex:login", 1}}
	if got := eng.PartitionCounts(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("PartitionCounts = %v, want %v", got, want)
	}

	eng.Reload("acme:login", []rule.Rule{block("a3", "MacOS")})
	want[0].Rules = 1
	if got := eng.PartitionCounts(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("after a partition reload = %v, want %v", got, want)
	}
	if again, _ := eng.LastReload(); again.Before(first) {
		t.Errorf("LastReload moved back: %s before %s", again, first)
	}
	if n := eng.TotalRuleCount(); n != 4 {
		t.Errorf("TotalRuleCount = %d, want the sum 4", n)
	}
}

// TestEngine_MatchedRulesCarryRequestOnly: a matched rule is RequestOnly
// when every predicate names a request field (ip, method, tenant_id,
// user_id), whatever its operator, missing included; a rule with any
// fingerprint predicate, alone or beside request fields, is not.
func TestEngine_MatchedRulesCarryRequestOnly(t *testing.T) {
	eng := NewEngine()
	r := func(id string, preds map[string]rule.Predicate) rule.Rule {
		return rule.Rule{ID: id, TenantID: "acme", Method: "login", Action: rule.ActionBlock, Priority: 10, Predicates: preds}
	}
	eng.ReloadAll(map[string][]rule.Rule{"acme:login": {
		r("ip", map[string]rule.Predicate{"ip": {Operator: rule.OpMask, Value: "203.0.113.0/24"}}),
		r("user", map[string]rule.Predicate{"user_id": {Operator: rule.OpEqual, Value: "u-1"}}),
		r("all-four", map[string]rule.Predicate{
			"ip":        {Operator: rule.OpEqual, Value: "203.0.113.7"},
			"method":    {Operator: rule.OpEqual, Value: "login"},
			"tenant_id": {Operator: rule.OpEqual, Value: "acme"},
			"user_id":   {Operator: rule.OpPrefix, Value: "u-"},
		}),
		r("mixed", map[string]rule.Predicate{
			"user_id":      {Operator: rule.OpEqual, Value: "u-1"},
			"gpu_renderer": {Operator: rule.OpMissing},
		}),
		r("fingerprint", map[string]rule.Predicate{"timezone": {Operator: rule.OpMissing}}),
	}})
	event := &model.Event{TenantID: "acme", Method: "login", IP: "203.0.113.7", UserID: "u-1"}
	_, matches := eng.Evaluate("acme", "login", event)
	want := map[string]bool{"ip": true, "user": true, "all-four": true, "mixed": false, "fingerprint": false}
	if len(matches) != len(want) {
		t.Fatalf("%d rules matched, want %d: %+v", len(matches), len(want), matches)
	}
	for _, m := range matches {
		if w, ok := want[m.RuleID]; !ok || m.RequestOnly != w {
			t.Errorf("rule %s: RequestOnly %v, want %v", m.RuleID, m.RequestOnly, w)
		}
	}
}

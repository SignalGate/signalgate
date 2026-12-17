package engine

import (
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
)

func intPtr(v int) *int { return &v }

func makeEvent(fields map[string]string) *model.Event {
	e := &model.Event{}
	for k, v := range fields {
		switch k {
		case "ip":
			e.IP = v
		case "user_agent_platform":
			e.UserAgentPlatform = v
		case "gpu_renderer":
			e.GPURenderer = v
		case "timezone":
			e.Timezone = v
		case "method":
			e.Method = v
		case "tenant_id":
			e.TenantID = v
		}
	}
	return e
}

func makeEventWithScreenWidth(ip, platform string, screenWidth int) *model.Event {
	e := &model.Event{
		IP:                ip,
		UserAgentPlatform: platform,
		ScreenWidth:       intPtr(screenWidth),
	}
	return e
}

func makeEventWithHardwareConcurrency(hc int) *model.Event {
	return &model.Event{
		HardwareConcurrency: intPtr(hc),
	}
}

func TestBuildRuleSet_Empty(t *testing.T) {
	rs := BuildRuleSet(nil)
	if rs.RuleCount() != 0 {
		t.Errorf("expected 0 rules, got %d", rs.RuleCount())
	}
	matches := rs.Match(&model.Event{})
	if len(matches) != 0 {
		t.Errorf("expected no matches, got %d", len(matches))
	}
}

func TestMatch_ExactSinglePredicate(t *testing.T) {
	rules := []rule.Rule{
		{
			ID:       "r1",
			Action:   rule.ActionBlock,
			Priority: 100,
			Predicates: map[string]rule.Predicate{
				"user_agent_platform": {Operator: rule.OpEqual, Value: "Windows"},
			},
		},
	}
	rs := BuildRuleSet(rules)

	// Should match
	event := makeEvent(map[string]string{"user_agent_platform": "Windows"})
	matches := rs.Match(event)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}
	if matches[0].RuleID != "r1" {
		t.Errorf("expected rule r1, got %s", matches[0].RuleID)
	}
	if matches[0].Action != rule.ActionBlock {
		t.Errorf("expected block, got %s", matches[0].Action)
	}

	// Should not match
	event = makeEvent(map[string]string{"user_agent_platform": "MacOS"})
	matches = rs.Match(event)
	if len(matches) != 0 {
		t.Errorf("expected no matches, got %d", len(matches))
	}
}

func TestMatch_MultiplePredicates_AllMustMatch(t *testing.T) {
	rules := []rule.Rule{
		{
			ID:       "r1",
			Action:   rule.ActionBlock,
			Priority: 100,
			Predicates: map[string]rule.Predicate{
				"ip":                  {Operator: rule.OpMask, Value: "192.0.2.0/24"},
				"user_agent_platform": {Operator: rule.OpEqual, Value: "Windows"},
			},
		},
	}
	rs := BuildRuleSet(rules)

	// Both predicates match
	event := makeEvent(map[string]string{
		"ip":                  "192.0.2.42",
		"user_agent_platform": "Windows",
	})
	matches := rs.Match(event)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match when both predicates match, got %d", len(matches))
	}

	// Only IP matches
	event = makeEvent(map[string]string{
		"ip":                  "192.0.2.42",
		"user_agent_platform": "MacOS",
	})
	matches = rs.Match(event)
	if len(matches) != 0 {
		t.Errorf("expected no match when only IP matches, got %d", len(matches))
	}

	// Only platform matches
	event = makeEvent(map[string]string{
		"ip":                  "198.51.100.2",
		"user_agent_platform": "Windows",
	})
	matches = rs.Match(event)
	if len(matches) != 0 {
		t.Errorf("expected no match when only platform matches, got %d", len(matches))
	}
}

func TestMatch_InOperator(t *testing.T) {
	rules := []rule.Rule{
		{
			ID:       "r1",
			Action:   rule.ActionDryRunBlock,
			Priority: 30,
			Predicates: map[string]rule.Predicate{
				"timezone": {Operator: rule.OpIn, Value: `["Asia/Pyongyang","Africa/Mogadishu"]`},
			},
		},
	}
	rs := BuildRuleSet(rules)

	event := makeEvent(map[string]string{"timezone": "Asia/Pyongyang"})
	matches := rs.Match(event)
	if len(matches) != 1 {
		t.Errorf("expected 1 match for timezone in list, got %d", len(matches))
	}

	event = makeEvent(map[string]string{"timezone": "Europe/London"})
	matches = rs.Match(event)
	if len(matches) != 0 {
		t.Errorf("expected no match for timezone not in list, got %d", len(matches))
	}
}

// TestMatch_InValueWithCommas: an `in` element that contains commas is one
// value on the path verdicts use (the exact index BuildRuleSet builds, read
// by Match and Engine.Evaluate). A stored rule matches the whole renderer in
// any letter case and never one of its comma-separated fragments, trimmed or
// not; splitting the element on commas would make it match the fragments and
// miss the whole value.
func TestMatch_InValueWithCommas(t *testing.T) {
	renderer := "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"
	value, err := rule.FormatInValues([]string{renderer, "x"})
	if err != nil {
		t.Fatal(err)
	}
	r := rule.Rule{ID: "r-commas", TenantID: "acme", Method: "login", Action: rule.ActionBlock, Priority: 100,
		Predicates: map[string]rule.Predicate{"gpu_renderer": {Operator: rule.OpIn, Value: value}}}
	rs := BuildRuleSet([]rule.Rule{r})
	if rs.RuleCount() != 1 || rs.InvalidCount() != 0 {
		t.Fatalf("rule not loaded: %d rules, %d invalid", rs.RuleCount(), rs.InvalidCount())
	}
	eng := NewEngine()
	eng.ReloadAll(map[string][]rule.Rule{"acme:login": {r}})

	check := func(got string, want bool) {
		t.Helper()
		event := &model.Event{GPURenderer: got}
		wantN, wantAction := 0, rule.ActionAllow
		if want {
			wantN, wantAction = 1, rule.ActionBlock
		}
		matches := rs.Match(event)
		action, _ := eng.Evaluate("acme", "login", event)
		if len(matches) != wantN || action != wantAction {
			t.Errorf("gpu_renderer %q: %d matches and Evaluate %s, want %d and %s", got, len(matches), action, wantN, wantAction)
		}
	}
	for _, v := range []string{renderer, strings.ToUpper(renderer), strings.ToLower(renderer), "x", "X"} {
		check(v, true)
	}
	fragments := strings.Split(renderer, ",")
	if len(fragments) != 3 {
		t.Fatalf("renderer has %d comma fragments, want 3", len(fragments))
	}
	for _, f := range fragments {
		check(f, false)
		check(strings.TrimSpace(f), false)
		check(strings.ToLower(strings.TrimSpace(f)), false)
	}
	check(strings.Join(fragments[:2], ","), false)
}

func TestMatch_LTOperator(t *testing.T) {
	rules := []rule.Rule{
		{
			ID:       "r1",
			Action:   rule.ActionBlock,
			Priority: 80,
			Predicates: map[string]rule.Predicate{
				"hardware_concurrency": {Operator: rule.OpLT, Value: "2"},
			},
		},
	}
	rs := BuildRuleSet(rules)

	event := makeEventWithHardwareConcurrency(1)
	matches := rs.Match(event)
	if len(matches) != 1 {
		t.Errorf("expected match for hc=1 < 2, got %d matches", len(matches))
	}

	event = makeEventWithHardwareConcurrency(4)
	matches = rs.Match(event)
	if len(matches) != 0 {
		t.Errorf("expected no match for hc=4 >= 2, got %d matches", len(matches))
	}
}

func TestMatch_MultipleRulesMatchSameEvent(t *testing.T) {
	rules := []rule.Rule{
		{
			ID:       "r1",
			Action:   rule.ActionBlock,
			Priority: 100,
			Predicates: map[string]rule.Predicate{
				"user_agent_platform": {Operator: rule.OpEqual, Value: "Windows"},
			},
		},
		{
			ID:       "r2",
			Action:   rule.ActionDryRunBlock,
			Priority: 50,
			Predicates: map[string]rule.Predicate{
				"user_agent_platform": {Operator: rule.OpEqual, Value: "Windows"},
			},
		},
	}
	rs := BuildRuleSet(rules)

	event := makeEvent(map[string]string{"user_agent_platform": "Windows"})
	matches := rs.Match(event)
	if len(matches) != 2 {
		t.Fatalf("expected 2 matches, got %d", len(matches))
	}
}

func TestMatch_RuleWithNoPredicateForField_MatchesAnyValue(t *testing.T) {
	// Rule only checks platform, doesn't care about IP
	rules := []rule.Rule{
		{
			ID:       "r1",
			Action:   rule.ActionBlock,
			Priority: 100,
			Predicates: map[string]rule.Predicate{
				"user_agent_platform": {Operator: rule.OpEqual, Value: "Windows"},
			},
		},
	}
	rs := BuildRuleSet(rules)

	// Event with any IP should still match
	event := makeEvent(map[string]string{
		"user_agent_platform": "Windows",
		"ip":                  "203.0.113.99",
	})
	matches := rs.Match(event)
	if len(matches) != 1 {
		t.Errorf("expected match regardless of IP, got %d", len(matches))
	}
}

func TestMatch_RegexOperator(t *testing.T) {
	rules := []rule.Rule{
		{
			ID:       "r1",
			Action:   rule.ActionBlock,
			Priority: 90,
			Predicates: map[string]rule.Predicate{
				"user_agent_platform": {Operator: rule.OpRegex, Value: "Headless.*"},
			},
		},
	}
	rs := BuildRuleSet(rules)

	event := makeEvent(map[string]string{"user_agent_platform": "HeadlessChrome"})
	matches := rs.Match(event)
	if len(matches) != 1 {
		t.Errorf("expected regex match, got %d", len(matches))
	}

	event = makeEvent(map[string]string{"user_agent_platform": "Chrome"})
	matches = rs.Match(event)
	if len(matches) != 0 {
		t.Errorf("expected no regex match, got %d", len(matches))
	}
}

func TestMatch_ConcurrentSafety(t *testing.T) {
	rules := []rule.Rule{
		{
			ID:       "r1",
			Action:   rule.ActionBlock,
			Priority: 100,
			Predicates: map[string]rule.Predicate{
				"user_agent_platform": {Operator: rule.OpEqual, Value: "Windows"},
			},
		},
	}
	rs := BuildRuleSet(rules)

	done := make(chan struct{})
	for i := 0; i < 100; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			event := makeEvent(map[string]string{"user_agent_platform": "Windows"})
			matches := rs.Match(event)
			if len(matches) != 1 {
				t.Errorf("expected 1 match in concurrent call, got %d", len(matches))
			}
		}()
	}
	for i := 0; i < 100; i++ {
		<-done
	}
}

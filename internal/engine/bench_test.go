package engine

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
)

// The engine benchmarks record what one /v1/check evaluation costs: one
// partition of 10, 1,000 or 10,000 rules (make bench, numbers in the
// project's records; no benchmark is a gate). Two rule shapes:
//
//   - mined: what ECLAT and CUBE emit, one to three equal predicates
//     (every third rule an in) on gpu_renderer, timezone and screen_width,
//     each rule on its own values, so the exact index does the work;
//   - mixed: a quarter of the rules each a mask on ip (an IPv6 /48 of
//     the documentation range), a prefix and a regex on
//     user_agent_platform (scanned rule by rule), a missing predicate,
//     and an equal.
//
// The event matches exactly one rule of each set (rule 0), as a blocked
// request does; a request that matches none costs about the same, since
// every index is probed and the hit counters are swept either way.

const benchTenant, benchMethod = "bench", "signup"

func benchExpiry() *time.Time {
	t := time.Now().Add(24 * time.Hour)
	return &t
}

// minedRules are n rules of the mined shape.
func minedRules(n int) []rule.Rule {
	exp := benchExpiry()
	out := make([]rule.Rule, n)
	for i := range out {
		preds := map[string]rule.Predicate{
			"gpu_renderer": {Operator: rule.OpEqual, Value: fmt.Sprintf("Renderer %d", i)},
		}
		if i%2 == 0 {
			preds["timezone"] = rule.Predicate{Operator: rule.OpEqual, Value: fmt.Sprintf("Zone/%d", i)}
		}
		if i%3 == 0 {
			preds["screen_width"] = rule.Predicate{Operator: rule.OpIn,
				Value: fmt.Sprintf(`["%d","%d"]`, 1000+i, 2000+i)}
		}
		out[i] = rule.Rule{ID: "r" + strconv.Itoa(i), TenantID: benchTenant, Method: benchMethod,
			Predicates: preds, Action: rule.ActionBlock, Priority: 20, Enabled: true, ExpirationTime: exp}
	}
	return out
}

// mixedRules are n rules of the mixed shape.
func mixedRules(n int) []rule.Rule {
	exp := benchExpiry()
	out := make([]rule.Rule, n)
	for i := range out {
		var preds map[string]rule.Predicate
		switch i % 4 {
		case 0:
			preds = map[string]rule.Predicate{"ip": {Operator: rule.OpMask,
				Value: fmt.Sprintf("2001:db8:%x::/48", i)}}
		case 1:
			preds = map[string]rule.Predicate{"user_agent_platform": {Operator: rule.OpPrefix, Value: fmt.Sprintf("Platform %d ", i)}}
		case 2:
			preds = map[string]rule.Predicate{
				"user_agent_platform": {Operator: rule.OpRegex, Value: fmt.Sprintf(`^Platform %d$`, i)},
				"timezone":            {Operator: rule.OpMissing},
			}
		default:
			preds = map[string]rule.Predicate{"gpu_renderer": {Operator: rule.OpEqual, Value: fmt.Sprintf("Renderer %d", i)}}
		}
		out[i] = rule.Rule{ID: "r" + strconv.Itoa(i), TenantID: benchTenant, Method: benchMethod,
			Predicates: preds, Action: rule.ActionBlock, Priority: 20, Enabled: true, ExpirationTime: exp}
	}
	return out
}

func BenchmarkEvaluate(b *testing.B) {
	width := 1000
	minedEvent := &model.Event{
		IP: "198.51.100.7", Method: benchMethod, TenantID: benchTenant, UserID: "u1",
		GPURenderer: "Renderer 0", Timezone: "Zone/0", ScreenWidth: &width, UserAgentPlatform: "MacIntel",
	}
	mixedEvent := &model.Event{
		IP: "2001:db8::9", Method: benchMethod, TenantID: benchTenant, UserID: "u1",
		GPURenderer: "Renderer x", Timezone: "Europe/Lisbon", ScreenWidth: &width, UserAgentPlatform: "MacIntel",
	}
	for _, shape := range []struct {
		name  string
		rules func(int) []rule.Rule
		event *model.Event
	}{
		{"mined", minedRules, minedEvent},
		{"mixed", mixedRules, mixedEvent},
	} {
		for _, n := range []int{10, 1000, 10000} {
			b.Run(fmt.Sprintf("shape=%s/rules=%d", shape.name, n), func(b *testing.B) {
				eng := NewEngine()
				eng.ReloadAll(map[string][]rule.Rule{rule.PartitionKey(benchTenant, benchMethod): shape.rules(n)})
				if got := eng.TotalRuleCount(); got != n {
					b.Fatalf("%d rules loaded, want %d", got, n)
				}
				if action, matched := eng.Evaluate(benchTenant, benchMethod, shape.event); action != rule.ActionBlock || len(matched) != 1 {
					b.Fatalf("the event must match exactly rule 0: %s %v", action, matched)
				}
				b.ReportAllocs()
				for b.Loop() {
					eng.Evaluate(benchTenant, benchMethod, shape.event)
				}
			})
		}
	}
}

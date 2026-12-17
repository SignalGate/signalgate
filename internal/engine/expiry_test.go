package engine

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
)

// TestEngine_ExpiredRuleStopsMatchingWithoutReload: a rule matches until its
// expiration_time and stops at that instant, with no reload in between; a
// rule without an expiry keeps matching.
func TestEngine_ExpiredRuleStopsMatchingWithoutReload(t *testing.T) {
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	exp := t0.Add(time.Minute)
	preds := map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "Google Inc."}}

	eng := NewEngine()
	var now atomic.Pointer[time.Time]
	now.Store(&t0)
	eng.now = func() time.Time { return *now.Load() }
	eng.ReloadAll(map[string][]rule.Rule{"acme:login": {
		{ID: "allow-until", Action: rule.ActionAllow, Priority: 200, Predicates: preds, ExpirationTime: &exp},
		{ID: "block", Action: rule.ActionBlock, Priority: 100, Predicates: preds},
	}})
	event := &model.Event{GPUVendor: "Google Inc."}

	at := func(ts time.Time) (rule.Action, int) {
		now.Store(&ts)
		a, m := eng.Evaluate("acme", "login", event)
		return a, len(m)
	}
	if a, n := at(t0); a != rule.ActionAllow || n != 2 {
		t.Errorf("before expiry: %s with %d matches, want allow with 2", a, n)
	}
	if a, n := at(exp.Add(-time.Nanosecond)); a != rule.ActionAllow || n != 2 {
		t.Errorf("1ns before expiry: %s with %d matches, want allow with 2", a, n)
	}
	for _, ts := range []time.Time{exp, exp.Add(time.Nanosecond), exp.Add(24 * time.Hour)} {
		if a, n := at(ts); a != rule.ActionBlock || n != 1 {
			t.Errorf("at %s: %s with %d matches, want block with 1 (expired allow gone)", ts.Sub(exp), a, n)
		}
	}
	if eng.TotalRuleCount() != 2 {
		t.Errorf("expiry is checked at match time; the rule stays loaded until a reload: %d rules", eng.TotalRuleCount())
	}
}

// TestRuleSet_MatchAt_Expiry: MatchAt applies the expiry to the instant it
// is given; a rule loaded already expired never matches.
func TestRuleSet_MatchAt_Expiry(t *testing.T) {
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	past, future := t0.Add(-time.Second), t0.Add(time.Hour)
	preds := map[string]rule.Predicate{"timezone": {Operator: rule.OpEqual, Value: "UTC"}}
	rs := BuildRuleSet([]rule.Rule{
		{ID: "expired", Action: rule.ActionBlock, Priority: 1, Predicates: preds, ExpirationTime: &past},
		{ID: "live", Action: rule.ActionBlock, Priority: 1, Predicates: preds, ExpirationTime: &future},
	})
	event := &model.Event{Timezone: "UTC"}
	if m := rs.MatchAt(event, t0); len(m) != 1 || m[0].RuleID != "live" {
		t.Errorf("at t0: %v, want only live", m)
	}
	if m := rs.MatchAt(event, future); len(m) != 0 {
		t.Errorf("at the live rule's expiry: %v, want none", m)
	}
	if m := rs.MatchAt(event, past.Add(-time.Nanosecond)); len(m) != 2 {
		t.Errorf("before both expiries: %v, want both", m)
	}
}

// TestEngine_ConcurrentEvaluateDuringReload: checks running while the
// partition is rebuilt see either the old or the new rule set, never a mix
// or a torn index (run under -race).
func TestEngine_ConcurrentEvaluateDuringReload(t *testing.T) {
	setA := []rule.Rule{
		{ID: "a-block", Action: rule.ActionBlock, Priority: 100, Predicates: map[string]rule.Predicate{
			"gpu_vendor":   {Operator: rule.OpEqual, Value: "Google Inc."},
			"gpu_renderer": {Operator: rule.OpMissing},
		}},
	}
	setB := []rule.Rule{
		{ID: "b-dry", Action: rule.ActionDryRunBlock, Priority: 100, Predicates: map[string]rule.Predicate{
			"gpu_vendor": {Operator: rule.OpIn, Value: `["Google Inc.","Apple Inc."]`},
		}},
		{ID: "b-allow", Action: rule.ActionAllow, Priority: 50, Predicates: map[string]rule.Predicate{
			"timezone": {Operator: rule.OpPrefix, Value: "Europe/"},
		}},
	}
	eng := NewEngine()
	eng.ReloadAll(map[string][]rule.Rule{"acme:login": setA})
	event := &model.Event{GPUVendor: "Google Inc.", Timezone: "Europe/Berlin"}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				action, m := eng.Evaluate("acme", "login", event)
				okA := action == rule.ActionBlock && len(m) == 1 && m[0].RuleID == "a-block"
				okB := action == rule.ActionDryRunBlock && len(m) == 2
				if !okA && !okB {
					bad.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 500; i++ {
		if i%2 == 0 {
			eng.Reload("acme:login", setB)
		} else {
			eng.ReloadAll(map[string][]rule.Rule{"acme:login": setA})
		}
	}
	close(stop)
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Errorf("%d evaluations saw neither the old nor the new rule set", n)
	}
}

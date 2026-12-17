package engine

import (
	"testing"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
)

func boolPtr(v bool) *bool { return &v }

func matchesOne(rs *RuleSet, e *model.Event) bool { return len(rs.Match(e)) == 1 }

// TestMatch_Missing: `missing` matches a NULL field (nil pointer), an empty
// string and an empty array, and nothing that is present, a zero number and
// false included.
func TestMatch_Missing(t *testing.T) {
	cases := []struct {
		field   string
		absent  []*model.Event
		present []*model.Event
	}{
		{
			field:   "gpu_max_texture_size", // a Nullable number
			absent:  []*model.Event{{}},
			present: []*model.Event{{GPUMaxTextureSize: intPtr(16384)}, {GPUMaxTextureSize: intPtr(0)}},
		},
		{
			field:   "gpu_renderer", // a String DEFAULT '' column
			absent:  []*model.Event{{}, {GPURenderer: ""}},
			present: []*model.Event{{GPURenderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M1)"}, {GPURenderer: " "}},
		},
		{
			field:   "languages", // an Array(String) column
			absent:  []*model.Event{{}, {Languages: []string{}}},
			present: []*model.Event{{Languages: []string{"en-US"}}},
		},
		{
			field:   "battery_charging", // a Nullable bool
			absent:  []*model.Event{{}},
			present: []*model.Event{{BatteryCharging: boolPtr(false)}, {BatteryCharging: boolPtr(true)}},
		},
	}
	for _, c := range cases {
		t.Run(c.field, func(t *testing.T) {
			rs := BuildRuleSet([]rule.Rule{blockRule("m", map[string]rule.Predicate{c.field: {Operator: rule.OpMissing}})})
			if rs.RuleCount() != 1 {
				t.Fatalf("missing rule on %s was not indexed", c.field)
			}
			for i, e := range c.absent {
				if !matchesOne(rs, e) {
					t.Errorf("absent case %d: missing did not match", i)
				}
			}
			for i, e := range c.present {
				if matchesOne(rs, e) {
					t.Errorf("present case %d: missing matched a present field", i)
				}
			}
		})
	}
}

// TestMatch_EqualAndMissing: {gpu_vendor equal X, gpu_renderer missing}
// matches only events that meet both conditions.
func TestMatch_EqualAndMissing(t *testing.T) {
	rs := BuildRuleSet([]rule.Rule{blockRule("farm", map[string]rule.Predicate{
		"gpu_vendor":   {Operator: rule.OpEqual, Value: "Google Inc."},
		"gpu_renderer": {Operator: rule.OpMissing},
	})})
	cases := []struct {
		name  string
		event *model.Event
		want  bool
	}{
		{"both", &model.Event{GPUVendor: "google inc."}, true},
		{"renderer present", &model.Event{GPUVendor: "Google Inc.", GPURenderer: "SwiftShader"}, false},
		{"other vendor", &model.Event{GPUVendor: "Apple Inc."}, false},
		{"vendor absent too", &model.Event{}, false},
	}
	for _, c := range cases {
		if got := matchesOne(rs, c.event); got != c.want {
			t.Errorf("%s: matched = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestMatch_MissingOnSeveralFields: a rule with two `missing` predicates
// needs both fields absent; two rules on the same field share its index
// entry.
func TestMatch_MissingOnSeveralFields(t *testing.T) {
	rs := BuildRuleSet([]rule.Rule{
		blockRule("both", map[string]rule.Predicate{
			"gpu_renderer":         {Operator: rule.OpMissing},
			"gpu_max_texture_size": {Operator: rule.OpMissing},
		}),
		blockRule("renderer", map[string]rule.Predicate{"gpu_renderer": {Operator: rule.OpMissing}}),
	})
	if n := len(rs.Match(&model.Event{})); n != 2 {
		t.Errorf("empty event: %d matches, want 2", n)
	}
	m := rs.Match(&model.Event{GPUMaxTextureSize: intPtr(4096)})
	if len(m) != 1 || m[0].RuleID != "renderer" {
		t.Errorf("texture size present: matches %v, want only renderer", m)
	}
}

// TestMatch_AbsentFieldFailsEveryOtherOperator: every operator but
// `missing` fails on an absent field, even one whose value would match
// anything present (regex ".*", mask 0.0.0.0/0, gt a huge negative).
func TestMatch_AbsentFieldFailsEveryOtherOperator(t *testing.T) {
	preds := map[string]rule.Predicate{
		"equal":  {Operator: rule.OpEqual, Value: "x"},
		"in":     {Operator: rule.OpIn, Value: `["x","y"]`},
		"prefix": {Operator: rule.OpPrefix, Value: "x"},
		"regex":  {Operator: rule.OpRegex, Value: ".*"},
		"gt":     {Operator: rule.OpGT, Value: "-1e300"},
		"lt":     {Operator: rule.OpLT, Value: "1e300"},
	}
	for name, p := range preds {
		t.Run(name, func(t *testing.T) {
			field := "gpu_renderer"
			present := &model.Event{GPURenderer: "x"}
			if p.Operator == rule.OpGT || p.Operator == rule.OpLT {
				field = "hardware_concurrency"
				present = &model.Event{HardwareConcurrency: intPtr(8)}
			}
			rs := BuildRuleSet([]rule.Rule{blockRule(name, map[string]rule.Predicate{field: p})})
			if rs.RuleCount() != 1 {
				t.Fatal("rule not indexed")
			}
			if !matchesOne(rs, present) {
				t.Errorf("%s did not match a present value", name)
			}
			if matchesOne(rs, &model.Event{}) {
				t.Errorf("%s matched an absent field", name)
			}
		})
	}

	t.Run("mask", func(t *testing.T) {
		rs := BuildRuleSet([]rule.Rule{blockRule("mask", map[string]rule.Predicate{
			"webrtc_stun_reflexive_ip": {Operator: rule.OpMask, Value: "0.0.0.0/0"},
		})})
		if !matchesOne(rs, &model.Event{WebRTCSTUNReflexiveIP: "203.0.113.8"}) {
			t.Error("mask did not match a present address")
		}
		if matchesOne(rs, &model.Event{}) {
			t.Error("mask matched an absent field")
		}
	})
}

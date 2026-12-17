package demo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// TestGenerate_IsDeterministic: the same seed gives byte-identical traffic,
// another seed other traffic.
func TestGenerate_IsDeterministic(t *testing.T) {
	a, err := json.Marshal(Generate(Seed))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Generate(Seed))
	if !bytes.Equal(a, b) {
		t.Fatal("two generations of the same seed differ")
	}
	c, _ := json.Marshal(Generate(Seed + 1))
	if bytes.Equal(a, c) {
		t.Fatal("another seed gave the same traffic")
	}
}

// TestGenerate_Counts: 2,000 humans each send the method once and about
// 30% of them the target method too, with the same fingerprint; 3 farms of
// 100 bots send the method once and never convert.
func TestGenerate_Counts(t *testing.T) {
	tr := Generate(Seed)
	signups := map[string]Event{}
	verified := map[string]Event{}
	farms := map[int]int{}
	for _, ev := range tr.Events {
		switch {
		case ev.Method == Method && !ev.Bot():
			if _, dup := signups[ev.UserID]; dup {
				t.Fatalf("%s signs up twice", ev.UserID)
			}
			signups[ev.UserID] = ev
		case ev.Method == TargetMethod && !ev.Bot():
			verified[ev.UserID] = ev
		case ev.Method == Method && ev.Bot():
			farms[ev.Farm]++
		default:
			t.Fatalf("unexpected event %+v", ev)
		}
	}
	if len(signups) != Humans || tr.Humans != Humans {
		t.Errorf("%d humans (traffic says %d), want %d", len(signups), tr.Humans, Humans)
	}
	if len(verified) != tr.Converted {
		t.Errorf("%d verifications, traffic says %d", len(verified), tr.Converted)
	}
	if tr.Converted < 540 || tr.Converted > 660 {
		t.Errorf("%d humans verified, want about %d", tr.Converted, int(Humans*ConversionRate))
	}
	for user, v := range verified {
		s, ok := signups[user]
		if !ok {
			t.Fatalf("%s verifies without a signup", user)
		}
		if fmt.Sprint(s.FP) != fmt.Sprint(v.FP) || s.IP != v.IP {
			t.Errorf("%s verifies with another fingerprint or IP", user)
		}
	}
	if len(farms) != Farms || tr.Bots != Farms*BotsPerFarm {
		t.Errorf("farms %v (traffic says %d bots)", farms, tr.Bots)
	}
	for f, n := range farms {
		if n != BotsPerFarm {
			t.Errorf("farm %d has %d bots, want %d", f, n, BotsPerFarm)
		}
	}
	if want := Humans + tr.Converted + Farms*BotsPerFarm; len(tr.Events) != want {
		t.Errorf("%d events, want %d", len(tr.Events), want)
	}
	if tr.FreshBot.Farm != 1 || tr.FreshBot.Method != Method || tr.FreshHuman.Bot() || tr.FreshHuman.Method != Method {
		t.Errorf("fresh bot %+v, fresh human %+v", tr.FreshBot, tr.FreshHuman)
	}
}

// TestFlowBody: the demo flow passes the server's defaults and validation
// with exactly the settings of the demo, the rest defaulted.
func TestFlowBody(t *testing.T) {
	body := FlowBody()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	name, _ := m["name"].(string)
	delete(m, "name")
	raw, _ := json.Marshal(m)
	spec, _, err := flowspec.DecodeAndValidate(flowspec.FlowKey{TenantID: "demo-0000abcd", Name: name}, raw, flowspec.Limits{RetentionDays: 30})
	if err != nil {
		t.Fatalf("the demo flow does not validate: %v", err)
	}
	if spec.Name != FlowName || spec.Method != Method || spec.TargetMethod != TargetMethod ||
		spec.Strategy != flowspec.StrategyCube || spec.Schedule.String() != "1m0s" || spec.WallClockBudget.String() != "30s" ||
		!slices.Equal(spec.IncludedFields, IncludedFields) || spec.ConversionThreshold != 0.05 || spec.MinNumElInGroup != 50 ||
		spec.AnalysisWindow.String() != "1h0m0s" || spec.MaxBlockedFraction != 0.5 || string(spec.Action) != "block" ||
		spec.RuleLifespan.String() != "1h0m0s" || spec.Priority != flowspec.DefaultPriority {
		t.Errorf("the demo flow's spec: %+v", spec)
	}
}

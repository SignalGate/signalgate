package engine

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"
)

// captureLog routes the engine's dropped-rule log into a buffer for the
// test's lifetime.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	l := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	old := logger
	logger = func() *slog.Logger { return l }
	t.Cleanup(func() { logger = old })
	return &buf
}

// logRecords decodes the captured JSON log lines.
func logRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}
		out = append(out, rec)
	}
	return out
}

// invalidCounts snapshots rules_invalid_total by reason.
func invalidCounts() map[string]uint64 { return obs.M.RulesInvalid.Snapshot() }

// invalidDelta returns how much each reason grew between two snapshots.
func invalidDelta(before, after map[string]uint64) map[string]uint64 {
	d := map[string]uint64{}
	for k, v := range after {
		if v != before[k] {
			d[k] = v - before[k]
		}
	}
	return d
}

func blockRule(id string, preds map[string]rule.Predicate) rule.Rule {
	return rule.Rule{ID: id, TenantID: "acme", Method: "login", Action: rule.ActionBlock, Priority: 100, Predicates: preds}
}

// --- the shared validation table --------------------------------------------

type fixturePredicateCase struct {
	Name      string         `json:"name"`
	Field     string         `json:"field"`
	Predicate rule.Predicate `json:"predicate"`
	Valid     bool           `json:"valid"`
	Reason    rule.Reason    `json:"reason"`
	Values    []string       `json:"values"`
	Match     []string       `json:"match"`
	NoMatch   []string       `json:"no_match"`
}

// matchValues lists the event values a valid case must match: its match
// values and, for `in`, every parsed value as stored, upper-cased and
// lower-cased (the exact index ignores letter case).
func (c fixturePredicateCase) matchValues() []string {
	out := slices.Clone(c.Match)
	if c.Predicate.Operator == rule.OpIn {
		for _, v := range c.Values {
			out = append(out, v, strings.ToUpper(v), strings.ToLower(v))
		}
	}
	return out
}

// eventWith returns an Event that carries value in the field whose JSON tag
// is field, plus the guard predicate's user id. It fails the test unless
// FieldValue reads value back, so a case tests exactly what the engine sees.
func eventWith(t *testing.T, field, value string) *model.Event {
	t.Helper()
	e := &model.Event{UserID: "u-guard"}
	v := reflect.ValueOf(e).Elem()
	for i := 0; i < v.NumField(); i++ {
		if name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ","); name != field {
			continue
		}
		f := v.Field(i)
		switch f.Interface().(type) {
		case string:
			f.SetString(value)
		case *int:
			n, err := strconv.Atoi(value)
			if err != nil {
				t.Fatalf("%s: %q is not an int", field, value)
			}
			f.Set(reflect.ValueOf(&n))
		case *float64:
			x, err := strconv.ParseFloat(value, 64)
			if err != nil {
				t.Fatalf("%s: %q is not a float", field, value)
			}
			f.Set(reflect.ValueOf(&x))
		case *bool:
			b, err := strconv.ParseBool(value)
			if err != nil {
				t.Fatalf("%s: %q is not a bool", field, value)
			}
			f.Set(reflect.ValueOf(&b))
		default:
			t.Fatalf("%s: the test cannot set a %s field", field, f.Type())
		}
		if got, ok := e.FieldValue(field); !ok || got != value {
			t.Fatalf("FieldValue(%q) = %q, %v after setting %q", field, got, ok, value)
		}
		return e
	}
	t.Fatalf("Event has no field tagged %q", field)
	return nil
}

type fixtureRuleCase struct {
	Name   string      `json:"name"`
	Rule   rule.Rule   `json:"rule"`
	Valid  bool        `json:"valid"`
	Reason rule.Reason `json:"reason"`
}

type validateFixture struct {
	UnknownFields []string               `json:"unknown_fields"`
	Predicates    []fixturePredicateCase `json:"predicates"`
	Rules         []fixtureRuleCase      `json:"rules"`
}

func loadValidateFixture(t *testing.T) validateFixture {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "core", "rule", "testdata", "predicate-validate.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx validateFixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Predicates) == 0 || len(fx.Rules) == 0 {
		t.Fatal("fixture has no cases")
	}
	return fx
}

// guardField is the second predicate every fixture case is paired with, so a
// dropped case would widen the rule to it if the drop were partial.
const guardField = "user_id"

// TestBuildRuleSet_PredicateFixtureVerdicts runs every predicate case of
// core/rule's validation table through the engine: a valid predicate is
// indexed, an invalid one drops its whole rule (the guard predicate alone
// never matches) and counts once under the fixture's reason. So the engine
// and the worker's write-time check read one table.
//
// A valid case is also matched on the verdict path (BuildRuleSet, then
// Match): an event carrying each of its match values (for `in`, each parsed
// value in any letter case) matches the rule, and one carrying a no_match
// value does not. CompilePredicate gives the same answers.
func TestBuildRuleSet_PredicateFixtureVerdicts(t *testing.T) {
	fx := loadValidateFixture(t)
	for _, c := range fx.Predicates {
		t.Run(c.Name, func(t *testing.T) {
			if c.Field == guardField {
				t.Fatalf("case field %q collides with the guard field", c.Field)
			}
			if !fields.IsPredicateField(c.Field) {
				t.Fatalf("case field %q is not a predicate field of the field table", c.Field)
			}
			captureLog(t)
			before := invalidCounts()
			rs := BuildRuleSet([]rule.Rule{blockRule("case", map[string]rule.Predicate{
				c.Field:    c.Predicate,
				guardField: {Operator: rule.OpEqual, Value: "u-guard"},
			})})
			delta := invalidDelta(before, invalidCounts())

			// Only the guard matches: the case field is absent.
			guardOnly := &model.Event{UserID: "u-guard"}
			matched := len(rs.Match(guardOnly)) == 1

			if c.Valid {
				if rs.RuleCount() != 1 || rs.InvalidCount() != 0 || len(delta) != 0 {
					t.Fatalf("valid case dropped: rules %d, invalid %d, counted %v", rs.RuleCount(), rs.InvalidCount(), delta)
				}
				isMissing := c.Predicate.Operator == rule.OpMissing
				if matched != isMissing {
					t.Errorf("event without %s: matched = %v, want %v", c.Field, matched, isMissing)
				}
				match := c.matchValues()
				if (len(match) == 0) != isMissing || len(c.NoMatch) == 0 {
					t.Fatalf("a valid case needs no_match values and, unless it is missing, match values: %d match, %d no_match", len(match), len(c.NoMatch))
				}
				compiled, err := CompilePredicate(c.Predicate.Operator, c.Predicate.Value)
				if err != nil {
					t.Fatalf("CompilePredicate: %v", err)
				}
				for _, v := range match {
					if n := len(rs.Match(eventWith(t, c.Field, v))); n != 1 {
						t.Errorf("%s = %q: %d matches, want 1", c.Field, v, n)
					}
					if !compiled.Match(v) {
						t.Errorf("CompilePredicate: %q does not match", v)
					}
				}
				for _, v := range c.NoMatch {
					if n := len(rs.Match(eventWith(t, c.Field, v))); n != 0 {
						t.Errorf("%s = %q: %d matches, want 0", c.Field, v, n)
					}
					if compiled.Match(v) {
						t.Errorf("CompilePredicate: %q matches", v)
					}
				}
				return
			}
			if len(c.Values)+len(c.Match)+len(c.NoMatch) != 0 {
				t.Fatal("an invalid case lists values, match or no_match values")
			}
			if rs.RuleCount() != 0 || rs.InvalidCount() != 1 {
				t.Fatalf("invalid case kept: rules %d, invalid %d", rs.RuleCount(), rs.InvalidCount())
			}
			if len(delta) != 1 || delta[string(c.Reason)] != 1 {
				t.Errorf("rules_invalid_total delta = %v, want {%s: 1}", delta, c.Reason)
			}
			if matched {
				t.Error("a dropped rule matched on its remaining predicate (widened)")
			}
		})
	}
}

// TestBuildRuleSet_RuleFixtureVerdicts: the rule-level cases (action,
// predicate count, unknown fields, the first bad field) give the same
// verdicts in the engine, whose field set is the field table's predicate set.
func TestBuildRuleSet_RuleFixtureVerdicts(t *testing.T) {
	fx := loadValidateFixture(t)
	for _, f := range fx.UnknownFields {
		if fields.IsPredicateField(f) {
			t.Fatalf("fixture unknown field %q is a predicate field of the field table", f)
		}
	}
	for _, c := range fx.Rules {
		t.Run(c.Name, func(t *testing.T) {
			for f := range c.Rule.Predicates {
				if !slices.Contains(fx.UnknownFields, f) && !fields.IsPredicateField(f) {
					t.Fatalf("case field %q is neither a predicate field of the field table nor listed as unknown", f)
				}
			}
			captureLog(t)
			before := invalidCounts()
			rs := BuildRuleSet([]rule.Rule{c.Rule})
			delta := invalidDelta(before, invalidCounts())
			if c.Valid {
				if rs.RuleCount() != 1 || len(delta) != 0 {
					t.Errorf("valid rule dropped: rules %d, counted %v", rs.RuleCount(), delta)
				}
				return
			}
			if rs.RuleCount() != 0 || len(delta) != 1 || delta[string(c.Reason)] != 1 {
				t.Errorf("rules %d, counted %v; want dropped and {%s: 1}", rs.RuleCount(), delta, c.Reason)
			}
		})
	}
}

// --- an invalid predicate never widens a rule -------------------------------

// TestBuildRuleSet_InvalidPredicateDropsWholeRule: {gpu_vendor equal X,
// ip mask "not-a-cidr"} never matches an event with gpu_vendor X, whatever
// its ip (before the fix the bad mask was skipped and the rule matched on
// gpu_vendor alone).
func TestBuildRuleSet_InvalidPredicateDropsWholeRule(t *testing.T) {
	captureLog(t)
	rs := BuildRuleSet([]rule.Rule{blockRule("r-bad-mask", map[string]rule.Predicate{
		"gpu_vendor": {Operator: rule.OpEqual, Value: "Google Inc."},
		"ip":         {Operator: rule.OpMask, Value: "not-a-cidr"},
	})})
	for _, ip := range []string{"", "198.51.100.4", "not-a-cidr"} {
		if m := rs.Match(&model.Event{GPUVendor: "Google Inc.", IP: ip}); len(m) != 0 {
			t.Errorf("ip %q: the rule matched on gpu_vendor alone: %v", ip, m)
		}
	}
	if rs.RuleCount() != 0 || rs.InvalidCount() != 1 {
		t.Errorf("rules %d, invalid %d; want 0 and 1", rs.RuleCount(), rs.InvalidCount())
	}
}

// TestBuildRuleSet_UnknownOperatorCountedAndNeverMatches: an operator the
// engine does not know is counted (it used to be silently unindexed but
// still counted as a predicate).
func TestBuildRuleSet_UnknownOperatorCountedAndNeverMatches(t *testing.T) {
	captureLog(t)
	before := invalidCounts()
	rs := BuildRuleSet([]rule.Rule{blockRule("r-foo", map[string]rule.Predicate{
		"gpu_vendor": {Operator: rule.OpEqual, Value: "Google Inc."},
		"timezone":   {Operator: "foo", Value: "UTC"},
	})})
	if got := invalidDelta(before, invalidCounts()); got[string(rule.ReasonUnknownOperator)] != 1 || len(got) != 1 {
		t.Errorf("counted %v, want {unknown_operator: 1}", got)
	}
	if m := rs.Match(&model.Event{GPUVendor: "Google Inc.", Timezone: "UTC"}); len(m) != 0 {
		t.Errorf("a rule with an unknown operator matched: %v", m)
	}
}

// TestBuildRuleSet_BadRuleKeepsGoodRules: one bad rule in a partition is
// dropped alone; the good rules around it keep their slots and match.
func TestBuildRuleSet_BadRuleKeepsGoodRules(t *testing.T) {
	captureLog(t)
	rs := BuildRuleSet([]rule.Rule{
		blockRule("good-1", map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "Google Inc."}}),
		blockRule("bad", map[string]rule.Predicate{
			"gpu_vendor":          {Operator: rule.OpEqual, Value: "Google Inc."},
			"user_agent_platform": {Operator: rule.OpRegex, Value: "[invalid"},
		}),
		blockRule("good-2", map[string]rule.Predicate{"timezone": {Operator: rule.OpIn, Value: `["UTC","Asia/Tokyo"]`}}),
		blockRule("good-3", map[string]rule.Predicate{"ip": {Operator: rule.OpMask, Value: "192.0.2.0/24"}}),
	})
	if rs.RuleCount() != 3 || rs.InvalidCount() != 1 {
		t.Fatalf("rules %d, invalid %d; want 3 and 1", rs.RuleCount(), rs.InvalidCount())
	}
	m := rs.Match(&model.Event{GPUVendor: "Google Inc.", Timezone: "asia/tokyo", IP: "192.0.2.7", UserAgentPlatform: "x"})
	var ids []string
	for _, r := range m {
		ids = append(ids, r.RuleID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"good-1", "good-2", "good-3"}) {
		t.Errorf("matched %v, want the three good rules", ids)
	}
}

// TestBuildRuleSet_InvalidLoggedAndCountedOncePerBuild: each dropped rule is
// logged once at WARN (with its id, tenant, method, field, operator and
// reason) and counted once, however many of its predicates are bad; a
// rebuild (the next reload) logs and counts it again.
func TestBuildRuleSet_InvalidLoggedAndCountedOncePerBuild(t *testing.T) {
	buf := captureLog(t)
	rules := []rule.Rule{
		blockRule("two-bad", map[string]rule.Predicate{
			"ip":       {Operator: rule.OpMask, Value: "not-a-cidr"},
			"timezone": {Operator: rule.OpIn, Value: "UTC,Asia/Tokyo"},
		}),
		blockRule("good", map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "x"}}),
		{ID: "bad-action", TenantID: "acme", Method: "login", Action: "throttle", Priority: 1,
			Predicates: map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "x"}}},
	}

	before := invalidCounts()
	BuildRuleSet(rules)
	recs := logRecords(t, buf)
	if len(recs) != 2 {
		t.Fatalf("%d log records, want 2 (one per dropped rule): %s", len(recs), buf)
	}
	byID := map[string]map[string]any{}
	for _, r := range recs {
		if r["level"] != "WARN" {
			t.Errorf("level = %v, want WARN", r["level"])
		}
		byID[r["rule_id"].(string)] = r
	}
	// Fields are checked in name order: ip comes before timezone.
	if r := byID["two-bad"]; r == nil || r["reason"] != "invalid_cidr" || r["field"] != "ip" ||
		r["operator"] != "mask" || r["tenant_id"] != "acme" || r["method"] != "login" {
		t.Errorf("two-bad record = %v", r)
	}
	if r := byID["bad-action"]; r == nil || r["reason"] != "unknown_action" || r["field"] != "" {
		t.Errorf("bad-action record = %v", r)
	}
	want := map[string]uint64{"invalid_cidr": 1, "unknown_action": 1}
	if got := invalidDelta(before, invalidCounts()); !mapsEqual(got, want) {
		t.Errorf("first build counted %v, want %v", got, want)
	}

	buf.Reset()
	before = invalidCounts()
	BuildRuleSet(rules)
	if n := len(logRecords(t, buf)); n != 2 {
		t.Errorf("second build: %d log records, want 2", n)
	}
	if got := invalidDelta(before, invalidCounts()); !mapsEqual(got, want) {
		t.Errorf("second build counted %v, want %v", got, want)
	}
}

func mapsEqual(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// --- only the three actions load --------------------------------------------

// TestEngine_UnknownActionRejectedAtLoad: a stored rule whose action is not
// allow, dry_run_block or block never takes part in resolution (it used to
// rank like allow and could out-prioritise a block).
func TestEngine_UnknownActionRejectedAtLoad(t *testing.T) {
	captureLog(t)
	before := invalidCounts()
	eng := NewEngine()
	preds := map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "Google Inc."}}
	eng.ReloadAll(map[string][]rule.Rule{"acme:login": {
		{ID: "block", Action: rule.ActionBlock, Priority: 10, Predicates: preds},
		{ID: "alert", Action: "alert", Priority: 1000, Predicates: preds},
		{ID: "score", Action: "score", Priority: 1000, Predicates: preds},
		{ID: "upper", Action: "ALLOW", Priority: 1000, Predicates: preds},
		{ID: "empty", Action: "", Priority: 1000, Predicates: preds},
	}})
	action, matches := eng.Evaluate("acme", "login", &model.Event{GPUVendor: "Google Inc."})
	if action != rule.ActionBlock || len(matches) != 1 || matches[0].RuleID != "block" {
		t.Errorf("Evaluate = %s %v, want block by the only valid rule", action, matches)
	}
	if got := invalidDelta(before, invalidCounts()); got[string(rule.ReasonUnknownAction)] != 4 || len(got) != 1 {
		t.Errorf("counted %v, want {unknown_action: 4}", got)
	}
	if eng.TotalRuleCount() != 1 || eng.TotalInvalidRuleCount() != 4 {
		t.Errorf("TotalRuleCount %d, TotalInvalidRuleCount %d; want 1 and 4", eng.TotalRuleCount(), eng.TotalInvalidRuleCount())
	}
}

// TestBuildRuleSet_NoPredicatesRejected: a rule with no predicate never
// matches and is counted.
func TestBuildRuleSet_NoPredicatesRejected(t *testing.T) {
	captureLog(t)
	before := invalidCounts()
	rs := BuildRuleSet([]rule.Rule{blockRule("empty", nil), blockRule("empty-map", map[string]rule.Predicate{})})
	if rs.RuleCount() != 0 || len(rs.Match(&model.Event{})) != 0 {
		t.Error("a rule without predicates was indexed or matched")
	}
	if got := invalidDelta(before, invalidCounts()); got[string(rule.ReasonNoPredicates)] != 2 {
		t.Errorf("counted %v, want {no_predicates: 2}", got)
	}
}

// TestBuildRuleSet_UnknownFieldRejected: a predicate on a field the Event
// does not have is invalid. For `missing` this matters most: the field is
// always absent, so the rule would otherwise match every event.
func TestBuildRuleSet_UnknownFieldRejected(t *testing.T) {
	captureLog(t)
	before := invalidCounts()
	rs := BuildRuleSet([]rule.Rule{
		blockRule("typo", map[string]rule.Predicate{"gpu_rendrer": {Operator: rule.OpMissing}}),
		blockRule("server-set", map[string]rule.Predicate{"verdict": {Operator: rule.OpMissing}}),
		blockRule("custom", map[string]rule.Predicate{"custom": {Operator: rule.OpEqual, Value: "x"}}),
	})
	if m := rs.Match(&model.Event{}); len(m) != 0 {
		t.Errorf("a missing predicate on an unknown field matched an empty event: %v", m)
	}
	if got := invalidDelta(before, invalidCounts()); got[string(rule.ReasonUnknownField)] != 3 {
		t.Errorf("counted %v, want {unknown_field: 3}", got)
	}
}

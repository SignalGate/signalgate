package rule

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

type ruleContractFixture struct {
	Contract          string   `json:"contract"`
	Version           int      `json:"version"`
	RuleJSONTags      []string `json:"rule_json_tags"`
	PredicateJSONTags []string `json:"predicate_json_tags"`
	Actions           []string `json:"actions"`
	Operators         []string `json:"operators"`
	RuleTypeAuto      string   `json:"rule_type_auto"`
}

// verbatimJSONTags returns every field's raw `json:"..."` tag value in struct
// declaration order, including ",omitempty" suffixes, matching how the
// fixture pins them.
func verbatimJSONTags(t *testing.T, typ reflect.Type) []string {
	t.Helper()
	out := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		tag, ok := f.Tag.Lookup("json")
		if !ok {
			t.Fatalf("%s.%s has no json tag: every field of a wire struct must be tagged", typ.Name(), f.Name)
		}
		out = append(out, tag)
	}
	return out
}

// TestRuleContract_StructsMatchFixture: the Rule and Predicate JSON tags
// (verbatim, in struct order), the Action and Operator enums and RuleTypeAuto
// match testdata/rule-contract.v1.json. The `rules` table, the UPSERT identity
// and the rule cache all serialize through these names.
func TestRuleContract_StructsMatchFixture(t *testing.T) {
	var fx ruleContractFixture
	loadFixture(t, "rule-contract.v1.json", &fx)
	if fx.Contract != "rule-predicate-struct" || fx.Version != 1 {
		t.Fatalf("wrong fixture loaded: contract = %q, version = %d", fx.Contract, fx.Version)
	}

	if got := verbatimJSONTags(t, reflect.TypeOf(Rule{})); !reflect.DeepEqual(got, fx.RuleJSONTags) {
		t.Errorf("Rule json tags drifted from rule-contract.v1.json\n got: %v\nwant: %v", got, fx.RuleJSONTags)
	}
	if got := verbatimJSONTags(t, reflect.TypeOf(Predicate{})); !reflect.DeepEqual(got, fx.PredicateJSONTags) {
		t.Errorf("Predicate json tags drifted from rule-contract.v1.json\n got: %v\nwant: %v", got, fx.PredicateJSONTags)
	}

	gotActions := []string{}
	for _, a := range Actions() {
		gotActions = append(gotActions, string(a))
	}
	if !reflect.DeepEqual(gotActions, fx.Actions) {
		t.Errorf("Action enum drifted from fixture\n got: %v\nwant: %v", gotActions, fx.Actions)
	}

	gotOperators := []string{}
	for _, op := range Operators() {
		gotOperators = append(gotOperators, string(op))
	}
	if !reflect.DeepEqual(gotOperators, fx.Operators) {
		t.Errorf("Operator enum drifted from fixture\n got: %v\nwant: %v", gotOperators, fx.Operators)
	}

	if RuleTypeAuto != fx.RuleTypeAuto {
		t.Errorf("RuleTypeAuto = %q, want %q", RuleTypeAuto, fx.RuleTypeAuto)
	}
}

// TestRuleContract_SourceFlowRoundTrips: SourceFlow survives a JSON round trip
// under the exact wire key the fixture pins ("source_flow"); this is the
// serialization path of the rule cache.
func TestRuleContract_SourceFlowRoundTrips(t *testing.T) {
	in := Rule{
		ID:         "r-1",
		RuleType:   RuleTypeAuto,
		TenantID:   "acme",
		Method:     "login",
		Predicates: map[string]Predicate{"asn": {Operator: OpEqual, Value: "1234"}},
		Action:     ActionDryRunBlock,
		Priority:   100,
		Enabled:    true,
		CreatedAt:  time.Date(2026, 7, 6, 0, 0, 0, 0, time.UTC),
		UpdatedAt:  time.Date(2026, 7, 6, 0, 0, 0, 0, time.UTC),
		SourceFlow: "checkout-fraud",
	}

	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"source_flow":"checkout-fraud"`) {
		t.Errorf("marshaled Rule must carry the source_flow wire key: %s", b)
	}

	var out Rule
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.SourceFlow != "checkout-fraud" {
		t.Errorf("SourceFlow did not round-trip: got %q, want %q", out.SourceFlow, "checkout-fraud")
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("Rule did not round-trip losslessly:\n in: %+v\nout: %+v", in, out)
	}
}

// TestAction_Valid: exactly the three rule actions are valid. notify,
// score and the prose word "alert" are not actions.
func TestAction_Valid(t *testing.T) {
	for _, a := range Actions() {
		if !a.Valid() {
			t.Errorf("Action(%q).Valid() = false, want true", a)
		}
	}
	for _, a := range []Action{"", "notify", "alert", "score", "BLOCK", "throttle"} {
		if a.Valid() {
			t.Errorf("Action(%q).Valid() = true, want false", a)
		}
	}
}

// TestPartitionKey: the package helper and the Rule method build the same
// "tenant:method" key.
func TestPartitionKey(t *testing.T) {
	if got := PartitionKey("acme", "login"); got != "acme:login" {
		t.Errorf("PartitionKey(acme, login) = %q, want %q", got, "acme:login")
	}
	r := Rule{TenantID: "acme", Method: "a:b"}
	if got := r.PartitionKey(); got != "acme:a:b" {
		t.Errorf("Rule.PartitionKey() = %q, want %q", got, "acme:a:b")
	}
}

package apitest

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/worker/flow"
)

// schema returns a component schema of the document.
func schema(t *testing.T, name string) *openapi3.Schema {
	t.Helper()
	ref, ok := Doc(t).Components.Schemas[name]
	if !ok || ref.Value == nil {
		t.Fatalf("no component schema %s", name)
	}
	return ref.Value
}

// enumOf returns a schema's enum (or its const) as sorted strings.
func enumOf(s *openapi3.Schema) []string {
	out := pinned(s)
	slices.Sort(out)
	return out
}

func sortedStrings[T ~string](in []T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(v)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func prop(t *testing.T, s *openapi3.Schema, path ...string) *openapi3.Schema {
	t.Helper()
	for _, p := range path {
		ref, ok := s.Properties[p]
		if !ok || ref.Value == nil {
			t.Fatalf("no property %s", strings.Join(path, "."))
		}
		s = ref.Value
	}
	return s
}

// TestDoc_VocabularyIsTheCode: every enum of the document that names a
// vocabulary of the code lists exactly that vocabulary: actions, operators,
// strategies, run and preview statuses, guard reasons, field types, rule
// types, the detail issues of both planes, the envelope codes and the
// sink's drop reasons.
func TestDoc_VocabularyIsTheCode(t *testing.T) {
	var envelopeCodes []string
	for _, c := range envelope.Codes() {
		envelopeCodes = append(envelopeCodes, c, envelope.PublicCode(c))
	}
	adminIssues := append(flowspec.IssueCodes(), middleware.IssueRequired, middleware.IssueInvalid,
		middleware.IssueOutOfRange, middleware.IssueMalformed, middleware.IssueUnknownField, "guard_tripped")
	for _, tc := range []struct {
		name string
		doc  []string
		code []string
	}{
		{"RuleAction", enumOf(schema(t, "RuleAction")), sortedStrings(rule.Actions())},
		{"FlowAction", enumOf(schema(t, "FlowAction")), sortedStrings(flowspec.FlowActions())},
		{"InvalidEnvelopeAction", enumOf(schema(t, "InvalidEnvelopeAction")), sortedStrings(tenant.InvalidEnvelopeActions())},
		{"Operator", enumOf(schema(t, "Operator")), sortedStrings(rule.Operators())},
		{"strategy", enumOf(prop(t, schema(t, "FlowSpecFields"), "strategy")), sortedStrings(flowspec.Strategies())},
		{"RunMetrics.strategy", enumOf(prop(t, schema(t, "RunMetrics"), "strategy")), sortedStrings(flowspec.Strategies())},
		{"RunStatus", enumOf(schema(t, "RunStatus")), sortedStrings(runmetrics.Statuses())},
		{"Preview.status", enumOf(prop(t, schema(t, "Preview"), "status")), sortedStrings(preview.Statuses())},
		{"guard reasons", enumOf(prop(t, schema(t, "PreviewResult"), "guard", "reasons").Items.Value), sortedStrings(flow.GuardReasons())},
		{"field types", enumOf(prop(t, schema(t, "FieldTable"), "fields").Items.Value.Properties["type"].Value), sortedStrings(fields.Types())},
		{"rule types", enumOf(prop(t, schema(t, "Rule"), "type")), sortedStrings(rule.RuleTypes())},
		{"admin issues", enumOf(prop(t, schema(t, "AdminError"), "error", "details").Items.Value.Properties["issue"].Value), sortedStrings(adminIssues)},
		{"EnvelopeError", enumOf(schema(t, "EnvelopeError")), sortedStrings(envelopeCodes)},
		{"drop reasons", sortedStrings(prop(t, schema(t, "Status"), "sink", "dropped_total").Required), sortedStrings(sink.DropReasons())},
	} {
		if !slices.Equal(tc.doc, tc.code) {
			t.Errorf("%s: the document lists %v, the code %v", tc.name, tc.doc, tc.code)
		}
	}
}

// TestDoc_FlowSpecIsTheCode: the flow spec's fields are flowspec.Keys(), all
// required in a stored spec; the documented defaults are the ones Defaults
// applies to a minimal create body, and the documented bounds those
// Validate enforces.
func TestDoc_FlowSpecIsTheCode(t *testing.T) {
	fieldsSchema := schema(t, "FlowSpecFields")
	var documented []string
	for name := range fieldsSchema.Properties {
		documented = append(documented, name)
	}
	slices.Sort(documented)
	if keys := sortedStrings(flowspec.Keys()); !slices.Equal(documented, keys) {
		t.Errorf("FlowSpecFields lists %v, the spec has %v", documented, keys)
	}
	if req := sortedStrings(schema(t, "FlowSpec").Required); !slices.Equal(req, sortedStrings(flowspec.Keys())) {
		t.Errorf("FlowSpec requires %v, want every key", req)
	}

	_, canonical, err := flowspec.DecodeAndValidate(flowspec.FlowKey{TenantID: "acme", Name: "signup"},
		[]byte(`{"method":"signup","target_method":"signup_verified"}`), flowspec.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var defaults map[string]any
	if err := json.Unmarshal(canonical, &defaults); err != nil {
		t.Fatal(err)
	}
	withDefault := 0
	for name, ref := range fieldsSchema.Properties {
		if ref.Value.Default == nil {
			continue
		}
		withDefault++
		if fmt.Sprint(ref.Value.Default) != fmt.Sprint(defaults[name]) {
			t.Errorf("%s: documented default %v, Defaults gives %v", name, ref.Value.Default, defaults[name])
		}
	}
	if withDefault < 9 {
		t.Errorf("%d fields document a default, want every non-duration default", withDefault)
	}
	if got := defaults["action"]; got != string(flowspec.DefaultAction) {
		t.Errorf("default action %v", got)
	}

	for name, bounds := range map[string][2]float64{
		"conversion_threshold":    {flowspec.MinConversionThreshold, flowspec.MaxConversionThreshold},
		"min_num_el_in_group":     {flowspec.MinMinNumElInGroup, flowspec.MaxMinNumElInGroup},
		"max_itemset_size":        {flowspec.MinMaxItemsetSize, flowspec.MaxMaxItemsetSize},
		"max_divisions_per_field": {flowspec.MinMaxDivisionsPerField, flowspec.MaxMaxDivisionsPerField},
		"inner_pool_size":         {flowspec.MinInnerPoolSize, flowspec.MaxInnerPoolSize},
		"max_num_rules_flow":      {flowspec.MinMaxNumRulesFlow, flowspec.MaxMaxNumRulesFlow},
		"max_blocked_fraction":    {flowspec.MinMaxBlockedFraction, flowspec.MaxMaxBlockedFraction},
		"priority":                {flowspec.MinPriority, flowspec.MaxPriority},
	} {
		s := prop(t, fieldsSchema, name)
		if s.Min == nil || s.Max == nil || *s.Min != bounds[0] || *s.Max != bounds[1] {
			t.Errorf("%s: documented bounds %v..%v, the code's %v", name, s.Min, s.Max, bounds)
		}
	}
	if s := prop(t, fieldsSchema, "included_fields"); s.MaxItems == nil || *s.MaxItems != flowspec.MaxIncludedFields {
		t.Errorf("included_fields: maxItems %v, want %d", s.MaxItems, flowspec.MaxIncludedFields)
	}
}

// TestDoc_ManualRulePriorityIsTheCode: the priority bounds of a manual rule
// write (create and patch) and of a rule answer are rule.MinManualPriority
// to rule.MaxManualPriority, wider than a flow's, and the documented create
// default is rule.DefaultManualPriority.
func TestDoc_ManualRulePriorityIsTheCode(t *testing.T) {
	for _, name := range []string{"Rule", "RuleCreate", "RulePatch"} {
		s := prop(t, schema(t, name), "priority")
		if s.Min == nil || s.Max == nil || *s.Min != rule.MinManualPriority || *s.Max != rule.MaxManualPriority {
			t.Errorf("%s.priority: documented bounds %v..%v, the code's %d..%d", name, s.Min, s.Max, rule.MinManualPriority, rule.MaxManualPriority)
		}
	}
	if d := prop(t, schema(t, "RuleCreate"), "priority").Default; fmt.Sprint(d) != fmt.Sprint(rule.DefaultManualPriority) {
		t.Errorf("RuleCreate.priority default %v, the code's %d", d, rule.DefaultManualPriority)
	}
	if rule.MaxManualPriority <= flowspec.MaxPriority {
		t.Errorf("a manual rule's maximum %d does not outrank a flow's %d", rule.MaxManualPriority, flowspec.MaxPriority)
	}
}

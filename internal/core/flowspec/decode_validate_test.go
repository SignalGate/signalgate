package flowspec

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

// The admin write path's decode: DecodeAndValidate on a full body as an
// admin client sends it.

// writeBody is a full spec body for tenant acme, as a JSON object.
func writeBody(name string) map[string]any {
	return map[string]any{
		"name":                    name,
		"tenant_id":               "acme",
		"method":                  "checkout",
		"target_method":           "checkout-paid",
		"analysis_window":         "24h",
		"included_fields":         []string{"gpu_renderer", "user_agent_platform"},
		"min_num_el_in_group":     50,
		"max_itemset_size":        4,
		"max_divisions_per_field": 8,
		"max_num_rules_flow":      200,
		"inner_pool_size":         4,
		"conversion_threshold":    0.01,
		"wall_clock_budget":       "5m",
		"schedule":                "1h",
		"action":                  "dry_run_block",
		"priority":                50,
		"strategy":                "eclat",
		"rule_lifespan":           "24h",
	}
}

func encodeBody(t *testing.T, v map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDecodeAndValidate_DefaultsOmittedFields: an omitted strategy is eclat
// and an omitted rule_lifespan is derived from the schedule (1.5 × 1h); the
// canonical bytes store the default.
func TestDecodeAndValidate_DefaultsOmittedFields(t *testing.T) {
	spec := writeBody("smoke")
	delete(spec, "strategy")
	delete(spec, "rule_lifespan")
	parsed, canonical, err := DecodeAndValidate(FlowKey{TenantID: "acme", Name: "smoke"}, encodeBody(t, spec), Limits{})
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if parsed.Strategy != StrategyEclat {
		t.Errorf("strategy must default to eclat, got %q", parsed.Strategy)
	}
	if parsed.RuleLifespan != 90*time.Minute {
		t.Errorf("rule_lifespan must default to 1.5 × schedule (90m), got %v", parsed.RuleLifespan)
	}
	if parsed.TenantID != "acme" {
		t.Errorf("tenant_id: want acme, got %q", parsed.TenantID)
	}
	if !bytes.Contains(canonical, []byte(`"strategy":"eclat"`)) {
		t.Errorf("canonical must store the default strategy: %s", canonical)
	}
}

// TestDecodeAndValidate_OverridesSpecTenantWithCanonical: the key's tenant
// wins over the body's tenant_id.
func TestDecodeAndValidate_OverridesSpecTenantWithCanonical(t *testing.T) {
	spec := writeBody("smoke")
	spec["tenant_id"] = "globex"
	parsed, _, err := DecodeAndValidate(FlowKey{TenantID: "acme", Name: "smoke"}, encodeBody(t, spec), Limits{})
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if parsed.TenantID != "acme" {
		t.Errorf("the key's tenant must win: want acme, got %q", parsed.TenantID)
	}
}

// TestDecodeAndValidate_RejectsZeroAction: an empty action is not the
// default; it is refused.
func TestDecodeAndValidate_RejectsZeroAction(t *testing.T) {
	spec := writeBody("smoke")
	spec["action"] = ""
	if _, _, err := DecodeAndValidate(FlowKey{TenantID: "acme", Name: "smoke"}, encodeBody(t, spec), Limits{}); err == nil {
		t.Fatal("expected a validation error for an empty action")
	}
}

package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// TestExport: the tenant's signalgate-export/v1 document: its settings, its
// flows with their full specs (no tenant_id, so a flow can be created again
// under another tenant from {name, enabled, spec}) and its live manual
// rules in the rules API's shape; never keys, auto rules or deleted rules.
func TestExport(t *testing.T) {
	h := flowsHarness(t)
	h.mustKey(t, "acme")
	h.createFlow("acme", `{"name":"signup","method":"signup","target_method":"signup_verified","enabled":false}`)
	h.createFlow("acme", `{"name":"login","method":"login","target_method":"login_ok"}`)
	h.createFlow("globex", `{"name":"other","method":"m","target_method":"t"}`)
	keep := h.createRule(manualRule(`{"ip":{"operator":"in","values":["192.0.2.4","192.0.2.5"]}}`))
	gone := h.createRule(manualRule(`{"ip":{"operator":"equal","value":"192.0.2.9"}}`))
	if rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/rules/"+gone.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Body.String())
	}
	h.rules.addAuto("acme", "login", "login", map[string]rule.Predicate{"timezone": {Operator: rule.OpMissing}}, rule.ActionBlock, 20)

	rec := h.do(http.MethodGet, "/admin/v1/tenants/acme/export", nil)
	var doc struct {
		Format     string `json:"format"`
		ExportedAt string `json:"exported_at"`
		Tenant     struct {
			ID                    string `json:"id"`
			Name                  string `json:"name"`
			InvalidEnvelopeAction string `json:"invalid_envelope_action"`
		} `json:"tenant"`
		Flows []struct {
			Name    string          `json:"name"`
			Enabled bool            `json:"enabled"`
			Spec    json.RawMessage `json:"spec"`
		} `json:"flows"`
		Rules []ruleData `json:"rules"`
	}
	expectData(t, rec, http.StatusOK, &doc)
	if doc.Format != ExportFormat || doc.ExportedAt != t0.Format(time.RFC3339) ||
		doc.Tenant.ID != "acme" || doc.Tenant.Name != "acme" || doc.Tenant.InvalidEnvelopeAction != "dry_run_block" {
		t.Errorf("document %+v", doc)
	}
	if len(doc.Flows) != 2 || doc.Flows[0].Name != "login" || !doc.Flows[0].Enabled || doc.Flows[1].Name != "signup" || doc.Flows[1].Enabled {
		t.Fatalf("flows %+v", doc.Flows)
	}
	for _, f := range doc.Flows {
		if strings.Contains(string(f.Spec), "tenant_id") || !strings.HasPrefix(string(f.Spec), `{"name":"`+f.Name+`","method"`) {
			t.Errorf("flow %s spec %s", f.Name, f.Spec)
		}
	}
	if len(doc.Rules) != 1 || doc.Rules[0].ID != keep.ID || doc.Rules[0].Type != "manual" ||
		string(doc.Rules[0].Predicates["ip"]) != `{"operator":"in","values":["192.0.2.4","192.0.2.5"]}` {
		t.Errorf("rules %+v", doc.Rules)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"sgk_", "key_hash", "collector_id", "sgc1_", `"auto"`} {
		if strings.Contains(body, forbidden) {
			t.Errorf("the export holds %q: %s", forbidden, body)
		}
	}

	// An exported flow is a valid create body under another tenant.
	f := doc.Flows[1]
	again, _ := json.Marshal(map[string]any{"name": f.Name, "enabled": f.Enabled, "spec": f.Spec})
	created := h.createFlow("globex", string(again))
	if created.Enabled || created.Spec["tenant_id"] != "globex" || created.Spec["target_method"] != "signup_verified" {
		t.Errorf("re-created flow %+v", created)
	}

	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/nobody/export", nil), http.StatusNotFound, middleware.CodeNotFound)
	h.rules.err = errStore
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/export", nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestWithoutMember: one member goes, the others keep their order and
// bytes; anything but one JSON object is an error.
func TestWithoutMember(t *testing.T) {
	got, err := withoutMember([]byte(`{"a":1,"tenant_id":"x","b":{"c":[1,2]},"d":"é"}`), "tenant_id")
	if err != nil || string(got) != `{"a":1,"b":{"c":[1,2]},"d":"é"}` {
		t.Errorf("got %s, %v", got, err)
	}
	if got, err := withoutMember([]byte(`{}`), "x"); err != nil || string(got) != `{}` {
		t.Errorf("empty: %s, %v", got, err)
	}
	for _, bad := range []string{`[]`, `{"a":1} {}`, `{"a":`, `"x"`} {
		if _, err := withoutMember([]byte(bad), "a"); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

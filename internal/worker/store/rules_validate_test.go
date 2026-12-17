package store

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
)

// predicateValidateFixture is the shared stored-rule validation table of
// internal/core/rule, the same one the server's engine reads at load.
type predicateValidateFixture struct {
	UnknownFields []string `json:"unknown_fields"`
	Predicates    []struct {
		Name      string         `json:"name"`
		Field     string         `json:"field"`
		Predicate rule.Predicate `json:"predicate"`
		Valid     bool           `json:"valid"`
		Reason    string         `json:"reason"`
	} `json:"predicates"`
	Rules []struct {
		Name   string    `json:"name"`
		Rule   rule.Rule `json:"rule"`
		Valid  bool      `json:"valid"`
		Reason string    `json:"reason"`
	} `json:"rules"`
}

func loadPredicateValidateFixture(t *testing.T) predicateValidateFixture {
	t.Helper()
	raw, err := os.ReadFile("../../core/rule/testdata/predicate-validate.v1.json")
	require.NoError(t, err)
	var fx predicateValidateFixture
	require.NoError(t, json.Unmarshal(raw, &fx))
	require.NotEmpty(t, fx.Predicates)
	require.NotEmpty(t, fx.Rules)
	return fx
}

// writtenSourceFlows returns the source_flow of every live auto rule of the
// tenant.
func writtenSourceFlows(t *testing.T, pool *pgxpool.Pool, tenant string) map[string]string {
	t.Helper()
	rows, err := pool.Query(t.Context(), `
SELECT source_flow, predicates::text FROM rules
 WHERE rule_type = 'auto' AND tenant_id = $1 AND deleted_at IS NULL`, tenant)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var flow, preds string
		require.NoError(t, rows.Scan(&flow, &preds))
		out[flow] = preds
	}
	require.NoError(t, rows.Err())
	return out
}

// TestUpsertAutoRules_DropsRulesThatFailValidation runs every case of the
// shared validation table through the write path in one call: each valid
// predicate and rule is written, each invalid one is dropped whole (and
// counted with its reason) without failing the batch, which an unknown
// action would otherwise do at the table's CHECK constraint. The write-time
// check knows the engine's field set (the field table's predicate fields),
// so the table's unknown-field rules are dropped too, as the engine would
// drop them at load.
func TestUpsertAutoRules_DropsRulesThatFailValidation(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	fx := loadPredicateValidateFixture(t)
	const tenant = "validate-tenant"
	spec := flowFor(t, pool, tenant, "validate-flow", "signup")
	exp := time.Now().Add(time.Hour)

	var rules []rule.Rule
	want := map[string]bool{}        // source flow -> written
	wantRejected := map[string]int{} // reason -> count
	for _, f := range fx.UnknownFields {
		require.False(t, fields.IsPredicateField(f), "fixture unknown field %q is a predicate field", f)
	}
	for _, c := range fx.Predicates {
		flow := "p_" + c.Name
		rules = append(rules, rule.Rule{
			Description:    c.Name,
			Predicates:     map[string]rule.Predicate{c.Field: c.Predicate},
			Action:         rule.ActionBlock,
			Priority:       50,
			ExpirationTime: &exp,
			SourceFlow:     flow,
		})
		want[flow] = c.Valid
		if !c.Valid {
			wantRejected[c.Reason]++
		}
	}
	for _, c := range fx.Rules {
		flow := "r_" + c.Name
		rl := c.Rule
		rl.Description = c.Name
		rl.ExpirationTime = &exp
		rl.SourceFlow = flow
		rules = append(rules, rl)
		want[flow] = c.Valid
		if !c.Valid {
			wantRejected[c.Reason]++
		}
	}

	before := map[string]uint64{}
	for _, reason := range rule.Reasons() {
		before[string(reason)] = obs.M.RulesRejected.Get(tenant, spec.Name, string(reason))
	}
	require.NoError(t, r.UpsertAutoRules(t.Context(), spec, rules), "invalid rules must not fail the batch")

	written := writtenSourceFlows(t, pool, tenant)
	for flow, ok := range want {
		_, got := written[flow]
		assert.Equal(t, ok, got, "case %s: written", flow)
	}
	assert.Len(t, written, countTrue(want))
	for _, reason := range rule.Reasons() {
		got := obs.M.RulesRejected.Get(tenant, spec.Name, string(reason)) - before[string(reason)]
		assert.Equal(t, uint64(wantRejected[string(reason)]), got, "rules rejected for %s", reason)
	}

	// The stored forms: missing has no value key, an in value is kept
	// byte for byte.
	assert.JSONEq(t, `{"gpu_renderer": {"operator": "missing"}}`, written["p_missing"])
	var inStored map[string]rule.Predicate
	require.NoError(t, json.Unmarshal([]byte(written["p_in_html_quotes_backslash_non_ascii"]), &inStored))
	for _, c := range fx.Predicates {
		if c.Name == "in_html_quotes_backslash_non_ascii" {
			assert.Equal(t, c.Predicate.Value, inStored[c.Field].Value, "the in value is stored byte for byte")
		}
	}
}

// TestUpsertAutoRules_RepeatedIdentityIsWrittenOnce: two mined rules with
// the same predicates and source flow would make Postgres refuse the whole
// INSERT … ON CONFLICT DO UPDATE ("cannot affect row a second time"); the
// store keeps the first and writes one row. The same predicates under
// another source flow are their own row.
func TestUpsertAutoRules_RepeatedIdentityIsWrittenOnce(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant = "dup-tenant"
	spec := flowFor(t, pool, tenant, "dup-flow", "signup")
	exp := time.Now().Add(time.Hour)
	preds := map[string]rule.Predicate{"gpu_renderer": {Operator: rule.OpMissing}}
	mk := func(desc, flow string) rule.Rule {
		return rule.Rule{Description: desc, Predicates: preds, Action: rule.ActionBlock,
			Priority: 50, ExpirationTime: &exp, SourceFlow: flow}
	}

	before := obs.M.RulesRejected.Get(tenant, spec.Name, "duplicate")
	require.NoError(t, r.UpsertAutoRules(t.Context(), spec, []rule.Rule{
		mk("first", "dup-flow"), mk("second", "dup-flow"), mk("other flow", "dup-flow-2"),
	}))
	assert.Equal(t, before+1, obs.M.RulesRejected.Get(tenant, spec.Name, "duplicate"))

	rows := listRulesByNaturalKey(t, pool, tenant, "signup", preds, "dup-flow")
	require.Len(t, rows, 1)
	var desc string
	require.NoError(t, pool.QueryRow(t.Context(),
		`SELECT description FROM rules WHERE id = $1`, rows[0].ID).Scan(&desc))
	assert.Equal(t, "first", desc, "the first copy is kept")
	assert.Len(t, listRulesByNaturalKey(t, pool, tenant, "signup", preds, "dup-flow-2"), 1)
}

func countTrue(m map[string]bool) int {
	n := 0
	for _, v := range m {
		if v {
			n++
		}
	}
	return n
}

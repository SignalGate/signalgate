package storage

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// manualRule is a valid ManualRule on ip.
func manualRule(ip string) ManualRule {
	return ManualRule{Method: "login", Action: rule.ActionBlock, Priority: 100, Enabled: true, Description: "by hand",
		Predicates: map[string]rule.Predicate{"ip": {Operator: rule.OpEqual, Value: ip}}}
}

// TestRuleAdminStore_Lifecycle: a manual rule is created for a live tenant
// with rule_type manual and no source flow, read back, changed field by
// field (expiry set and removed), soft-deleted (Get then misses it,
// Definitions still shows it with deleted_at), and the engine's load reads
// it while it is live and enabled.
func TestRuleAdminStore_Lifecycle(t *testing.T) {
	pool := freshPool(t, "acme")
	ctx := t.Context()
	s := NewRuleAdminStore(pool)
	rules := &RuleStore{pool: pool}

	in := manualRule("192.0.2.4")
	in.Predicates["timezone"] = rule.Predicate{Operator: rule.OpMissing}
	created, err := s.Create(ctx, "acme", in)
	require.NoError(t, err)
	assert.Equal(t, rule.RuleTypeManual, created.RuleType)
	assert.Equal(t, "", created.SourceFlow)
	assert.Equal(t, "acme", created.TenantID)
	assert.Equal(t, in.Predicates, created.Predicates)
	assert.Nil(t, created.DeletedAt)
	assert.Nil(t, created.ExpirationTime)

	got, err := s.Get(ctx, "acme", created.ID)
	require.NoError(t, err)
	assert.Equal(t, created.Rule, got.Rule)
	live, err := rules.FetchByPartition(ctx, "acme", "login")
	require.NoError(t, err)
	require.Len(t, live, 1)
	assert.Equal(t, created.ID, live[0].ID)

	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	off, prio, allow, desc := false, 7, rule.ActionAllow, "an allow"
	changed, err := s.Update(ctx, "acme", created.ID, RulePatch{Enabled: &off, Priority: &prio, Action: &allow,
		SetExpiresAt: true, ExpiresAt: &exp, Description: &desc})
	require.NoError(t, err)
	assert.False(t, changed.Enabled)
	assert.Equal(t, 7, changed.Priority)
	assert.Equal(t, rule.ActionAllow, changed.Action)
	require.NotNil(t, changed.ExpirationTime)
	assert.True(t, changed.ExpirationTime.Equal(exp))
	assert.Equal(t, "an allow", changed.Description)
	assert.True(t, changed.UpdatedAt.After(created.UpdatedAt) || changed.UpdatedAt.Equal(created.UpdatedAt))
	live, err = rules.FetchByPartition(ctx, "acme", "login")
	require.NoError(t, err)
	assert.Empty(t, live, "a paused rule is not loaded")

	changed, err = s.Update(ctx, "acme", created.ID, RulePatch{SetExpiresAt: true})
	require.NoError(t, err)
	assert.Nil(t, changed.ExpirationTime, "a nil expiry removes it")
	assert.False(t, changed.Enabled, "the other fields stay")
	assert.Equal(t, 7, changed.Priority)

	deleted, err := s.Delete(ctx, "acme", created.ID)
	require.NoError(t, err)
	require.NotNil(t, deleted.DeletedAt)
	_, err = s.Get(ctx, "acme", created.ID)
	assert.ErrorIs(t, err, ErrRuleNotFound)
	_, err = s.Delete(ctx, "acme", created.ID)
	assert.ErrorIs(t, err, ErrRuleNotFound, "a second delete")
	_, err = s.Update(ctx, "acme", created.ID, RulePatch{Enabled: &off})
	assert.ErrorIs(t, err, ErrRuleNotFound, "a deleted rule cannot change")
	defs, err := s.Definitions(ctx, "acme", []string{created.ID})
	require.NoError(t, err)
	require.Len(t, defs, 1)
	assert.NotNil(t, defs[0].DeletedAt, "explain sees a deleted rule")
}

// TestRuleAdminStore_Refusals: a tenant that is not live, an invalid rule,
// an auto rule written, an empty patch and ids that are no UUID.
func TestRuleAdminStore_Refusals(t *testing.T) {
	pool := freshPool(t, "acme", "gone")
	ctx := t.Context()
	s := NewRuleAdminStore(pool)
	_, err := NewTenantStore(pool).Delete(ctx, "gone")
	require.NoError(t, err)

	for _, tenantID := range []string{"nobody", "gone"} {
		_, err := s.Create(ctx, tenantID, manualRule("192.0.2.4"))
		assert.ErrorIs(t, err, ErrTenantNotFound, tenantID)
	}
	for name, in := range map[string]ManualRule{
		"no predicates": {Method: "login", Action: rule.ActionBlock},
		"an unknown field": {Method: "login", Action: rule.ActionBlock,
			Predicates: map[string]rule.Predicate{"nonsense": {Operator: rule.OpEqual, Value: "x"}}},
		"a bad regex": {Method: "login", Action: rule.ActionBlock,
			Predicates: map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpRegex, Value: "("}}},
		"an unknown action": {Method: "login", Action: "notify",
			Predicates: map[string]rule.Predicate{"ip": {Operator: rule.OpEqual, Value: "192.0.2.4"}}},
	} {
		_, err := s.Create(ctx, "acme", in)
		assert.ErrorIs(t, err, ErrInvalidRule, name)
	}

	autoID := insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ruleType: rule.RuleTypeAuto, sourceFlow: "signup"})
	off := false
	_, err = s.Update(ctx, "acme", autoID, RulePatch{Enabled: &off})
	assert.ErrorIs(t, err, ErrRuleAutoReadonly)
	_, err = s.Delete(ctx, "acme", autoID)
	assert.ErrorIs(t, err, ErrRuleAutoReadonly)
	got, err := s.Get(ctx, "acme", autoID)
	require.NoError(t, err, "an auto rule is readable")
	assert.True(t, got.Enabled, "and unchanged")
	assert.Nil(t, got.DeletedAt)

	_, err = s.Update(ctx, "acme", autoID, RulePatch{})
	assert.ErrorIs(t, err, ErrInvalidRule, "an empty patch")
	bad := rule.Action("notify")
	_, err = s.Update(ctx, "acme", autoID, RulePatch{Action: &bad})
	assert.ErrorIs(t, err, ErrInvalidRule)
	for _, id := range []string{"x", "", "00000000-0000-0000-0000-00000000000Z", uuid.NewString(), "'; DROP TABLE rules; --"} {
		_, err := s.Get(ctx, "acme", id)
		assert.ErrorIs(t, err, ErrRuleNotFound, id)
		_, err = s.Update(ctx, "acme", id, RulePatch{Enabled: &off})
		assert.ErrorIs(t, err, ErrRuleNotFound, id)
		_, err = s.Delete(ctx, "acme", id)
		assert.ErrorIs(t, err, ErrRuleNotFound, id)
	}
}

// TestRuleAdminStore_TenantScoped: every by-id statement carries the
// tenant: another tenant's rule is ErrRuleNotFound for every method and
// stays as it was; Definitions and the lists see the tenant's rules only.
func TestRuleAdminStore_TenantScoped(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewRuleAdminStore(pool)
	a, err := s.Create(ctx, "acme", manualRule("192.0.2.4"))
	require.NoError(t, err)
	g, err := s.Create(ctx, "globex", manualRule("192.0.2.5"))
	require.NoError(t, err)

	off := false
	_, err = s.Get(ctx, "globex", a.ID)
	assert.ErrorIs(t, err, ErrRuleNotFound)
	_, err = s.Update(ctx, "globex", a.ID, RulePatch{Enabled: &off})
	assert.ErrorIs(t, err, ErrRuleNotFound)
	_, err = s.Delete(ctx, "globex", a.ID)
	assert.ErrorIs(t, err, ErrRuleNotFound)
	still, err := s.Get(ctx, "acme", a.ID)
	require.NoError(t, err)
	assert.True(t, still.Enabled)

	defs, err := s.Definitions(ctx, "acme", []string{a.ID, g.ID, "not-a-uuid"})
	require.NoError(t, err)
	require.Len(t, defs, 1)
	assert.Equal(t, a.ID, defs[0].ID)
	page, err := s.ListPage(ctx, "acme", RuleFilter{}, nil, 10)
	require.NoError(t, err)
	require.Len(t, page, 1)
	assert.Equal(t, a.ID, page[0].ID)
	manual, err := s.ListManual(ctx, "globex")
	require.NoError(t, err)
	require.Len(t, manual, 1)
	assert.Equal(t, g.ID, manual[0].ID)
}

// TestRuleAdminStore_ListPage: the filters (type, source flow, method,
// active) and keyset pages in (created_at, id) order; soft-deleted rules
// are never listed.
func TestRuleAdminStore_ListPage(t *testing.T) {
	pool := freshPool(t, "acme")
	ctx := t.Context()
	s := NewRuleAdminStore(pool)
	var ids []string
	for i := 0; i < 5; i++ {
		r, err := s.Create(ctx, "acme", manualRule(fmt.Sprintf("192.0.2.%d", i+1)))
		require.NoError(t, err)
		ids = append(ids, r.ID)
	}
	autoLive := insertRule(t, pool, ruleRow{tenant: "acme", method: "signup", ruleType: rule.RuleTypeAuto, sourceFlow: "signup", ip: "198.51.100.1"})
	autoOff := insertRule(t, pool, ruleRow{tenant: "acme", method: "signup", ruleType: rule.RuleTypeAuto, sourceFlow: "signup", ip: "198.51.100.2", disabled: true})
	autoExpired := insertRule(t, pool, ruleRow{tenant: "acme", method: "signup", ruleType: rule.RuleTypeAuto, sourceFlow: "other", ip: "198.51.100.3", expiresIn: -time.Minute})
	insertRule(t, pool, ruleRow{tenant: "acme", method: "signup", ruleType: rule.RuleTypeAuto, sourceFlow: "signup", ip: "198.51.100.4", deleted: true})

	var all []string
	var after *Position
	for {
		page, err := s.ListPage(ctx, "acme", RuleFilter{}, after, 3)
		require.NoError(t, err)
		for _, r := range page {
			all = append(all, r.ID)
		}
		if len(page) < 3 {
			break
		}
		last := page[len(page)-1]
		after = &Position{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	assert.Len(t, all, 8, "every live rule once, the deleted one never")
	assert.Equal(t, ids, all[:5], "in creation order")

	ids2 := func(f RuleFilter) []string {
		t.Helper()
		page, err := s.ListPage(ctx, "acme", f, nil, 100)
		require.NoError(t, err)
		var out []string
		for _, r := range page {
			out = append(out, r.ID)
		}
		return out
	}
	yes, no := true, false
	assert.Equal(t, ids, ids2(RuleFilter{Type: rule.RuleTypeManual}))
	assert.ElementsMatch(t, []string{autoLive, autoOff, autoExpired}, ids2(RuleFilter{Type: rule.RuleTypeAuto}))
	assert.ElementsMatch(t, []string{autoLive, autoOff}, ids2(RuleFilter{Flow: "signup"}))
	assert.ElementsMatch(t, []string{autoLive, autoOff, autoExpired}, ids2(RuleFilter{Method: "signup"}))
	assert.ElementsMatch(t, []string{autoOff, autoExpired}, ids2(RuleFilter{Active: &no}))
	assert.ElementsMatch(t, append(append([]string(nil), ids...), autoLive), ids2(RuleFilter{Active: &yes}))
	assert.Empty(t, ids2(RuleFilter{Type: rule.RuleTypeManual, Method: "signup"}))

	_, err := s.ListPage(ctx, "acme", RuleFilter{}, &Position{ID: "x"}, 3)
	assert.Error(t, err)
	_, err = s.ListPage(ctx, "acme", RuleFilter{}, nil, 0)
	assert.Error(t, err)
}

// TestRuleAdminStore_PredicatesStoredAsMined: a manual rule's predicates are
// stored in the same column form the worker writes (missing without value,
// in as a JSON array), so the engine reads them alike.
func TestRuleAdminStore_PredicatesStoredAsMined(t *testing.T) {
	pool := freshPool(t, "acme")
	ctx := t.Context()
	s := NewRuleAdminStore(pool)
	in := ManualRule{Method: "login", Action: rule.ActionBlock, Priority: 100, Enabled: true, Description: "d",
		Predicates: map[string]rule.Predicate{
			"timezone":   {Operator: rule.OpMissing},
			"gpu_vendor": {Operator: rule.OpIn, Value: `["a","b"]`},
		}}
	r, err := s.Create(ctx, "acme", in)
	require.NoError(t, err)
	var raw string
	require.NoError(t, pool.QueryRow(ctx, `SELECT predicates::text FROM rules WHERE id = $1`, r.ID).Scan(&raw))
	assert.JSONEq(t, `{"timezone":{"operator":"missing"},"gpu_vendor":{"operator":"in","value":"[\"a\",\"b\"]"}}`, raw)
	loaded, err := (&RuleStore{pool: pool}).FetchAllEnabled(ctx)
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	assert.Equal(t, in.Predicates, loaded[0].Predicates)
}

// TestFlowSpecStore_ListPage: keyset pages of one tenant's flows in
// (created_at, name) order, the name compared byte for byte.
func TestFlowSpecStore_ListPage(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)
	names := []string{"b-flow", "a-flow", "c-flow", "a-flow-2"}
	for _, n := range names {
		_, err := s.Create(ctx, "acme", n, true, []byte(`{"method":"`+n+`"}`))
		require.NoError(t, err)
	}
	_, err := s.Create(ctx, "globex", "z-flow", true, []byte(`{}`))
	require.NoError(t, err)
	// Same created_at for two flows: the name decides.
	_, err = pool.Exec(ctx, `UPDATE flow_specs SET created_at = '2030-01-01T00:00:00Z' WHERE tenant_id = 'acme'`)
	require.NoError(t, err)

	var got []string
	var after *Position
	for {
		page, err := s.ListPage(ctx, "acme", after, 3)
		require.NoError(t, err)
		for _, r := range page {
			got = append(got, r.Name)
			assert.Equal(t, "acme", r.TenantID)
		}
		if len(page) < 3 {
			break
		}
		last := page[len(page)-1]
		after = &Position{CreatedAt: last.CreatedAt, ID: last.Name}
	}
	assert.Equal(t, []string{"a-flow", "a-flow-2", "b-flow", "c-flow"}, got)
	_, err = s.ListPage(ctx, "acme", nil, 0)
	assert.Error(t, err)
}

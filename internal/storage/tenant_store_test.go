package storage

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
)

func strPtr(s string) *string { return &s }

// TestTenantStore_CreateGetList: a tenant is created with a fresh public
// collector id, its name (the id when none is given) and its
// invalid_envelope_action (dry_run_block unless given); Get and List read
// the live tenants; an id that exists is ErrTenantExists; input that is not
// a tenant is ErrInvalidTenant and writes nothing.
func TestTenantStore_CreateGetList(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewTenantStore(pool)

	list, err := s.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, list)

	acme, err := s.Create(ctx, TenantCreate{ID: "acme"})
	require.NoError(t, err)
	assert.Equal(t, "acme", acme.ID)
	assert.Equal(t, "acme", acme.Name, "the name defaults to the id")
	assert.Equal(t, tenant.DefaultInvalidEnvelopeAction, acme.InvalidEnvelopeAction)
	assert.True(t, tenant.ValidCollectorID(acme.CollectorID), acme.CollectorID)
	assert.WithinDuration(t, time.Now(), acme.CreatedAt, time.Minute)
	assert.Nil(t, acme.DeletedAt)

	beta, err := s.Create(ctx, TenantCreate{ID: "Beta_2", Name: "Beta Inc.", InvalidEnvelopeAction: rule.ActionBlock})
	require.NoError(t, err)
	assert.Equal(t, "Beta Inc.", beta.Name)
	assert.Equal(t, rule.ActionBlock, beta.InvalidEnvelopeAction)
	assert.NotEqual(t, acme.CollectorID, beta.CollectorID, "every tenant gets its own collector id")

	got, err := s.Get(ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, acme, got)
	_, err = s.Get(ctx, "ACME")
	assert.ErrorIs(t, err, ErrTenantNotFound, "ids are case-sensitive")
	_, err = s.Get(ctx, "nobody")
	assert.ErrorIs(t, err, ErrTenantNotFound)

	list, err = s.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, []string{"Beta_2", "acme"}, []string{list[0].ID, list[1].ID}, "ordered by id, bytewise")

	_, err = s.Create(ctx, TenantCreate{ID: "acme", Name: "again"})
	assert.ErrorIs(t, err, ErrTenantExists)

	for name, in := range map[string]TenantCreate{
		"empty id":          {ID: ""},
		"id with a colon":   {ID: "acme:login"},
		"id too long":       {ID: strings.Repeat("a", 65)},
		"id with a space":   {ID: "a b"},
		"name with a NUL":   {ID: "gamma", Name: "a\x00b"},
		"name too long":     {ID: "gamma", Name: strings.Repeat("n", tenant.MaxNameLength+1)},
		"allow on bad envs": {ID: "gamma", InvalidEnvelopeAction: rule.ActionAllow},
		"unknown action":    {ID: "gamma", InvalidEnvelopeAction: "score"},
	} {
		_, err := s.Create(ctx, in)
		assert.ErrorIs(t, err, ErrInvalidTenant, name)
	}
	list, err = s.List(ctx)
	require.NoError(t, err)
	assert.Len(t, list, 2, "a refused create writes nothing")
}

// TestTenantStore_ListPage: pages of live tenants follow (created_at, id)
// order, the id compared byte by byte, without a gap or a repeat, also when
// tenants share created_at; a deleted tenant is not listed; a page after the
// last tenant is empty; a limit below 1 is refused.
func TestTenantStore_ListPage(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewTenantStore(pool)

	page, err := s.ListPage(ctx, nil, 10)
	require.NoError(t, err)
	assert.Empty(t, page)

	ids := []string{"b", "A", "a", "_x", "Z-1", "gone"}
	for _, id := range ids {
		_, err := s.Create(ctx, TenantCreate{ID: id})
		require.NoError(t, err)
	}
	_, err = s.Delete(ctx, "gone")
	require.NoError(t, err)

	walk := func(limit int) []string {
		t.Helper()
		var got []string
		var after *Position
		for pages := 0; ; pages++ {
			require.Less(t, pages, 20, "the walk does not end")
			page, err := s.ListPage(ctx, after, limit)
			require.NoError(t, err)
			require.LessOrEqual(t, len(page), limit)
			for _, tn := range page {
				got = append(got, tn.ID)
			}
			if len(page) < limit {
				return got
			}
			last := page[len(page)-1]
			after = &Position{CreatedAt: last.CreatedAt, ID: last.ID}
		}
	}
	for _, limit := range []int{1, 2, 5, 50} {
		assert.Equal(t, []string{"b", "A", "a", "_x", "Z-1"}, walk(limit), "limit %d: creation order, no deleted tenant", limit)
	}

	// Ties on created_at are ordered by id, byte by byte.
	_, err = pool.Exec(ctx, `UPDATE tenants SET created_at = '2030-01-01T00:00:00Z'`)
	require.NoError(t, err)
	for _, limit := range []int{1, 2, 3, 50} {
		assert.Equal(t, []string{"A", "Z-1", "_x", "a", "b"}, walk(limit), "tied created_at, limit %d", limit)
	}

	all, err := s.ListPage(ctx, nil, 50)
	require.NoError(t, err)
	last := all[len(all)-1]
	page, err = s.ListPage(ctx, &Position{CreatedAt: last.CreatedAt, ID: last.ID}, 10)
	require.NoError(t, err)
	assert.Empty(t, page, "nothing after the last tenant")
	_, err = s.ListPage(ctx, nil, 0)
	assert.Error(t, err, "a limit below 1")
}

// TestTenantStore_Update changes the name and the invalid_envelope_action
// of a live tenant only.
func TestTenantStore_Update(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewTenantStore(pool)
	acme, err := s.Create(ctx, TenantCreate{ID: "acme"})
	require.NoError(t, err)

	block := rule.ActionBlock
	got, err := s.Update(ctx, "acme", TenantPatch{InvalidEnvelopeAction: &block})
	require.NoError(t, err)
	assert.Equal(t, rule.ActionBlock, got.InvalidEnvelopeAction)
	assert.Equal(t, "acme", got.Name)
	assert.Equal(t, acme.CollectorID, got.CollectorID, "the collector id never changes")

	got, err = s.Update(ctx, "acme", TenantPatch{Name: strPtr("Acme Ltd")})
	require.NoError(t, err)
	assert.Equal(t, "Acme Ltd", got.Name)
	assert.Equal(t, rule.ActionBlock, got.InvalidEnvelopeAction, "a patch keeps what it does not name")

	shadow := rule.ActionDryRunBlock
	got, err = s.Update(ctx, "acme", TenantPatch{Name: strPtr(""), InvalidEnvelopeAction: &shadow})
	require.NoError(t, err)
	assert.Equal(t, "acme", got.Name, "an empty name is the id")
	assert.Equal(t, rule.ActionDryRunBlock, got.InvalidEnvelopeAction)

	allow := rule.ActionAllow
	_, err = s.Update(ctx, "acme", TenantPatch{InvalidEnvelopeAction: &allow})
	assert.ErrorIs(t, err, ErrInvalidTenant)
	_, err = s.Update(ctx, "acme", TenantPatch{Name: strPtr("bad\nname")})
	assert.ErrorIs(t, err, ErrInvalidTenant)
	_, err = s.Update(ctx, "acme", TenantPatch{})
	assert.ErrorIs(t, err, ErrInvalidTenant, "an empty patch")
	_, err = s.Update(ctx, "nobody", TenantPatch{Name: strPtr("x")})
	assert.ErrorIs(t, err, ErrTenantNotFound)

	_, err = s.Delete(ctx, "acme")
	require.NoError(t, err)
	_, err = s.Update(ctx, "acme", TenantPatch{Name: strPtr("ghost")})
	assert.ErrorIs(t, err, ErrTenantNotFound, "a deleted tenant is not updated")
}

// TestTenantStore_DeletedIDsAreNeverReused: a deleted tenant is gone from
// Get and List but keeps its row, so neither its id nor its collector id is
// handed out again. A fresh collector id that is already taken (here: the
// deleted tenant's) is replaced by another one; a source that keeps
// returning taken ids fails the create instead of looping.
func TestTenantStore_DeletedIDsAreNeverReused(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewTenantStore(pool)
	acme, err := s.Create(ctx, TenantCreate{ID: "acme"})
	require.NoError(t, err)

	del, err := s.Delete(ctx, "acme")
	require.NoError(t, err)
	require.NotNil(t, del.Tenant.DeletedAt)
	assert.Equal(t, acme.CollectorID, del.Tenant.CollectorID)

	_, err = s.Get(ctx, "acme")
	assert.ErrorIs(t, err, ErrTenantNotFound)
	list, err := s.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, list)
	_, err = s.Delete(ctx, "acme")
	assert.ErrorIs(t, err, ErrTenantNotFound, "a second delete")

	_, err = s.Create(ctx, TenantCreate{ID: "acme"})
	assert.ErrorIs(t, err, ErrTenantExists, "a deleted id is never created again")

	fresh, err := tenant.NewCollectorID()
	require.NoError(t, err)
	calls := 0
	s.newCollectorID = func() (string, error) {
		calls++
		if calls == 1 {
			return acme.CollectorID, nil // the deleted tenant's
		}
		return fresh, nil
	}
	beta, err := s.Create(ctx, TenantCreate{ID: "beta"})
	require.NoError(t, err)
	assert.Equal(t, 2, calls, "the taken collector id was replaced")
	assert.Equal(t, fresh, beta.CollectorID)

	calls = 0
	s.newCollectorID = func() (string, error) { calls++; return beta.CollectorID, nil }
	_, err = s.Create(ctx, TenantCreate{ID: "gamma"})
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrTenantExists), "a taken collector id is not a taken tenant id: %v", err)
	assert.Equal(t, collectorIDAttempts, calls)
	_, err = s.Get(ctx, "gamma")
	assert.ErrorIs(t, err, ErrTenantNotFound)

	s.newCollectorID = func() (string, error) { return "not-a-collector-id", nil }
	_, err = s.Create(ctx, TenantCreate{ID: "gamma"})
	assert.Error(t, err, "a malformed generated id is refused before the insert")
	s.newCollectorID = func() (string, error) { return "", errors.New("no entropy") }
	_, err = s.Create(ctx, TenantCreate{ID: "gamma"})
	assert.ErrorContains(t, err, "no entropy")
}

// TestTenantStore_DeleteCascades: in one transaction the delete revokes the
// tenant's active keys, removes its flows with their previews and
// soft-deletes its live rules, auto and manual; another tenant's rows are
// untouched, the rule sync no longer loads the tenant's rules, and no key or
// flow can be added to the deleted tenant.
func TestTenantStore_DeleteCascades(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	tenants := NewTenantStore(pool)
	keys := NewAPIKeyStore(pool)
	flows := NewFlowSpecStore(pool)
	previews := NewFlowPreviewStore(pool)
	rules := &RuleStore{pool: pool}
	for _, id := range []string{"acme", "globex"} {
		_, err := tenants.Create(ctx, TenantCreate{ID: id})
		require.NoError(t, err)
	}

	for _, k := range []struct{ tenant, label string }{{"acme", "a1"}, {"acme", "a2"}, {"acme", "a3"}, {"globex", "g1"}} {
		_, err := keys.Create(ctx, k.tenant, k.label, keyHash(k.label), "sgk_"+k.label, nil)
		require.NoError(t, err)
	}
	a3, err := keys.FindByHash(ctx, keyHash("a3"))
	require.NoError(t, err)
	require.NoError(t, keys.Revoke(ctx, "acme", a3.ID))

	for _, f := range []struct{ tenant, name string }{{"acme", "signup"}, {"acme", "login"}, {"globex", "signup"}} {
		previewFlow(t, pool, f.tenant, f.name, true)
		key := flowspec.FlowKey{TenantID: f.tenant, Name: f.name}
		_, err := previews.Request(ctx, f.tenant, f.name, previewBuilder(key, ``))
		require.NoError(t, err)
	}

	acmeAuto := insertRule(t, pool, ruleRow{tenant: "acme", method: "signup", ruleType: "auto", sourceFlow: "signup", ip: "203.0.113.1"})
	acmeManual := insertRule(t, pool, ruleRow{tenant: "acme", method: "signup", ip: "203.0.113.2"})
	acmeDisabled := insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ip: "203.0.113.3", disabled: true})
	acmeGone := insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ruleType: "auto", sourceFlow: "login", ip: "203.0.113.4", deleted: true})
	_, goneUpdatedAt := ruleState(t, pool, acmeGone)
	globexRule := insertRule(t, pool, ruleRow{tenant: "globex", method: "signup", ruleType: "auto", sourceFlow: "signup", ip: "203.0.113.1"})

	del, err := tenants.Delete(ctx, "acme")
	require.NoError(t, err)
	assert.EqualValues(t, 2, del.KeysRevoked, "the two active keys")
	assert.EqualValues(t, 2, del.FlowsDeleted)
	assert.EqualValues(t, 3, del.RulesDeleted, "the live rules, the disabled manual one included")
	assert.Equal(t, "acme", del.Tenant.ID)

	for _, label := range []string{"a1", "a2", "a3"} {
		k, err := keys.FindByHash(ctx, keyHash(label))
		require.NoError(t, err)
		assert.Equal(t, "revoked", k.Status, label)
		assert.NotNil(t, k.RevokedAt, label)
	}
	g1, err := keys.FindByHash(ctx, keyHash("g1"))
	require.NoError(t, err)
	assert.Equal(t, "active", g1.Status)

	remaining, err := flows.List(ctx, ListFilter{})
	require.NoError(t, err)
	require.Len(t, remaining, 1)
	assert.Equal(t, "globex", remaining[0].TenantID)
	_, err = previews.Get(ctx, "acme", "signup")
	assert.ErrorIs(t, err, ErrFlowNotFound, "the previews go with the flows")
	_, err = previews.Get(ctx, "globex", "signup")
	assert.NoError(t, err)

	for _, id := range []string{acmeAuto, acmeManual, acmeDisabled} {
		deleted, _ := ruleState(t, pool, id)
		assert.True(t, deleted, "rule %s of the deleted tenant", id)
	}
	_, updatedAt := ruleState(t, pool, acmeGone)
	assert.Equal(t, goneUpdatedAt, updatedAt, "an already deleted rule is not touched again")
	live, err := rules.FetchAllEnabled(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{globexRule}, ids(live))

	_, err = keys.Create(ctx, "acme", "late", keyHash("late"), "sgk_late", nil)
	assert.ErrorIs(t, err, ErrTenantNotFound, "no key for a deleted tenant")
	_, err = flows.Create(ctx, "acme", "late", true, []byte(testSpec))
	assert.ErrorIs(t, err, ErrTenantNotFound, "no flow for a deleted tenant")
	_, err = keys.Create(ctx, "nobody", "k", keyHash("nobody"), "sgk_nobody", nil)
	assert.ErrorIs(t, err, ErrTenantNotFound, "no key for an unknown tenant")
	_, err = flows.Create(ctx, "nobody", "late", true, []byte(testSpec))
	assert.ErrorIs(t, err, ErrTenantNotFound, "no flow for an unknown tenant")
}

// waitBlocked reports whether done stays open for d: the call it belongs to
// is waiting on a lock.
func waitBlocked(done <-chan struct{}, d time.Duration) bool {
	select {
	case <-done:
		return false
	case <-time.After(d):
		return true
	}
}

// TestTenantStore_DeleteAndChildCreatesSerialise: a flow create and a
// tenant delete never leave a flow under a deleted tenant. A create that
// locked the tenant first (lockLiveTenantSQL, held here by an open
// transaction that then inserts its flow) makes the delete wait, and the
// delete then removes the flow. A delete that marked the tenant first (its
// first statement, held here by an open transaction) makes the create
// wait, and the create then sees the tenant deleted and writes nothing.
func TestTenantStore_DeleteAndChildCreatesSerialise(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	tenants := NewTenantStore(pool)
	flows := NewFlowSpecStore(pool)
	const hold = 300 * time.Millisecond

	// The create holds the tenant lock first.
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var id string
	require.NoError(t, tx.QueryRow(ctx, lockLiveTenantSQL, "acme").Scan(&id))
	deleted := make(chan struct{})
	var del *TenantDeletion
	var delErr error
	go func() { defer close(deleted); del, delErr = tenants.Delete(ctx, "acme") }()
	assert.True(t, waitBlocked(deleted, hold), "the delete waits for the create's lock")
	_, err = tx.Exec(ctx, `INSERT INTO flow_specs (tenant_id, name, spec) VALUES ('acme', 'racing', '{}')`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	<-deleted
	require.NoError(t, delErr)
	assert.EqualValues(t, 1, del.FlowsDeleted, "the delete removes the flow committed before it went on")
	_, err = flows.Get(ctx, "acme", "racing")
	assert.ErrorIs(t, err, ErrFlowNotFound)

	// The delete marks the tenant first.
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx2.Rollback(ctx) }()
	_, err = tx2.Exec(ctx, `UPDATE tenants SET deleted_at = now() WHERE id = 'globex' AND deleted_at IS NULL`)
	require.NoError(t, err)
	created := make(chan struct{})
	var createErr error
	go func() {
		defer close(created)
		_, createErr = flows.Create(ctx, "globex", "racing", true, []byte(testSpec))
	}()
	assert.True(t, waitBlocked(created, hold), "the create waits for the delete's row lock")
	require.NoError(t, tx2.Commit(ctx))
	<-created
	assert.ErrorIs(t, createErr, ErrTenantNotFound, "the create sees the committed delete")
	var n int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM flow_specs WHERE tenant_id = 'globex'`).Scan(&n))
	assert.Zero(t, n)

	// lockLiveTenant on its own: a deleted or unknown tenant is not found.
	for _, id := range []string{"globex", "nobody"} {
		err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return lockLiveTenant(ctx, tx, id) })
		assert.ErrorIs(t, err, ErrTenantNotFound, id)
	}
}

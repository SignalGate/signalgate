package storage

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// ruleRow is a rules row to insert directly, bypassing the worker's UPSERT.
type ruleRow struct {
	tenant, method, ruleType, sourceFlow, ip string
	action                                   string
	disabled, deleted                        bool
	expiresIn                                time.Duration // 0: no expiration time
}

// insertRule inserts r and returns its id.
func insertRule(t *testing.T, pool *pgxpool.Pool, r ruleRow) string {
	t.Helper()
	if r.action == "" {
		r.action = "block"
	}
	if r.ruleType == "" {
		r.ruleType = rule.RuleTypeManual
	}
	if r.ip == "" {
		r.ip = "203.0.113.1"
	}
	preds, err := json.Marshal(map[string]map[string]string{"ip": {"operator": "equal", "value": r.ip}})
	require.NoError(t, err)
	var exp *time.Time
	if r.expiresIn != 0 {
		e := time.Now().Add(r.expiresIn)
		exp = &e
	}
	var deletedAt *time.Time
	if r.deleted {
		d := time.Now().Add(-time.Hour)
		deletedAt = &d
	}
	var id string
	err = pool.QueryRow(t.Context(),
		`INSERT INTO rules (tenant_id, method, rule_type, source_flow, description,
		                    predicates, action, priority, enabled, expiration_time, deleted_at)
		 VALUES ($1, $2, $3, $4, 'test rule', $5, $6, 10, $7, $8, $9)
		 RETURNING id`,
		r.tenant, r.method, r.ruleType, r.sourceFlow, preds, r.action, !r.disabled, exp, deletedAt,
	).Scan(&id)
	require.NoError(t, err, "insert rule")
	return id
}

// ruleState reads the soft-delete state of one rule.
func ruleState(t *testing.T, pool *pgxpool.Pool, id string) (deleted bool, updatedAt time.Time) {
	t.Helper()
	var deletedAt *time.Time
	require.NoError(t, pool.QueryRow(t.Context(),
		`SELECT deleted_at, updated_at FROM rules WHERE id = $1`, id,
	).Scan(&deletedAt, &updatedAt))
	return deletedAt != nil, updatedAt
}

const testSpec = `{"name":"checkout-guard","method":"checkout","strategy":"eclat"}`

// TestFlowSpecStore_DeleteCascade: deleting a flow soft-deletes exactly the
// auto-rules it emitted for its own tenant, then removes the flow row.
// Untouched: another tenant's flow of the same name and its rules, the same
// tenant's other flows' rules, and manual rules that carry the flow's name.
// A second delete is a no-op, and a delete of a flow that no longer exists
// still tombstones its orphaned auto-rules.
func TestFlowSpecStore_DeleteCascade(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	flows := NewFlowSpecStore(pool)
	rules := &RuleStore{pool: pool}

	const flow = "checkout-guard"
	for _, k := range []struct{ tenant, name string }{{"acme", flow}, {"acme", "other-flow"}, {"globex", flow}} {
		_, err := flows.Create(ctx, k.tenant, k.name, true, []byte(testSpec))
		require.NoError(t, err)
	}

	gone1 := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: flow, ip: "203.0.113.1"})
	gone2 := insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ruleType: "auto", sourceFlow: flow, ip: "203.0.113.2"})
	alreadyDeleted := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: flow, ip: "203.0.113.3", deleted: true})
	manual := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: rule.RuleTypeManual, sourceFlow: flow, ip: "203.0.113.4"})
	otherFlow := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "other-flow", ip: "203.0.113.5"})
	otherTenant := insertRule(t, pool, ruleRow{tenant: "globex", method: "checkout", ruleType: "auto", sourceFlow: flow, ip: "203.0.113.1"})

	_, beforeUpdate := ruleState(t, pool, gone1)
	existed, autoDeleted, err := flows.Delete(ctx, "acme", flow)
	require.NoError(t, err)
	assert.True(t, existed)
	assert.EqualValues(t, 2, autoDeleted, "only the two live auto-rules of acme's flow are soft-deleted")

	for _, id := range []string{gone1, gone2} {
		deleted, updatedAt := ruleState(t, pool, id)
		assert.True(t, deleted, "rule %s of the deleted flow must be soft-deleted", id)
		if id == gone1 {
			assert.True(t, updatedAt.After(beforeUpdate), "the cascade bumps updated_at")
		}
	}
	for _, id := range []string{manual, otherFlow, otherTenant} {
		deleted, _ := ruleState(t, pool, id)
		assert.False(t, deleted, "rule %s is outside the cascade", id)
	}
	deleted, _ := ruleState(t, pool, alreadyDeleted)
	assert.True(t, deleted)

	_, err = flows.Get(ctx, "acme", flow)
	assert.ErrorIs(t, err, ErrFlowNotFound, "the flow row is hard-deleted")
	_, err = flows.Get(ctx, "acme", "other-flow")
	assert.NoError(t, err)
	_, err = flows.Get(ctx, "globex", flow)
	assert.NoError(t, err, "another tenant's flow of the same name stays")

	// The rule sync no longer sees the soft-deleted rules.
	live, err := rules.FetchAllEnabled(ctx)
	require.NoError(t, err)
	var liveIDs []string
	for _, r := range live {
		liveIDs = append(liveIDs, r.ID)
	}
	assert.ElementsMatch(t, []string{manual, otherFlow, otherTenant}, liveIDs)

	// Idempotent: the flow is gone and its rules are already tombstoned.
	existed, autoDeleted, err = flows.Delete(ctx, "acme", flow)
	require.NoError(t, err)
	assert.False(t, existed)
	assert.EqualValues(t, 0, autoDeleted)

	// Orphaned auto-rules of a flow without a row are tombstoned too.
	orphan := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "removed-flow"})
	existed, autoDeleted, err = flows.Delete(ctx, "acme", "removed-flow")
	require.NoError(t, err)
	assert.False(t, existed)
	assert.EqualValues(t, 1, autoDeleted)
	deleted, _ = ruleState(t, pool, orphan)
	assert.True(t, deleted)
}

// TestFlowSpecStore_CRUD covers the admin write path against the baseline
// schema: every statement's column list must exist there.
func TestFlowSpecStore_CRUD(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)

	created, err := s.Create(ctx, "acme", "checkout-guard", true, []byte(testSpec))
	require.NoError(t, err)
	assert.Equal(t, "acme", created.TenantID)
	assert.Equal(t, "checkout-guard", created.Name)
	assert.True(t, created.Enabled)
	assert.JSONEq(t, testSpec, string(created.Spec))
	assert.False(t, created.CreatedAt.IsZero())
	assert.Nil(t, created.LastRunAt)
	assert.Nil(t, created.LastRunStatus)
	assert.Nil(t, created.LastError)
	assert.Nil(t, created.LastRunMetrics, "a flow that never ran has no metrics")

	_, err = s.Create(ctx, "acme", "checkout-guard", false, []byte(testSpec))
	assert.ErrorIs(t, err, ErrFlowNameTaken)
	_, err = s.Create(ctx, "globex", "checkout-guard", false, []byte(testSpec))
	assert.NoError(t, err, "the name is unique per tenant only")
	_, err = s.Create(ctx, "acme", "a-first", false, []byte(testSpec))
	require.NoError(t, err)

	_, err = s.Get(ctx, "acme", "missing")
	assert.ErrorIs(t, err, ErrFlowNotFound)

	// The worker's run status is read back through every query.
	_, err = pool.Exec(ctx,
		`UPDATE flow_specs SET last_run_at = now(), last_run_status = 'ok', last_error = NULL,
		        last_run_metrics = '{"rows_total": 42}'
		  WHERE tenant_id = 'acme' AND name = 'checkout-guard'`)
	require.NoError(t, err)
	got, err := s.Get(ctx, "acme", "checkout-guard")
	require.NoError(t, err)
	require.NotNil(t, got.LastRunAt)
	require.NotNil(t, got.LastRunStatus)
	assert.Equal(t, "ok", *got.LastRunStatus)
	assert.JSONEq(t, `{"rows_total": 42}`, string(got.LastRunMetrics))

	list, err := s.List(ctx, ListFilter{TenantID: "acme"})
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, "a-first", list[0].Name, "ordered by name")
	assert.Equal(t, "checkout-guard", list[1].Name)
	assert.NotNil(t, list[1].LastRunMetrics)

	enabled := true
	list, err = s.List(ctx, ListFilter{TenantID: "acme", Enabled: &enabled})
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "checkout-guard", list[0].Name)

	all, err := s.List(ctx, ListFilter{})
	require.NoError(t, err)
	assert.Len(t, all, 3)

	const newSpec = `{"name":"checkout-guard","method":"checkout","strategy":"cube"}`
	time.Sleep(5 * time.Millisecond) // updated_at must move past created_at
	write, err := s.Update(ctx, "acme", "checkout-guard", false, []byte(newSpec), false)
	require.NoError(t, err)
	updated := write.Row
	assert.False(t, updated.Enabled)
	assert.JSONEq(t, newSpec, string(updated.Spec))
	assert.True(t, updated.UpdatedAt.After(created.UpdatedAt))
	assert.True(t, created.CreatedAt.Equal(updated.CreatedAt), "created_at never changes")
	_, err = s.Update(ctx, "acme", "missing", true, []byte(newSpec), false)
	assert.ErrorIs(t, err, ErrFlowNotFound)

	patched, err := s.Patch(ctx, "acme", "checkout-guard", FlowPatch{Enabled: boolPtr(true)})
	require.NoError(t, err)
	assert.True(t, patched.Row.Enabled)
	assert.JSONEq(t, newSpec, string(patched.Row.Spec), "PATCH {enabled} leaves the spec alone")
	assert.False(t, patched.ActionChanged)
	assert.Empty(t, patched.Methods)
	_, err = s.Patch(ctx, "globex", "missing", FlowPatch{Enabled: boolPtr(true)})
	assert.ErrorIs(t, err, ErrFlowNotFound)

	// Tenant scoping of the by-name writes: globex's flow is unchanged.
	other, err := s.Get(ctx, "globex", "checkout-guard")
	require.NoError(t, err)
	assert.False(t, other.Enabled)
	assert.JSONEq(t, testSpec, string(other.Spec))

	assert.NoError(t, s.Ping(ctx))
}

// TestFlowSpecStore_CancelledContext: a PG error that is not a known
// condition is wrapped, not mapped to a store sentinel.
func TestFlowSpecStore_CancelledContext(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	s := NewFlowSpecStore(pool)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := s.Get(ctx, "acme", "checkout-guard")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrFlowNotFound))
	_, _, err = s.Delete(ctx, "acme", "checkout-guard")
	assert.Error(t, err)
}

// TestFlowSpecStore_UpdateKeepsTheMethod: method is fixed at create. An
// Update whose spec names another method is refused with a
// *MethodChangedError (errors.Is ErrFlowMethodImmutable) carrying both
// methods, and the row is left exactly as it was.
func TestFlowSpecStore_UpdateKeepsTheMethod(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)

	const stored = `{"name":"guard","method":"checkout","target_method":"checkout_paid","priority":20}`
	created, err := s.Create(ctx, "acme", "guard", true, []byte(stored))
	require.NoError(t, err)

	_, err = s.Update(ctx, "acme", "guard", false, []byte(`{"name":"guard","method":"login","target_method":"checkout_paid"}`), false)
	require.ErrorIs(t, err, ErrFlowMethodImmutable)
	var changed *MethodChangedError
	require.ErrorAs(t, err, &changed)
	assert.Equal(t, MethodChangedError{Stored: "checkout", Requested: "login"}, *changed)

	got, err := s.Get(ctx, "acme", "guard")
	require.NoError(t, err)
	assert.True(t, got.Enabled, "a refused update writes nothing")
	assert.JSONEq(t, stored, string(got.Spec))
	assert.True(t, got.UpdatedAt.Equal(created.UpdatedAt))

	// The same method (with any other change) is accepted.
	_, err = s.Update(ctx, "acme", "guard", true, []byte(`{"name":"guard","method":"checkout","target_method":"purchase"}`), false)
	require.NoError(t, err)

	// A spec that is not a JSON object never reaches Postgres.
	_, err = s.Update(ctx, "acme", "guard", true, []byte(`[1]`), false)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrFlowMethodImmutable))
}

// TestFlowSpecStore_EnabledAtMovesOnEnable: enabled_at (the worker's fast
// first tick) is set at create and moves to now only when a row goes from
// paused to enabled, through Patch or Update; staying enabled, pausing and
// other edits leave it alone.
func TestFlowSpecStore_EnabledAtMovesOnEnable(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)
	enabledAt := func() time.Time {
		t.Helper()
		var at time.Time
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT enabled_at FROM flow_specs WHERE tenant_id = 'acme' AND name = 'guard'`).Scan(&at))
		return at
	}
	const spec = `{"name":"guard","method":"checkout","target_method":"checkout_paid"}`

	_, err := s.Create(ctx, "acme", "guard", true, []byte(spec))
	require.NoError(t, err)
	atCreate := enabledAt()

	steps := []struct {
		name  string
		do    func() error
		moves bool
	}{
		{"patch enabled while enabled", func() error { _, err := s.Patch(ctx, "acme", "guard", FlowPatch{Enabled: boolPtr(true)}); return err }, false},
		{"update while enabled", func() error { _, err := s.Update(ctx, "acme", "guard", true, []byte(spec), false); return err }, false},
		{"pause", func() error { _, err := s.Patch(ctx, "acme", "guard", FlowPatch{Enabled: boolPtr(false)}); return err }, false},
		{"enable through patch", func() error { _, err := s.Patch(ctx, "acme", "guard", FlowPatch{Enabled: boolPtr(true)}); return err }, true},
		{"pause through update", func() error { _, err := s.Update(ctx, "acme", "guard", false, []byte(spec), false); return err }, false},
		{"enable through update", func() error { _, err := s.Update(ctx, "acme", "guard", true, []byte(spec), false); return err }, true},
	}
	last := atCreate
	for _, st := range steps {
		time.Sleep(5 * time.Millisecond)
		require.NoError(t, st.do(), st.name)
		now := enabledAt()
		if st.moves {
			assert.True(t, now.After(last), "%s: enabled_at moves", st.name)
		} else {
			assert.True(t, now.Equal(last), "%s: enabled_at stays", st.name)
		}
		last = now
	}
}

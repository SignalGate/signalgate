package storage

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// The immediate action change (ARCHITECTURE 3.16): PATCH {action}, and
// a PUT whose action differs, rewrite spec.action and then the action of the
// flow's live auto rules in one transaction, report the methods of the rules
// they changed, and refuse a change to block while the last run is
// guard_tripped unless forced.

func boolPtr(b bool) *bool { return &b }

func actionPtr(a rule.Action) *rule.Action { return &a }

// guardSpec is a stored flow spec with the given action.
func guardSpec(action rule.Action) []byte {
	return []byte(`{"name":"guard","method":"checkout","target_method":"checkout_paid","priority":20,"action":"` + string(action) + `"}`)
}

// ruleAction reads one rule's action.
func ruleAction(t *testing.T, pool *pgxpool.Pool, id string) string {
	t.Helper()
	var a string
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT action FROM rules WHERE id = $1`, id).Scan(&a))
	return a
}

// storedAction reads spec.action of one flow row.
func storedAction(t *testing.T, pool *pgxpool.Pool, tenant, name string) string {
	t.Helper()
	var a string
	require.NoError(t, pool.QueryRow(t.Context(),
		`SELECT spec->>'action' FROM flow_specs WHERE tenant_id = $1 AND name = $2`, tenant, name).Scan(&a))
	return a
}

// TestFlowSpecStore_PatchActionRewritesLiveRules: the action reaches exactly
// the live auto rules of the flow's tenant and source flow, and the write
// reports how many changed and their methods. Untouched: a rule that has the
// action already, a soft-deleted rule, a manual rule carrying the flow's
// name, another flow's rule and another tenant's rule of the same flow name.
// A second identical PATCH changes nothing.
func TestFlowSpecStore_PatchActionRewritesLiveRules(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)
	for _, k := range []struct{ tenant, name string }{{"acme", "guard"}, {"acme", "other-flow"}, {"globex", "guard"}} {
		_, err := s.Create(ctx, k.tenant, k.name, true, guardSpec(rule.ActionDryRunBlock))
		require.NoError(t, err)
	}
	created, err := s.Get(ctx, "acme", "guard")
	require.NoError(t, err)

	shadow := func(r ruleRow) string { r.action = "dry_run_block"; return insertRule(t, pool, r) }
	live1 := shadow(ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "guard", ip: "203.0.113.1"})
	live2 := shadow(ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "guard", ip: "203.0.113.2"})
	otherMethod := shadow(ruleRow{tenant: "acme", method: "login", ruleType: "auto", sourceFlow: "guard", ip: "203.0.113.3"})
	already := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "guard", ip: "203.0.113.4", action: "block"})
	deleted := shadow(ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "guard", ip: "203.0.113.5", deleted: true})
	manual := shadow(ruleRow{tenant: "acme", method: "checkout", ruleType: rule.RuleTypeManual, sourceFlow: "guard", ip: "203.0.113.6"})
	otherFlow := shadow(ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "other-flow", ip: "203.0.113.7"})
	otherTenant := shadow(ruleRow{tenant: "globex", method: "checkout", ruleType: "auto", sourceFlow: "guard", ip: "203.0.113.1"})

	time.Sleep(5 * time.Millisecond)
	w, err := s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionBlock)})
	require.NoError(t, err)
	assert.True(t, w.ActionChanged)
	assert.EqualValues(t, 3, w.RulesUpdated)
	assert.Equal(t, []string{"checkout", "login"}, w.Methods, "sorted, distinct")
	assert.True(t, w.Row.Enabled, "PATCH {action} leaves enabled alone")
	assert.True(t, w.Row.UpdatedAt.After(created.UpdatedAt))
	var spec map[string]any
	require.NoError(t, json.Unmarshal(w.Row.Spec, &spec))
	assert.Equal(t, map[string]any{"name": "guard", "method": "checkout", "target_method": "checkout_paid",
		"priority": float64(20), "action": "block"}, spec, "only spec.action changes")

	for _, id := range []string{live1, live2, otherMethod, already} {
		assert.Equal(t, "block", ruleAction(t, pool, id), "rule %s of the flow is live", id)
	}
	for _, id := range []string{deleted, manual, otherFlow, otherTenant} {
		assert.Equal(t, "dry_run_block", ruleAction(t, pool, id), "rule %s is outside the flow's live auto rules", id)
	}
	assert.Equal(t, "dry_run_block", storedAction(t, pool, "globex", "guard"))
	assert.Equal(t, "dry_run_block", storedAction(t, pool, "acme", "other-flow"))

	w, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionBlock)})
	require.NoError(t, err)
	assert.False(t, w.ActionChanged)
	assert.Zero(t, w.RulesUpdated)
	assert.Empty(t, w.Methods)

	// Rolling back reaches the same rules.
	w, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionDryRunBlock)})
	require.NoError(t, err)
	assert.EqualValues(t, 4, w.RulesUpdated)
	assert.Equal(t, []string{"checkout", "login"}, w.Methods)

	_, err = s.Patch(ctx, "acme", "missing", FlowPatch{Action: actionPtr(rule.ActionBlock)})
	assert.ErrorIs(t, err, ErrFlowNotFound)
}

// TestFlowSpecStore_PatchActionOnAPausedFlow: an action change applies to a
// paused flow's live rules too (the rules a worker that is not running has
// not cascaded yet), and enabled and action change together in one PATCH.
func TestFlowSpecStore_PatchActionOnAPausedFlow(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)
	_, err := s.Create(ctx, "acme", "guard", false, guardSpec(rule.ActionBlock))
	require.NoError(t, err)
	id := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "guard", action: "block"})

	w, err := s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionDryRunBlock)})
	require.NoError(t, err)
	assert.False(t, w.Row.Enabled)
	assert.Equal(t, "dry_run_block", ruleAction(t, pool, id))

	w, err = s.Patch(ctx, "acme", "guard", FlowPatch{Enabled: boolPtr(true), Action: actionPtr(rule.ActionBlock)})
	require.NoError(t, err)
	assert.True(t, w.Row.Enabled)
	assert.Equal(t, "block", storedAction(t, pool, "acme", "guard"))
	assert.Equal(t, "block", ruleAction(t, pool, id))
	assert.Equal(t, []string{"checkout"}, w.Methods)
}

// TestFlowSpecStore_PatchRefusesBadInput: nothing to change, or an action a
// flow cannot have, is refused before any statement.
func TestFlowSpecStore_PatchRefusesBadInput(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)
	_, err := s.Create(ctx, "acme", "guard", true, guardSpec(rule.ActionDryRunBlock))
	require.NoError(t, err)

	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{})
	assert.Error(t, err)
	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionAllow)})
	assert.Error(t, err)
	assert.False(t, errors.Is(err, ErrFlowNotFound))
	assert.Equal(t, "dry_run_block", storedAction(t, pool, "acme", "guard"))
}

// TestFlowSpecStore_GuardTrippedRefusesGoLive: while the last run is
// guard_tripped, a change to block is a *GuardTrippedError carrying the
// stored reason, with nothing written, through PATCH (even when the flow is
// at block already: the request is a go-live) and through a PUT that changes
// the action. A rollback, an enable and a PUT that keeps the action are
// allowed; force lets the go-live through.
func TestFlowSpecStore_GuardTrippedRefusesGoLive(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)
	_, err := s.Create(ctx, "acme", "guard", true, guardSpec(rule.ActionDryRunBlock))
	require.NoError(t, err)
	id := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "guard", action: "dry_run_block"})
	const reason = "blast-radius guard: base_conversion 0 is below conversion_threshold 0.005"
	_, err = pool.Exec(ctx,
		`UPDATE flow_specs SET last_run_status = 'guard_tripped', last_error = $1, last_run_at = now()
		  WHERE tenant_id = 'acme' AND name = 'guard'`, reason)
	require.NoError(t, err)
	before, err := s.Get(ctx, "acme", "guard")
	require.NoError(t, err)

	refused := func(what string, err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrGuardTripped, what)
		var gt *GuardTrippedError
		require.ErrorAs(t, err, &gt, what)
		assert.Equal(t, reason, gt.LastError, what)
		after, err := s.Get(ctx, "acme", "guard")
		require.NoError(t, err)
		assert.True(t, after.UpdatedAt.Equal(before.UpdatedAt), "%s: nothing written", what)
		assert.Equal(t, "dry_run_block", ruleAction(t, pool, id), "%s: the rules keep their action", what)
	}
	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionBlock)})
	refused("PATCH block", err)
	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Enabled: boolPtr(true), Action: actionPtr(rule.ActionBlock)})
	refused("PATCH enabled and block", err)
	_, err = s.Update(ctx, "acme", "guard", true, guardSpec(rule.ActionBlock), false)
	refused("PUT changing the action to block", err)

	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionDryRunBlock)})
	require.NoError(t, err, "a rollback is always allowed")
	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Enabled: boolPtr(true)})
	require.NoError(t, err, "PATCH {enabled} is not a go-live")
	_, err = s.Update(ctx, "acme", "guard", true, guardSpec(rule.ActionDryRunBlock), false)
	require.NoError(t, err, "a PUT that keeps the action is not a go-live")

	w, err := s.Update(ctx, "acme", "guard", true, guardSpec(rule.ActionBlock), true)
	require.NoError(t, err, "forced PUT")
	assert.True(t, w.ActionChanged)
	assert.Equal(t, []string{"checkout"}, w.Methods)
	assert.Equal(t, "block", ruleAction(t, pool, id))

	// At block already and still tripped: a PATCH block is a go-live request
	// and is refused unless forced; a PUT that keeps block is not.
	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionBlock)})
	require.ErrorIs(t, err, ErrGuardTripped)
	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionBlock), Force: true})
	require.NoError(t, err)
	_, err = s.Update(ctx, "acme", "guard", true, guardSpec(rule.ActionBlock), false)
	require.NoError(t, err)

	// Once a run passes, going live needs no force.
	_, err = pool.Exec(ctx, `UPDATE flow_specs SET last_run_status = 'ok', last_error = '' WHERE tenant_id = 'acme' AND name = 'guard'`)
	require.NoError(t, err)
	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionDryRunBlock)})
	require.NoError(t, err)
	_, err = s.Patch(ctx, "acme", "guard", FlowPatch{Action: actionPtr(rule.ActionBlock)})
	require.NoError(t, err)
}

// TestFlowSpecStore_UpdateActionChange: a PUT whose action differs from the
// stored one rewrites the flow's live rules in the same transaction; a PUT
// that keeps the action touches no rule, even one whose action is out of
// line, and other fields (priority included) never reach the rules here.
func TestFlowSpecStore_UpdateActionChange(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewFlowSpecStore(pool)
	_, err := s.Create(ctx, "acme", "guard", true, guardSpec(rule.ActionDryRunBlock))
	require.NoError(t, err)
	id := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ruleType: "auto", sourceFlow: "guard", action: "block"})

	w, err := s.Update(ctx, "acme", "guard", true,
		[]byte(`{"name":"guard","method":"checkout","target_method":"checkout_paid","priority":90,"action":"dry_run_block"}`), false)
	require.NoError(t, err)
	assert.False(t, w.ActionChanged)
	assert.Zero(t, w.RulesUpdated)
	assert.Equal(t, "block", ruleAction(t, pool, id), "an unchanged action rewrites no rule")
	var prio int
	require.NoError(t, pool.QueryRow(ctx, `SELECT priority FROM rules WHERE id = $1`, id).Scan(&prio))
	assert.Equal(t, 10, prio, "priority reaches the rules at the next run, not here")

	w, err = s.Update(ctx, "acme", "guard", true, guardSpec(rule.ActionBlock), false)
	require.NoError(t, err)
	assert.True(t, w.ActionChanged)
	assert.Zero(t, w.RulesUpdated, "the rule had the action already")
	assert.Empty(t, w.Methods)

	w, err = s.Update(ctx, "acme", "guard", true, guardSpec(rule.ActionDryRunBlock), false)
	require.NoError(t, err)
	assert.EqualValues(t, 1, w.RulesUpdated)
	assert.Equal(t, []string{"checkout"}, w.Methods)
	assert.Equal(t, "dry_run_block", ruleAction(t, pool, id))
}

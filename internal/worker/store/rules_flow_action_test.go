package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/testinfra"
)

// The rules UPSERT takes action and priority from the flow row, read FOR
// SHARE in its own transaction, never from the run's snapshot; with no
// enabled row of the flow (paused, deleted, re-created with another method)
// it writes nothing (ARCHITECTURE 4.25).

// liveRule is the action and priority of one stored auto rule.
type liveRule struct {
	Action   string
	Priority int
	Deleted  bool
}

// storedRulesOf returns every auto rule of (tenant, source flow), keyed by
// its description.
func storedRulesOf(t *testing.T, pool *pgxpool.Pool, tenant, flow string) map[string]liveRule {
	t.Helper()
	rows, err := pool.Query(t.Context(),
		`SELECT description, action, priority, deleted_at IS NOT NULL
		   FROM rules WHERE rule_type = 'auto' AND tenant_id = $1 AND source_flow = $2`, tenant, flow)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]liveRule{}
	for rows.Next() {
		var desc string
		var r liveRule
		require.NoError(t, rows.Scan(&desc, &r.Action, &r.Priority, &r.Deleted))
		out[desc] = r
	}
	require.NoError(t, rows.Err())
	return out
}

// snapshotRule is a rule as a strategy emits it: with the action and
// priority of the run's spec snapshot.
func snapshotRule(flow, desc, ip string, action rule.Action, priority int, exp time.Time) rule.Rule {
	return rule.Rule{
		Description:    desc,
		Predicates:     map[string]rule.Predicate{"ip": {Operator: rule.OpEqual, Value: ip}},
		Action:         action,
		Priority:       priority,
		ExpirationTime: &exp,
		SourceFlow:     flow,
	}
}

// TestUpsertAutoRules_ActionAndPriorityFromTheFlowRow: the run's snapshot
// said block at 50; the flow row says dry_run_block at 70, and that is what
// is written. A later run after the row changed rewrites the same rule (ON
// CONFLICT) with the row's new values.
func TestUpsertAutoRules_ActionAndPriorityFromTheFlowRow(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant, flow, method = "row-action-tenant", "row-action-flow", "signup"
	storeFlowRow(t, pool, tenant, flow, method, true, rule.ActionDryRunBlock, 70)
	spec := minimalSpec(tenant, flow, method)
	exp := time.Now().Add(time.Hour)

	require.NoError(t, r.UpsertAutoRules(t.Context(), spec, []rule.Rule{
		snapshotRule(flow, "a", "203.0.113.10", rule.ActionBlock, 50, exp),
		snapshotRule(flow, "b", "203.0.113.11", rule.ActionBlock, 50, exp),
	}))
	assert.Equal(t, map[string]liveRule{
		"a": {Action: "dry_run_block", Priority: 70},
		"b": {Action: "dry_run_block", Priority: 70},
	}, storedRulesOf(t, pool, tenant, flow))

	storeFlowRow(t, pool, tenant, flow, method, true, rule.ActionBlock, 80)
	require.NoError(t, r.UpsertAutoRules(t.Context(), spec, []rule.Rule{
		snapshotRule(flow, "a", "203.0.113.10", rule.ActionDryRunBlock, 70, exp),
	}))
	got := storedRulesOf(t, pool, tenant, flow)
	assert.Equal(t, liveRule{Action: "block", Priority: 80}, got["a"], "a re-mined rule takes the row's new values")
	assert.Equal(t, liveRule{Action: "dry_run_block", Priority: 70}, got["b"], "a rule this run did not mine is left alone")
}

// TestUpsertAutoRules_NothingWithoutAnEnabledFlowRow: a flow deleted, paused
// or re-created under its name with another method while the run mined gets
// nothing written, its expired rules are not pruned by this run, and the
// error wraps flowspec.ErrFlowNotEnabled (the runner discards the run). An
// empty batch reads the row as well.
func TestUpsertAutoRules_NothingWithoutAnEnabledFlowRow(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const method = "signup"
	exp := time.Now().Add(time.Hour)

	cases := []struct {
		name  string
		setup func(tenant, flow string)
	}{
		{"deleted", func(string, string) {}},
		{"paused", func(tenant, flow string) {
			storeFlowRow(t, pool, tenant, flow, method, false, rule.ActionBlock, 50)
		}},
		{"re-created with another method", func(tenant, flow string) {
			storeFlowRow(t, pool, tenant, flow, "login", true, rule.ActionBlock, 50)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tenant := "not-enabled-" + strings.ReplaceAll(c.name, " ", "-")
			flow := "not-enabled-flow"
			require.NoError(t, testinfra.EnsureTenants(t.Context(), pool, tenant))
			c.setup(tenant, flow)
			spec := minimalSpec(tenant, flow, method)

			// An expired rule the prune would soft-delete.
			_, err := pool.Exec(t.Context(),
				`INSERT INTO rules (rule_type, tenant_id, method, source_flow, description, predicates, action, priority, expiration_time)
				 VALUES ('auto', $1, $2, $3, 'expired', '{"ip": {"operator": "equal", "value": "203.0.113.99"}}', 'block', 50, now() - interval '1 hour')`,
				tenant, method, flow)
			require.NoError(t, err)

			err = r.UpsertAutoRules(t.Context(), spec, []rule.Rule{
				snapshotRule(flow, "mined", "203.0.113.20", rule.ActionBlock, 50, exp),
			})
			require.Error(t, err)
			assert.True(t, errors.Is(err, flowspec.ErrFlowNotEnabled), "%v", err)
			got := storedRulesOf(t, pool, tenant, flow)
			assert.NotContains(t, got, "mined", "nothing is written")
			assert.False(t, got["expired"].Deleted, "this run prunes nothing either")

			err = r.UpsertAutoRules(t.Context(), spec, nil)
			assert.True(t, errors.Is(err, flowspec.ErrFlowNotEnabled), "an empty batch reads the row too: %v", err)
		})
	}
}

// TestUpsertAutoRules_FlowRowDecodedAsTheLoaderDoes: the flow row's spec is
// decoded as the worker's loader decodes it, so an absent action or
// priority takes its default; a spec that does not decode, or an action or
// priority a flow cannot have (written by hand), fails the write with
// nothing stored instead of storing rules with that value.
func TestUpsertAutoRules_FlowRowDecodedAsTheLoaderDoes(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const method = "signup"
	exp := time.Now().Add(time.Hour)
	for _, c := range []struct {
		name, spec string
		want       *liveRule // nil: refused
		errText    string
	}{
		{"no action and no priority", `{"method": "signup"}`,
			&liveRule{Action: string(flowspec.DefaultAction), Priority: flowspec.DefaultPriority}, ""},
		{"no priority", `{"method": "signup", "action": "block"}`,
			&liveRule{Action: "block", Priority: flowspec.DefaultPriority}, ""},
		{"method needs trimming", `{"method": " signup ", "action": "block", "priority": 30}`,
			&liveRule{Action: "block", Priority: 30}, ""},
		{"allow action", `{"method": "signup", "action": "allow", "priority": 20}`, nil, `action "allow"`},
		{"fractional priority", `{"method": "signup", "action": "block", "priority": 20.5}`, nil, "priority: must be an integer"},
		{"priority out of bounds", `{"method": "signup", "action": "block", "priority": 5000}`, nil, "priority 5000"},
		{"unknown key", `{"method": "signup", "action": "block", "heavy": true}`, nil, "heavy"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant := "row-decode-" + strings.ReplaceAll(c.name, " ", "-")
			const flow = "row-decode-flow"
			require.NoError(t, testinfra.EnsureTenants(t.Context(), pool, tenant))
			_, err := pool.Exec(t.Context(),
				`INSERT INTO flow_specs (tenant_id, name, enabled, spec) VALUES ($1, $2, true, $3::jsonb)`,
				tenant, flow, c.spec)
			require.NoError(t, err)
			err = r.UpsertAutoRules(t.Context(), minimalSpec(tenant, flow, method), []rule.Rule{
				snapshotRule(flow, "mined", "203.0.113.30", rule.ActionBlock, 50, exp),
			})
			if c.want != nil {
				require.NoError(t, err)
				assert.Equal(t, map[string]liveRule{"mined": *c.want}, storedRulesOf(t, pool, tenant, flow))
				return
			}
			require.Error(t, err)
			assert.False(t, errors.Is(err, flowspec.ErrFlowNotEnabled))
			assert.Contains(t, err.Error(), c.errText)
			assert.Empty(t, storedRulesOf(t, pool, tenant, flow))
		})
	}
}

// TestUpsertAutoRules_WaitsForAnActionChangeHoldingTheFlowRow: the lock
// order. An admin action change holds the flow row FOR UPDATE, rewrites
// spec.action and then the live rules; a run's UPSERT that starts meanwhile
// waits on its FOR SHARE read until that transaction commits, and then
// writes the new action, never the snapshot's.
func TestUpsertAutoRules_WaitsForAnActionChangeHoldingTheFlowRow(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant, flow, method = "lock-order-tenant", "lock-order-flow", "signup"
	storeFlowRow(t, pool, tenant, flow, method, true, rule.ActionDryRunBlock, 20)
	spec := minimalSpec(tenant, flow, method)
	exp := time.Now().Add(time.Hour)
	ctx := t.Context()

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var locked string
	require.NoError(t, tx.QueryRow(ctx,
		`SELECT name FROM flow_specs WHERE tenant_id = $1 AND name = $2 FOR UPDATE`, tenant, flow).Scan(&locked))
	_, err = tx.Exec(ctx,
		`UPDATE flow_specs SET spec = jsonb_set(spec, '{action}', '"block"'), updated_at = now()
		  WHERE tenant_id = $1 AND name = $2`, tenant, flow)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		done <- r.UpsertAutoRules(ctx, spec, []rule.Rule{
			snapshotRule(flow, "mined during the change", "203.0.113.40", rule.ActionDryRunBlock, 20, exp),
		})
	}()
	select {
	case err := <-done:
		t.Fatalf("the UPSERT did not wait for the transaction holding the flow row: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	_, err = tx.Exec(ctx,
		`UPDATE rules SET action = 'block' WHERE rule_type = 'auto' AND tenant_id = $1 AND source_flow = $2 AND deleted_at IS NULL`,
		tenant, flow)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the UPSERT never finished after the commit")
	}
	assert.Equal(t, map[string]liveRule{"mined during the change": {Action: "block", Priority: 20}},
		storedRulesOf(t, pool, tenant, flow), "the run wrote the committed action, not its snapshot's")
}

// TestUpsertAutoRules_HoldsTheFlowRowUntilCommit: the other side of the lock
// order. While a run's UPSERT transaction holds the flow row FOR SHARE, a
// write that wants the row FOR UPDATE waits until it commits (shown here
// with the store's own read inside a transaction the test controls).
func TestUpsertAutoRules_HoldsTheFlowRowUntilCommit(t *testing.T) {
	pool := setupPG(t)
	const tenant, flow, method = "share-tenant", "share-flow", "signup"
	storeFlowRow(t, pool, tenant, flow, method, true, rule.ActionDryRunBlock, 20)
	ctx := t.Context()

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var raw []byte
	require.NoError(t, tx.QueryRow(ctx, flowRowSQL, tenant, flow).Scan(&raw))
	a, p, err := flowValues(minimalSpec(tenant, flow, method), raw)
	require.NoError(t, err)
	assert.Equal(t, rule.ActionDryRunBlock, a)
	assert.EqualValues(t, 20, p)

	done := make(chan error, 1)
	go func() {
		done <- pgx.BeginFunc(ctx, pool, func(other pgx.Tx) error {
			var n string
			return other.QueryRow(ctx,
				`SELECT name FROM flow_specs WHERE tenant_id = $1 AND name = $2 FOR UPDATE`, tenant, flow).Scan(&n)
		})
	}()
	select {
	case err := <-done:
		t.Fatalf("FOR UPDATE did not wait for the FOR SHARE read: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	require.NoError(t, tx.Commit(ctx))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("FOR UPDATE never got the row")
	}
}

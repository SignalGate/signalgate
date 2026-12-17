package flow

// Postgres- and Valkey-backed test of the orchestrator with the real loader,
// status writer, rules store and flows_changed subscription.

import (
	"context"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/testinfra"
	"github.com/SignalGate/signalgate/internal/worker/store"
)

// TestOrchestrator_PGFlowsChangedInvalidAndCascade: against real Postgres
// and Valkey, with an hour-long reconcile interval so only flows_changed can
// trigger a pass:
//   - a new row is spawned on the flows_changed message and, enabled a
//     moment ago, mines at once (status zero_rules written);
//   - a stored spec that stops validating is marked `invalid` in flow_specs,
//     its runner stopped and its auto rules soft-deleted, like a pause;
//   - once fixed, the flow runs again.
func TestOrchestrator_PGFlowsChangedInvalidAndCascade(t *testing.T) {
	pool := setupPG(t)
	ctx := t.Context()
	tenant := pgTenant(t, "orch")

	valkey, err := testinfra.StartValkey(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = valkey.Terminate(context.Background()) })
	notifier, err := store.NewNotifier(valkey.Addr, "", false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = notifier.Close() })
	publisher := redis.NewClient(&redis.Options{Addr: valkey.Addr})
	t.Cleanup(func() { _ = publisher.Close() })

	subCtx, cancelSub := context.WithCancel(ctx)
	defer cancelSub()
	changes, err := notifier.SubscribeFlowsChanged(subCtx)
	require.NoError(t, err)

	strat := &fakeStrategy{}
	o := NewOrchestrator(NewPGFlowLoader(pool, loaderLimits), bothRegistry(strat),
		store.NewRules(pool), notifier, store.NewFlowStatus(pool), time.Hour, WithFlowsChanged(changes))
	stop := startOrchestrator(t, o)

	publish := func() {
		t.Helper()
		require.NoError(t, publisher.Publish(ctx, flowspec.FlowsChangedChannel, tenant+":signup").Err())
	}
	status := func() string {
		t.Helper()
		var s *string
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT last_run_status FROM flow_specs WHERE tenant_id = $1 AND name = 'signup'`, tenant).Scan(&s))
		if s == nil {
			return ""
		}
		return *s
	}
	key := flowspec.FlowKey{TenantID: tenant, Name: "signup"}
	running := func() bool { _, ok := o.RunnerSpec(key); return ok }

	// 1. A new row: spawned on the message, mined at once.
	pgInsertFlow(t, pool, tenant, "signup", true, `{"method":"signup","target_method":"signup_verified"}`)
	publish()
	require.Eventually(t, running, 10*time.Second, 10*time.Millisecond, "flows_changed spawns the flow")
	require.Eventually(t, func() bool { return status() == "zero_rules" }, 10*time.Second, 20*time.Millisecond,
		"the fast first tick mined and wrote its status")

	// A rule the flow mined earlier.
	_, err = pool.Exec(ctx,
		`INSERT INTO rules (tenant_id, method, rule_type, source_flow, predicates, action, priority)
		 VALUES ($1, 'signup', 'auto', 'signup', '{"timezone":{"operator":"equal","value":"UTC"}}', 'dry_run_block', 20)`, tenant)
	require.NoError(t, err)

	// 2. The stored spec stops validating (a key the spec does not have).
	_, err = pool.Exec(ctx,
		`UPDATE flow_specs SET spec = spec || '{"heavy": true}'::jsonb, updated_at = now()
		  WHERE tenant_id = $1 AND name = 'signup'`, tenant)
	require.NoError(t, err)
	publish()
	require.Eventually(t, func() bool { return !running() && status() == "invalid" }, 10*time.Second, 20*time.Millisecond,
		"the invalid flow is stopped and marked")
	var lastErr string
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT last_error FROM flow_specs WHERE tenant_id = $1 AND name = 'signup'`, tenant).Scan(&lastErr))
	assert.Contains(t, lastErr, "heavy")
	var live int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT count(*) FROM rules WHERE tenant_id = $1 AND source_flow = 'signup' AND deleted_at IS NULL`, tenant).Scan(&live))
	assert.Zero(t, live, "its auto rules are soft-deleted, as on a pause")

	// 3. Fixed: the flow runs again.
	_, err = pool.Exec(ctx,
		`UPDATE flow_specs SET spec = spec - 'heavy', updated_at = now() WHERE tenant_id = $1 AND name = 'signup'`, tenant)
	require.NoError(t, err)
	publish()
	require.Eventually(t, running, 10*time.Second, 10*time.Millisecond, "the fixed flow is spawned again")

	stop()
	assert.Empty(t, o.RunnerKeys())
}

// TestOrchestrator_PGInvalidMarkOutlastsAnInFlightRun: against real
// Postgres, a run that has saved and is still publishing when its stored spec
// stops validating writes its own status as it finishes; the reconcile marks
// the flow after the runner has exited, so the row ends `invalid` with the
// validation message, and further passes keep it so.
func TestOrchestrator_PGInvalidMarkOutlastsAnInFlightRun(t *testing.T) {
	pool := setupPG(t)
	ctx := t.Context()
	tenant := pgTenant(t, "inflight")

	nf := newStallingNotifier(tenant)
	o := NewOrchestrator(NewPGFlowLoader(pool, loaderLimits), bothRegistry(&fakeStrategy{}),
		store.NewRules(pool), nf, store.NewFlowStatus(pool), time.Hour)
	defer o.cancelAll()

	row := func() (status, lastErr string) {
		t.Helper()
		var s, e *string
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT last_run_status, last_error FROM flow_specs WHERE tenant_id = $1 AND name = 'signup'`, tenant).Scan(&s, &e))
		if s != nil {
			status = *s
		}
		if e != nil {
			lastErr = *e
		}
		return status, lastErr
	}

	// Enabled a moment ago: the runner mines at once, saves, and stalls in
	// its publish.
	pgInsertFlow(t, pool, tenant, "signup", true, `{"method":"signup","target_method":"signup_verified"}`)
	o.reconcile(ctx)
	select {
	case <-nf.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the run never reached its publish")
	}
	status, _ := row()
	require.Empty(t, status, "no status yet: the run is still publishing")

	_, err := pool.Exec(ctx,
		`UPDATE flow_specs SET spec = spec || '{"heavy": true}'::jsonb, updated_at = now()
		  WHERE tenant_id = $1 AND name = 'signup'`, tenant)
	require.NoError(t, err)
	o.reconcile(ctx)
	_, running := o.RunnerSpec(flowspec.FlowKey{TenantID: tenant, Name: "signup"})
	assert.False(t, running, "the invalid flow's runner is stopped")
	status, lastErr := row()
	assert.Equal(t, "invalid", status, "the mark lands after the in-flight run's status")
	assert.Contains(t, lastErr, "heavy")

	o.reconcile(ctx)
	o.reconcile(ctx)
	status, lastErr = row()
	assert.Equal(t, "invalid", status)
	assert.Contains(t, lastErr, "heavy")
}

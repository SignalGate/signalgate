// Package store integration tests using testcontainers.
//
// They boot one real Postgres container per test package (TestMain) and give
// each test its own database on it, with the embedded baseline
// (migrations/postgres) applied by internal/migrate, as `signalgate migrate`
// applies it (setupPG); serve and worker only check its version at boot.
// So no row of one test is seen by another, and every test can run again in
// the same process (go test -count=2). They need Docker: where it is not
// reachable (testinfra.ProbeDocker), TestMain starts no container and these
// tests skip; CI's skip budget fails a run in which they skip, so they stay
// part of the green build.
// `go test -short ./...` skips them and starts no container.
//
// The critical invariant under test is RESURRECT-ON-CONFLICT (see
// TestUpsertAutoRules_ResurrectsAfterSoftDelete). The partial unique index
// `rules_auto_unique` is intentionally NOT scoped on `AND deleted_at IS
// NULL` — so an UPSERT against a soft-deleted row's natural key MUST find the
// conflict and the `DO UPDATE SET deleted_at = NULL` clause MUST flip it back
// to active. If Postgres's partial-index conflict-resolution behaviour ever
// surprised us, this test would catch it.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/testinfra"
	"github.com/SignalGate/signalgate/migrations/postgres"
)

// testPG is the package's Postgres server, started once by TestMain to keep
// the per-package wall-clock cost predictable. Tests never use its default
// database: setupPG gives each test a fresh one.
var testPG *testinfra.Postgres

// TestMain spins up the shared Postgres container, runs all tests, and tears
// down. Under `-short`, and where Docker is not reachable, it starts no
// container (setupPG then skips each DB-backed test).
func TestMain(m *testing.M) {
	// testing.Short() requires flags to be parsed first.
	testing.Init()
	flag.Parse()

	if testing.Short() {
		os.Exit(m.Run())
	}
	if err := testinfra.ProbeDocker(); err != nil {
		log.Printf("store tests: %v (%s)", err, testinfra.NoDockerReason)
		os.Exit(m.Run())
	}
	os.Exit(runWithPostgres(m))
}

// runWithPostgres boots the container and runs the tests. A setup failure
// fails the run (exit code 1) rather than skipping the tests.
func runWithPostgres(m *testing.M) int {
	ctx := context.Background()
	startedAt := time.Now()

	pg, err := testinfra.StartPostgres(ctx)
	if err != nil {
		log.Printf("store tests: %v (Docker is required; use -short to skip DB-backed tests)", err)
		return 1
	}
	defer func() {
		if err := pg.Terminate(ctx); err != nil {
			log.Printf("store tests: container terminate: %v", err)
		}
	}()
	log.Printf("store tests: container ready in %s", time.Since(startedAt))

	testPG = pg
	return m.Run()
}

// setupPG returns a pool on a database of its own for the test: a new
// database named after the test with a random suffix
// (testinfra.UniqueDatabaseName), with the baseline applied. The pool is
// closed when the test ends. It skips the test under `-short` and where
// Docker is not reachable. It also asserts the schema has the `deleted_at`
// column, so a run against a stale schema fails loud rather than passing
// silently.
func setupPG(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	require.NotNil(t, testPG, "TestMain did not start Postgres")
	ctx := t.Context()
	dsn, err := testPG.NewDatabase(ctx, testinfra.UniqueDatabaseName(t.Name()))
	require.NoError(t, err, "create the test's database")
	require.NoError(t, migrate.Apply(ctx, dsn, postgres.FS), "apply the baseline")
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err, "open the test's pool")
	t.Cleanup(pool.Close)
	// Cheap sanity check — fails immediately if the baseline didn't apply.
	var has bool
	err = pool.QueryRow(ctx,
		`SELECT EXISTS (
		    SELECT 1 FROM information_schema.columns
		     WHERE table_name = 'rules' AND column_name = 'deleted_at'
		)`,
	).Scan(&has)
	require.NoError(t, err, "schema probe")
	require.True(t, has, "rules.deleted_at column missing — baseline migration not applied")
	return pool
}

// minimalSpec builds a FlowSpec carrying only the fields UpsertAutoRules
// reads (TenantID, Method, Name, RuleLifespan). The remaining fields
// don't affect the SQL path and can safely stay at zero values.
//
// Each test has its own database (setupPG); the tenant and name only keep
// a test's flows apart.
func minimalSpec(tenant, name, method string) flowspec.FlowSpec {
	return flowspec.FlowSpec{
		Name:         name,
		TenantID:     tenant,
		Method:       method,
		RuleLifespan: 24 * time.Hour,
	}
}

// flowFor returns minimalSpec(tenant, name, method) after it stored the
// flow's row as enabled, with action block and priority 50 (the values of
// minimalRule): UpsertAutoRules writes the action and priority of that row,
// and nothing at all without it.
func flowFor(t *testing.T, pool *pgxpool.Pool, tenant, name, method string) flowspec.FlowSpec {
	t.Helper()
	storeFlowRow(t, pool, tenant, name, method, true, rule.ActionBlock, 50)
	return minimalSpec(tenant, name, method)
}

// storeFlowRow inserts or replaces the flow_specs row of (tenant, name) with
// a spec holding the given method, action and priority, after it created
// the tenant when it has no row yet.
func storeFlowRow(t *testing.T, pool *pgxpool.Pool, tenant, name, method string, enabled bool, action rule.Action, priority int) {
	t.Helper()
	require.NoError(t, testinfra.EnsureTenants(t.Context(), pool, tenant))
	_, err := pool.Exec(t.Context(),
		`INSERT INTO flow_specs (tenant_id, name, enabled, spec)
		 VALUES ($1, $2, $3, jsonb_build_object('name', $2::text, 'tenant_id', $1::text,
		         'method', $4::text, 'action', $5::text, 'priority', $6::int))
		 ON CONFLICT (tenant_id, name) DO UPDATE SET enabled = EXCLUDED.enabled, spec = EXCLUDED.spec`,
		tenant, name, enabled, method, string(action), priority)
	require.NoError(t, err, "store the flow row")
}

// minimalRule builds a single-predicate Rule whose natural key
// (predicates JSONB) is reproducible across calls — important for the
// resurrect test, which UPSERTs the same logical rule twice.
func minimalRule(sourceFlow, action string, exp time.Time) rule.Rule {
	return rule.Rule{
		Description: "test rule",
		Predicates: map[string]rule.Predicate{
			"ip": {Operator: rule.OpEqual, Value: "203.0.113.1"},
		},
		Action:         rule.Action(action),
		Priority:       50,
		Enabled:        true,
		ExpirationTime: &exp,
		SourceFlow:     sourceFlow,
	}
}

// rulesRow mirrors the table shape used in test assertions. Only the
// columns assertions actually touch are scanned — keep this lean so
// future schema additions don't force test churn.
type rulesRow struct {
	ID             string
	TenantID       string
	Method         string
	PredicatesJSON []byte
	SourceFlow     string
	Action         string
	Enabled        bool
	ExpirationTime *time.Time
	DeletedAt      *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// listRulesByNaturalKey returns every row matching the (rule_type='auto',
// tenant, method, predicates, source_flow) natural key — INCLUDING
// soft-deleted rows (no `deleted_at IS NULL` filter). The resurrect test
// asserts len == 1 against this set, so missing the filter is the whole
// point: if Postgres ever produced a duplicate row instead of resurrecting,
// this query would surface both copies.
func listRulesByNaturalKey(t *testing.T, pool *pgxpool.Pool, tenantID, method string, predicates map[string]rule.Predicate, sourceFlow string) []rulesRow {
	t.Helper()
	predsJSON, err := json.Marshal(predicates)
	require.NoError(t, err, "marshal predicates")
	const q = `
SELECT id::text, tenant_id, method, predicates::text, source_flow, action::text,
       enabled, expiration_time, deleted_at, created_at, updated_at
  FROM rules
 WHERE rule_type   = 'auto'
   AND tenant_id   = $1
   AND method      = $2
   AND predicates  = $3::jsonb
   AND source_flow = $4
 ORDER BY created_at
`
	rows, err := pool.Query(t.Context(), q, tenantID, method, string(predsJSON), sourceFlow)
	require.NoError(t, err, "list rules by natural key")
	defer rows.Close()
	var out []rulesRow
	for rows.Next() {
		var r rulesRow
		var predsText string
		require.NoError(t, rows.Scan(
			&r.ID, &r.TenantID, &r.Method, &predsText, &r.SourceFlow, &r.Action,
			&r.Enabled, &r.ExpirationTime, &r.DeletedAt, &r.CreatedAt, &r.UpdatedAt,
		))
		r.PredicatesJSON = []byte(predsText)
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

// TestUpsertAutoRules_ResurrectsAfterSoftDelete is the LOAD-BEARING test
// for the soft-delete design.
//
// Flow:
//  1. UPSERT a rule (fresh insert).
//  2. Soft-delete via DeleteBySourceFlow (deleted_at set, row still in
//     the table).
//  3. Re-UPSERT the same logical rule.
//
// Invariant: the second UPSERT MUST hit the partial unique index
// `rules_auto_unique` (which does NOT filter on `deleted_at IS NULL`), find the soft-deleted row, and the
// `DO UPDATE SET deleted_at = NULL` clause MUST resurrect it in place.
// Exactly one row should exist for the natural key; its id and
// created_at must match the original.
//
// If Postgres ever decided to bypass the partial index conflict (e.g.
// because the optimizer treats the tuple-only ON CONFLICT differently
// from a constraint-named one), the second UPSERT would degenerate to
// either an INSERT (producing TWO rows) or a unique-violation error.
// Either failure mode would surface here as a test failure rather than
// silently corrupting the rule history.
func TestUpsertAutoRules_ResurrectsAfterSoftDelete(t *testing.T) {
	pool := setupPG(t)
	rulesStore := NewRules(pool)

	const tenant = "acme-resurrect"
	const flow = "checkout-resurrect"
	const method = "card_charge"

	spec := flowFor(t, pool, tenant, flow, method)
	rl := minimalRule(flow, "block", time.Now().Add(48*time.Hour))

	ctx := t.Context()

	// Step 1: initial insert.
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, spec, []rule.Rule{rl}))

	initial := listRulesByNaturalKey(t, pool, tenant, method, rl.Predicates, flow)
	require.Len(t, initial, 1, "initial insert should produce exactly one row")
	require.Nil(t, initial[0].DeletedAt, "freshly inserted row should be active")
	originalID := initial[0].ID
	originalCreatedAt := initial[0].CreatedAt
	require.NotEmpty(t, originalID, "id should be populated")

	// Step 2: soft-delete via the cascade path.
	affected, err := rulesStore.DeleteBySourceFlow(ctx, tenant, flow)
	require.NoError(t, err, "DeleteBySourceFlow")
	require.Equal(t, int64(1), affected, "should soft-delete exactly one row")

	afterDelete := listRulesByNaturalKey(t, pool, tenant, method, rl.Predicates, flow)
	require.Len(t, afterDelete, 1, "soft-delete must NOT physically remove the row")
	require.NotNil(t, afterDelete[0].DeletedAt, "deleted_at should be set after cascade")
	require.Equal(t, originalID, afterDelete[0].ID, "soft-delete preserves row id")

	// Step 3: re-emit the same predicate set. This is the gate.
	reEmitted := minimalRule(flow, "block", time.Now().Add(72*time.Hour))
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, spec, []rule.Rule{reEmitted}))

	final := listRulesByNaturalKey(t, pool, tenant, method, rl.Predicates, flow)
	require.Len(t, final, 1,
		"resurrect-on-conflict must produce exactly ONE row, not a duplicate. "+
			"If you see two rows here, the partial unique index rules_auto_unique "+
			"is probably scoped on AND deleted_at IS NULL.")
	require.Equal(t, originalID, final[0].ID,
		"resurrect should reuse the original row id (preserves analytics history)")
	require.Nil(t, final[0].DeletedAt,
		"deleted_at must be flipped back to NULL by the DO UPDATE clause")
	require.True(t, final[0].Enabled, "resurrected rule should be enabled")
	require.Equal(t, originalCreatedAt.Unix(), final[0].CreatedAt.Unix(),
		"resurrect preserves created_at")
}

// TestPruneExpired_SoftDeletesNotPhysical asserts that pruneExpired
// UPDATEs deleted_at rather than physically removing the row. The expiration_time + other payload
// columns must be preserved so analytics can still read them.
func TestPruneExpired_SoftDeletesNotPhysical(t *testing.T) {
	pool := setupPG(t)
	rulesStore := NewRules(pool)

	const tenant = "acme-prune"
	const flow = "checkout-prune"
	const method = "card_charge"

	spec := flowFor(t, pool, tenant, flow, method)
	expiredAt := time.Now().Add(-1 * time.Hour) // already expired
	rl := minimalRule(flow, "block", expiredAt)

	ctx := t.Context()

	// UpsertAutoRules inserts AND prunes in one call — so we should
	// observe the row as soft-deleted immediately after the first call.
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, spec, []rule.Rule{rl}))

	rows := listRulesByNaturalKey(t, pool, tenant, method, rl.Predicates, flow)
	require.Len(t, rows, 1, "row must survive prune (soft-delete only)")
	require.NotNil(t, rows[0].DeletedAt, "expired row should have deleted_at set after prune")
	require.NotNil(t, rows[0].ExpirationTime, "expiration_time should be preserved")
	require.Equal(t, expiredAt.Unix(), rows[0].ExpirationTime.Unix(),
		"prune must not zero the expiration timestamp — analytics needs it")
	require.Equal(t, "block", rows[0].Action, "action column should be preserved")
}

// TestDeleteBySourceFlow_SoftDeletesNotPhysical asserts the cascade path
// soft-deletes rather than physically removing. The companion
// idempotency check (second call returns 0) also validates the
// `AND deleted_at IS NULL` clause in the UPDATE.
func TestDeleteBySourceFlow_SoftDeletesNotPhysical(t *testing.T) {
	pool := setupPG(t)
	rulesStore := NewRules(pool)

	const tenant = "acme-cascade"
	const flow = "checkout-cascade"
	const method = "card_charge"

	spec := flowFor(t, pool, tenant, flow, method)
	rl := minimalRule(flow, "block", time.Now().Add(48*time.Hour))

	ctx := t.Context()
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, spec, []rule.Rule{rl}))

	affected, err := rulesStore.DeleteBySourceFlow(ctx, tenant, flow)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected, "first cascade should affect one row")

	rows := listRulesByNaturalKey(t, pool, tenant, method, rl.Predicates, flow)
	require.Len(t, rows, 1, "row must survive cascade (soft-delete only)")
	require.NotNil(t, rows[0].DeletedAt, "deleted_at should be set after cascade")
	require.Equal(t, "block", rows[0].Action, "action column should be preserved")
	require.Equal(t, flow, rows[0].SourceFlow, "source_flow should be preserved (analytics needs the attribution)")

	// Idempotency: second cascade should affect zero rows thanks to the
	// `AND deleted_at IS NULL` filter.
	affected2, err := rulesStore.DeleteBySourceFlow(ctx, tenant, flow)
	require.NoError(t, err)
	require.Equal(t, int64(0), affected2, "second cascade should be a no-op (already soft-deleted)")
}

// TestDeleteBySourceFlow_ScopedToTenant: two tenants may use the same flow
// name, so the cascade for one tenant's flow must leave the other tenant's
// rules of the same name active.
func TestDeleteBySourceFlow_ScopedToTenant(t *testing.T) {
	pool := setupPG(t)
	rulesStore := NewRules(pool)

	const flow = "checkout-shared-name"
	const method = "card_charge"
	const tenantA, tenantB = "acme-scope-a", "acme-scope-b"

	ctx := t.Context()
	rl := minimalRule(flow, "block", time.Now().Add(48*time.Hour))
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, flowFor(t, pool, tenantA, flow, method), []rule.Rule{rl}))
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, flowFor(t, pool, tenantB, flow, method), []rule.Rule{rl}))

	affected, err := rulesStore.DeleteBySourceFlow(ctx, tenantA, flow)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected, "only tenant A's rule is soft-deleted")

	rowsA := listRulesByNaturalKey(t, pool, tenantA, method, rl.Predicates, flow)
	require.Len(t, rowsA, 1)
	require.NotNil(t, rowsA[0].DeletedAt, "tenant A's rule is soft-deleted")

	rowsB := listRulesByNaturalKey(t, pool, tenantB, method, rl.Predicates, flow)
	require.Len(t, rowsB, 1)
	require.Nil(t, rowsB[0].DeletedAt, "tenant B's rule of the same flow name stays active")
}

// TestUpsertAutoRules_KeepsTheLaterExpiry: a rule mined again with an
// earlier expiry keeps the later one (the UPSERT's GREATEST), and one mined
// with a later expiry moves to it. A run that re-emits a rule never
// shortens the life an earlier run gave it.
func TestUpsertAutoRules_KeepsTheLaterExpiry(t *testing.T) {
	pool := setupPG(t)
	rulesStore := NewRules(pool)
	const tenant, flow, method = "acme-expiry", "checkout-expiry", "card_charge"
	spec := flowFor(t, pool, tenant, flow, method)
	ctx := t.Context()
	now := time.Now()

	expiry := func() time.Time {
		t.Helper()
		rows := listRulesByNaturalKey(t, pool, tenant, method, minimalRule(flow, "block", now).Predicates, flow)
		require.Len(t, rows, 1, "one row per identity")
		require.NotNil(t, rows[0].ExpirationTime)
		require.Nil(t, rows[0].DeletedAt)
		return *rows[0].ExpirationTime
	}

	later, earlier, latest := now.Add(72*time.Hour), now.Add(24*time.Hour), now.Add(96*time.Hour)
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, spec, []rule.Rule{minimalRule(flow, "block", later)}))
	require.Equal(t, later.Unix(), expiry().Unix())

	require.NoError(t, rulesStore.UpsertAutoRules(ctx, spec, []rule.Rule{minimalRule(flow, "block", earlier)}))
	assert.Equal(t, later.Unix(), expiry().Unix(), "a re-emit with an earlier expiry keeps the later one")

	require.NoError(t, rulesStore.UpsertAutoRules(ctx, spec, []rule.Rule{minimalRule(flow, "block", latest)}))
	assert.Equal(t, latest.Unix(), expiry().Unix(), "a re-emit with a later expiry moves to it")
}

// extendState is what ExtendAutoRules may change of one stored auto rule
// (the expiry) and what it must leave as it was.
type extendState struct {
	Expiry      time.Time
	UpdatedAt   time.Time
	Action      string
	Priority    int
	Description string
	Deleted     bool
}

// extendStateOf reads the one auto rule of (tenant, method, source flow)
// with the given predicates, soft-deleted or not.
func extendStateOf(t *testing.T, pool *pgxpool.Pool, tenant, method, flow string, preds map[string]rule.Predicate) extendState {
	t.Helper()
	predsJSON, err := json.Marshal(preds)
	require.NoError(t, err)
	rows := listRulesByNaturalKey(t, pool, tenant, method, preds, flow)
	require.Len(t, rows, 1, "one row per identity")
	var s extendState
	require.NoError(t, pool.QueryRow(t.Context(),
		`SELECT expiration_time, updated_at, action, priority, description, deleted_at IS NOT NULL
		   FROM rules
		  WHERE rule_type = 'auto' AND tenant_id = $1 AND method = $2 AND source_flow = $3 AND predicates = $4::jsonb`,
		tenant, method, flow, string(predsJSON)).Scan(&s.Expiry, &s.UpdatedAt, &s.Action, &s.Priority, &s.Description, &s.Deleted))
	return s
}

// setRuleClock sets the expiry and the last save of the auto rule of
// (tenant, source flow) with the given predicates, relative to the
// database's clock: it expires in expiresIn (negative: expired) and was
// saved savedAgo ago.
func setRuleClock(t *testing.T, pool *pgxpool.Pool, tenant, flow string, preds map[string]rule.Predicate, expiresIn, savedAgo time.Duration) {
	t.Helper()
	predsJSON, err := json.Marshal(preds)
	require.NoError(t, err)
	tag, err := pool.Exec(t.Context(),
		`UPDATE rules SET expiration_time = now() + $3::interval, updated_at = now() - $4::interval
		  WHERE rule_type = 'auto' AND tenant_id = $1 AND source_flow = $2 AND predicates = $5::jsonb`,
		tenant, flow, expiresIn, savedAgo, string(predsJSON))
	require.NoError(t, err)
	require.Equal(t, int64(1), tag.RowsAffected(), "set the clock of one rule")
}

// TestExtendAutoRules_MovesOnlyTheExpiryOfRulesMinedAgain: the extension of
// a guard trip moves the expiry of the flow's live rule the run mined again
// to now + rule_lifespan, and changes nothing else of it: not the action,
// the priority, the description or updated_at. A rule of the flow the run
// did not mine again stays as it was, and a rule whose expiry is already
// later is never shortened.
func TestExtendAutoRules_MovesOnlyTheExpiryOfRulesMinedAgain(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant, flow, method = "extend-tenant", "extend-flow", "card_charge"
	spec := flowFor(t, pool, tenant, flow, method)
	spec.RuleLifespan = 2 * time.Hour
	ctx := t.Context()
	exp := time.Now().Add(time.Hour)
	again := snapshotRule(flow, "mined again", "203.0.113.50", rule.ActionBlock, 50, exp)
	notAgain := snapshotRule(flow, "not mined again", "203.0.113.51", rule.ActionBlock, 50, exp)
	require.NoError(t, r.UpsertAutoRules(ctx, spec, []rule.Rule{again, notAgain}))
	setRuleClock(t, pool, tenant, flow, again.Predicates, 30*time.Minute, time.Hour)
	setRuleClock(t, pool, tenant, flow, notAgain.Predicates, 30*time.Minute, time.Hour)
	before := extendStateOf(t, pool, tenant, method, flow, again.Predicates)
	otherBefore := extendStateOf(t, pool, tenant, method, flow, notAgain.Predicates)

	// The run mined the rule with another description and action: neither
	// is written.
	mined := snapshotRule(flow, "a new description", "203.0.113.50", rule.ActionDryRunBlock, 70, exp)
	n, err := r.ExtendAutoRules(ctx, spec, []rule.Rule{mined})
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "one rule changed")

	after := extendStateOf(t, pool, tenant, method, flow, again.Predicates)
	assert.InDelta(t, (90 * time.Minute).Seconds(), after.Expiry.Sub(before.Expiry).Seconds(), 60,
		"the expiry moved from 30 minutes to rule_lifespan (2 hours) from now")
	assert.True(t, after.UpdatedAt.Equal(before.UpdatedAt), "updated_at is not bumped: %v, was %v", after.UpdatedAt, before.UpdatedAt)
	assert.Equal(t, before.Action, after.Action)
	assert.Equal(t, before.Priority, after.Priority)
	assert.Equal(t, "mined again", after.Description)
	assert.False(t, after.Deleted)
	assert.Equal(t, otherBefore, extendStateOf(t, pool, tenant, method, flow, notAgain.Predicates),
		"a rule the run did not mine again is left alone")

	// An expiry already later than now + rule_lifespan stays.
	setRuleClock(t, pool, tenant, flow, again.Predicates, 5*time.Hour, time.Hour)
	later := extendStateOf(t, pool, tenant, method, flow, again.Predicates)
	n, err = r.ExtendAutoRules(ctx, spec, []rule.Rule{mined})
	require.NoError(t, err)
	assert.Zero(t, n, "nothing to move")
	assert.True(t, later.Expiry.Equal(extendStateOf(t, pool, tenant, method, flow, again.Predicates).Expiry), "never shortened")
}

// TestExtendAutoRules_DoesNotReviveAnExpiredRule: a tripped run does not
// prune, so an expired rule may still be in the table, not soft-deleted.
// The extension leaves it expired.
func TestExtendAutoRules_DoesNotReviveAnExpiredRule(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant, flow, method = "extend-expired", "extend-expired-flow", "card_charge"
	spec := flowFor(t, pool, tenant, flow, method)
	ctx := t.Context()
	rl := minimalRule(flow, "block", time.Now().Add(time.Hour))
	require.NoError(t, r.UpsertAutoRules(ctx, spec, []rule.Rule{rl}))
	setRuleClock(t, pool, tenant, flow, rl.Predicates, -time.Minute, 2*time.Hour)
	before := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)
	require.False(t, before.Deleted)

	n, err := r.ExtendAutoRules(ctx, spec, []rule.Rule{rl})
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Equal(t, before, extendStateOf(t, pool, tenant, method, flow, rl.Predicates), "the expired rule stays expired")
}

// TestExtendAutoRules_DoesNotReviveARuleThatExpiredDuringTheFlowRowWait:
// the extension's transaction first waits for the flow row (FOR SHARE), for
// example while an admin change holds it FOR UPDATE. A rule that expires
// during that wait is judged live or not when the UPDATE runs, not when the
// transaction began, so it stays expired.
func TestExtendAutoRules_DoesNotReviveARuleThatExpiredDuringTheFlowRowWait(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant, flow, method = "extend-wait", "extend-wait-flow", "card_charge"
	spec := flowFor(t, pool, tenant, flow, method)
	ctx := t.Context()
	rl := minimalRule(flow, "block", time.Now().Add(time.Hour))
	require.NoError(t, r.UpsertAutoRules(ctx, spec, []rule.Rule{rl}))

	// Another transaction holds the flow row, as the admin PATCH does.
	holder, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(context.Background()) }()
	_, err = holder.Exec(ctx, `SELECT 1 FROM flow_specs WHERE tenant_id = $1 AND name = $2 FOR UPDATE`, tenant, flow)
	require.NoError(t, err)

	// The rule is live when the extension begins, and expires in 2 s.
	setRuleClock(t, pool, tenant, flow, rl.Predicates, 2*time.Second, time.Hour)
	before := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)

	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := r.ExtendAutoRules(ctx, spec, []rule.Rule{rl})
		done <- result{n, err}
	}()

	// Wait until the extension waits for the flow row, then until the rule
	// has expired, then let the extension go on.
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			                 WHERE datname = current_database() AND wait_event_type = 'Lock'
			                   AND query LIKE '%FOR SHARE%')`).Scan(&waiting)
		return err == nil && waiting
	}, 10*time.Second, 20*time.Millisecond, "the extension waits for the flow row")
	require.Eventually(t, func() bool {
		var expired bool
		err := pool.QueryRow(ctx, `SELECT $1::timestamptz <= clock_timestamp()`, before.Expiry).Scan(&expired)
		return err == nil && expired
	}, 10*time.Second, 50*time.Millisecond, "the rule expires")
	require.NoError(t, holder.Commit(ctx))

	var res result
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the extension did not return after the flow row was released")
	}
	require.NoError(t, res.err)
	assert.Zero(t, res.n, "a rule that expired during the wait is not extended")
	assert.Equal(t, before, extendStateOf(t, pool, tenant, method, flow, rl.Predicates), "the rule stays expired")
}

// TestExtendAutoRules_DoesNotReviveASoftDeletedRule: a soft-deleted rule
// (here by the cascade of DeleteBySourceFlow) whose expiry is still ahead
// stays deleted and keeps its expiry. Only the UPSERT of an accepted run
// resurrects a rule.
func TestExtendAutoRules_DoesNotReviveASoftDeletedRule(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant, flow, method = "extend-deleted", "extend-deleted-flow", "card_charge"
	spec := flowFor(t, pool, tenant, flow, method)
	ctx := t.Context()
	rl := minimalRule(flow, "block", time.Now().Add(30*time.Minute))
	require.NoError(t, r.UpsertAutoRules(ctx, spec, []rule.Rule{rl}))
	deleted, err := r.DeleteBySourceFlow(ctx, tenant, flow)
	require.NoError(t, err)
	require.Equal(t, int64(1), deleted)
	before := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)
	require.True(t, before.Deleted)

	n, err := r.ExtendAutoRules(ctx, spec, []rule.Rule{rl})
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Equal(t, before, extendStateOf(t, pool, tenant, method, flow, rl.Predicates), "the soft-deleted rule stays as it was")
}

// TestExtendAutoRules_LeavesOtherFlowsAlone: the same predicates stored by
// another flow of the tenant and method, by the same flow name in another
// tenant, and by the tenant's flow of another method keep their expiry. A
// mined rule whose source_flow names another flow extends nothing either:
// a trip extends its own flow's rules only.
func TestExtendAutoRules_LeavesOtherFlowsAlone(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant, otherTenant = "extend-scope-a", "extend-scope-b"
	const flow, otherFlow, otherMethodFlow = "extend-scope", "extend-scope-other", "extend-scope-signup"
	const method, otherMethod = "card_charge", "signup"
	ctx := t.Context()
	exp := time.Now().Add(time.Hour)

	type stored struct{ tenant, flow, method string }
	all := []stored{
		{tenant, flow, method},
		{tenant, otherFlow, method},
		{otherTenant, flow, method},
		{tenant, otherMethodFlow, otherMethod},
	}
	rl := minimalRule(flow, "block", exp)
	for _, s := range all {
		spec := flowFor(t, pool, s.tenant, s.flow, s.method)
		require.NoError(t, r.UpsertAutoRules(ctx, spec, []rule.Rule{minimalRule(s.flow, "block", exp)}))
		setRuleClock(t, pool, s.tenant, s.flow, rl.Predicates, 30*time.Minute, time.Hour)
	}
	before := map[stored]extendState{}
	for _, s := range all {
		before[s] = extendStateOf(t, pool, s.tenant, s.method, s.flow, rl.Predicates)
	}

	spec := minimalSpec(tenant, flow, method)
	n, err := r.ExtendAutoRules(ctx, spec, []rule.Rule{rl, minimalRule(otherFlow, "block", exp)})
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "only the flow's own rule")

	own := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)
	assert.True(t, own.Expiry.After(before[all[0]].Expiry), "the flow's own rule moved")
	for _, s := range all[1:] {
		assert.Equal(t, before[s], extendStateOf(t, pool, s.tenant, s.method, s.flow, rl.Predicates),
			"%s:%s of %s keeps its expiry", s.tenant, s.method, s.flow)
	}
}

// TestExtendAutoRules_CapsAt24HoursAfterTheLastSave: whatever the
// rule_lifespan, a trip moves a rule's expiry no later than 24 hours after
// its updated_at, the last UPSERT that wrote it; a rule saved more than 24
// hours ago gets nothing. A change of the flow's action (the server's
// go-live or rollback rewrites the rules' action and updated_at) starts the
// 24 hours again.
func TestExtendAutoRules_CapsAt24HoursAfterTheLastSave(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant, flow, method = "extend-cap", "extend-cap-flow", "card_charge"
	spec := flowFor(t, pool, tenant, flow, method)
	spec.RuleLifespan = flowspec.MaxRuleLifespan
	ctx := t.Context()
	rl := minimalRule(flow, "block", time.Now().Add(time.Hour))
	require.NoError(t, r.UpsertAutoRules(ctx, spec, []rule.Rule{rl}))

	// Saved 23 hours ago: the expiry moves to exactly updated_at + 24h.
	setRuleClock(t, pool, tenant, flow, rl.Predicates, 10*time.Minute, 23*time.Hour)
	before := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)
	n, err := r.ExtendAutoRules(ctx, spec, []rule.Rule{rl})
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	after := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)
	assert.True(t, after.Expiry.Equal(before.UpdatedAt.Add(24*time.Hour)),
		"the expiry is updated_at + 24h (%v), not now + rule_lifespan: %v", before.UpdatedAt.Add(24*time.Hour), after.Expiry)

	// Saved 25 hours ago: the cap is behind the expiry, so nothing moves,
	// however many trips follow.
	setRuleClock(t, pool, tenant, flow, rl.Predicates, 10*time.Minute, 25*time.Hour)
	stale := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)
	for range 2 {
		n, err = r.ExtendAutoRules(ctx, spec, []rule.Rule{rl})
		require.NoError(t, err)
		assert.Zero(t, n, "a rule saved more than 24 hours ago is not extended")
	}
	assert.Equal(t, stale, extendStateOf(t, pool, tenant, method, flow, rl.Predicates))

	// An action change, as the server writes it, bumps updated_at: the next
	// trip extends from there, and keeps the new action.
	_, err = pool.Exec(ctx,
		`UPDATE rules SET action = 'dry_run_block', updated_at = now()
		  WHERE rule_type = 'auto' AND tenant_id = $1 AND source_flow = $2 AND deleted_at IS NULL AND action <> 'dry_run_block'`,
		tenant, flow)
	require.NoError(t, err)
	changed := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)
	n, err = r.ExtendAutoRules(ctx, spec, []rule.Rule{rl})
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	after = extendStateOf(t, pool, tenant, method, flow, rl.Predicates)
	assert.True(t, after.Expiry.Equal(changed.UpdatedAt.Add(24*time.Hour)), "24 hours from the action change: %v", after.Expiry)
	assert.Equal(t, "dry_run_block", after.Action)
	assert.True(t, after.UpdatedAt.Equal(changed.UpdatedAt))
}

// TestExtendAutoRules_NothingWithoutAnEnabledFlowRow: the extension reads
// the flow row as the UPSERT does. A flow paused, deleted or re-created
// with another method while the run mined gets no rule extended, and the
// error wraps flowspec.ErrFlowNotEnabled.
func TestExtendAutoRules_NothingWithoutAnEnabledFlowRow(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const method = "signup"

	cases := []struct {
		name  string
		setup func(tenant, flow string)
	}{
		{"paused", func(tenant, flow string) {
			storeFlowRow(t, pool, tenant, flow, method, false, rule.ActionBlock, 50)
		}},
		{"deleted", func(string, string) {}},
		{"re-created with another method", func(tenant, flow string) {
			storeFlowRow(t, pool, tenant, flow, "login", true, rule.ActionBlock, 50)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tenant := "extend-not-enabled-" + strings.ReplaceAll(c.name, " ", "-")
			const flow = "extend-not-enabled-flow"
			require.NoError(t, testinfra.EnsureTenants(t.Context(), pool, tenant))
			c.setup(tenant, flow)
			spec := minimalSpec(tenant, flow, method)
			rl := minimalRule(flow, "block", time.Now().Add(time.Hour))

			// A live rule a trip would extend.
			_, err := pool.Exec(t.Context(),
				`INSERT INTO rules (rule_type, tenant_id, method, source_flow, description, predicates, action, priority, expiration_time, updated_at)
				 VALUES ('auto', $1, $2, $3, 'live', '{"ip": {"operator": "equal", "value": "203.0.113.1"}}', 'block', 50,
				         now() + interval '30 minutes', now() - interval '1 hour')`,
				tenant, method, flow)
			require.NoError(t, err)
			before := extendStateOf(t, pool, tenant, method, flow, rl.Predicates)

			n, err := r.ExtendAutoRules(t.Context(), spec, []rule.Rule{rl})
			require.Error(t, err)
			assert.True(t, errors.Is(err, flowspec.ErrFlowNotEnabled), "%v", err)
			assert.Zero(t, n)
			assert.Equal(t, before, extendStateOf(t, pool, tenant, method, flow, rl.Predicates), "nothing is extended")
		})
	}
}

// TestPruneExpired_ScopedToItsPartition: the prune after a run soft-deletes
// the expired auto rules of the run's own tenant and method only. An
// expired auto rule of another tenant under the same method and flow name,
// and one of the same tenant under another method, stay active until their
// own partition's run prunes them.
func TestPruneExpired_ScopedToItsPartition(t *testing.T) {
	pool := setupPG(t)
	rulesStore := NewRules(pool)
	const flow, method, otherMethod = "checkout-prune-scope", "card_charge", "signup"
	const tenant, otherTenant = "acme-prune-a", "acme-prune-b"
	ctx := t.Context()
	future := time.Now().Add(48 * time.Hour)
	rl := minimalRule(flow, "block", future)

	// Another tenant's rule and another method's rule, written live and
	// then expired in place (their own runs are not part of this test).
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, flowFor(t, pool, otherTenant, flow, method), []rule.Rule{rl}))
	otherFlow := flow + "-other-method"
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, flowFor(t, pool, tenant, otherFlow, otherMethod),
		[]rule.Rule{minimalRule(otherFlow, "block", future)}))
	tag, err := pool.Exec(ctx,
		`UPDATE rules SET expiration_time = now() - interval '1 hour'
		  WHERE rule_type = 'auto' AND ((tenant_id = $1 AND method = $2) OR (tenant_id = $3 AND method = $4))`,
		otherTenant, method, tenant, otherMethod)
	require.NoError(t, err)
	require.Equal(t, int64(2), tag.RowsAffected(), "both other partitions hold an expired rule")

	// The run of (tenant, method) writes an expired rule: its prune
	// soft-deletes that one and nothing else.
	expired := minimalRule(flow, "block", time.Now().Add(-time.Hour))
	require.NoError(t, rulesStore.UpsertAutoRules(ctx, flowFor(t, pool, tenant, flow, method), []rule.Rule{expired}))

	own := listRulesByNaturalKey(t, pool, tenant, method, expired.Predicates, flow)
	require.Len(t, own, 1)
	assert.NotNil(t, own[0].DeletedAt, "the run's own expired rule is pruned")

	byTenant := listRulesByNaturalKey(t, pool, otherTenant, method, rl.Predicates, flow)
	require.Len(t, byTenant, 1)
	assert.Nil(t, byTenant[0].DeletedAt, "another tenant's expired rule of the same method and flow name survives")

	byMethod := listRulesByNaturalKey(t, pool, tenant, otherMethod, rl.Predicates, otherFlow)
	require.Len(t, byMethod, 1)
	assert.Nil(t, byMethod[0].DeletedAt, "the same tenant's expired rule of another method survives")
}

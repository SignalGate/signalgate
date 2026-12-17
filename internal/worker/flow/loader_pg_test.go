package flow

// Postgres-backed tests of PGFlowLoader.
//
// TestMain boots one throwaway Postgres container for the package and applies
// the embedded migrations (migrations/postgres) with internal/migrate, the
// same path the binaries use. Docker is required: where it is not reachable
// (testinfra.ProbeDocker), TestMain starts no container and the tests that
// need one skip (setupPG); CI's skip budget fails a run in which they skip,
// so they stay part of the green build. `go test -short` starts no container
// and skips the same tests.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/testinfra"
	"github.com/SignalGate/signalgate/migrations/postgres"
)

// pgPool is the pool of the package's Postgres container; nil under -short
// and where Docker is not reachable.
// Each test uses its own random tenant, so rows from one test never reach
// another.
var pgPool *pgxpool.Pool

func TestMain(m *testing.M) {
	// testing.Short() requires flags to be parsed first.
	testing.Init()
	flag.Parse()

	if testing.Short() {
		os.Exit(m.Run())
	}
	if err := testinfra.ProbeDocker(); err != nil {
		log.Printf("flow tests: %v (%s)", err, testinfra.NoDockerReason)
		os.Exit(m.Run())
	}
	os.Exit(runWithPostgres(m))
}

// runWithPostgres boots the container, migrates it and runs the tests. Any
// setup failure fails the run (exit code 1) rather than skipping the tests.
func runWithPostgres(m *testing.M) int {
	ctx := context.Background()
	startedAt := time.Now()

	pg, err := testinfra.StartPostgres(ctx)
	if err != nil {
		log.Printf("flow tests: %v (Docker is required; use -short to skip DB-backed tests)", err)
		return 1
	}
	defer func() {
		if err := pg.Terminate(ctx); err != nil {
			log.Printf("flow tests: container terminate: %v", err)
		}
	}()

	if err := migrate.Apply(ctx, pg.DSN, postgres.FS); err != nil {
		log.Printf("flow tests: migrations: %v", err)
		return 1
	}
	pool, err := pgxpool.New(ctx, pg.DSN)
	if err != nil {
		log.Printf("flow tests: pool: %v", err)
		return 1
	}
	defer pool.Close()
	log.Printf("flow tests: container ready + migrations applied in %s", time.Since(startedAt))

	pgPool = pool
	return m.Run()
}

// setupPG returns the shared pool, or skips the test under -short and where
// Docker is not reachable.
func setupPG(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if testing.Short() {
		t.Skip("Postgres-backed test (skipped by -short)")
	}
	testinfra.SkipWithoutDocker(t)
	require.NotNil(t, pgPool, "TestMain did not start Postgres")
	return pgPool
}

// pgTenant returns a tenant id unique to this test run.
func pgTenant(t *testing.T, test string) string {
	t.Helper()
	b := make([]byte, 4)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return fmt.Sprintf("flow-%s-%s", test, hex.EncodeToString(b))
}

// pgInsertFlow inserts one flow_specs row, after it created the tenant when
// it has no row yet, and returns its updated_at.
func pgInsertFlow(t *testing.T, pool *pgxpool.Pool, tenant, name string, enabled bool, spec string) time.Time {
	t.Helper()
	require.NoError(t, testinfra.EnsureTenants(t.Context(), pool, tenant))
	var updatedAt time.Time
	err := pool.QueryRow(t.Context(),
		`INSERT INTO flow_specs (tenant_id, name, enabled, spec)
		 VALUES ($1, $2, $3, $4::jsonb)
		 RETURNING updated_at`,
		tenant, name, enabled, spec,
	).Scan(&updatedAt)
	require.NoError(t, err, "insert flow_specs row")
	return updatedAt
}

// pgLoadTenant runs the real loader (with the default CH_RETENTION_DAYS of
// 30) and returns the valid specs and the invalid flows of one tenant (other
// tests' rows share the table), keyed by flow name.
func pgLoadTenant(t *testing.T, pool *pgxpool.Pool, tenant string) (map[string]flowspec.FlowSpec, map[string]InvalidFlow) {
	t.Helper()
	return pgLoadTenantWith(t, pool, tenant, loaderLimits)
}

func pgLoadTenantWith(t *testing.T, pool *pgxpool.Pool, tenant string, limits flowspec.Limits) (map[string]flowspec.FlowSpec, map[string]InvalidFlow) {
	t.Helper()
	res, err := NewPGFlowLoader(pool, limits).Load(t.Context())
	require.NoError(t, err)
	specs := map[string]flowspec.FlowSpec{}
	for _, s := range res.Specs {
		if s.TenantID != tenant {
			continue
		}
		_, dup := specs[s.Name]
		require.False(t, dup, "the loader returns each row once")
		specs[s.Name] = s
	}
	invalid := map[string]InvalidFlow{}
	for _, f := range res.Invalid {
		if f.Key.TenantID != tenant {
			continue
		}
		_, dup := invalid[f.Key.Name]
		require.False(t, dup, "the loader reports each row once")
		_, alsoValid := specs[f.Key.Name]
		require.False(t, alsoValid, "a row is valid or invalid, never both")
		invalid[f.Key.Name] = f
	}
	return specs, invalid
}

// TestPGFlowLoader_LoadsEnabledRowsOnly: the loader returns the enabled rows
// and never a paused one (enabled = false), so pausing a flow removes its
// runner at the next reconcile. The row's columns are canonical over the
// JSONB's tenant_id, and updated_at and enabled_at are carried into the
// spec's row metadata exactly. Re-enabling the paused row brings it back on
// the next load.
func TestPGFlowLoader_LoadsEnabledRowsOnly(t *testing.T) {
	pool := setupPG(t)
	tenant := pgTenant(t, "enabled")

	// validJSONB carries tenant_id "acme": the column must win.
	activeAt := pgInsertFlow(t, pool, tenant, "active", true, validJSONB)
	pgInsertFlow(t, pool, tenant, "paused", false, validJSONB)

	got, invalid := pgLoadTenant(t, pool, tenant)
	assert.Empty(t, invalid)
	require.Len(t, got, 1, "only the enabled row is loaded")
	active, ok := got["active"]
	require.True(t, ok, "the enabled row is loaded")
	assert.NotContains(t, got, "paused", "a paused row is never loaded")

	assert.Equal(t, tenant, active.TenantID, "tenant_id from the row column, not the JSONB")
	assert.Equal(t, "active", active.Name, "name from the row column")
	assert.Equal(t, "login", active.Method)
	assert.Equal(t, 168*time.Hour, active.AnalysisWindow)
	require.False(t, active.UpdatedAt.IsZero(), "the loader sets UpdatedAt")
	assert.True(t, active.UpdatedAt.Equal(activeAt),
		"UpdatedAt %v must equal the row's updated_at %v", active.UpdatedAt, activeAt)
	assert.True(t, active.EnabledAt.Equal(activeAt),
		"EnabledAt %v must equal the row's enabled_at (the insert time %v)", active.EnabledAt, activeAt)

	// Pause the active row, re-enable the paused one.
	_, err := pool.Exec(t.Context(),
		`UPDATE flow_specs SET enabled = NOT enabled, updated_at = now() WHERE tenant_id = $1`, tenant)
	require.NoError(t, err)

	got, _ = pgLoadTenant(t, pool, tenant)
	require.Len(t, got, 1)
	assert.Contains(t, got, "paused", "the re-enabled row is loaded")
	assert.NotContains(t, got, "active", "the now-paused row is not")
}

// TestPGFlowLoader_ReportsInvalidRows: a stored spec that fails decoding or
// validation is reported in LoadResult.Invalid with its reason and updated_at
// (not counted here: the orchestrator counts and marks it once); the valid
// rows of the same load are still returned and the load itself does not fail.
func TestPGFlowLoader_ReportsInvalidRows(t *testing.T) {
	pool := setupPG(t)
	tenant := pgTenant(t, "invalid")

	pgInsertFlow(t, pool, tenant, "good", true, validJSONB)
	badAt := pgInsertFlow(t, pool, tenant, "no-target", true, `{"method": "login"}`)
	pgInsertFlow(t, pool, tenant, "bad-action", true, `{"method": "login", "target_method": "purchase", "action": "allow"}`)
	pgInsertFlow(t, pool, tenant, "old-key", true, `{"method": "login", "target_method": "purchase", "heavy": false}`)
	pgInsertFlow(t, pool, tenant, "not-minable", true, `{"method": "login", "target_method": "purchase", "included_fields": ["languages"]}`)
	pgInsertFlow(t, pool, tenant, "paused-bad", false, `{"method": "login"}`)

	got, invalid := pgLoadTenant(t, pool, tenant)
	assert.Len(t, got, 1, "only the valid row is returned")
	assert.Contains(t, got, "good")

	reasons := map[string]string{}
	for name, f := range invalid {
		reasons[name] = f.Reason
		require.Error(t, f.Err)
		assert.Equal(t, flowspec.FlowKey{TenantID: tenant, Name: name}, f.Key)
	}
	assert.Equal(t, map[string]string{
		"no-target":   flowspec.IssueRequired,
		"bad-action":  flowspec.IssueInvalid,
		"old-key":     flowspec.IssueUnknownField,
		"not-minable": flowspec.IssueNotMinable,
	}, reasons, "every enabled invalid row is reported with its first issue; a paused one is not read")
	assert.True(t, invalid["no-target"].UpdatedAt.Equal(badAt), "the invalid row carries its updated_at")
}

// TestPGFlowLoader_MinimalRowGetsDefaults: a row that stores only the method
// pair (as a spec written outside the admin API might) loads with every
// default applied, so its runner honours a complete spec: the medium flow.
func TestPGFlowLoader_MinimalRowGetsDefaults(t *testing.T) {
	pool := setupPG(t)
	tenant := pgTenant(t, "minimal")

	pgInsertFlow(t, pool, tenant, "minimal", true, `{"method": "signup", "target_method": "signup_verified"}`)

	got, invalid := pgLoadTenant(t, pool, tenant)
	require.Empty(t, invalid)
	spec, ok := got["minimal"]
	require.True(t, ok, "the minimal row is a valid spec")
	assert.Equal(t, flowspec.StrategyEclat, spec.Strategy)
	assert.Equal(t, 20*time.Minute, spec.Schedule)
	assert.Equal(t, 15*time.Minute, spec.WallClockBudget)
	assert.Equal(t, flowspec.DefaultIncludedFields(), spec.IncludedFields)
	assert.Equal(t, time.Hour, spec.RuleLifespan)
	assert.Equal(t, 96*time.Hour, spec.AnalysisWindow)
}

// TestPGFlowLoader_RetentionMakesAStoredFlowInvalid: lowering
// CH_RETENTION_DAYS below a stored flow's analysis_window makes the same row
// invalid on the next load, with reason out_of_range.
func TestPGFlowLoader_RetentionMakesAStoredFlowInvalid(t *testing.T) {
	pool := setupPG(t)
	tenant := pgTenant(t, "retention")
	pgInsertFlow(t, pool, tenant, "weekly", true, validJSONB) // 168h window

	got, _ := pgLoadTenantWith(t, pool, tenant, flowspec.Limits{RetentionDays: 7})
	assert.Contains(t, got, "weekly", "7 days of retention hold a 168h window")

	got, invalid := pgLoadTenantWith(t, pool, tenant, flowspec.Limits{RetentionDays: 6})
	assert.NotContains(t, got, "weekly")
	require.Contains(t, invalid, "weekly")
	assert.Equal(t, flowspec.IssueOutOfRange, invalid["weekly"].Reason)
	assert.Contains(t, invalid["weekly"].Err.Error(), "CH_RETENTION_DAYS=6")
}

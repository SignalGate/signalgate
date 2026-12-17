// DB-backed integration tests for the FlowStatus write path. Skipped under
// `-short` exactly like rules_test.go — each runs on a database of its own
// on the testcontainers Postgres booted in TestMain, with the embedded
// migrations applied (setupPG), so the SQL runs against the real flow_specs
// shape.
package store

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/testinfra"
)

// insertFlowSpec inserts a minimal flow_specs row for the (tenant, name) key
// with the given enabled flag, after it created the tenant if needed. `spec` is a NOT NULL JSONB carrying just the
// tenant_id (enough to satisfy the column + mirror real rows). Returns nothing;
// fails the test on error.
func insertFlowSpec(t *testing.T, pool *pgxpool.Pool, tenant, name string, enabled bool) {
	t.Helper()
	require.NoError(t, testinfra.EnsureTenants(t.Context(), pool, tenant))
	_, err := pool.Exec(t.Context(),
		`INSERT INTO flow_specs (tenant_id, name, enabled, spec)
		 VALUES ($1, $2, $3, $4::jsonb)`,
		tenant, name, enabled, `{"tenant_id":"`+tenant+`"}`,
	)
	require.NoError(t, err, "insert flow_specs row")
}

// readRunStatus reads back the run-status columns for one (tenant, name) row.
func readRunStatus(t *testing.T, pool *pgxpool.Pool, tenant, name string) (lastRunAt *time.Time, status, lastErr *string, metrics *string) {
	t.Helper()
	err := pool.QueryRow(t.Context(),
		`SELECT last_run_at, last_run_status, last_error, last_run_metrics::text
		   FROM flow_specs WHERE tenant_id = $1 AND name = $2`,
		tenant, name,
	).Scan(&lastRunAt, &status, &lastErr, &metrics)
	require.NoError(t, err, "read run status")
	return
}

// TestUpdateRunStatusWithMetrics_EnforcingRunnerWritePathUnchanged is the
// guard-rail: UpdateRunStatusWithMetrics, used by the enforcing scheduled
// runner, must write to an ENABLED row (no enabled=false guard in its WHERE
// clause). If someone ever adds such a guard, this test goes red.
func TestUpdateRunStatusWithMetrics_EnforcingRunnerWritePathUnchanged(t *testing.T) {
	pool := setupPG(t)
	fs := NewFlowStatus(pool)
	const tenant, name = "acme-enforcing-unchanged", "flow-e"

	insertFlowSpec(t, pool, tenant, name, true) // ENABLED — the enforcing case

	err := fs.UpdateRunStatusWithMetrics(
		t.Context(), tenant, name, "ok", "", []byte(`{"strategy":"enforcing"}`))
	require.NoError(t, err)

	gotAt, gotStatus, _, gotMetrics := readRunStatus(t, pool, tenant, name)
	require.NotNil(t, gotAt, "enforcing runner writes last_run_at on an ENABLED row")
	assert.Equal(t, "ok", *gotStatus)
	require.NotNil(t, gotMetrics)
	assert.Contains(t, *gotMetrics, "enforcing",
		"UpdateRunStatusWithMetrics must write enabled rows — no enabled=false guard")
}

// TestUpdateRunStatusWithMetrics_NilMetricsLeavesPriorMetrics: a failed run
// (nil metricsJSON) records last_run_at, last_run_status and last_error but
// leaves the prior run's last_run_metrics untouched.
func TestUpdateRunStatusWithMetrics_NilMetricsLeavesPriorMetrics(t *testing.T) {
	pool := setupPG(t)
	fs := NewFlowStatus(pool)
	const tenant, name = "acme-nilmetrics", "flow-z"

	insertFlowSpec(t, pool, tenant, name, true)
	require.NoError(t, fs.UpdateRunStatusWithMetrics(
		t.Context(), tenant, name, "ok", "", []byte(`{"strategy":"prior"}`)))
	firstAt, _, _, _ := readRunStatus(t, pool, tenant, name)
	require.NotNil(t, firstAt)

	require.NoError(t, fs.UpdateRunStatusWithMetrics(
		t.Context(), tenant, name, "error", "ch unreachable", nil))

	gotAt, gotStatus, gotErr, gotMetrics := readRunStatus(t, pool, tenant, name)
	require.NotNil(t, gotAt)
	assert.False(t, gotAt.Before(*firstAt), "last_run_at moves forward on the failed run")
	assert.Equal(t, "error", *gotStatus)
	require.NotNil(t, gotErr)
	assert.Contains(t, *gotErr, "ch unreachable")
	require.NotNil(t, gotMetrics, "prior metrics retained on the nil-metrics error branch")
	assert.Contains(t, *gotMetrics, "prior", "nil metricsJSON leaves last_run_metrics unchanged")
}

// TestUpdateRunStatusWithMetrics_MissingRowIsNoOp: a flow deleted between the
// tick's start and its status write is not an error, and no row appears.
func TestUpdateRunStatusWithMetrics_MissingRowIsNoOp(t *testing.T) {
	pool := setupPG(t)
	fs := NewFlowStatus(pool)
	const tenant, name = "acme-missing-row", "flow-gone"

	require.NoError(t, fs.UpdateRunStatusWithMetrics(
		t.Context(), tenant, name, "ok", "", []byte(`{"strategy":"eclat"}`)))

	var n int
	require.NoError(t, pool.QueryRow(t.Context(),
		`SELECT count(*) FROM flow_specs WHERE tenant_id = $1 AND name = $2`, tenant, name).Scan(&n))
	assert.Equal(t, 0, n, "the status write never inserts a flow_specs row")
}

// TestMarkInvalid_WritesTheInvalidStatus: MarkInvalid records status
// 'invalid', the validation message and last_run_at on an enabled row whose
// updated_at is still the one the loader read, and keeps the previous
// last_run_metrics.
func TestMarkInvalid_WritesTheInvalidStatus(t *testing.T) {
	pool := setupPG(t)
	fs := NewFlowStatus(pool)
	const tenant, name = "acme-mark-invalid", "flow-inv"

	insertFlowSpec(t, pool, tenant, name, true)
	require.NoError(t, fs.UpdateRunStatusWithMetrics(t.Context(), tenant, name, "ok", "", []byte(`{"strategy":"prior"}`)))
	updatedAt := rowUpdatedAt(t, pool, tenant, name)

	marked, err := fs.MarkInvalid(t.Context(), tenant, name, "analysis_window: must be in (0, 72h0m0s]", updatedAt)
	require.NoError(t, err)
	assert.True(t, marked, "the unchanged enabled row is marked")

	gotAt, gotStatus, gotErr, gotMetrics := readRunStatus(t, pool, tenant, name)
	require.NotNil(t, gotAt)
	assert.Equal(t, "invalid", *gotStatus)
	require.NotNil(t, gotErr)
	assert.Contains(t, *gotErr, "analysis_window")
	require.NotNil(t, gotMetrics)
	assert.Contains(t, *gotMetrics, "prior", "an invalid flow keeps its previous metrics")
}

// TestMarkInvalid_SkipsAnEditedOrPausedRow: the write lands only while the
// row is unchanged since the load and still enabled, so an operator who fixed
// or paused the flow in the meantime is never overwritten with a stale
// verdict, and it reports whether a row was marked (the orchestrator retries
// a mark that matched nothing). A zero updated_at skips the edit guard.
func TestMarkInvalid_SkipsAnEditedOrPausedRow(t *testing.T) {
	pool := setupPG(t)
	fs := NewFlowStatus(pool)
	const tenant = "acme-mark-guard"

	insertFlowSpec(t, pool, tenant, "edited", true)
	loaded := rowUpdatedAt(t, pool, tenant, "edited")
	_, err := pool.Exec(t.Context(),
		`UPDATE flow_specs SET updated_at = updated_at + interval '1 second' WHERE tenant_id = $1 AND name = 'edited'`, tenant)
	require.NoError(t, err)
	marked, err := fs.MarkInvalid(t.Context(), tenant, "edited", "stale verdict", loaded)
	require.NoError(t, err)
	assert.False(t, marked, "an edited row matches nothing")
	_, status, _, _ := readRunStatus(t, pool, tenant, "edited")
	assert.Nil(t, status, "a row edited since the load is not marked")

	insertFlowSpec(t, pool, tenant, "paused", false)
	marked, err = fs.MarkInvalid(t.Context(), tenant, "paused", "stale verdict", time.Time{})
	require.NoError(t, err)
	assert.False(t, marked, "a paused row matches nothing")
	_, status, _, _ = readRunStatus(t, pool, tenant, "paused")
	assert.Nil(t, status, "a paused row is not marked")

	insertFlowSpec(t, pool, tenant, "unguarded", true)
	marked, err = fs.MarkInvalid(t.Context(), tenant, "unguarded", "no guard", time.Time{})
	require.NoError(t, err)
	assert.True(t, marked)
	_, status, _, _ = readRunStatus(t, pool, tenant, "unguarded")
	require.NotNil(t, status)
	assert.Equal(t, "invalid", *status)

	marked, err = fs.MarkInvalid(t.Context(), tenant, "missing", "gone", time.Time{})
	require.NoError(t, err, "a missing row is not an error")
	assert.False(t, marked)
}

// TestUpdateRunStatus_CheckRefusesUnknownStatus: the flow_specs CHECK
// constraint refuses a status outside the run-status vocabulary.
func TestUpdateRunStatus_CheckRefusesUnknownStatus(t *testing.T) {
	pool := setupPG(t)
	fs := NewFlowStatus(pool)
	const tenant, name = "acme-status-check", "flow-c"
	insertFlowSpec(t, pool, tenant, name, true)
	for _, status := range []string{"ok", "zero_rules", "error", "timeout", "guard_tripped", "invalid"} {
		require.NoError(t, fs.UpdateRunStatusWithMetrics(t.Context(), tenant, name, status, "", nil), status)
	}
	assert.Error(t, fs.UpdateRunStatusWithMetrics(t.Context(), tenant, name, "partial", "", nil))
}

// rowUpdatedAt reads the row's updated_at.
func rowUpdatedAt(t *testing.T, pool *pgxpool.Pool, tenant, name string) time.Time {
	t.Helper()
	var at time.Time
	require.NoError(t, pool.QueryRow(t.Context(),
		`SELECT updated_at FROM flow_specs WHERE tenant_id = $1 AND name = $2`, tenant, name).Scan(&at))
	return at
}

package migrate_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/migrate"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// TestParseTTL: the table TTL as the server prints it, as it is written, a
// table without one, forms the reconcile does not manage, and a column TTL
// (inside the column list, never the table's).
func TestParseTTL(t *testing.T) {
	const cols = "CREATE TABLE d.events (`timestamp` DateTime64(3), `x` String) ENGINE = MergeTree PARTITION BY toYYYYMMDD(timestamp) ORDER BY timestamp"
	cases := []struct {
		name  string
		query string
		want  migrate.TTL
	}{
		{"printed", cols + " TTL toDateTime(timestamp) + toIntervalDay(30) SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1",
			migrate.TTL{Raw: "toDateTime(timestamp) + toIntervalDay(30)", Days: 30}},
		{"written", cols + " TTL toDateTime(timestamp) + INTERVAL 7 DAY SETTINGS ttl_only_drop_parts = 1",
			migrate.TTL{Raw: "toDateTime(timestamp) + INTERVAL 7 DAY", Days: 7}},
		{"no settings", cols + " TTL toDateTime(timestamp) + toIntervalDay(365)",
			migrate.TTL{Raw: "toDateTime(timestamp) + toIntervalDay(365)", Days: 365}},
		{"none", cols + " SETTINGS index_granularity = 8192", migrate.TTL{}},
		{"hours", cols + " TTL toDateTime(timestamp) + toIntervalHour(12) SETTINGS index_granularity = 8192",
			migrate.TTL{Raw: "toDateTime(timestamp) + toIntervalHour(12)"}},
		{"delete where", cols + " TTL toDateTime(timestamp) + toIntervalDay(30) WHERE x = 'a' SETTINGS index_granularity = 8192",
			migrate.TTL{Raw: "toDateTime(timestamp) + toIntervalDay(30) WHERE x = 'a'"}},
		{"other column", cols + " TTL toDateTime(other) + toIntervalDay(30)", migrate.TTL{Raw: "toDateTime(other) + toIntervalDay(30)"}},
		{"zero days", cols + " TTL toDateTime(timestamp) + toIntervalDay(0)", migrate.TTL{Raw: "toDateTime(timestamp) + toIntervalDay(0)"}},
		{"column ttl only", "CREATE TABLE d.events (`timestamp` DateTime64(3), `x` String TTL toDateTime(timestamp) + toIntervalDay(1)) ENGINE = MergeTree ORDER BY timestamp SETTINGS index_granularity = 8192",
			migrate.TTL{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := migrate.ParseTTL(c.query)
			assert.Equal(t, c.want, got)
			assert.Equal(t, c.want.Days > 0, got.Managed())
		})
	}
	assert.Equal(t, "30d", migrate.TTL{Raw: "x", Days: 30}.String())
	assert.Equal(t, "none", migrate.TTL{}.String())
	assert.Equal(t, "toDateTime(timestamp) + toIntervalHour(12)", migrate.TTL{Raw: "toDateTime(timestamp) + toIntervalHour(12)"}.String())
}

// migrated applies the schema to a fresh database and returns it.
func migrated(t *testing.T) (string, migrate.ClickHouse) {
	t.Helper()
	db, target := chDatabase(t)
	_, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.NoError(t, err)
	return db, target
}

// ttls reads the TTL of both tables through the boot check.
func ttls(t *testing.T, target migrate.ClickHouse) map[string]migrate.TTL {
	t.Helper()
	st, err := migrate.CheckClickHouse(t.Context(), target, migrate.ClickHouseSchemaVersion())
	require.NoError(t, err)
	return st.TTL
}

func days(t *testing.T, target migrate.ClickHouse) map[string]int {
	t.Helper()
	out := map[string]int{}
	for table, ttl := range ttls(t, target) {
		out[table] = ttl.Days
	}
	return out
}

// mutations counts the mutations of database (a materialised TTL change is
// one per table).
func mutations(t *testing.T, database string) uint64 {
	t.Helper()
	var n uint64
	require.NoError(t, chConn(t).QueryRow(t.Context(), "SELECT count() FROM system.mutations WHERE database = ?", database).Scan(&n))
	return n
}

// TestReconcileRetention_UpAndDown: at the shipped 30 days nothing changes;
// a longer retention is set on both tables without the shrink flag, as a
// metadata-only change (no mutation rewrites a part); a shorter one is
// refused without the flag, for both tables and before either is altered,
// and set with it.
func TestReconcileRetention_UpAndDown(t *testing.T) {
	db, target := migrated(t)

	changes, err := migrate.ReconcileRetention(t.Context(), target, chschema.InitialRetentionDays, false)
	require.NoError(t, err)
	assert.Empty(t, changes, "the shipped TTL is already 30 days")

	changes, err = migrate.ReconcileRetention(t.Context(), target, 45, false)
	require.NoError(t, err)
	thirty := migrate.TTL{Raw: "toDateTime(timestamp) + toIntervalDay(30)", Days: 30}
	assert.Equal(t, []migrate.RetentionChange{
		{Table: "events", From: thirty, ToDays: 45},
		{Table: "checks", From: thirty, ToDays: 45},
	}, changes)
	assert.Equal(t, map[string]int{"events": 45, "checks": 45}, days(t, target))
	assert.Zero(t, mutations(t, db), "materialize_ttl_after_modify=0: no part is rewritten")

	_, err = migrate.ReconcileRetention(t.Context(), target, 7, false)
	require.Error(t, err)
	assert.True(t, errors.Is(err, migrate.ErrRetentionShrink), "%v", err)
	var shrink *migrate.ShrinkError
	require.True(t, errors.As(err, &shrink))
	assert.Equal(t, "events", shrink.Table)
	assert.Equal(t, 7, shrink.ToDays)
	assert.Contains(t, err.Error(), "clickhouse table events has a TTL of 45 days")
	assert.Contains(t, err.Error(), "clickhouse table checks has a TTL of 45 days")
	assert.Contains(t, err.Error(), "CH_RETENTION_ALLOW_SHRINK=true")
	assert.Equal(t, map[string]int{"events": 45, "checks": 45}, days(t, target), "a refusal changes nothing")

	changes, err = migrate.ReconcileRetention(t.Context(), target, 7, true)
	require.NoError(t, err)
	assert.Len(t, changes, 2)
	assert.Equal(t, map[string]int{"events": 7, "checks": 7}, days(t, target))
	assert.Zero(t, mutations(t, db))

	_, err = migrate.ReconcileRetention(t.Context(), target, 0, true)
	assert.ErrorContains(t, err, "at least 1")
}

// TestReconcileRetention_PartialShrinkChangesNothing: when only one table
// would shrink, the refusal still leaves the other one as it was.
func TestReconcileRetention_PartialShrinkChangesNothing(t *testing.T) {
	db, target := migrated(t)
	chExec(t, "ALTER TABLE "+db+".checks MODIFY TTL toDateTime(timestamp) + INTERVAL 60 DAY")

	_, err := migrate.ReconcileRetention(t.Context(), target, 45, false)
	require.Error(t, err)
	var shrink *migrate.ShrinkError
	require.True(t, errors.As(err, &shrink))
	assert.Equal(t, "checks", shrink.Table)
	assert.Equal(t, map[string]int{"events": 30, "checks": 60}, days(t, target), "events did not grow either")
}

// TestReconcileRetention_NoTTLAndForeignTTL: a table without a TTL keeps
// every row, so giving it one is a shrink; a TTL of another form is never
// changed, with or without the flag.
func TestReconcileRetention_NoTTLAndForeignTTL(t *testing.T) {
	db, target := migrated(t)
	chExec(t, "ALTER TABLE "+db+".events REMOVE TTL")
	assert.Equal(t, migrate.TTL{}, ttls(t, target)["events"])

	_, err := migrate.ReconcileRetention(t.Context(), target, 30, false)
	require.True(t, errors.Is(err, migrate.ErrRetentionShrink), "%v", err)
	assert.Contains(t, err.Error(), "no TTL (rows are kept for ever)")
	changes, err := migrate.ReconcileRetention(t.Context(), target, 30, true)
	require.NoError(t, err)
	assert.Equal(t, []migrate.RetentionChange{{Table: "events", From: migrate.TTL{}, ToDays: 30}}, changes)
	assert.Equal(t, map[string]int{"events": 30, "checks": 30}, days(t, target))

	chExec(t, "ALTER TABLE "+db+".checks MODIFY TTL toDateTime(timestamp) + toIntervalHour(36)")
	for _, allow := range []bool{false, true} {
		_, err = migrate.ReconcileRetention(t.Context(), target, 40, allow)
		require.True(t, errors.Is(err, migrate.ErrUnmanagedTTL), "allow %v: %v", allow, err)
		assert.Contains(t, err.Error(), "toIntervalHour(36)")
	}
	got := ttls(t, target)
	assert.Equal(t, 30, got["events"].Days, "nothing altered")
	assert.Equal(t, "toDateTime(timestamp) + toIntervalHour(36)", got["checks"].Raw)
}

// TestReconcileRetention_MissingTable: a schema table that is gone is an
// error, not a silent skip.
func TestReconcileRetention_MissingTable(t *testing.T) {
	db, target := migrated(t)
	chExec(t, "DROP TABLE "+db+".checks")
	_, err := migrate.ReconcileRetention(t.Context(), target, 45, true)
	require.True(t, errors.Is(err, migrate.ErrClickHouseSchemaMismatch), "%v", err)
	assert.Contains(t, err.Error(), "no table checks")
}

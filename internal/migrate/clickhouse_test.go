package migrate_test

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/testinfra"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// chDatabase returns a fresh ClickHouse database name for the test (nothing
// is created) and its migrate target on the package's server. It skips the
// test under -short and where Docker is not reachable.
func chDatabase(t *testing.T) (string, migrate.ClickHouse) {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	name := testDatabaseName(t)
	return name, ch.Target(name)
}

// chConn opens a connection to the package's ClickHouse server (database
// default).
func chConn(t *testing.T) driver.Conn {
	t.Helper()
	conn, err := ch.Open(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// chExec runs one statement on the package's ClickHouse server.
func chExec(t *testing.T, stmt string, args ...any) {
	t.Helper()
	require.NoError(t, chConn(t).Exec(t.Context(), stmt, args...), stmt)
}

// chTables lists the tables of database.
func chTables(t *testing.T, database string) []string {
	t.Helper()
	rows, err := chConn(t).Query(t.Context(), "SELECT name FROM system.tables WHERE database = ? ORDER BY name", database)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var n string
		require.NoError(t, rows.Scan(&n))
		names = append(names, n)
	}
	require.NoError(t, rows.Err())
	return names
}

// chDatabaseExists reports whether database exists on the server.
func chDatabaseExists(t *testing.T, database string) bool {
	t.Helper()
	var n uint64
	require.NoError(t, chConn(t).QueryRow(t.Context(), "SELECT count() FROM system.databases WHERE name = ?", database).Scan(&n))
	return n == 1
}

// chSnapshot lists every column (name and type, in position order) and the
// engine clause of every table of database, one line each.
func chSnapshot(t *testing.T, database string) []string {
	t.Helper()
	conn := chConn(t)
	var out []string
	rows, err := conn.Query(t.Context(),
		"SELECT table, name, type FROM system.columns WHERE database = ? ORDER BY table, position", database)
	require.NoError(t, err)
	for rows.Next() {
		var table, name, typ string
		require.NoError(t, rows.Scan(&table, &name, &typ))
		out = append(out, fmt.Sprintf("column %s.%s %s", table, name, typ))
	}
	require.NoError(t, rows.Err())
	_ = rows.Close()
	rows, err = conn.Query(t.Context(), "SELECT name, engine_full FROM system.tables WHERE database = ? ORDER BY name", database)
	require.NoError(t, err)
	for rows.Next() {
		var name, engine string
		require.NoError(t, rows.Scan(&name, &engine))
		out = append(out, fmt.Sprintf("table %s %s", name, engine))
	}
	require.NoError(t, rows.Err())
	_ = rows.Close()
	return out
}

// chVersionRows returns the version rows golang-migrate wrote, oldest first.
func chVersionRows(t *testing.T, database string) [][2]int64 {
	t.Helper()
	rows, err := chConn(t).Query(t.Context(), "SELECT version, dirty FROM "+database+".schema_migrations ORDER BY sequence")
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var out [][2]int64
	for rows.Next() {
		var v int64
		var dirty uint8
		require.NoError(t, rows.Scan(&v, &dirty))
		out = append(out, [2]int64{v, int64(dirty)})
	}
	require.NoError(t, rows.Err())
	return out
}

// withV2 is the embedded schema plus a second migration that adds a column
// to both tables. It appends the column, which is enough for the migration
// mechanics these tests check; a real release places a new column with
// ADD COLUMN ... AFTER where eventColumns puts it, never after the
// server-set tail (docs/ARCHITECTURE.md section 4a.6).
func withV2(t *testing.T) fs.FS {
	t.Helper()
	init, err := fs.ReadFile(chschema.FS, chschema.InitFile)
	require.NoError(t, err)
	return fstest.MapFS{
		chschema.InitFile:            {Data: init},
		"000002_extra_column.up.sql": {Data: []byte("ALTER TABLE events ADD COLUMN extra String DEFAULT '';\nALTER TABLE checks ADD COLUMN extra String DEFAULT '';\n")},
	}
}

// TestClickHouseSchemaVersion: the build expects the highest embedded
// version, 1 today; SchemaVersion reads the highest version of any set and
// refuses an empty one.
func TestClickHouseSchemaVersion(t *testing.T) {
	assert.Equal(t, uint(1), migrate.ClickHouseSchemaVersion())
	v, err := migrate.SchemaVersion(chschema.FS)
	require.NoError(t, err)
	assert.Equal(t, uint(1), v)

	v, err = migrate.SchemaVersion(withV2(t))
	require.NoError(t, err)
	assert.Equal(t, uint(2), v)

	_, err = migrate.SchemaVersion(fstest.MapFS{"README": {Data: []byte("x")}})
	assert.Error(t, err)
}

// TestValidDatabase: the database name goes into SQL unquoted, so only plain
// identifiers pass, and every entry point refuses another name before it
// connects anywhere.
func TestValidDatabase(t *testing.T) {
	for _, ok := range []string{"signalgate", "SignalGate_2", "_x", "a"} {
		assert.True(t, migrate.ValidDatabase(ok), ok)
	}
	for _, bad := range []string{"", "1abc", "sg-db", "sg.db", "sg db", "x;DROP TABLE y", "`x`", "é"} {
		assert.False(t, migrate.ValidDatabase(bad), bad)
	}
	// Nothing listens on port 1: an attempt to connect would be a
	// different error.
	target := migrate.ClickHouse{Addr: "127.0.0.1:1", Database: "sg-db"}
	_, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	assert.ErrorContains(t, err, "CH_DATABASE must be")
	_, err = migrate.CheckClickHouse(t.Context(), target, 1)
	assert.ErrorContains(t, err, "CH_DATABASE must be")
	_, err = migrate.ReconcileRetention(t.Context(), target, 30, false)
	assert.ErrorContains(t, err, "CH_DATABASE must be")
	_, err = migrate.Run(t.Context(), migrate.Config{PostgresDSN: "postgres://127.0.0.1:1/x", ClickHouse: target, ManageClickHouse: true})
	assert.ErrorContains(t, err, "CH_DATABASE must be")
}

// TestApplyClickHouse_CreatesThenTwiceIsNoOp: on a server without the
// database, the apply creates it, runs the schema and records version 1,
// clean, in a MergeTree schema_migrations table of the same database; a
// second apply changes nothing (not even a version row).
func TestApplyClickHouse_CreatesThenTwiceIsNoOp(t *testing.T) {
	db, target := chDatabase(t)
	require.False(t, chDatabaseExists(t, db))

	got, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.NoError(t, err)
	assert.Equal(t, &migrate.ClickHouseApplied{Database: db, Created: true, From: 0, Version: 1}, got)
	assert.Equal(t, []string{"checks", "events", "schema_migrations"}, chTables(t, db))
	assert.Equal(t, [][2]int64{{1, 1}, {1, 0}}, chVersionRows(t, db), "golang-migrate marks the version dirty, then clean")
	var engine string
	require.NoError(t, chConn(t).QueryRow(t.Context(),
		"SELECT engine FROM system.tables WHERE database = ? AND name = 'schema_migrations'", db).Scan(&engine))
	assert.Equal(t, "MergeTree", engine)
	before := chSnapshot(t, db)

	got, err = migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.NoError(t, err, "a second apply is a no-op")
	assert.Equal(t, &migrate.ClickHouseApplied{Database: db, Created: false, From: 1, Version: 1}, got)
	assert.Equal(t, before, chSnapshot(t, db))
	assert.Len(t, chVersionRows(t, db), 2, "no version row is added")
}

// TestApplyClickHouse_ShippedDDLMatchesAHandApply: the file golang-migrate
// runs is the literal DDL: applying it statement by statement on a plain
// connection (an operator with CH_MANAGE_SCHEMA=false) gives the same
// tables, columns, types, partitioning, sort key, TTL and settings.
func TestApplyClickHouse_ShippedDDLMatchesAHandApply(t *testing.T) {
	managed, target := chDatabase(t)
	_, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.NoError(t, err)
	byHand := testDatabaseName(t)
	require.NoError(t, ch.ApplySchema(t.Context(), byHand, chschema.FS, chschema.InitFile))

	var want []string
	for _, line := range chSnapshot(t, managed) {
		if !strings.Contains(line, "schema_migrations") {
			want = append(want, line)
		}
	}
	assert.Equal(t, want, chSnapshot(t, byHand))
	assert.Contains(t, want, "table events MergeTree PARTITION BY toYYYYMMDD(timestamp) ORDER BY (tenant_id, method, timestamp, user_id) TTL toDateTime(timestamp) + toIntervalDay(30) SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1, non_replicated_deduplication_window = 10000")
	assert.Contains(t, want, "column events.timestamp DateTime64(3, 'UTC')")
	assert.Contains(t, want, "column checks.timestamp DateTime64(3, 'UTC')")
	assert.Contains(t, want, "column checks.check_id UUID")
	assert.Contains(t, want, "column events.envelope_error LowCardinality(String)")
}

// TestApplyClickHouse_EmptyDatabaseIsAdopted: a database that exists but has
// no table yet (created by an operator for the service) is migrated.
func TestApplyClickHouse_EmptyDatabaseIsAdopted(t *testing.T) {
	db, target := chDatabase(t)
	chExec(t, "CREATE DATABASE "+db)

	got, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.NoError(t, err)
	assert.Equal(t, &migrate.ClickHouseApplied{Database: db, Created: false, From: 0, Version: 1}, got)
	assert.Equal(t, []string{"checks", "events", "schema_migrations"}, chTables(t, db))
}

// TestApplyClickHouse_RefusesAForeignDatabase: a database that has tables but
// no schema_migrations table of its own (a wrong CH_DATABASE pointing at
// someone else's data) is refused and left exactly as it was, events table
// of the same name included.
func TestApplyClickHouse_RefusesAForeignDatabase(t *testing.T) {
	db, target := chDatabase(t)
	chExec(t, "CREATE DATABASE "+db)
	chExec(t, "CREATE TABLE "+db+".events (id UInt64, payload String) ENGINE = MergeTree ORDER BY id")
	chExec(t, "CREATE TABLE "+db+".visits (id UInt64) ENGINE = MergeTree ORDER BY id")
	chExec(t, "INSERT INTO "+db+".events VALUES (1, 'theirs')")
	before := chSnapshot(t, db)

	_, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.Error(t, err)
	assert.True(t, errors.Is(err, migrate.ErrForeignDatabase), "%v", err)
	var foreign *migrate.ForeignDatabaseError
	require.True(t, errors.As(err, &foreign))
	assert.Equal(t, db, foreign.Database)
	assert.Equal(t, []string{"events", "visits"}, foreign.Tables)
	assert.Contains(t, err.Error(), "no schema_migrations table of its own")

	assert.Equal(t, before, chSnapshot(t, db), "the foreign database is not changed")
	var payload string
	require.NoError(t, chConn(t).QueryRow(t.Context(), "SELECT payload FROM "+db+".events WHERE id = 1").Scan(&payload))
	assert.Equal(t, "theirs", payload)

	_, err = migrate.CheckClickHouse(t.Context(), target, migrate.ClickHouseSchemaVersion())
	assert.True(t, errors.Is(err, migrate.ErrClickHouseNotMigrated), "the check refuses it too: %v", err)
}

// TestApplyClickHouse_LaterMigration: a database at version 1 takes a later
// migration (both tables gain the column); the apply reports the step.
func TestApplyClickHouse_LaterMigration(t *testing.T) {
	db, target := chDatabase(t)
	_, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.NoError(t, err)

	got, err := migrate.ApplyClickHouse(t.Context(), target, withV2(t))
	require.NoError(t, err)
	assert.Equal(t, &migrate.ClickHouseApplied{Database: db, Created: false, From: 1, Version: 2}, got)
	snap := chSnapshot(t, db)
	assert.Contains(t, snap, "column events.extra String")
	assert.Contains(t, snap, "column checks.extra String")
}

// TestApplyClickHouse_FailedMigrationIsDirty: a migration that fails halfway
// leaves golang-migrate's dirty flag; the apply returns the failure, later
// applies stop on the dirty version, and the boot check refuses it.
func TestApplyClickHouse_FailedMigrationIsDirty(t *testing.T) {
	db, target := chDatabase(t)
	_, err := migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.NoError(t, err)
	init, err := fs.ReadFile(chschema.FS, chschema.InitFile)
	require.NoError(t, err)
	broken := fstest.MapFS{
		chschema.InitFile:      {Data: init},
		"000002_broken.up.sql": {Data: []byte("ALTER TABLE events ADD COLUMN extra String DEFAULT '';\nALTER TABLE no_such_table ADD COLUMN extra String;\n")},
	}

	_, err = migrate.ApplyClickHouse(t.Context(), target, broken)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no_such_table")
	assert.Equal(t, [2]int64{2, 1}, chVersionRows(t, db)[len(chVersionRows(t, db))-1], "version 2 is dirty")

	_, err = migrate.ApplyClickHouse(t.Context(), target, broken)
	assert.ErrorContains(t, err, "Dirty database version 2")

	_, err = migrate.CheckClickHouse(t.Context(), target, 2)
	assert.True(t, errors.Is(err, migrate.ErrClickHouseSchemaMismatch), "%v", err)
	assert.ErrorContains(t, err, "dirty")
}

// TestCheckClickHouse: the read-only boot check of serve and worker. A
// missing database or one without migrations is "not migrated"; the right
// version passes and reports each table's TTL; an older or a newer version,
// and a table missing, are mismatches. The check writes nothing.
func TestCheckClickHouse(t *testing.T) {
	db, target := chDatabase(t)
	want := migrate.ClickHouseSchemaVersion()

	_, err := migrate.CheckClickHouse(t.Context(), target, want)
	assert.True(t, errors.Is(err, migrate.ErrClickHouseNotMigrated), "missing database: %v", err)
	assert.ErrorContains(t, err, "run signalgate migrate")
	assert.False(t, chDatabaseExists(t, db), "the check creates nothing")

	chExec(t, "CREATE DATABASE "+db)
	chExec(t, "CREATE TABLE "+db+".schema_migrations (version Int64, dirty UInt8, sequence UInt64) ENGINE = MergeTree ORDER BY sequence")
	_, err = migrate.CheckClickHouse(t.Context(), target, want)
	assert.True(t, errors.Is(err, migrate.ErrClickHouseNotMigrated), "no version row: %v", err)

	_, err = migrate.ApplyClickHouse(t.Context(), target, chschema.FS)
	require.NoError(t, err)
	before, beforeRows := chSnapshot(t, db), chVersionRows(t, db)
	unchanged := func(when string) {
		t.Helper()
		assert.Equal(t, before, chSnapshot(t, db), "%s: the check changed a table", when)
		assert.Equal(t, beforeRows, chVersionRows(t, db), "%s: the check changed the version rows", when)
	}
	st, err := migrate.CheckClickHouse(t.Context(), target, want)
	require.NoError(t, err)
	unchanged("a passing check")
	assert.Equal(t, db, st.Database)
	assert.Equal(t, uint(1), st.Version)
	assert.Equal(t, map[string]migrate.TTL{
		"events": {Raw: "toDateTime(timestamp) + toIntervalDay(30)", Days: 30},
		"checks": {Raw: "toDateTime(timestamp) + toIntervalDay(30)", Days: 30},
	}, st.TTL)

	_, err = migrate.CheckClickHouse(t.Context(), target, 2)
	var mismatch *migrate.VersionMismatchError
	require.True(t, errors.As(err, &mismatch), "%v", err)
	assert.Equal(t, migrate.VersionMismatchError{Database: db, Applied: 1, Want: 2}, *mismatch)
	assert.ErrorContains(t, err, "run signalgate migrate")
	assert.True(t, errors.Is(err, migrate.ErrClickHouseSchemaMismatch))
	unchanged("an older-version mismatch")

	_, err = migrate.ApplyClickHouse(t.Context(), target, withV2(t))
	require.NoError(t, err)
	before, beforeRows = chSnapshot(t, db), chVersionRows(t, db)
	_, err = migrate.CheckClickHouse(t.Context(), target, 1)
	require.True(t, errors.As(err, &mismatch), "%v", err)
	assert.Equal(t, migrate.VersionMismatchError{Database: db, Applied: 2, Want: 1}, *mismatch)
	assert.ErrorContains(t, err, "newer than the 1 this build expects")
	unchanged("a newer-version mismatch")

	chExec(t, "DROP TABLE "+db+".checks")
	before, beforeRows = chSnapshot(t, db), chVersionRows(t, db)
	_, err = migrate.CheckClickHouse(t.Context(), target, 2)
	assert.True(t, errors.Is(err, migrate.ErrClickHouseSchemaMismatch), "%v", err)
	assert.ErrorContains(t, err, "no table checks")
	unchanged("a missing table")
}

// TestClickHouseMemoryLimitErrors: against a real ClickHouse the read gives
// a count, with no schema applied; a query over its own memory limit adds
// one, and the last error's time is then set, in UTC; a server that does
// not answer is an error, never a count of 0.
func TestClickHouseMemoryLimitErrors(t *testing.T) {
	db, target := chDatabase(t)
	before, err := migrate.ClickHouseMemoryLimitErrors(t.Context(), target)
	require.NoError(t, err)
	if before.Count == 0 {
		assert.True(t, before.Last.IsZero(), "no error, no time: %v", before.Last)
	}
	assert.False(t, chDatabaseExists(t, db), "the read creates nothing")

	start := time.Now()
	var n uint64
	err = chConn(t).QueryRow(t.Context(), "SELECT length(groupArray(number)) FROM numbers(10000000) SETTINGS max_memory_usage = 1000000").Scan(&n)
	require.Error(t, err, "a query over its own memory limit")
	require.ErrorContains(t, err, "code: 241", "MEMORY_LIMIT_EXCEEDED")

	after, err := migrate.ClickHouseMemoryLimitErrors(t.Context(), target)
	require.NoError(t, err)
	assert.Greater(t, after.Count, before.Count, "the query's error is counted")
	assert.Equal(t, time.UTC, after.Last.Location())
	assert.WithinDuration(t, start, after.Last, time.Minute, "the last error's time")

	_, err = migrate.ClickHouseMemoryLimitErrors(t.Context(), migrate.ClickHouse{Addr: "127.0.0.1:1", Database: "signalgate"})
	assert.Error(t, err)
}

// TestCheckClickHouse_Unreachable: a server that does not answer is an
// error of its own (neither "not migrated" nor a mismatch).
func TestCheckClickHouse_Unreachable(t *testing.T) {
	start := time.Now()
	_, err := migrate.CheckClickHouse(t.Context(), migrate.ClickHouse{Addr: "127.0.0.1:1", Database: "signalgate"}, 1)
	require.Error(t, err)
	assert.False(t, errors.Is(err, migrate.ErrClickHouseNotMigrated))
	assert.False(t, errors.Is(err, migrate.ErrClickHouseSchemaMismatch))
	assert.Less(t, time.Since(start), 30*time.Second)
}

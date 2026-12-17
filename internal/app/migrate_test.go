package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/testinfra"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// chDatabaseName is a ClickHouse database name of the test's own on the
// shared server (nothing is created). It skips the test under -short and
// where Docker is not reachable.
func chDatabaseName(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	name := "t_" + strings.ToLower(strings.NewReplacer("/", "_", "-", "_").Replace(t.Name()))
	if len(name) > 40 {
		name = name[:40]
	}
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	return name + "_" + hex.EncodeToString(suffix)
}

// withClickHouse adds the variables that point a role at database on the
// shared ClickHouse to overrides (which win).
func withClickHouse(database string, overrides map[string]string) map[string]string {
	env := map[string]string{
		"CH_HOST": testCH.Host, "CH_PORT": testCH.Port, "CH_USER": testCH.User, "CH_PASSWORD": testCH.Password,
		"CH_DATABASE": database,
	}
	for k, v := range overrides {
		env[k] = v
	}
	return env
}

// chTTLDays reads the retention of both tables of database through the
// boot check.
func chTTLDays(t *testing.T, database string) map[string]int {
	t.Helper()
	st, err := migrate.CheckClickHouse(t.Context(), testCH.Target(database), migrate.ClickHouseSchemaVersion())
	require.NoError(t, err)
	out := map[string]int{}
	for table, ttl := range st.TTL {
		out[table] = ttl.Days
	}
	return out
}

// chDatabaseExists reports whether database exists on the shared server.
func chDatabaseExists(t *testing.T, database string) bool {
	t.Helper()
	conn, err := testCH.Open(t.Context())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	var n uint64
	require.NoError(t, conn.QueryRow(t.Context(), "SELECT count() FROM system.databases WHERE name = ?", database).Scan(&n))
	return n == 1
}

// withVersion2 is the embedded schema plus a later migration that adds a
// column to both tables. It appends the column, which is enough for the
// version checks these tests make; a real release places a new column with
// ADD COLUMN ... AFTER where eventColumns puts it, never after the
// server-set tail (docs/ARCHITECTURE.md section 4a.6).
func withVersion2(t *testing.T) fs.FS {
	t.Helper()
	init, err := fs.ReadFile(chschema.FS, chschema.InitFile)
	require.NoError(t, err)
	return fstest.MapFS{
		chschema.InitFile:            {Data: init},
		"000002_extra_column.up.sql": {Data: []byte("ALTER TABLE events ADD COLUMN extra String DEFAULT '';\nALTER TABLE checks ADD COLUMN extra String DEFAULT '';\n")},
	}
}

// TestRunMigrate_AppliesBothSchemasAndTheRetention: `signalgate migrate`
// reads its settings from the environment: it applies the Postgres baseline
// and the ClickHouse schema into CH_DATABASE, sets the TTL to
// CH_RETENTION_DAYS (growing freely, shrinking only with
// CH_RETENTION_ALLOW_SHRINK=true), and with CH_MANAGE_SCHEMA=false leaves
// ClickHouse alone. A second run is a no-op.
func TestRunMigrate_AppliesBothSchemasAndTheRetention(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	dsn := roleEnv(t, withClickHouse(chDB, map[string]string{"CH_RETENTION_DAYS": "45"}))

	require.NoError(t, RunMigrate(ctx, "v-test"))
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	var pgVersion int64
	require.NoError(t, conn.QueryRow(ctx, "SELECT version FROM schema_migrations").Scan(&pgVersion))
	assert.Equal(t, int64(1), pgVersion)
	assert.Equal(t, map[string]int{"events": 45, "checks": 45}, chTTLDays(t, chDB))
	require.NoError(t, RunMigrate(ctx, "v-test"), "a second run is a no-op")

	t.Setenv("CH_RETENTION_DAYS", "10")
	err = RunMigrate(ctx, "v-test")
	require.True(t, errors.Is(err, migrate.ErrRetentionShrink), "%v", err)
	assert.Contains(t, err.Error(), "CH_RETENTION_ALLOW_SHRINK=true")
	assert.Equal(t, map[string]int{"events": 45, "checks": 45}, chTTLDays(t, chDB))

	t.Setenv("CH_RETENTION_ALLOW_SHRINK", "true")
	require.NoError(t, RunMigrate(ctx, "v-test"))
	assert.Equal(t, map[string]int{"events": 10, "checks": 10}, chTTLDays(t, chDB))

	t.Setenv("CH_MANAGE_SCHEMA", "false")
	t.Setenv("CH_RETENTION_DAYS", "60")
	require.NoError(t, RunMigrate(ctx, "v-test"))
	assert.Equal(t, map[string]int{"events": 10, "checks": 10}, chTTLDays(t, chDB), "an unmanaged schema keeps its TTL")
}

// TestRunMigrate_LogsOneVersion: every JSON line of `signalgate migrate`
// carries the binary's version once (the logger's attribute); the lines
// about the schema name its version schema_version.
func TestRunMigrate_LogsOneVersion(t *testing.T) {
	chDB := chDatabaseName(t)
	roleEnv(t, withClickHouse(chDB, map[string]string{"LOG_FORMAT": "json"}))
	logs := roleLogs(t)
	require.NoError(t, RunMigrate(t.Context(), "v-test"))
	text := logs.String()
	lines := 0
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		lines++
		assert.Equal(t, 1, strings.Count(line, `"version":`), "one version attribute: %s", line)
		assert.Contains(t, line, `"version":"v-test"`, line)
	}
	assert.Greater(t, lines, 3)
	for _, msg := range []string{"postgres migrations applied", "postgres schema applied", "clickhouse schema applied"} {
		found := false
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, `"msg":"`+msg+`"`) {
				found = true
				assert.Equal(t, 1, strings.Count(line, `"schema_version":`), "%s: one schema_version", msg)
			}
		}
		assert.True(t, found, "no line %q in %s", msg, text)
	}
}

// TestRunMigrate_Refusals: a malformed flag is refused before any
// connection, and a CH_DATABASE that holds someone else's tables is refused
// and left unchanged.
func TestRunMigrate_Refusals(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	roleEnv(t, withClickHouse(chDB, map[string]string{"CH_MANAGE_SCHEMA": "maybe", "DB_PORT": "1"}))
	err := RunMigrate(ctx, "v-test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "config: CH_MANAGE_SCHEMA must be true or false")

	roleEnv(t, withClickHouse(chDB, nil))
	conn, err := testCH.Open(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.Exec(ctx, "CREATE DATABASE "+chDB))
	require.NoError(t, conn.Exec(ctx, "CREATE TABLE "+chDB+".events (id UInt64) ENGINE = MergeTree ORDER BY id"))
	err = RunMigrate(ctx, "v-test")
	require.True(t, errors.Is(err, migrate.ErrForeignDatabase), "%v", err)
	var cols uint64
	require.NoError(t, conn.QueryRow(ctx, "SELECT count() FROM system.columns WHERE database = ? AND table = 'events'", chDB).Scan(&cols))
	assert.Equal(t, uint64(1), cols, "the foreign table is unchanged")
}

// TestRunServe_RefusesAClickHouseSchemaMismatch: with the ClickHouse sink the
// server refuses to start (before it listens) on a database signalgate
// migrate has not applied, and on one at a newer version than this build's;
// it creates and changes nothing in ClickHouse. With EVENT_SINK=none it
// does not look at ClickHouse at all.
func TestRunServe_RefusesAClickHouseSchemaMismatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), bootTimeout)
	defer cancel()
	chDB := chDatabaseName(t)
	serveEnv(t, withClickHouse(chDB, map[string]string{"EVENT_SINK": "clickhouse"}))
	noListen(t)

	err := RunServe(ctx, "v-test")
	require.Error(t, err)
	assert.True(t, errors.Is(err, migrate.ErrClickHouseNotMigrated), "%v", err)
	assert.Contains(t, err.Error(), "clickhouse schema:")
	assert.Contains(t, err.Error(), "run signalgate migrate")
	assert.False(t, chDatabaseExists(t, chDB), "serve creates no ClickHouse database")

	_, err = migrate.ApplyClickHouse(ctx, testCH.Target(chDB), withVersion2(t))
	require.NoError(t, err)
	err = RunServe(ctx, "v-test")
	var mismatch *migrate.VersionMismatchError
	require.True(t, errors.As(err, &mismatch), "%v", err)
	assert.Equal(t, uint(2), mismatch.Applied)
	assert.Equal(t, migrate.ClickHouseSchemaVersion(), mismatch.Want)
}

// TestRunServe_NoSinkSkipsTheClickHouseCheck: with EVENT_SINK=none the server
// boots although CH_DATABASE was never migrated (and ClickHouse is not even
// reachable).
func TestRunServe_NoSinkSkipsTheClickHouseCheck(t *testing.T) {
	serveEnv(t, map[string]string{"EVENT_SINK": "none", "CH_HOST": "127.0.0.1", "CH_PORT": "1", "CH_DATABASE": "never_migrated"})
	startServe(t)
}

// TestRunServe_TTLMismatchIsAWarningOnly: a server whose CH_RETENTION_DAYS
// differs from the tables' TTL still boots, logs one WARN per table naming
// the table, its TTL and the setting, and leaves the TTL as it is (only
// signalgate migrate changes it).
func TestRunServe_TTLMismatchIsAWarningOnly(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	serveEnv(t, withClickHouse(chDB, map[string]string{"EVENT_SINK": "clickhouse"}))
	require.NoError(t, RunMigrate(ctx, "v-test"))

	t.Setenv("CH_RETENTION_DAYS", "7")
	records := captureLog(t)
	prev := setupLogger
	setupLogger = func(string, string, string, string) {} // keep the capturing logger
	t.Cleanup(func() { setupLogger = prev })
	t.Run("serve", func(t *testing.T) { startServe(t) }) // stopped when the subtest ends
	var warned []string
	for _, rec := range records() {
		if msg, _ := rec["msg"].(string); !strings.HasPrefix(msg, "clickhouse TTL differs from CH_RETENTION_DAYS") {
			continue
		}
		assert.Equal(t, "WARN", rec["level"])
		assert.Equal(t, chDB, rec["database"])
		assert.Equal(t, "30d", rec["ttl"])
		assert.EqualValues(t, 7, rec["ch_retention_days"])
		warned = append(warned, fmt.Sprint(rec["table"]))
	}
	assert.ElementsMatch(t, []string{"events", "checks"}, warned, "one TTL warning per table")
	assert.Equal(t, map[string]int{"events": 30, "checks": 30}, chTTLDays(t, chDB))
}

// TestWarnRetentionMismatch: one WARN per table whose TTL differs from
// CH_RETENTION_DAYS, naming the table, its TTL and the setting; nothing
// when they agree or when the setting is 0.
func TestWarnRetentionMismatch(t *testing.T) {
	st := &migrate.ClickHouseState{Database: "signalgate", Version: 1, TTL: map[string]migrate.TTL{
		"events": {Raw: "toDateTime(timestamp) + toIntervalDay(30)", Days: 30},
		"checks": {},
	}}
	records := captureLog(t)
	warnRetentionMismatch(st, 30)
	recs := records()
	require.Len(t, recs, 1)
	assert.Equal(t, "WARN", recs[0]["level"])
	assert.Contains(t, recs[0]["msg"], "clickhouse TTL differs from CH_RETENTION_DAYS")
	assert.Equal(t, "checks", recs[0]["table"])
	assert.Equal(t, "none", recs[0]["ttl"])
	assert.EqualValues(t, 30, recs[0]["ch_retention_days"])

	records = captureLog(t)
	warnRetentionMismatch(st, 7)
	recs = records()
	require.Len(t, recs, 2)
	assert.Equal(t, "events", recs[0]["table"])
	assert.Equal(t, "30d", recs[0]["ttl"])
	assert.Equal(t, "checks", recs[1]["table"])

	records = captureLog(t)
	warnRetentionMismatch(st, 0)
	assert.Empty(t, records())
}

// workerEnv points the worker at a migrated Postgres database and at chDB on
// the shared ClickHouse, with an hour between reconciles, and returns the
// database's DSN.
func workerEnv(t *testing.T, chDB string) (dsn string) {
	t.Helper()
	dsn = serveEnv(t, withClickHouse(chDB, nil))
	setVar(t, &flowReloadInterval, time.Hour)
	return dsn
}

// TestRunWorker_RefusesAClickHouseSchemaMismatch: the worker refuses to start
// on a ClickHouse database that is not at this build's schema version, and
// boots (running until cancelled) once signalgate migrate has applied it.
func TestRunWorker_RefusesAClickHouseSchemaMismatch(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	workerEnv(t, chDB)

	// A worker that boots instead of refusing runs until its context ends
	// and then returns nil, so the refusals are bounded.
	refuseCtx, cancelRefuse := context.WithTimeout(ctx, 20*time.Second)
	defer cancelRefuse()
	err := RunWorker(refuseCtx, "v-test")
	require.Error(t, err)
	assert.True(t, errors.Is(err, migrate.ErrClickHouseNotMigrated), "%v", err)
	assert.Contains(t, err.Error(), "run signalgate migrate")

	_, err = migrate.ApplyClickHouse(ctx, testCH.Target(chDB), withVersion2(t))
	require.NoError(t, err)
	err = RunWorker(refuseCtx, "v-test")
	assert.True(t, errors.Is(err, migrate.ErrClickHouseSchemaMismatch), "%v", err)

	ok := chDatabaseName(t)
	workerEnv(t, ok)
	require.NoError(t, RunMigrate(ctx, "v-test"))
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- RunWorker(runCtx, "v-test") }()
	select {
	case err := <-done:
		t.Fatalf("RunWorker returned on a migrated schema: %v", err)
	case <-time.After(2 * time.Second):
	}
	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(bootTimeout):
		t.Fatal("RunWorker did not stop after cancel")
	}
}

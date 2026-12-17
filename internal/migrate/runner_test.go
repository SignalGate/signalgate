package migrate_test

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/migrate"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// runConfig is a Run configuration on a fresh Postgres database and a fresh
// ClickHouse database name, with the schema managed and the default
// retention.
func runConfig(t *testing.T) (migrate.Config, string) {
	t.Helper()
	dsn := freshDB(t)
	db, target := chDatabase(t)
	return migrate.Config{
		PostgresDSN:      dsn,
		ClickHouse:       target,
		ManageClickHouse: true,
		RetentionDays:    chschema.InitialRetentionDays,
	}, db
}

// holdLock takes the migration lock on a connection of the test's own and
// returns the function that releases it.
func holdLock(t *testing.T, dsn string) func() {
	t.Helper()
	conn := connect(t, dsn)
	_, err := conn.Exec(t.Context(), "SELECT pg_advisory_lock($1, $2)", migrate.LockClassID, migrate.LockObjectID)
	require.NoError(t, err)
	return func() {
		_, err := conn.Exec(context.WithoutCancel(t.Context()), "SELECT pg_advisory_unlock($1, $2)", migrate.LockClassID, migrate.LockObjectID)
		require.NoError(t, err)
	}
}

// lockFree reports whether the migration lock can be taken now (it is
// released again at once).
func lockFree(t *testing.T, dsn string) bool {
	t.Helper()
	conn := connect(t, dsn)
	var got bool
	require.NoError(t, conn.QueryRow(t.Context(), "SELECT pg_try_advisory_lock($1, $2)", migrate.LockClassID, migrate.LockObjectID).Scan(&got))
	if got {
		_, err := conn.Exec(t.Context(), "SELECT pg_advisory_unlock($1, $2)", migrate.LockClassID, migrate.LockObjectID)
		require.NoError(t, err)
	}
	return got
}

// TestRun_AppliesEverythingTwiceIsNoOp: one run applies the Postgres
// baseline, creates and migrates the ClickHouse database and reconciles the
// retention (nothing to change at 30 days); a second run changes nothing on
// either side and leaves the lock free.
func TestRun_AppliesEverythingTwiceIsNoOp(t *testing.T) {
	cfg, db := runConfig(t)

	res, err := migrate.Run(t.Context(), cfg)
	require.NoError(t, err)
	assert.Equal(t, &migrate.Result{
		PostgresVersion:     1,
		ClickHouse:          &migrate.ClickHouseApplied{Database: db, Created: true, From: 0, Version: 1},
		RetentionReconciled: true,
	}, res)
	pgBefore := schemaSnapshot(t, connect(t, cfg.PostgresDSN))
	chBefore := chSnapshot(t, db)

	res, err = migrate.Run(t.Context(), cfg)
	require.NoError(t, err)
	assert.Equal(t, &migrate.Result{
		PostgresVersion:     1,
		ClickHouse:          &migrate.ClickHouseApplied{Database: db, Created: false, From: 1, Version: 1},
		RetentionReconciled: true,
	}, res)
	assert.Equal(t, pgBefore, schemaSnapshot(t, connect(t, cfg.PostgresDSN)))
	assert.Equal(t, chBefore, chSnapshot(t, db))
	assert.True(t, lockFree(t, cfg.PostgresDSN), "the run released the lock")
}

// TestRun_RetentionFollowsTheSetting: the reconcile sets CH_RETENTION_DAYS on
// both tables, refuses a shrink without the flag (the run fails, the TTL
// stays), shrinks with it, and leaves the TTL alone at 0.
func TestRun_RetentionFollowsTheSetting(t *testing.T) {
	cfg, _ := runConfig(t)
	cfg.RetentionDays = 90
	res, err := migrate.Run(t.Context(), cfg)
	require.NoError(t, err)
	assert.Len(t, res.Retention, 2)
	assert.Equal(t, map[string]int{"events": 90, "checks": 90}, days(t, cfg.ClickHouse))

	cfg.RetentionDays = 14
	_, err = migrate.Run(t.Context(), cfg)
	require.True(t, errors.Is(err, migrate.ErrRetentionShrink), "%v", err)
	assert.Equal(t, map[string]int{"events": 90, "checks": 90}, days(t, cfg.ClickHouse))
	assert.True(t, lockFree(t, cfg.PostgresDSN), "a failed run releases the lock")

	cfg.AllowShrink = true
	_, err = migrate.Run(t.Context(), cfg)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"events": 14, "checks": 14}, days(t, cfg.ClickHouse))

	cfg.RetentionDays, cfg.AllowShrink = 0, false
	res, err = migrate.Run(t.Context(), cfg)
	require.NoError(t, err)
	assert.False(t, res.RetentionReconciled)
	assert.Nil(t, res.Retention)
	assert.Equal(t, map[string]int{"events": 14, "checks": 14}, days(t, cfg.ClickHouse), "0 leaves the TTL alone")
}

// TestRun_UnmanagedClickHouseIsNotTouched: with CH_MANAGE_SCHEMA=false the run
// applies Postgres only: the ClickHouse database is not created, and an
// existing one is neither migrated nor reconciled (ClickHouse need not even
// be reachable).
func TestRun_UnmanagedClickHouseIsNotTouched(t *testing.T) {
	cfg, db := runConfig(t)
	cfg.ManageClickHouse = false
	res, err := migrate.Run(t.Context(), cfg)
	require.NoError(t, err)
	assert.Equal(t, &migrate.Result{PostgresVersion: 1}, res)
	assert.False(t, chDatabaseExists(t, db))

	_, err = migrate.ApplyClickHouse(t.Context(), cfg.ClickHouse, chschema.FS)
	require.NoError(t, err)
	chExec(t, "ALTER TABLE "+db+".events MODIFY TTL toDateTime(timestamp) + INTERVAL 5 DAY")
	cfg.RetentionDays = 60
	_, err = migrate.Run(t.Context(), cfg)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"events": 5, "checks": 30}, days(t, cfg.ClickHouse))

	cfg.ClickHouse.Addr = "127.0.0.1:1"
	_, err = migrate.Run(t.Context(), cfg)
	assert.NoError(t, err, "an unmanaged ClickHouse is never contacted")
}

// TestRun_RefusesAForeignClickHouseDatabase: the run stops at a foreign
// database (after Postgres) and leaves it untouched.
func TestRun_RefusesAForeignClickHouseDatabase(t *testing.T) {
	cfg, db := runConfig(t)
	chExec(t, "CREATE DATABASE "+db)
	chExec(t, "CREATE TABLE "+db+".events (id UInt64) ENGINE = MergeTree ORDER BY id")
	_, err := migrate.Run(t.Context(), cfg)
	require.True(t, errors.Is(err, migrate.ErrForeignDatabase), "%v", err)
	assert.Equal(t, []string{"events"}, chTables(t, db))
	assert.True(t, lockFree(t, cfg.PostgresDSN))
}

// TestRun_WaitsForTheLock: while another session holds the migration lock a
// run waits, before touching either database; once the lock is released it
// goes on and finishes.
func TestRun_WaitsForTheLock(t *testing.T) {
	cfg, db := runConfig(t)
	release := holdLock(t, cfg.PostgresDSN)

	done := make(chan error, 1)
	go func() {
		_, err := migrate.Run(context.WithoutCancel(t.Context()), cfg)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("Run returned while the lock was held: %v", err)
	case <-time.After(1500 * time.Millisecond):
	}
	assert.False(t, chDatabaseExists(t, db), "nothing applied while waiting")
	var tables int
	require.NoError(t, connect(t, cfg.PostgresDSN).QueryRow(t.Context(),
		"SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'").Scan(&tables))
	assert.Zero(t, tables, "no Postgres migration while waiting")

	release()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(60 * time.Second):
		t.Fatal("Run did not finish after the lock was released")
	}
	assert.True(t, chDatabaseExists(t, db))
	assert.True(t, lockFree(t, cfg.PostgresDSN))
}

// blockingFS is a migration FS whose Open of one file signals opened and
// then waits for release, so a test can look at the lock while the
// ClickHouse migrations are being applied.
type blockingFS struct {
	fs.FS
	file    string
	once    sync.Once
	opened  chan struct{}
	release chan struct{}
}

func (b *blockingFS) Open(name string) (fs.File, error) {
	if name == b.file {
		b.once.Do(func() { close(b.opened) })
		<-b.release
	}
	return b.FS.Open(name)
}

func (b *blockingFS) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(b.FS, name) }

// TestRun_HoldsTheLockThroughClickHouseAndTheReconcile: the advisory lock is
// held for the whole run, not only around the Postgres migrations: while the
// ClickHouse migration file is being read, and right before the retention
// reconcile, another session cannot take it. golang-migrate's ClickHouse
// driver only locks within one process, so this is what keeps two runs
// from applying the same ClickHouse migration or reconciling at once.
func TestRun_HoldsTheLockThroughClickHouseAndTheReconcile(t *testing.T) {
	cfg, _ := runConfig(t)
	cfg.RetentionDays = 90 // a TTL change, so the reconcile has work to do
	chFS := &blockingFS{FS: chschema.FS, file: chschema.InitFile, opened: make(chan struct{}), release: make(chan struct{})}
	cfg.ClickHouseFS = chFS
	inReconcile, releaseReconcile := make(chan struct{}), make(chan struct{})
	restore := migrate.SetBeforeReconcile(func() {
		close(inReconcile)
		<-releaseReconcile
	})
	t.Cleanup(restore)

	done := make(chan error, 1)
	go func() {
		_, err := migrate.Run(context.WithoutCancel(t.Context()), cfg)
		done <- err
	}()
	wait := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case err := <-done:
			t.Fatalf("Run returned before %s: %v", what, err)
		case <-time.After(time.Minute):
			t.Fatalf("Run did not reach %s within a minute", what)
		}
	}

	wait(chFS.opened, "the ClickHouse migration file")
	assert.False(t, lockFree(t, cfg.PostgresDSN), "the lock is held while the ClickHouse migrations run")
	close(chFS.release)

	wait(inReconcile, "the retention reconcile")
	assert.False(t, lockFree(t, cfg.PostgresDSN), "the lock is held through the retention reconcile")
	close(releaseReconcile)

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Minute):
		t.Fatal("Run did not finish within a minute")
	}
	assert.Equal(t, map[string]int{"events": 90, "checks": 90}, days(t, cfg.ClickHouse))
	assert.True(t, lockFree(t, cfg.PostgresDSN), "the run released the lock")
}

// TestRun_CancelWhileWaiting: a run cancelled while it waits for the lock
// returns the context's error at once and leaves no session behind.
func TestRun_CancelWhileWaiting(t *testing.T) {
	cfg, db := runConfig(t)
	release := holdLock(t, cfg.PostgresDSN)
	defer release()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := migrate.Run(ctx, cfg)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		require.Error(t, err)
		assert.True(t, errors.Is(err, context.Canceled), "%v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("a cancelled Run kept waiting for the lock")
	}
	assert.False(t, chDatabaseExists(t, db))
	assert.Eventually(t, func() bool { return lockWaiters(t, cfg.PostgresDSN) == 0 }, 5*time.Second, 50*time.Millisecond,
		"the cancelled run's session is gone")
}

// lockWaiters counts the sessions waiting for the migration lock.
func lockWaiters(t *testing.T, dsn string) int {
	t.Helper()
	var n int
	require.NoError(t, connect(t, dsn).QueryRow(t.Context(), `
SELECT count(*) FROM pg_locks
 WHERE locktype = 'advisory' AND classid = $1 AND objid = $2 AND objsubid = 2 AND NOT granted`,
		uint32(migrate.LockClassID), uint32(migrate.LockObjectID)).Scan(&n))
	return n
}

// TestRun_CancelAfterTheLockReleasesIt: a run cancelled while it holds the
// lock (here: stuck on a ClickHouse that accepts the connection but never
// answers) returns the context's error and releases the lock, so the next
// run is not blocked.
func TestRun_CancelAfterTheLockReleasesIt(t *testing.T) {
	cfg, _ := runConfig(t)
	silent := silentListener(t)
	cfg.ClickHouse.Addr = silent

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := migrate.Run(ctx, cfg)
	require.Error(t, err)
	assert.True(t, errors.Is(err, context.DeadlineExceeded), "%v", err)
	assert.Less(t, time.Since(start), 6*time.Second, "the run returns when its context ends")
	assert.True(t, lockFree(t, cfg.PostgresDSN), "the lock is released: %v", err)

	var version int64
	require.NoError(t, connect(t, cfg.PostgresDSN).QueryRow(t.Context(), "SELECT version FROM schema_migrations").Scan(&version))
	assert.Equal(t, int64(1), version, "Postgres was migrated before ClickHouse hung")
}

// silentListener accepts TCP connections on a loopback port and never
// writes a byte; it returns host:port.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return ln.Addr().String()
}

// TestRun_TheLockIsPerDatabase: the lock is scoped to the Postgres database
// (as every advisory lock is), so runs for two deployments that share a
// Postgres server do not wait for each other.
func TestRun_TheLockIsPerDatabase(t *testing.T) {
	cfg, _ := runConfig(t)
	other := freshDB(t)
	release := holdLock(t, other)
	defer release()

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	_, err := migrate.Run(ctx, cfg)
	require.NoError(t, err)
	assert.False(t, lockFree(t, other), "the other database's lock is still held")
}

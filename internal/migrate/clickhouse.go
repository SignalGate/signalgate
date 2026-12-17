package migrate

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/golang-migrate/migrate/v4"
	chdriver "github.com/golang-migrate/migrate/v4/database/clickhouse"
	"github.com/golang-migrate/migrate/v4/source/iofs"

	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// MigrationsTable is the table golang-migrate keeps the applied ClickHouse
// version in, inside the schema's own database. A database that has tables
// but not this one is someone else's and is never changed.
const MigrationsTable = "schema_migrations"

// migrationsTableEngine is the engine of MigrationsTable (golang-migrate's
// default is TinyLog, which backup tools skip).
const migrationsTableEngine = "MergeTree"

// dialTimeout bounds each connection attempt to ClickHouse.
const dialTimeout = 10 * time.Second

// Errors of the ClickHouse side. The typed errors below wrap them, so
// errors.Is works on every one.
var (
	// ErrClickHouseNotMigrated: the database, its schema_migrations table
	// or any applied version is missing. Run signalgate migrate.
	ErrClickHouseNotMigrated = errors.New("clickhouse schema not applied")
	// ErrClickHouseSchemaMismatch: the applied version is not the one this
	// build expects, a migration failed halfway (dirty), or a table of the
	// schema is missing.
	ErrClickHouseSchemaMismatch = errors.New("clickhouse schema mismatch")
	// ErrForeignDatabase: the database has tables but no schema_migrations
	// table of its own, so it belongs to someone else.
	ErrForeignDatabase = errors.New("clickhouse database not managed by signalgate")
	// ErrRetentionShrink: the reconcile would shorten a table's TTL (or
	// give a table without one a TTL) and CH_RETENTION_ALLOW_SHRINK is not
	// set.
	ErrRetentionShrink = errors.New("clickhouse retention shrink refused")
	// ErrUnmanagedTTL: a table carries a TTL of another form than the
	// schema's, which the reconcile does not change.
	ErrUnmanagedTTL = errors.New("clickhouse table has a TTL signalgate does not manage")
)

// ClickHouse addresses the ClickHouse server and the database the schema
// lives in (CH_HOST, CH_PORT, CH_DATABASE, CH_USER, CH_PASSWORD, CH_TLS).
type ClickHouse struct {
	// Addr is host:port of the native protocol.
	Addr     string
	Database string
	User     string
	Password string
	// TLS dials with TLS, sending the host of Addr as the server name (SNI).
	TLS bool
}

// databaseName is the form a database name must have: the statements of
// this package and of the sink and worker put it into SQL unquoted.
var databaseName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,205}$`)

// ValidDatabase reports whether name can be the schema's database: letters,
// digits and underscores, not starting with a digit.
func ValidDatabase(name string) bool { return databaseName.MatchString(name) }

func (c ClickHouse) validate() error {
	if !ValidDatabase(c.Database) {
		return fmt.Errorf("clickhouse database %q: CH_DATABASE must be letters, digits and underscores, not starting with a digit", c.Database)
	}
	return nil
}

// options returns the driver options for database ("" = the user's default
// database, used before the schema's database exists).
func (c ClickHouse) options(database string) *clickhouse.Options {
	opts := &clickhouse.Options{
		Addr: []string{c.Addr},
		Auth: clickhouse.Auth{
			Database: database,
			Username: c.User,
			Password: c.Password,
		},
		DialTimeout:  dialTimeout,
		MaxOpenConns: 2,
		MaxIdleConns: 1,
	}
	if c.TLS {
		host, _, err := net.SplitHostPort(c.Addr)
		if err != nil {
			host = c.Addr
		}
		opts.TLS = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	}
	return opts
}

// open connects to the server (database "" = the user's default) and pings
// it. The driver bounds its handshake by the dial timeout only, so open
// returns as soon as ctx ends and lets the ping finish in the background.
func (c ClickHouse) open(ctx context.Context, database string) (driver.Conn, error) {
	conn, err := clickhouse.Open(c.options(database))
	if err != nil {
		return nil, fmt.Errorf("clickhouse open %s: %w", c.Addr, err)
	}
	pinged := make(chan error, 1)
	go func() { pinged <- conn.Ping(ctx) }()
	select {
	case err = <-pinged:
	case <-ctx.Done():
		go func() {
			<-pinged
			_ = conn.Close()
		}()
		return nil, fmt.Errorf("clickhouse ping %s: %w", c.Addr, ctx.Err())
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clickhouse ping %s: %w", c.Addr, err)
	}
	return conn, nil
}

// SchemaVersion returns the highest migration version in fsys (the
// golang-migrate file names <version>_<name>.up.sql).
func SchemaVersion(fsys fs.FS) (uint, error) {
	src, err := iofs.New(fsys, ".")
	if err != nil {
		return 0, fmt.Errorf("read migrations: %w", err)
	}
	defer func() { _ = src.Close() }()
	v, err := src.First()
	if err != nil {
		return 0, fmt.Errorf("read migrations: no migration: %w", err)
	}
	for {
		next, err := src.Next(v)
		if errors.Is(err, fs.ErrNotExist) {
			return v, nil
		}
		if err != nil {
			return 0, fmt.Errorf("read migrations: %w", err)
		}
		v = next
	}
}

var clickHouseVersion = sync.OnceValues(func() (uint, error) { return SchemaVersion(chschema.FS) })

// ClickHouseSchemaVersion is the ClickHouse schema version this build
// applies and expects: the highest version in migrations/clickhouse.
func ClickHouseSchemaVersion() uint {
	v, err := clickHouseVersion()
	if err != nil {
		// The embedded files are part of the build; a test pins them.
		panic(fmt.Sprintf("embedded clickhouse migrations: %v", err))
	}
	return v
}

// ForeignDatabaseError is ErrForeignDatabase with the database and the
// tables found in it.
type ForeignDatabaseError struct {
	Database string
	Tables   []string
}

func (e *ForeignDatabaseError) Error() string {
	shown := e.Tables
	more := ""
	if len(shown) > 5 {
		shown, more = shown[:5], fmt.Sprintf(" and %d more", len(e.Tables)-5)
	}
	return fmt.Sprintf("clickhouse database %q has tables (%s%s) but no %s table of its own: it is not a SignalGate database and is left unchanged; point CH_DATABASE at an empty or SignalGate-managed database",
		e.Database, strings.Join(shown, ", "), more, MigrationsTable)
}

func (e *ForeignDatabaseError) Unwrap() error { return ErrForeignDatabase }

// ClickHouseApplied is the outcome of ApplyClickHouse.
type ClickHouseApplied struct {
	Database string
	// Created is true when the database did not exist and was created.
	Created bool
	// From and Version are the applied version before and after the run
	// (From 0 = none).
	From, Version uint
}

// ApplyClickHouse applies every pending migration of fsys to
// target.Database with golang-migrate's ClickHouse driver (the statements
// of a file run one at a time, split at each ';'; the version is kept in
// schema_migrations in the same database). It creates the database when it
// does not exist and refuses one that has tables but no schema_migrations
// table (ForeignDatabaseError). The driver only locks within this process:
// Run calls this under the Postgres advisory lock, so concurrent runs from
// several processes take turns.
//
// A cancelled ctx stops the run between two migrations and returns the
// context's error.
func ApplyClickHouse(ctx context.Context, target ClickHouse, fsys fs.FS) (*ClickHouseApplied, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	admin, err := target.open(ctx, "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = admin.Close() }()

	tables, err := databaseTables(ctx, admin, target.Database)
	if err != nil {
		return nil, err
	}
	if len(tables) > 0 && !slices.Contains(tables, MigrationsTable) {
		return nil, &ForeignDatabaseError{Database: target.Database, Tables: tables}
	}
	out := &ClickHouseApplied{Database: target.Database}
	var exists uint64
	if err := admin.QueryRow(ctx, "SELECT count() FROM system.databases WHERE name = ?", target.Database).Scan(&exists); err != nil {
		return nil, fmt.Errorf("clickhouse: look up database %s: %w", target.Database, err)
	}
	if exists == 0 {
		if err := admin.Exec(ctx, "CREATE DATABASE IF NOT EXISTS "+target.Database); err != nil {
			return nil, fmt.Errorf("clickhouse: create database %s: %w", target.Database, err)
		}
		out.Created = true
	}

	db := clickhouse.OpenDB(target.options(target.Database))
	drv, err := chdriver.WithInstance(db, &chdriver.Config{
		DatabaseName:          target.Database,
		MigrationsTable:       MigrationsTable,
		MigrationsTableEngine: migrationsTableEngine,
		MultiStatementEnabled: true,
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("clickhouse migrations: open %s: %w", target.Database, err)
	}
	src, err := iofs.New(fsys, ".")
	if err != nil {
		_ = drv.Close()
		return nil, fmt.Errorf("clickhouse migrations: open embedded source: %w", err)
	}
	m, err := migrate.NewWithInstance("iofs", src, "clickhouse", drv)
	if err != nil {
		_ = src.Close()
		_ = drv.Close()
		return nil, fmt.Errorf("clickhouse migrations: %w", err)
	}
	defer func() { _, _ = m.Close() }() // closes the source and the driver (and db)

	if v, _, err := m.Version(); err == nil {
		out.From = v
	} else if !errors.Is(err, migrate.ErrNilVersion) {
		return nil, fmt.Errorf("clickhouse migrations: read version: %w", err)
	}
	stop := stopOnCancel(ctx, m)
	err = m.Up()
	stop()
	if err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return nil, fmt.Errorf("clickhouse migrations: apply: %w", err)
	}
	if err := ctx.Err(); err != nil {
		// A graceful stop makes Up return early without an error.
		return nil, fmt.Errorf("clickhouse migrations: stopped: %w", err)
	}
	v, dirty, err := m.Version()
	if err != nil {
		return nil, fmt.Errorf("clickhouse migrations: read version: %w", err)
	}
	if dirty {
		return nil, fmt.Errorf("clickhouse migrations: version %d is dirty: %w", v, ErrClickHouseSchemaMismatch)
	}
	out.Version = v
	return out, nil
}

// stopOnCancel asks m to stop after the running migration once ctx is done.
// The returned function ends the watch; call it when Up has returned.
func stopOnCancel(ctx context.Context, m *migrate.Migrate) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			select {
			case m.GracefulStop <- true:
			case <-done:
			}
		case <-done:
		}
	}()
	return func() { close(done) }
}

// databaseTables lists the tables (and views) of database, by name.
func databaseTables(ctx context.Context, conn driver.Conn, database string) ([]string, error) {
	rows, err := conn.Query(ctx, "SELECT name FROM system.tables WHERE database = ? ORDER BY name", database)
	if err != nil {
		return nil, fmt.Errorf("clickhouse: list tables of %s: %w", database, err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("clickhouse: list tables of %s: %w", database, err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("clickhouse: list tables of %s: %w", database, err)
	}
	return names, nil
}

// VersionMismatchError is ErrClickHouseSchemaMismatch for a database whose
// applied version is not the expected one.
type VersionMismatchError struct {
	Database string
	Applied  uint
	Want     uint
}

func (e *VersionMismatchError) Error() string {
	if e.Applied > e.Want {
		return fmt.Sprintf("clickhouse database %q is at schema version %d, newer than the %d this build expects: run a release that knows it (migrations are forward-only)",
			e.Database, e.Applied, e.Want)
	}
	return fmt.Sprintf("clickhouse database %q is at schema version %d, this build expects %d: run signalgate migrate",
		e.Database, e.Applied, e.Want)
}

func (e *VersionMismatchError) Unwrap() error { return ErrClickHouseSchemaMismatch }

// ClickHouseState is what CheckClickHouse found.
type ClickHouseState struct {
	Database string
	Version  uint
	// TTL holds the TTL of each table of the schema (chschema.Tables()).
	TTL map[string]TTL
}

// CheckClickHouse verifies, reading only, that target.Database holds the
// schema at version want: the version recorded in schema_migrations is want
// and clean, and every table of the schema exists. It also reads each
// table's TTL. serve and worker call it at boot and refuse to start on an
// error: ErrClickHouseNotMigrated when nothing is applied (or the database
// is missing), a *VersionMismatchError or another ErrClickHouseSchemaMismatch
// otherwise.
func CheckClickHouse(ctx context.Context, target ClickHouse, want uint) (*ClickHouseState, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	conn, err := target.open(ctx, "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	tables, err := databaseTables(ctx, conn, target.Database)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(tables, MigrationsTable) {
		return nil, fmt.Errorf("clickhouse database %q has no %s table: run signalgate migrate (or, with CH_MANAGE_SCHEMA=false, apply migrations/clickhouse and record its version): %w",
			target.Database, MigrationsTable, ErrClickHouseNotMigrated)
	}
	var (
		version int64
		dirty   uint8
	)
	err = conn.QueryRow(ctx, "SELECT version, dirty FROM "+target.Database+"."+MigrationsTable+" ORDER BY sequence DESC LIMIT 1").Scan(&version, &dirty)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && version < 0) {
		return nil, fmt.Errorf("clickhouse database %q has no applied migration: run signalgate migrate: %w", target.Database, ErrClickHouseNotMigrated)
	}
	if err != nil {
		return nil, fmt.Errorf("clickhouse: read the schema version of %s: %w", target.Database, err)
	}
	if dirty != 0 {
		return nil, fmt.Errorf("clickhouse database %q: migration %d failed halfway (dirty); fix the schema by hand and clear the dirty flag before starting: %w",
			target.Database, version, ErrClickHouseSchemaMismatch)
	}
	if uint(version) != want {
		return nil, &VersionMismatchError{Database: target.Database, Applied: uint(version), Want: want}
	}
	var missing []string
	for _, table := range chschema.Tables() {
		if !slices.Contains(tables, table) {
			missing = append(missing, table)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("clickhouse database %q is at schema version %d but has no table %s: %w",
			target.Database, version, strings.Join(missing, ", "), ErrClickHouseSchemaMismatch)
	}
	ttls, err := readTTLs(ctx, conn, target.Database)
	if err != nil {
		return nil, err
	}
	return &ClickHouseState{Database: target.Database, Version: uint(version), TTL: ttls}, nil
}

// MemoryLimitErrors is what ClickHouseMemoryLimitErrors read.
type MemoryLimitErrors struct {
	// Count is how many times the server raised MEMORY_LIMIT_EXCEEDED since
	// it started: in merges, inserts and queries, a query's own limit (the
	// worker's CH_QUERY_MAX_MEMORY) included.
	Count uint64
	// Last is when the last of them happened, in UTC; the zero time when
	// Count is 0.
	Last time.Time
}

// ClickHouseMemoryLimitErrors reads, from the server of target (the one
// CheckClickHouse checks), how many times ClickHouse hit a memory limit
// since it started: the MEMORY_LIMIT_EXCEEDED rows of system.errors that
// the server raised itself (not those a remote server sent it). It reads
// only, and needs no schema.
func ClickHouseMemoryLimitErrors(ctx context.Context, target ClickHouse) (MemoryLimitErrors, error) {
	conn, err := target.open(ctx, "")
	if err != nil {
		return MemoryLimitErrors{}, err
	}
	defer func() { _ = conn.Close() }()
	var (
		count uint64
		last  time.Time
	)
	err = conn.QueryRow(ctx, "SELECT sum(value), max(last_error_time) FROM system.errors WHERE name = 'MEMORY_LIMIT_EXCEEDED' AND NOT remote").
		Scan(&count, &last)
	if err != nil {
		return MemoryLimitErrors{}, fmt.Errorf("clickhouse: read the memory-limit errors of %s: %w", target.Addr, err)
	}
	if count == 0 {
		// max() of no row is the epoch, not a time an error happened.
		return MemoryLimitErrors{}, nil
	}
	return MemoryLimitErrors{Count: count, Last: last.UTC()}, nil
}

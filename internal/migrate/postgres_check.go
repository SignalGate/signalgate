package migrate

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/SignalGate/signalgate/migrations/postgres"
)

// Errors of CheckPostgres.
var (
	// ErrPostgresNotMigrated: the database has no applied migration (no
	// schema_migrations table, or no version in it).
	ErrPostgresNotMigrated = errors.New("postgres schema not migrated")
	// ErrPostgresSchemaMismatch: the applied version is not the expected
	// one, or a migration stopped halfway (dirty).
	ErrPostgresSchemaMismatch = errors.New("postgres schema mismatch")
)

// Querier is what CheckPostgres reads through: a pgx pool, connection or
// transaction.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

var postgresVersion = sync.OnceValues(func() (uint, error) { return SchemaVersion(postgres.FS) })

// PostgresSchemaVersion is the Postgres schema version this build applies
// and expects: the highest version in migrations/postgres.
func PostgresSchemaVersion() uint {
	v, err := postgresVersion()
	if err != nil {
		// The embedded files are part of the build; a test pins them.
		panic(fmt.Sprintf("embedded postgres migrations: %v", err))
	}
	return v
}

// PostgresVersionError is ErrPostgresSchemaMismatch for a database whose
// applied version is not the expected one.
type PostgresVersionError struct {
	Applied uint
	Want    uint
}

func (e *PostgresVersionError) Error() string {
	if e.Applied > e.Want {
		return fmt.Sprintf("postgres is at schema version %d, newer than the %d this build expects: run a release that knows it (migrations are forward-only)",
			e.Applied, e.Want)
	}
	return fmt.Sprintf("postgres is at schema version %d, this build expects %d: run signalgate migrate", e.Applied, e.Want)
}

func (e *PostgresVersionError) Unwrap() error { return ErrPostgresSchemaMismatch }

// undefinedTable is the SQLSTATE of a missing table.
const undefinedTable = "42P01"

// CheckPostgres verifies, reading only, that the database db reaches holds
// the Postgres schema at version want: golang-migrate's schema_migrations
// row says want and is clean. serve and worker call it at boot and refuse to
// start on an error, and serve's readiness calls it again: they never apply
// migrations themselves (signalgate migrate does). It returns the applied
// version; the errors wrap ErrPostgresNotMigrated (nothing applied) or
// ErrPostgresSchemaMismatch (another version, or dirty), and any other error
// is the query's.
func CheckPostgres(ctx context.Context, db Querier, want uint) (uint, error) {
	var (
		version int64
		dirty   bool
	)
	err := db.QueryRow(ctx, "SELECT version, dirty FROM "+MigrationsTable+" LIMIT 1").Scan(&version, &dirty)
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == undefinedTable,
		errors.Is(err, pgx.ErrNoRows), err == nil && version < 0:
		return 0, fmt.Errorf("postgres has no applied migration: run signalgate migrate: %w", ErrPostgresNotMigrated)
	case err != nil:
		return 0, fmt.Errorf("postgres: read the schema version: %w", err)
	case dirty:
		return uint(version), fmt.Errorf("postgres: migration %d failed halfway (dirty); fix the schema by hand and clear the dirty flag, then run signalgate migrate: %w",
			version, ErrPostgresSchemaMismatch)
	case uint(version) != want:
		return uint(version), &PostgresVersionError{Applied: uint(version), Want: want}
	}
	return uint(version), nil
}

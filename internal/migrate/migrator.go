// Package migrate applies the schema migrations of SignalGate: the Postgres
// migrations (migrations/postgres) and the ClickHouse migrations
// (migrations/clickhouse), both embedded in the binary and applied with
// golang-migrate/migrate. Migrations are forward-only: there is no down
// path, and reversing a schema change is itself a new forward migration.
//
//   - Run is `signalgate migrate`: under one Postgres advisory lock it
//     applies the Postgres migrations, then (CH_MANAGE_SCHEMA) the
//     ClickHouse migrations, then (CH_RETENTION_DAYS > 0) the retention
//     reconcile of the ClickHouse TTL.
//   - Apply and ApplyPostgres apply the Postgres migrations alone. serve
//     and worker never apply a migration: they only check the versions
//     (CheckPostgres, CheckClickHouse) and refuse to start on a mismatch.
//   - CheckClickHouse is the read-only schema-version check `serve` and
//     `worker` run at boot.
//
// "No change" is a successful no-op, not an error.
package migrate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/pgx/v5" // registers "pgx5" scheme
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

// Apply runs every pending migration found in fs against the database
// addressed by dsn. Returns nil if migrations succeed or there are no pending
// changes. The function blocks until either succeeds or fails; tests call
// it to apply the baseline before they start a role.
//
// fs is expected to be the package-level `embed.FS` exported by
// migrations/postgres and to contain only *.up.sql files following
// golang-migrate's `<version>_<name>.up.sql` naming convention.
//
// dsn is the standard `postgres://user:pass@host:port/db?sslmode=...` form;
// internally we rewrite the scheme to `pgx5://` so the pgx/v5 driver picks
// it up. golang-migrate's Postgres driver serialises concurrent invocations
// (several replicas starting at the same time) with its own advisory lock.
func Apply(ctx context.Context, dsn string, fs fs.FS) error {
	_, err := ApplyPostgres(ctx, dsn, fs)
	return err
}

// ApplyPostgres is Apply returning the schema version after the run. A
// cancelled ctx stops the run between two migrations and returns the
// context's error.
func ApplyPostgres(ctx context.Context, dsn string, fs fs.FS) (uint, error) {
	source, err := iofs.New(fs, ".")
	if err != nil {
		return 0, fmt.Errorf("migrator: open embedded source: %w", err)
	}

	pgxDsn := strings.Replace(dsn, "postgres://", "pgx5://", 1)

	m, err := migrate.NewWithSourceInstance("iofs", source, pgxDsn)
	if err != nil {
		return 0, fmt.Errorf("migrator: build migrate instance: %w", err)
	}
	defer func() { _, _ = m.Close() }()

	// Hand the migrate library the same cancellation context the rest of
	// startup uses so a SIGTERM during boot interrupts a running migration
	// instead of leaving Postgres holding the advisory lock.
	stop := stopOnCancel(ctx, m)
	err = m.Up()
	stop()
	if err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return 0, fmt.Errorf("migrator: apply: %w", err)
	}
	if err := ctx.Err(); err != nil {
		// A graceful stop makes Up return early without an error.
		return 0, fmt.Errorf("migrator: stopped: %w", err)
	}

	version, dirty, verr := m.Version()
	switch {
	case errors.Is(verr, migrate.ErrNilVersion):
		slog.Info("postgres migrations: none to apply (empty source?)")
	case verr != nil:
		slog.Warn("postgres migrations applied; version unknown", slog.String("err", verr.Error()))
	default:
		slog.Info("postgres migrations applied", slog.Uint64("schema_version", uint64(version)), slog.Bool("dirty", dirty))
	}
	return version, nil
}

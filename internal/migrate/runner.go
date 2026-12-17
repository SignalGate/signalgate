package migrate

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
	"github.com/SignalGate/signalgate/migrations/postgres"
)

// The Postgres advisory lock Run holds for its whole run. It is the
// two-key form, so it can never be the single-key lock golang-migrate's
// Postgres driver takes inside Apply.
const (
	LockClassID  int32 = 0x5347 // "SG"
	LockObjectID int32 = 0x4d47 // "MG"
)

// unlockTimeout bounds the release of the lock after a cancelled run.
const unlockTimeout = 5 * time.Second

// Config is what Run applies.
type Config struct {
	// PostgresDSN addresses the Postgres database; it also holds the lock.
	PostgresDSN string
	// ClickHouse addresses the ClickHouse database of the schema.
	ClickHouse ClickHouse
	// ManageClickHouse (CH_MANAGE_SCHEMA) applies the ClickHouse migrations
	// and the retention reconcile. Without it Run touches Postgres only.
	ManageClickHouse bool
	// RetentionDays (CH_RETENTION_DAYS) is the TTL the reconcile sets; 0
	// leaves the TTL alone.
	RetentionDays int
	// AllowShrink (CH_RETENTION_ALLOW_SHRINK) lets the reconcile shorten a
	// TTL.
	AllowShrink bool

	// PostgresFS and ClickHouseFS replace the embedded migrations (tests);
	// nil means migrations/postgres and migrations/clickhouse.
	PostgresFS   fs.FS
	ClickHouseFS fs.FS
}

// Result is what Run did.
type Result struct {
	// PostgresVersion is the Postgres schema version after the run.
	PostgresVersion uint
	// ClickHouse is nil when ManageClickHouse is false.
	ClickHouse *ClickHouseApplied
	// RetentionReconciled is true when the reconcile ran (ManageClickHouse
	// and RetentionDays > 0); Retention lists the tables it changed.
	RetentionReconciled bool
	Retention           []RetentionChange
}

// Run is `signalgate migrate`. Holding the Postgres advisory lock
// (LockClassID, LockObjectID) on its own connection for the whole run, it
// applies the Postgres migrations, then, when cfg.ManageClickHouse, the
// ClickHouse migrations and, when cfg.RetentionDays > 0, the retention
// reconcile. golang-migrate's ClickHouse driver only locks within one
// process, so the shared lock is what keeps two runs (two hosts, or a
// rolling upgrade) from applying the same ClickHouse migration twice. A run
// that finds the lock taken waits for it.
//
// A cancelled ctx stops the run (while it waits for the lock, or between two
// migrations) and returns the context's error; the lock is released either
// way, because the lock's connection is closed.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	pgFS, chFS := cfg.PostgresFS, cfg.ClickHouseFS
	if pgFS == nil {
		pgFS = postgres.FS
	}
	if chFS == nil {
		chFS = chschema.FS
	}
	if cfg.ManageClickHouse {
		if err := cfg.ClickHouse.validate(); err != nil {
			return nil, err
		}
	}

	unlock, err := acquireLock(ctx, cfg.PostgresDSN)
	if err != nil {
		return nil, err
	}
	defer unlock()

	res := &Result{}
	if res.PostgresVersion, err = ApplyPostgres(ctx, cfg.PostgresDSN, pgFS); err != nil {
		return nil, fmt.Errorf("postgres migrations: %w", err)
	}
	slog.Info("postgres schema applied", slog.Uint64("schema_version", uint64(res.PostgresVersion)))

	if !cfg.ManageClickHouse {
		slog.Info("clickhouse schema not managed (CH_MANAGE_SCHEMA=false): its migrations and the retention reconcile are skipped",
			slog.String("database", cfg.ClickHouse.Database))
		return res, nil
	}
	if res.ClickHouse, err = ApplyClickHouse(ctx, cfg.ClickHouse, chFS); err != nil {
		return nil, err
	}
	slog.Info("clickhouse schema applied",
		slog.String("database", res.ClickHouse.Database),
		slog.Bool("database_created", res.ClickHouse.Created),
		slog.Uint64("from_schema_version", uint64(res.ClickHouse.From)),
		slog.Uint64("schema_version", uint64(res.ClickHouse.Version)))

	if cfg.RetentionDays <= 0 {
		slog.Info("clickhouse retention left alone (CH_RETENTION_DAYS=0)")
		return res, nil
	}
	res.RetentionReconciled = true
	if beforeReconcile != nil {
		beforeReconcile()
	}
	if res.Retention, err = ReconcileRetention(ctx, cfg.ClickHouse, cfg.RetentionDays, cfg.AllowShrink); err != nil {
		return nil, fmt.Errorf("retention reconcile: %w", err)
	}
	for _, c := range res.Retention {
		slog.Info("clickhouse TTL changed",
			slog.String("table", c.Table), slog.String("from", c.From.String()), slog.Int("to_days", c.ToDays))
	}
	slog.Info("clickhouse retention reconciled", slog.Int("ch_retention_days", cfg.RetentionDays), slog.Int("tables_changed", len(res.Retention)))
	return res, nil
}

// beforeReconcile, when set, runs right before the retention reconcile,
// with the lock held. It is nil outside tests (export_test.go sets it, so a
// test can observe the lock while the reconcile is about to run).
var beforeReconcile func()

// acquireLock takes the migration lock on a connection of its own and
// returns the function that releases it (and closes the connection).
func acquireLock(ctx context.Context, dsn string) (release func(), err error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("migration lock: connect to postgres: %w", err)
	}
	closeConn := func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockTimeout)
		defer cancel()
		_ = conn.Close(cctx)
	}
	var got bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1, $2)", LockClassID, LockObjectID).Scan(&got); err != nil {
		closeConn()
		return nil, fmt.Errorf("migration lock: %w", err)
	}
	if !got {
		slog.Info("waiting for the migration lock: another signalgate migrate is running")
		if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1, $2)", LockClassID, LockObjectID); err != nil {
			// Closing the session releases the lock if it was granted
			// after all.
			closeConn()
			if ctx.Err() != nil {
				return nil, fmt.Errorf("migration lock: %w", ctx.Err())
			}
			return nil, fmt.Errorf("migration lock: %w", err)
		}
	}
	return func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockTimeout)
		defer cancel()
		if _, err := conn.Exec(cctx, "SELECT pg_advisory_unlock($1, $2)", LockClassID, LockObjectID); err != nil {
			slog.Warn("migration lock: unlock failed; closing the connection releases it", slog.String("err", err.Error()))
		}
		_ = conn.Close(cctx)
	}, nil
}

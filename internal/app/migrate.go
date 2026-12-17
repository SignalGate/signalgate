package app

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/SignalGate/signalgate/internal/bootstrap"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/migrate"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// RunMigrate runs `signalgate migrate`: under one Postgres advisory lock it
// applies the Postgres migrations, then (CH_MANAGE_SCHEMA, default true) the
// ClickHouse migrations into CH_DATABASE and, when CH_RETENTION_DAYS > 0,
// the retention reconcile, which sets the TTL of the events and checks
// tables to CH_RETENTION_DAYS (shortening it needs
// CH_RETENTION_ALLOW_SHRINK=true). It is the only role that changes the
// ClickHouse schema or its TTL; serve and worker check the version at boot.
//
// It returns nil when everything is applied (a run with nothing to do
// included) and an error otherwise: an invalid configuration, Postgres or
// ClickHouse unreachable, a failed migration, a ClickHouse database that has
// tables but no schema_migrations table of its own, or a refused shrink. A
// cancelled ctx stops the run and releases the lock.
func RunMigrate(ctx context.Context, version string) error {
	cfg, err := config.LoadMigrate()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	setupLogger(cfg.LogLevel, cfg.LogFormat, version, "migrate")
	slog.Info("migrate starting",
		slog.String("db_host", cfg.DBHost), slog.String("db_name", cfg.DBName),
		slog.String("ch_addr", cfg.CHAddr()), slog.String("ch_database", cfg.CHDatabase),
		slog.Bool("ch_manage_schema", cfg.CHManageSchema),
		slog.Int("ch_retention_days", cfg.CHRetentionDays),
		slog.Bool("ch_retention_allow_shrink", cfg.CHRetentionAllowShrink),
	)
	// bootstrap init runs the same configuration.
	res, err := migrate.Run(ctx, bootstrap.MigrateConfig(cfg.Common))
	if err != nil {
		return err
	}
	attrs := []any{slog.Uint64("postgres_version", uint64(res.PostgresVersion))}
	if res.ClickHouse != nil {
		attrs = append(attrs, slog.Uint64("clickhouse_version", uint64(res.ClickHouse.Version)),
			slog.Bool("retention_reconciled", res.RetentionReconciled),
			slog.Int("ttl_changes", len(res.Retention)))
	}
	slog.Info("migrate done", attrs...)
	return nil
}

// clickHouseTarget addresses the schema's ClickHouse database from the Common
// section.
func clickHouseTarget(c config.Common) migrate.ClickHouse {
	return bootstrap.MigrateConfig(c).ClickHouse
}

// checkClickHouseSchema is the boot check of serve and worker: CH_DATABASE
// holds the ClickHouse schema at the version this build expects, clean, with
// both tables. Any other state is an error, and the role refuses to start.
func checkClickHouseSchema(ctx context.Context, c config.Common) (*migrate.ClickHouseState, error) {
	st, err := migrate.CheckClickHouse(ctx, clickHouseTarget(c), migrate.ClickHouseSchemaVersion())
	if err != nil {
		return nil, fmt.Errorf("clickhouse schema: %w", err)
	}
	slog.Info("clickhouse schema checked",
		slog.String("database", st.Database), slog.Uint64("schema_version", uint64(st.Version)))
	return st, nil
}

// warnRetentionMismatch logs a warning for every table whose effective TTL
// differs from CH_RETENTION_DAYS (days > 0; 0 means the TTL is left alone).
// It changes nothing: signalgate migrate reconciles the TTL, and the flow
// bound on analysis_window is always the setting.
func warnRetentionMismatch(st *migrate.ClickHouseState, days int) {
	if days <= 0 {
		return
	}
	for _, table := range chschema.Tables() {
		ttl, ok := st.TTL[table]
		if !ok || ttl.Days == days {
			continue
		}
		slog.Warn("clickhouse TTL differs from CH_RETENTION_DAYS: run signalgate migrate to apply the setting (or align CH_RETENTION_DAYS with the TTL when CH_MANAGE_SCHEMA=false)",
			slog.String("database", st.Database),
			slog.String("table", table),
			slog.String("ttl", ttl.String()),
			slog.Int("ch_retention_days", days),
		)
	}
}

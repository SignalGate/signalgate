// Package app wires the roles of the signalgate binary. Each Run function
// loads its role's configuration, opens its dependencies and runs the role
// until its context is cancelled; cmd/signalgate maps a subcommand to it.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"runtime/debug"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/cube"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/eclat"
	"github.com/SignalGate/signalgate/internal/worker/flow"
	"github.com/SignalGate/signalgate/internal/worker/store"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// flowReloadInterval is the worker's reconcile period: a flows_changed
// message starts a pass at once, and /healthz allows three periods without
// a pass that loaded the flows. A variable so a test can reconcile sooner,
// or only on a message.
var flowReloadInterval = 10 * time.Second

// RunWorker runs `signalgate worker`: a long-running reconcile loop that keeps
// one mining runner per enabled, valid row of the Postgres `flow_specs`
// table, mines rules from the ClickHouse events and writes them to Postgres,
// and runs the preview requests of `flow_previews` (one pass each, no rule
// written).
// Flows are discovered at runtime, every flowReloadInterval (10s) and at
// once on every flows_changed message; there is no static flow
// configuration.
//
// The worker opens one listener, the ops listener (OPS_ADDR, loopback
// unless SIGNALGATE_ADMIN_ALLOW_REMOTE=true): /metrics with the worker
// metrics, and /healthz, healthy while the orchestrator's heartbeat (its
// last reconcile pass that loaded the flows) is younger than
// 3 x flowReloadInterval (30s).
//
// It returns nil after a graceful shutdown (ctx cancelled) and an error when
// the configuration is invalid, Postgres or ClickHouse cannot be reached at
// startup, the Postgres or ClickHouse schema is not at the version this
// build expects (run signalgate migrate), Valkey cannot be reached or
// refuses its password outside dev mode, or the ops listener cannot be
// opened or stops on its own. In dev mode (SIGNALGATE_ENV=dev) Valkey is
// optional: without it the worker runs without publishing rule
// invalidations, and the server's periodic rule sync converges instead. The shutdown stops the runners first (the
// orchestrator), then runs the steps of shutdownPlan: the ops listener,
// Valkey, ClickHouse, Postgres.
func RunWorker(ctx context.Context, version string) error {
	// 1. Configuration (environment only; flows live in Postgres).
	cfg, err := config.LoadWorker()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	// 2. Structured logging, now that the level is known.
	setupLogger(cfg.LogLevel, cfg.LogFormat, version, "worker")
	routeLibraryLogs()
	// The enum series of the worker metrics exist at 0 from boot.
	preRegisterSeries(obs.ProcessWorker)
	slog.Info("worker starting",
		slog.String("ops_addr", cfg.OpsAddr),
		slog.Duration("flow_reload_interval", flowReloadInterval),
		slog.String("ch_addr", cfg.CHAddr()),
		slog.String("redis_addr", cfg.RedisAddr()),
		slog.Int("max_concurrent_mines", cfg.MaxConcurrentMines),
		slog.Int("ch_retention_days", cfg.CHRetentionDays),
		slog.Duration("max_analysis_window", cfg.FlowLimits().MaxAnalysisWindow()),
	)
	memLimit := debug.SetMemoryLimit(-1)
	maxRows, rowCapSource := workerRowCap(cfg, memLimit)
	exportRowCap(maxRows, rowCapSource, memLimit)

	// The run context: an ops listener that stops on its own cancels it.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Everything the boot opens is closed by the plan, in its step order,
	// on a graceful stop and on a failed boot alike.
	plan := newShutdownPlan("worker")
	defer plan.run()

	// 3. Postgres pool, shared by the flow loader, the rules writer and the
	//    run-status writer.
	pgPool, err := store.NewPGPool(ctx, cfg.PostgresDSN())
	if err != nil {
		return err
	}
	plan.add(stopPostgres, pgPool.Close)
	//    The worker never applies migrations: signalgate migrate brings
	//    Postgres to the version this build reads.
	if err := checkPostgresSchema(ctx, pgPool); err != nil {
		return err
	}

	// 4. The ClickHouse schema version: the worker reads only what
	//    signalgate migrate has brought to the version this build expects.
	if _, err := checkClickHouseSchema(ctx, cfg.Common); err != nil {
		return err
	}

	//    One ClickHouse connection pool, shared by the strategies that read
	//    ClickHouse (the ECLAT data loader and the cube SQL strategy), with
	//    the per-query server limit on every query. It holds a connection
	//    for each concurrent mine, and at least four.
	chConn, err := dataset.OpenClickHouseConn(ctx, dataset.ConnConfig{
		Host:         cfg.CHHost,
		Port:         cfg.CHPort,
		Database:     cfg.CHDatabase,
		User:         cfg.CHUser,
		Password:     cfg.CHPassword,
		TLS:          cfg.CHTLS,
		MaxOpenConns: max(dataset.DefaultMaxOpenConns, cfg.MaxConcurrentMines),
		Limits:       dataset.QueryLimits{MaxMemoryUsage: cfg.CHQueryMaxMemory},
	})
	if err != nil {
		return err
	}
	plan.add(stopClickHouse, func() {
		if err := chConn.Close(); err != nil {
			slog.Warn("clickhouse close", slog.String("err", err.Error()))
		}
	})

	// 5. Valkey notifier and the flows_changed subscription. A Valkey that
	//    cannot be reached or refuses its password at boot is fatal outside
	//    dev mode (as for serve). In dev mode the worker soft-degrades: a
	//    warning, the explicit no-op publisher (the server's periodic rule
	//    sync converges), and a reconcile every flowReloadInterval only.
	var publisher flow.InvalidationPublisher = store.NoPublisher{}
	orchOpts := []flow.OrchestratorOption{
		flow.WithMineSlots(flow.NewMineSlots(cfg.MaxConcurrentMines)),
		// Preview requests (flow_previews): one-pass jobs under the same
		// mine slots, picked up on every pass (flows_changed and the poll).
		flow.WithPreviews(store.NewPreviews(pgPool), cfg.FlowLimits()),
	}
	notifier, err := store.NewNotifier(cfg.RedisAddr(), cfg.RedisPassword, cfg.RedisTLS)
	if err != nil {
		if !cfg.Dev() {
			return fmt.Errorf("valkey %s: %w (outside SIGNALGATE_ENV=dev a Valkey connect or auth failure is fatal)", cfg.RedisAddr(), err)
		}
		slog.Warn("dev mode: valkey unavailable, running without rule_invalidation publishing and flows_changed",
			slog.String("err", err.Error()))
	} else {
		publisher = notifier
		plan.add(stopValkey, func() {
			if err := notifier.Close(); err != nil {
				slog.Warn("valkey close", slog.String("err", err.Error()))
			}
		})
		changes, err := notifier.SubscribeFlowsChanged(ctx)
		if err != nil {
			slog.Warn("flows_changed subscription failed, reconciling every 10s only",
				slog.String("err", err.Error()))
		} else {
			orchOpts = append(orchOpts, flow.WithFlowsChanged(changes))
		}
	}

	// 6. Strategies, registered by StrategyKind: exactly the names a flow
	//    spec may carry (refused otherwise). Each runner looks its flow's
	//    strategy up at spawn. The ECLAT loads are capped at maxRows (sampled
	//    above it).
	chSource := dataset.NewClickHouseSource(chConn, cfg.CHDatabase, chschema.EventsTable, dataset.WithMaxRows(maxRows))
	registry := newStrategyRegistry(chSource, chConn, cfg.CHDatabase, chschema.EventsTable)
	if err := registry.Check(); err != nil {
		return err
	}

	// 7. The flow loader (decodes and validates every enabled flow_specs row
	//    with the same limits as the server's admin writes) and the
	//    reconcile-loop orchestrator, whose runners share
	//    MAX_CONCURRENT_MINES mine slots.
	orch := flow.NewOrchestrator(
		flow.NewPGFlowLoader(pgPool, cfg.FlowLimits()),
		registry,
		store.NewRules(pgPool),
		publisher,
		store.NewFlowStatus(pgPool),
		flowReloadInterval,
		orchOpts...,
	)
	plan.add(stopMetrics, obs.M.ActiveFlows.SetFunc(func() float64 { return float64(orch.ActiveFlows()) }))
	plan.add(stopMetrics, obs.M.MinesInFlight.SetFunc(func() float64 { return float64(orch.MineSlots().InFlight()) }))

	// 8. The ops listener: /metrics and the heartbeat's /healthz. An ops
	//    server that stops on its own stops the worker.
	ops, err := startOps(cfg.OpsAddr, obs.OpsHandler(obs.ProcessWorker,
		obs.HeartbeatLiveness(orch.Heartbeat, 3*flowReloadInterval, time.Now)), cancel)
	if err != nil {
		return err
	}
	plan.add(stopListeners, func() { ops.shutdown(ctx) })

	// 9. The reconcile loop, until ctx ends; it stops every runner before
	//    it returns.
	if err := orch.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	plan.run()
	if err := ops.failed(); err != nil {
		return fmt.Errorf("http server: %w", err)
	}
	slog.Info("worker stopped cleanly")
	return nil
}

// newStrategyRegistry builds the worker's strategy registry: ECLAT on the
// capped ClickHouse source, CUBE on the shared connection.
func newStrategyRegistry(source dataset.DataSource, conn driver.Conn, database, table string) strategy.Registry {
	return strategy.Registry{
		flowspec.StrategyEclat: eclat.New(source),
		flowspec.StrategyCube:  cube.New(conn, database, table),
	}
}

// exportedMemoryLimit is the worker_memory_limit_bytes value of a memory
// limit as debug.SetMemoryLimit(-1) reports it: the limit, or 0 when none
// is set (math.MaxInt64) or it is not positive.
func exportedMemoryLimit(limit int64) int64 {
	if limit <= 0 || limit == math.MaxInt64 {
		return 0
	}
	return limit
}

// exportRowCap sets the gauges `signalgate doctor`'s headroom check reads
// on the ops /metrics: worker_dataset_row_cap{source} to the row cap, as
// the one series of its source (a series of the other source, left by an
// earlier boot in the same process, is removed), and
// worker_memory_limit_bytes to the memory limit (math.MaxInt64, no limit,
// is exported as 0). Doctor warns about a missing GOMEMLIMIT only for a
// derived cap, as the worker's own boot log does.
func exportRowCap(rows int, source string, memLimit int64) {
	for _, s := range obs.RowCapSources() {
		if s != source {
			obs.M.DatasetRowCap.Delete(s)
		}
	}
	obs.M.DatasetRowCap.Set(float64(rows), source)
	obs.M.MemoryLimit.Set(float64(exportedMemoryLimit(memLimit)))
}

// workerRowCap returns the ECLAT row cap of the worker and where it came
// from (obs.RowCapSourceSetting or obs.RowCapSourceDerived), and logs it:
// the MAX_DATASET_ROWS setting when it is set, otherwise the cap derived
// from the process's memory limit memLimit (debug.SetMemoryLimit(-1):
// math.MaxInt64 when GOMEMLIMIT is not set) and MAX_CONCURRENT_MINES.
// Without GOMEMLIMIT the derivation assumes dataset.DefaultMemoryLimit and
// says so at WARN. The derived cap is sized for dataset.RowCapFields
// fields, the most a flow may list.
func workerRowCap(cfg config.Worker, memLimit int64) (int, string) {
	if cfg.MaxDatasetRows > 0 {
		slog.Info("dataset row cap",
			slog.Int("max_dataset_rows", cfg.MaxDatasetRows),
			slog.String("source", "MAX_DATASET_ROWS"),
		)
		return cfg.MaxDatasetRows, obs.RowCapSourceSetting
	}
	rows, limit, assumed := dataset.DeriveMaxRows(memLimit, cfg.MaxConcurrentMines)
	attrs := []any{
		slog.Int("max_dataset_rows", rows),
		slog.String("source", "derived"),
		slog.Int64("memory_limit_bytes", limit),
		slog.Int("max_concurrent_mines", cfg.MaxConcurrentMines),
		slog.Int("bytes_per_row", dataset.BytesPerRow),
	}
	if assumed {
		slog.Warn("dataset row cap derived from an assumed memory limit: GOMEMLIMIT is not set; set GOMEMLIMIT (about 80% of the container's memory) or MAX_DATASET_ROWS", attrs...)
	} else {
		slog.Info("dataset row cap", attrs...)
	}
	return rows, obs.RowCapSourceDerived
}

package cube

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// Cube implements strategy.Strategy via a single GROUP BY CUBE query
// against ClickHouse. No in-memory dataset, no Go-side worker pool —
// ClickHouse does all the aggregation, the Go side just reads result
// rows and converts each to a rule.Rule.
//
// Knobs respected (pushed into SQL HAVING):
//   - min_num_el_in_group  → HAVING num_elements >= min
//   - max_itemset_size     → HAVING (N - sum(grouping)) BETWEEN 1 AND max
//   - conversion_threshold → HAVING conversion < threshold
//   - max_num_rules_flow   → ORDER BY conversion ASC LIMIT max_rules
//   - analysis_window      → WHERE timestamp >= now() - window
//   - included_fields      → SELECT + GROUP BY CUBE list
//
// Knobs ignored (don't apply to this strategy):
//   - max_divisions_per_field  → no bucketing, raw values explored
//   - inner_pool_size          → no Go-side parallelism
//
// Bounds: CUBE holds no rows in the worker, so MAX_DATASET_ROWS does not
// apply and its runs are never sampled (RunMetrics sample_rate 1, capped
// false). Its queries are bounded on the server by the per-query memory
// limit of the shared connection (CH_QUERY_MAX_MEMORY), by the run's
// wall_clock_budget, and by at most 8 included fields.
type Cube struct {
	conn     driver.Conn
	database string
	table    string
}

// New wires an already-open ClickHouse driver.Conn into a Cube strategy.
// Use dataset.OpenClickHouseConn to construct the conn; share it across
// strategies (eclat's ClickHouseSource also takes a driver.Conn).
func New(conn driver.Conn, database, table string) *Cube {
	return &Cube{conn: conn, database: database, table: table}
}

// Run executes the CUBE query, builds the rules, then issues ONE exact
// follow-up count() query to compute the per-run metrics. Returns
// strategy.RunResult{Rules, Metrics}.
//
// prediction_method is "ch_replay": unlike ECLAT (which has per-row TID
// bitmaps in RAM), cube has only per-cluster rows, so the block prediction
// is computed by counting rows matching the OR of the emitted rules'
// predicate conjunctions over the same (tenant, window, method IN(a1,a2))
// slice.
//
// Cancellation: the ctx is forwarded to the CH driver. CH's native
// protocol supports query cancellation, so a budget-exceeded ctx will
// abort the query server-side.
func (c *Cube) Run(ctx context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	if err := dataset.ValidateColumnNames(spec.IncludedFields); err != nil {
		return strategy.RunResult{}, err
	}
	log := obs.FlowLogger(spec.Name, spec.TenantID)

	// Fields the field table marks not minable (the array fields) never
	// reach the query. spec is this run's copy, so narrowing its field list
	// changes nothing stored.
	minable, skipped := dataset.MinableFields(spec.IncludedFields)
	if len(skipped) > 0 {
		log.Warn("cube: skipping included fields that are not minable",
			slog.Any("fields", skipped))
		spec.IncludedFields = minable
	}
	if len(spec.IncludedFields) == 0 {
		return strategy.RunResult{}, nil
	}

	runStart := time.Now()

	query, args := buildSQL(c.database, c.table, spec)
	log.Debug("cube: SQL built",
		slog.Int("fields", len(spec.IncludedFields)),
		slog.Int("args", len(args)),
		slog.Int("sql_len", len(query)),
		slog.Int("grouping_sets_estimate", 1<<len(spec.IncludedFields)),
	)

	// Wrap Query in RetryOnTransient so a server waking from idle or a
	// stale pooled connection doesn't burn the whole WallClockBudget.
	// Same rationale as the ECLAT loader; see dataset.RetryOnTransient.
	queryStart := time.Now()
	log.Debug("cube: query started")
	var rows driver.Rows
	err := dataset.RetryOnTransient(ctx, dataset.OpCubeQuery, func(ctx context.Context) error {
		var qErr error
		rows, qErr = c.conn.Query(ctx, query, args...)
		return qErr
	})
	if err != nil {
		return strategy.RunResult{}, fmt.Errorf("cube query: %w", err)
	}
	defer rows.Close()
	log.Debug("cube: query completed",
		slog.Int64("duration_ms", time.Since(queryStart).Milliseconds()),
	)

	n := len(spec.IncludedFields)

	// Scan layout matches buildSQL's SELECT order:
	//   N strings + N uint64s + uint64 + float64 = 2N + 2 columns
	//
	// grouping(...) returns UInt64 in ClickHouse. clickhouse-go/v2 is
	// strict about pointer-width on Scan — it does NOT auto-narrow
	// UInt64 → uint8 even though values are only ever 0 or 1. Passing
	// a *uint8 surfaces as `clickhouse [ScanRow]: (g_<field>) converting
	// UInt64 to *uint8 is unsupported. try using *uint64`. See sql.go's
	// "Output column layout" commentary for the wire-type rationale.
	rowVals := make([]string, n)
	groupings := make([]uint64, n)
	var (
		numElements uint64
		conversion  float64
	)

	scanArgs := make([]any, 0, 2*n+2)
	for i := range rowVals {
		scanArgs = append(scanArgs, &rowVals[i])
	}
	for i := range groupings {
		scanArgs = append(scanArgs, &groupings[i])
	}
	scanArgs = append(scanArgs, &numElements, &conversion)

	// Single timestamp captured before scanning so every rule emitted in
	// this cycle shares the same `expiration_time`. The PG UPSERT applies
	// GREATEST(old, new), so the few microseconds between scan iterations
	// don't matter here.
	now := time.Now()

	rules := make([]rule.Rule, 0, spec.MaxNumRulesFlow)
	stats := make([]strategy.RuleStats, 0, spec.MaxNumRulesFlow)
	rowsSeen := 0
	for rows.Next() {
		if err := rows.Scan(scanArgs...); err != nil {
			return strategy.RunResult{}, fmt.Errorf("cube scan: %w", err)
		}
		rules = append(rules, rowToRule(spec.IncludedFields, rowVals, groupings, spec, now))
		// The HAVING clause keeps only groups with a defined conversion below
		// the threshold, so the ratio is never NULL here.
		conv := conversion
		stats = append(stats, strategy.RuleStats{Support: int64(numElements), Conversion: &conv})
		rowsSeen++
	}
	if err := rows.Err(); err != nil {
		return strategy.RunResult{}, fmt.Errorf("cube rows iter: %w", err)
	}
	// rows must be fully closed before issuing the follow-up count query on
	// the same conn (avoid two concurrent result streams on one connection).
	rows.Close()

	keep := dedupPredicateIndices(rules)
	dropped := len(rules) - len(keep)
	rules, stats = pick(rules, keep), pick(stats, keep)
	if dropped > 0 {
		log.Debug("cube: dropped rows that repeat a predicate set",
			slog.Int("dropped", dropped))
	}

	// Run metrics: one exact follow-up count() over the same slice.
	metrics, err := c.computeMetrics(ctx, spec, rules)
	if err != nil {
		return strategy.RunResult{}, fmt.Errorf("cube metrics: %w", err)
	}

	log.Info("cube: run complete",
		slog.Int("rules", len(rules)),
		slog.Int("rows_seen", rowsSeen),
		slog.Int64("blocked_events", metrics.PredictionIfBlock.BlockedEvents),
		slog.Int64("total_duration_ms", time.Since(runStart).Milliseconds()),
	)
	return strategy.RunResult{Rules: rules, Metrics: metrics, Stats: stats}, nil
}

// computeMetrics issues ONE exact follow-up count() query over the
// same (tenant, window, method IN(a1,a2)) slice the CUBE mined, then folds
// the four scalar counts through the SHARED runmetrics helper so cube and
// eclat cannot drift on the formula. prediction_method is "ch_replay".
//
// The query is wrapped in dataset.RetryOnTransient (the same transient-error
// defence as the mining query). When len(rules)==0 the follow-up still runs
// (for rows_total / num_action2) but the blocked-predicate is absent, so
// blocked / blocked_t2 are 0.
func (c *Cube) computeMetrics(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) (runmetrics.RunMetrics, error) {
	query, args, err := buildBlockCountSQL(c.database, c.table, spec, rules)
	if err != nil {
		return runmetrics.RunMetrics{}, fmt.Errorf("block-count query: %w", err)
	}

	var (
		rowsTotal uint64
		numA2     uint64
		blocked   uint64
		blockedA2 uint64
	)
	err = dataset.RetryOnTransient(ctx, dataset.OpCubeBlockCount, func(ctx context.Context) error {
		return c.conn.QueryRow(ctx, query, args...).Scan(&rowsTotal, &numA2, &blocked, &blockedA2)
	})
	if err != nil {
		return runmetrics.RunMetrics{}, fmt.Errorf("block-count query: %w", err)
	}

	counts := runmetrics.RunCounts{
		Size:              int64(rowsTotal),
		NumAction2:        int64(numA2),
		Blocked:           int64(blocked),
		BlockedConverters: int64(blockedA2),
	}
	eventsByMethod := map[string]int64{
		spec.Method:       counts.Size - counts.NumAction2, // numAction1
		spec.TargetMethod: counts.NumAction2,
	}
	return runmetrics.ComputeRunMetricsFromCounts(
		string(flowspec.StrategyCube),
		"ch_replay",
		spec.AnalysisWindow.String(),
		len(rules),
		counts,
		eventsByMethod,
		time.Now().UTC(),
	), nil
}

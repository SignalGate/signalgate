package dataset

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/obs"
)

// ClickHouseSource implements DataSource against the ClickHouse `events`
// table (`signalgate.events` unless CH_DATABASE names another database).
// One Load call = one query, fully materialised in RAM.
//
// The conversion-target join is pushed into ClickHouse so the Go side does
// no second round-trip and no per-row joining work.
//
// The constructor takes an already-open `driver.Conn` so multiple consumers
// (e.g. dataset.ClickHouseSource for ECLAT, cube.Cube for the GROUP BY CUBE
// strategy) can share a single connection pool. Use OpenClickHouseConn from
// this package as the canonical opener.
type ClickHouseSource struct {
	conn     driver.Conn
	database string // e.g. "signalgate"
	table    string // e.g. "events"
	maxRows  int    // MAX_DATASET_ROWS; 0 = no cap (sampling.go)
}

// isTransientCH classifies an error as a transient network/handshake
// failure worth retrying. Returns false for semantic errors (auth,
// missing table, bad SQL) — those must fail fast so the operator sees
// the misconfiguration.
//
// The classifier is mostly text-based, not type-based: clickhouse-go
// wraps various net.Error / OpError values into its own error chain, and
// the exposed type surface is unstable across versions. Substring match
// on the canonical kernel/driver error strings is robust enough for the
// network cases we actually see:
//
//   - "i/o timeout"              — driver Read/Write deadline hit
//   - "connection reset by peer" — CH edge or server dropped mid-handshake
//   - "broken pipe"              — write to a server-closed socket
//   - "EOF"                      — server closed cleanly before sending
//     the expected packet
//
// One case is also matched by identity: the driver's exported sentinel
// clickhouse.ErrAcquireConnTimeout ("clickhouse: acquire conn timeout…"),
// returned when no pool slot frees up within DialTimeout (5s) because all
// MaxOpenConns connections are busy, e.g. under several concurrent
// mining runs. That is local, momentary pool pressure, not a
// misconfiguration: a slot frees as soon as another query finishes, so the
// 2s/4s backoff below usually absorbs it. errors.Is covers a %w-wrapped
// sentinel; the "acquire conn timeout" substring covers a chain that only
// kept the text. The retry WARN line carries the driver text, so the
// pool pressure stays visible in the logs (and in CHTransientRetries).
//
// Don't add catch-all patterns here ("connection refused", "no route to
// host" — those indicate misconfigurations the operator should see
// immediately, not transient blips to silently retry).
func isTransientCH(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, clickhouse.ErrAcquireConnTimeout) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "EOF") ||
		strings.Contains(msg, "acquire conn timeout")
}

// The operations RetryOnTransient wraps: the label values of
// worker_ch_transient_retries_total{operation}.
const (
	OpPing           = "ping"
	OpEclatCount     = "eclat_count"
	OpEclatLoad      = "eclat_load"
	OpCubeQuery      = "cube_query"
	OpCubeBlockCount = "cube_block_count"
)

// RetryOperations returns every operation label of
// worker_ch_transient_retries_total.
func RetryOperations() []string {
	return []string{OpPing, OpEclatCount, OpEclatLoad, OpCubeQuery, OpCubeBlockCount}
}

// RetryOnTransient runs op up to 3 times, sleeping 2s then 4s between
// attempts. Total wall-clock cost on the worst path: ~6s of sleep +
// 3 × ReadTimeout (6 min at the 120s DefaultQueryTimeout, if every
// attempt times out and op has no context deadline). In practice the second attempt almost always succeeds once a server
// waking from idle has warmed up.
//
// Respects ctx cancellation — if the per-cycle WallClockBudget fires
// during a backoff sleep, we exit with ctx.Err() and don't burn more
// of the budget.
//
// Non-transient errors (auth, missing table, etc.) skip retry and
// return immediately. See isTransientCH for the classification.
//
// `operation` names the CH call being wrapped (one of RetryOperations:
// OpPing, OpEclatCount, OpEclatLoad, OpCubeQuery, OpCubeBlockCount) and
// labels the obs.M.CHTransientRetries{operation} tick per retry. A rising
// count is a ClickHouse health signal; it is deliberately not counted under
// CandidatesPruned, which is for mining prunes only.
//
// Exported so cube.Cube can wrap its own Query call (which would
// otherwise hit the same handshake-failure mode). The helper has no
// dataset-package state; it's collocated here only because this is
// where every CH-driver call routes through.
func RetryOnTransient(ctx context.Context, operation string, op func(context.Context) error) error {
	const attempts = 3
	backoff := 2 * time.Second
	var last error
	for i := 0; i < attempts; i++ {
		err := op(ctx)
		if err == nil {
			return nil
		}
		last = err
		if !isTransientCH(err) {
			return err
		}
		obs.M.CHTransientRetries.Add(1, operation)
		if i == attempts-1 {
			break
		}
		// WARN per retry — without it an operator would only see the run
		// hang until its WallClockBudget. The metric counter ticks too, but
		// the log line captures the actual error text + backoff so the
		// failure shape is obvious without a rebuild.
		slog.Warn("clickhouse: transient retry",
			slog.String("operation", operation),
			slog.Int("attempt", i+1),
			slog.Int("total_attempts", attempts),
			slog.Int64("backoff_ms", backoff.Milliseconds()),
			slog.String("err", err.Error()),
		)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return ctx.Err()
		}
		backoff *= 2
	}
	return fmt.Errorf("after %d attempts: %w", attempts, last)
}

// These three settings raise the ClickHouse PARSER limits for EVERY query on
// the worker's read connection, so the block-count prediction query
// (internal/worker/cube: buildBlockCountSQL) survives a real high-rule-count flow.
// That query's text and AST both grow with the mined rule count and blow past
// TWO successive server defaults, aborting the run with status=error
// (reproduced end-to-end against a live ClickHouse):
//
//   - max_query_size (default 256 KiB) → `code: 62 ... Max query size
//     exceeded`. This is the limit a large flow hits first.
//   - max_ast_elements (default 50000) → `code: 168 ... AST is too big`.
//     Raising max_query_size ALONE just moves the wall here — the OR-of-
//     conjunctions parses into more AST nodes than the default allows. Found
//     only by executing the query against a real server; the SQL-text length
//     check can't see it. max_expanded_ast_elements is raised in lockstep
//     (its 500k default already clears today's worst case, but the two AST
//     limits are a pair and move together).
//
// The query is NOT unbounded — max_num_rules_flow (default 200) caps it. It is
// deliberately NOT chunked (counting rows matching ANY rule can't be summed
// across batches without double-counting) and rules are NOT dropped (that
// would under-count `blocked`), so lifting the parser limits is the only fix
// that preserves the exact metric semantics.
//
// Worst-case bounds (both far under the raised limits):
//
//	text: 200 rules × ~20 field predicates
//	        × ~70 chars per "(ifNull(toString(e.<f>),'')={p<ri>_<f>:String}) AND "
//	        × 2 (blockedExpr embedded twice: `blocked` + `blocked_t2`)
//	      ≈ 560 KiB   (measured 654 KiB at 200×20 with 17-char field names)
//	AST:  200 × 20 × ~7 nodes/predicate × 2 embeds ≈ 57k elements (> the 50k
//	      default, hence code:168)
//
// 32 MiB / 1M give ~50× / ~17× headroom over those bounds while staying far
// below anything that could let a pathological query exhaust server memory.
//
// Why protocol SETTINGS and not a `SETTINGS …=…` SQL suffix: these bound the
// parser's INPUT, so the parser rejects the oversized text/AST before it ever
// reaches a trailing SETTINGS clause. The settings travel in the native query
// packet's settings block, which the server applies BEFORE parsing the SQL.
// Value type is `int` (not int64/string) — the one type the driver encodes on
// both old and new protocol revisions (clickhouse-go/v2 lib/proto:
// Setting.encode).
const (
	maxQuerySizeBytes      = 33554432 // 32 MiB — lifts code:62 (Max query size)
	maxASTElements         = 1000000  // 1M — lifts code:168 (AST is too big)
	maxExpandedASTElements = 1000000  // 1M — raised in lockstep with max_ast_elements
)

// buildClickHouseOptions assembles the *clickhouse.Options for the worker's
// read connection. Split out of OpenClickHouseConn so the Settings + timeout
// wiring is unit-testable without a live server (see clickhouse_test.go:
// TestBuildClickHouseOptions_ParserLimits). The per-query memory limit is
// not a connection setting (see QueryLimits.clause); OpenClickHouseConn
// applies it.
func buildClickHouseOptions(cfg ConnConfig) *clickhouse.Options {
	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = DefaultMaxOpenConns
	}
	readTimeout := cfg.QueryTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultQueryTimeout
	}
	addr := cfg.Host + ":" + cfg.Port
	opts := &clickhouse.Options{
		Addr: []string{addr},
		Auth: clickhouse.Auth{
			Database: cfg.Database,
			Username: cfg.User,
			Password: cfg.Password,
		},
		// Connection-level parser-limit raises (see the const-block doc). This
		// is a read-only worker connection, so larger parse limits add no write
		// risk, and they also protect the CUBE mining query — not just the
		// block-count follow-up — from any future growth in generated size/AST.
		Settings: clickhouse.Settings{
			"max_query_size":            maxQuerySizeBytes,
			"max_ast_elements":          maxASTElements,
			"max_expanded_ast_elements": maxExpandedASTElements,
		},
		// Two timeouts cover different failure modes:
		//   DialTimeout — TCP+TLS connect step (catches "host unreachable").
		//   ReadTimeout — bounds the deadline on any single packet read,
		//     INCLUDING the post-TCP native-protocol HELLO/auth handshake.
		//     Without this, a stale connection or a server waking from
		//     idle causes the goroutine to hang until the per-cycle
		//     WallClockBudget cancels it — turning a few-second blip into
		//     a multi-minute cycle burn. See RetryOnTransient.
		//
		// ReadTimeout is DefaultQueryTimeout (120s): a managed
		// ClickHouse service waking from idle has been seen to take more
		// than 30s to answer the native-protocol HELLO on a cold dial,
		// producing `read tcp …:9440: i/o timeout` on the handshake. 120s
		// gives the handshake a clear ceiling without extending the cycle's
		// wall-clock budget meaningfully (worst case 3 × 120s = 6 min). A
		// query run under a context deadline (every mining query: the
		// run's wall_clock_budget) uses that deadline instead.
		DialTimeout: 5 * time.Second,
		ReadTimeout: readTimeout,

		// Pooling is intentionally tight. A proxy or load balancer in front
		// of ClickHouse can silently drop half-open connections; reusing
		// them surfaces as i/o timeout on the next read. MaxIdleConns=0 forces a fresh dial per Query
		// (~50–200ms overhead) which eliminates the stale-reuse failure
		// mode entirely. ConnMaxLifetime is the belt-and-braces guard for
		// the case where MaxIdleConns is raised in the future.
		//
		// MaxOpenConns (DefaultMaxOpenConns, 4, or MAX_CONCURRENT_MINES
		// when that is larger) is shared by every query of the process.
		// Each mining run holds at most one connection at a time and
		// MAX_CONCURRENT_MINES runs mine at once, so the pool needs at
		// least that many.
		MaxOpenConns:    maxOpen,
		MaxIdleConns:    0,
		ConnMaxLifetime: 5 * time.Minute,
	}
	if cfg.TLS {
		opts.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: cfg.Host,
		}
	}
	return opts
}

// OpenClickHouseConn dials ClickHouse and verifies connectivity. Shared
// helper so both ClickHouseSource (in this package) and cube.Cube can use
// the same connection pool. Caller owns the conn and must Close() it. The
// returned conn applies cfg.Limits to every query it runs.
//
// cfg.TLS dials with TLS (the native TLS port is normally 9440). When
// TLS is enabled, ServerName is explicitly set to `host` because
// clickhouse-go does its own net.Dial then wraps with tls.Client(conn, cfg)
// — that path bypasses Go's automatic ServerName-from-Addr population. A
// multi-tenant ClickHouse service that routes connections by SNI needs it:
// without ServerName the TLS handshake completes generically but the server
// resets the post-TLS auth packet because it can't route to the right
// backend.
//
// Symptom of missing SNI on such a service:
//
//	handshake: failed to read packet from <ip>:9440 (auth_db=...): connection reset by peer
//
// Symptom of TLS-required port dialed in plaintext:
//
//	same shape (server immediately resets the plaintext bytes).
//
// Both look identical from the client's perspective, so don't trust the
// error text to distinguish them — cfg.TLS must match the port's mode.
func OpenClickHouseConn(ctx context.Context, cfg ConnConfig) (driver.Conn, error) {
	opts := buildClickHouseOptions(cfg)
	conn, err := clickhouse.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("clickhouse open: %w", err)
	}
	// The ping ceiling matches ReadTimeout above. A server waking from idle
	// can take >30s to answer, so this ceiling has to cover one full
	// driver-level Read deadline. RetryOnTransient absorbs transient
	// handshake failures (3 attempts, 2s→4s backoff).
	pingCtx, cancel := context.WithTimeout(ctx, opts.ReadTimeout)
	defer cancel()
	if err := RetryOnTransient(pingCtx, OpPing, conn.Ping); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clickhouse ping %s: %w", opts.Addr[0], err)
	}
	slog.Info("clickhouse connected",
		slog.String("host", cfg.Host),
		slog.String("port", cfg.Port),
		slog.String("database", cfg.Database),
		slog.String("user", cfg.User),
		slog.Bool("tls", cfg.TLS),
		slog.Int("max_open_conns", opts.MaxOpenConns),
		slog.Duration("query_timeout", opts.ReadTimeout),
		slog.Int64("query_max_memory", cfg.Limits.MaxMemoryUsage),
	)
	return withLimits(conn, cfg.Limits), nil
}

// SourceOption configures a ClickHouseSource.
type SourceOption func(*ClickHouseSource)

// WithMaxRows caps every load at maxRows rows (MAX_DATASET_ROWS) by
// sampling users above it (sampling.go). maxRows <= 0 means no cap.
func WithMaxRows(maxRows int) SourceOption {
	return func(s *ClickHouseSource) { s.maxRows = maxRows }
}

// NewClickHouseSource wires an already-open driver.Conn into a DataSource.
// The conn is NOT owned by the source — the caller (the worker's startup
// wiring) is responsible for Close(). This lets a single conn be shared across strategies.
// Without WithMaxRows a load is not capped.
func NewClickHouseSource(conn driver.Conn, database, table string, opts ...SourceOption) *ClickHouseSource {
	s := &ClickHouseSource{conn: conn, database: database, table: table}
	for _, o := range opts {
		o(s)
	}
	return s
}

// columnNameRE accepts only plain identifiers. Used to validate
// IncludedFields before string-interpolating them into the SELECT list,
// which CH does not allow as parameters.
var columnNameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// ValidateColumnNames is exported so other CH-strategy packages (e.g. cube)
// can apply the same allowlist before string-interpolating field names.
func ValidateColumnNames(fields []string) error {
	for _, f := range fields {
		if !columnNameRE.MatchString(f) {
			return fmt.Errorf("invalid column name %q (only [a-zA-Z_][a-zA-Z0-9_]* allowed)", f)
		}
	}
	return nil
}

// Load counts the flow's window, then runs ONE ClickHouse query and
// materialises the slice into a Dataset.
//
// Query shape (with names interpolated for IncludedFields, true bind
// parameters for everything else; see buildLoadQuery):
//
//	SELECT ifNull(toString(e.<f1>), ''), ifNull(toString(e.<f2>), ''), …,
//	       toUInt8(e.method = {action2})
//	FROM signalgate.events AS e
//	WHERE e.tenant_id={tenant}
//	  AND e.method IN ({action1}, {action2})
//	  AND e.timestamp >= {window_start}
//	  [AND cityHash64(e.user_id) % {sample_k} = 0]
//
// The count() over the same WHERE runs first (buildCountQuery). When it is
// over the source's row cap, the load keeps only the users with
// cityHash64(user_id) % k = 0, on both methods alike, and the Dataset
// carries SampleFactor = k (sampling.go). A bare LIMIT is never used. A load
// that still passes the row ceiling fails with ErrDatasetTooLarge.
//
// We load BOTH Action1 and Action2 events into the same slice. The
// `converted` flag per row means "is this row a target_action event"
// (NOT "did this row's user convert" — there is no per-event linking
// between Action1 and Action2 in our system, by design). The miner's
// downstream conversion math then computes:
//
//	conv = numAction2 / numAction1   (target ÷ non-target; unbounded)
//
// per fingerprint cluster. An all-target cluster (numAction1 = 0)
// produces +Inf which fails the `conv < threshold` check, so no rule
// is emitted — correct, since "all successes" is the opposite of fraud.
//
// All field values are scanned as strings (ColumnExpr) so the miner can
// treat every column as a discrete bucket without caring about source types.
// ifNull guarantees ClickHouse never returns a NULL: the driver writes
// nothing into a *string for a NULL, so with a plain toString a NULL field
// kept the previous row's value in the reused scan buffer, and a missing
// value took a neighbour's. The buffer is also cleared before every Scan.
// A missing field reads as an empty string or "[]" (IsMissing). Rows are
// assembled by a Builder, which interns repeated values.
func (s *ClickHouseSource) Load(ctx context.Context, spec flowspec.FlowSpec) (*Dataset, error) {
	if err := ValidateColumnNames(spec.IncludedFields); err != nil {
		return nil, err
	}

	log := obs.FlowLogger(spec.Name, spec.TenantID)
	loadStart := time.Now()
	windowStart := time.Now().UTC().Add(-spec.AnalysisWindow)
	maxRows := s.maxRows
	log.Debug("dataset.load: begin",
		slog.String("action1", spec.Method),
		slog.String("action2", spec.TargetMethod),
		slog.Time("window_start", windowStart),
		slog.Duration("analysis_window", spec.AnalysisWindow),
		slog.Int("fields", len(spec.IncludedFields)),
		slog.Int("max_rows", maxRows),
	)

	// Some ClickHouse servers reject the literal `toDateTime('…')`
	// expression that clickhouse-go renders by default for a `time.Time`
	// bound to a {window_start:DateTime64(3, 'UTC')} slot — they parse only
	// the first 10 bytes (the function name) and error with code 457
	// ("Value …cannot be parsed as DateTime64(3)"). Others tolerate the
	// wrapper, so the failure depends on the server.
	//
	// Fix: pre-format as the canonical `YYYY-MM-DD HH:MM:SS.mmm` string in
	// UTC and bind the string. The slot's type parses it directly, and as
	// UTC (the timestamp column's own zone), so the window is the same
	// instant whatever the server's or the session's time zone. The count
	// and the load bind the same value.
	windowStartStr := windowStart.Format("2006-01-02 15:04:05.000")
	args := []any{
		clickhouse.Named("tenant", spec.TenantID),
		clickhouse.Named("action1", spec.Method),
		clickhouse.Named("action2", spec.TargetMethod),
		clickhouse.Named("window_start", windowStartStr),
	}

	// count() first: it decides whether the load is sampled.
	var count uint64
	err := RetryOnTransient(ctx, OpEclatCount, func(ctx context.Context) error {
		return s.conn.QueryRow(ctx, buildCountQuery(s.database, s.table), args...).Scan(&count)
	})
	if err != nil {
		return nil, fmt.Errorf("clickhouse count: %w", err)
	}
	k := SampleFactor(count, maxRows)
	if count == 0 {
		log.Debug("dataset.load: empty window")
		return NewBuilder(spec.IncludedFields).Dataset(), nil
	}
	if k > 1 {
		log.Info("dataset.load: window over the row cap, sampling users",
			slog.Uint64("window_rows", count),
			slog.Int("max_rows", maxRows),
			slog.Uint64("sample_factor", k),
		)
		args = append(args, clickhouse.Named("sample_k", k))
	}
	query := buildLoadQuery(s.database, s.table, spec.IncludedFields, k > 1)

	// Wrap Query in RetryOnTransient so a server waking from idle or a
	// stale pooled connection doesn't burn the whole WallClockBudget.
	// Worst case 3 × ReadTimeout before giving up; transient blips usually
	// clear on the second attempt.
	//
	// stopQuery lets a load that passes the row ceiling end the query at
	// once: closing a result set the driver is still streaming reads the
	// rest of it first.
	qctx, stopQuery := context.WithCancel(ctx)
	defer stopQuery()
	var rows driver.Rows
	err = RetryOnTransient(qctx, OpEclatLoad, func(ctx context.Context) error {
		var qErr error
		rows, qErr = s.conn.Query(ctx, query, args...)
		return qErr
	})
	if err != nil {
		return nil, fmt.Errorf("clickhouse query: %w", err)
	}
	defer rows.Close()

	n := len(spec.IncludedFields)
	b := NewBuilder(spec.IncludedFields)
	ceiling := rowCeiling(maxRows)

	// Scan target: N strings (one per included field) + 1 uint8 (converted).
	rowVals := make([]string, n)
	scanArgs := make([]any, n+1)
	for i := range rowVals {
		scanArgs[i] = &rowVals[i]
	}
	var converted uint8
	scanArgs[n] = &converted

	for rows.Next() {
		if ceiling > 0 && b.Len() >= ceiling {
			stopQuery()
			return nil, tooLarge(ceiling, maxRows, k, count)
		}
		// Belt and braces: ifNull already keeps NULLs out, but a value left
		// over from the previous row must never stand in for this one.
		for i := range rowVals {
			rowVals[i] = ""
		}
		converted = 0
		if err := rows.Scan(scanArgs...); err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}
		b.Add(rowVals, converted == 1)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows iteration: %w", err)
	}

	ds := b.Dataset()
	ds.SampleFactor = k
	obs.M.DatasetRowsLoaded.Set(float64(ds.Size), spec.TenantID, spec.Name)
	if k > 1 {
		obs.M.DatasetRowsSampled.Add(uint64(ds.Size), spec.TenantID, spec.Name)
	}
	convertedRows := 0
	for _, c := range ds.Converted {
		if c {
			convertedRows++
		}
	}
	log.Debug("dataset.load: complete",
		slog.Int("rows", ds.Size),
		slog.Uint64("window_rows", count),
		slog.Uint64("sample_factor", k),
		slog.Int("converted_rows", convertedRows),
		slog.Int("fields", n),
		slog.Int64("duration_ms", time.Since(loadStart).Milliseconds()),
	)
	return ds, nil
}

// loadWhere is the window of a flow, shared by the count and the load: the
// tenant, both methods and the window start, all bound parameters.
const loadWhere = `
WHERE e.tenant_id = {tenant:String}
  AND e.method IN ({action1:String}, {action2:String})
  AND e.timestamp >= {window_start:DateTime64(3, 'UTC')}`

// sampleTerm keeps the events of the users whose user_id hashes to 0 modulo
// the bound sampling factor, for both methods alike (sampling.go).
const sampleTerm = `
  AND cityHash64(e.user_id) % {sample_k:UInt64} = 0`

// buildCountQuery returns the count() of the rows the load query would read
// without sampling.
func buildCountQuery(database, table string) string {
	return fmt.Sprintf(`
SELECT count()
FROM %s.%s AS e%s`, database, table, loadWhere)
}

// buildLoadQuery returns the ECLAT load query for fields (already checked by
// ValidateColumnNames): each field through ColumnExpr, then the target flag.
// The tenant, both methods and the window start are bound parameters; a
// sampled query also binds sample_k. There is no ORDER BY and no LIMIT.
func buildLoadQuery(database, table string, fields []string, sampled bool) string {
	selectCols := make([]string, 0, len(fields)+1)
	for _, f := range fields {
		selectCols = append(selectCols, ColumnExpr(f))
	}
	selectCols = append(selectCols, "toUInt8(e.method = {action2:String}) AS converted")

	where := loadWhere
	if sampled {
		where += sampleTerm
	}
	return fmt.Sprintf(`
SELECT %s
FROM %s.%s AS e%s`,
		strings.Join(selectCols, ", "),
		database, table, where,
	)
}

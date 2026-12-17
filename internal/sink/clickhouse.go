package sink

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// Defaults of the queue, the batch and the flush interval. Only the queue is
// a setting (SINK_BUFFER). A table gets about one insert a second, of up to
// 10000 rows, so ClickHouse has few parts to merge. A row waits up to a
// second in memory: a crash loses it, a graceful stop writes it.
const (
	DefaultBuffer = 10000
	DefaultBatch  = 10000
	DefaultFlush  = time.Second
)

// RetryBackoff returns the waits before each retry of a failed insert: the
// first insert, then up to three retries after 0.5 s, 1 s and 2 s. A batch
// that still fails is dropped and counted (insert_failed).
func RetryBackoff() []time.Duration {
	return []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
}

// insertTimeout bounds one insert attempt (prepare, append, send).
const insertTimeout = 5 * time.Second

// dropLogEvery is the shortest interval between two warnings about rows
// dropped one at a time (a full queue, a send after Close), so an overload
// does not flood the log; every row is counted regardless.
const dropLogEvery = 10 * time.Second

// ClickHouseConfig configures the ClickHouse sink. Zero Buffer, Batch and
// Flush take the defaults (a zero Batch is DefaultBatch, or Buffer when that
// is smaller); negative values are refused.
type ClickHouseConfig struct {
	Host     string // CH_HOST
	Port     string // CH_PORT (native protocol)
	Database string // CH_DATABASE: holds the schema's events and checks tables
	User     string // CH_USER
	Password string // CH_PASSWORD
	// TLS dials with TLS (CH_TLS, usually port 9440), sending Host as the
	// server name (SNI): a ClickHouse service that routes connections by SNI
	// resets a handshake without it.
	TLS bool

	// Buffer is each table's queue capacity in rows (SINK_BUFFER).
	Buffer int
	// Batch is how many rows one insert carries at most.
	Batch int
	// Flush is how long a partial batch waits after the table's last
	// insert before it is inserted.
	Flush time.Duration
}

// withDefaults returns c with the zero queue settings replaced by the
// defaults, or an error for a negative one.
func (c ClickHouseConfig) withDefaults() (ClickHouseConfig, error) {
	if c.Buffer < 0 || c.Batch < 0 || c.Flush < 0 {
		return c, fmt.Errorf("clickhouse sink: buffer %d, batch %d and flush %s must not be negative", c.Buffer, c.Batch, c.Flush)
	}
	if c.Buffer == 0 {
		c.Buffer = DefaultBuffer
	}
	if c.Batch == 0 {
		c.Batch = min(DefaultBatch, c.Buffer)
	}
	if c.Flush == 0 {
		c.Flush = DefaultFlush
	}
	return c, nil
}

// addr is the host:port of the native protocol.
func (c ClickHouseConfig) addr() string { return net.JoinHostPort(c.Host, c.Port) }

// clickHouseOptions returns the driver options of the sink's connection
// pool. Each table's flusher holds at most one connection at a time.
func clickHouseOptions(c ClickHouseConfig) *clickhouse.Options {
	opts := &clickhouse.Options{
		Addr: []string{c.addr()},
		Auth: clickhouse.Auth{
			Database: c.Database,
			Username: c.User,
			Password: c.Password,
		},
		DialTimeout:     5 * time.Second,
		MaxOpenConns:    4,
		MaxIdleConns:    2,
		ConnMaxLifetime: 30 * time.Minute,
		Settings: clickhouse.Settings{
			// Async inserts would need server-side settings; the sink batches
			// on the client instead.
			"max_execution_time": 10,
		},
	}
	if c.TLS {
		// clickhouse-go dials and then wraps the connection with
		// tls.Client, which does not fill ServerName from the address.
		opts.TLS = &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	}
	return opts
}

// batchWriter performs one insert of rows: the seam between the sink's
// queues and retries and the driver.
type batchWriter interface {
	// write inserts rows with query in one batch, sent with token as its
	// insert_deduplication_token. A row the driver cannot encode is a
	// *rowError naming it; nothing of the batch was sent then.
	write(ctx context.Context, query, token string, rows [][]any) error
	close() error
}

// newBatchToken returns a fresh insert_deduplication_token: 16 random bytes
// in hex. A batch keeps its token across its retries, so ClickHouse stores
// a retried batch once when an earlier attempt was stored but its
// acknowledgement was lost (the tables' non_replicated_deduplication_window
// keeps the recent tokens); two batches never share one, so identical rows
// sent twice are both stored.
func newBatchToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails (crypto/rand, Go 1.24 and later)
	return hex.EncodeToString(b)
}

// rowError is a row of a batch the driver refused to encode.
type rowError struct {
	index int
	err   error
}

func (e *rowError) Error() string { return fmt.Sprintf("row %d: %v", e.index, e.err) }
func (e *rowError) Unwrap() error { return e.err }

// chWriter writes batches through a clickhouse-go connection pool.
type chWriter struct{ conn driver.Conn }

func (w chWriter) write(ctx context.Context, query, token string, rows [][]any) error {
	ctx = clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{
		"insert_deduplicate":         1,
		"insert_deduplication_token": token,
	}))
	b, err := w.conn.PrepareBatch(ctx, query)
	if err != nil {
		return fmt.Errorf("prepare batch: %w", err)
	}
	for i, row := range rows {
		if err := b.Append(row...); err != nil {
			// A failed append invalidates the whole batch in the driver.
			_ = b.Abort()
			return &rowError{index: i, err: err}
		}
	}
	if err := b.Send(); err != nil {
		return fmt.Errorf("send batch: %w", err)
	}
	return nil
}

func (w chWriter) close() error { return w.conn.Close() }

// table is one of the two tables the sink writes, with its own queue and
// flusher.
type table struct {
	name  string
	query string // INSERT INTO <database>.<table> (<columns>)
	row   func(*model.Event) []any
	queue chan *model.Event
}

// ClickHouseSink is the asynchronous batch writer of the events and checks
// tables (native protocol).
//
// Each table has a bounded queue of Buffer rows and a flusher that inserts a
// batch when Batch rows are waiting, or Flush after the table's last insert.
// A send never blocks: a full queue drops the row. A failed insert is
// retried after each of the RetryBackoff waits; a batch that still fails is
// dropped. While a batch is being retried its queue keeps filling and starts
// dropping when full. Every dropped row is counted in
// events_dropped_total{reason}. QueueDepth counts the rows not yet written:
// those queued and those of the batch a flusher holds (being inserted, or
// waiting for a retry), until each is written or dropped.
//
// Delivery is at least once, with the duplicates a retry could cause
// removed: every batch carries an insert_deduplication_token that it keeps
// across its retries, so a batch whose stored attempt lost its
// acknowledgement (a timeout, a reset connection) is stored once on the
// retry. Rows can still be stored twice when the same token is no longer
// within the table's non_replicated_deduplication_window (more than 10000
// blocks inserted into the table in between), when insert_deduplicate is
// forced off for the sink's user, or when a database without that table
// setting is used; and a batch counted as dropped (insert_failed or
// shutdown) after an attempt with an unclear outcome may have been stored
// all the same.
//
// Both tables live in the database the sink is opened on, under the fixed
// names of migrations/clickhouse (EventsTable, ChecksTable), with the column
// lists eventColumns and checkColumns.
type ClickHouseSink struct {
	w       batchWriter
	events  *table
	checks  *table
	batch   int
	flush   time.Duration
	backoff []time.Duration
	timeout time.Duration

	// mu orders the sends against Close: a send holds it shared while it
	// checks closed and enqueues, so once Close has set closed no row can
	// enter a queue the flushers have finished draining.
	mu     sync.RWMutex
	closed bool

	// pending is the rows not yet written (QueueDepth): raised by a send
	// before it enqueues (and lowered again when the queue is full),
	// lowered when a flusher has written a row or dropped it.
	pending atomic.Int64

	stop     chan struct{}      // closed by Close: the flushers drain their queue and return
	abortCtx context.Context    // ends when Close's context ends: inserts stop, the rest is dropped
	abort    context.CancelFunc //
	wg       sync.WaitGroup

	closeOnce sync.Once
	closeErr  error

	dropLog dropThrottle
}

// NewClickHouseSink opens a native-protocol connection pool to ClickHouse,
// pings it, and starts one flusher per table. A failed ping is an error (the
// server refuses to start rather than run without its sink). ctx bounds the
// ping only; the flushers stop on Close. The database must hold the schema's
// tables (serve checks its version before).
func NewClickHouseSink(ctx context.Context, cfg ClickHouseConfig) (*ClickHouseSink, error) {
	return newClickHouseSink(ctx, cfg, RetryBackoff(), insertTimeout)
}

// newClickHouseSink is NewClickHouseSink with the retry waits and the
// per-attempt timeout given (tests shorten them).
func newClickHouseSink(ctx context.Context, cfg ClickHouseConfig, backoff []time.Duration, timeout time.Duration) (*ClickHouseSink, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	conn, err := clickhouse.Open(clickHouseOptions(cfg))
	if err != nil {
		return nil, fmt.Errorf("clickhouse open: %w", err)
	}
	pingCtx, cancelPing := context.WithTimeout(ctx, 5*time.Second)
	defer cancelPing()
	if err := conn.Ping(pingCtx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clickhouse ping %s: %w", cfg.addr(), err)
	}
	return newSink(chWriter{conn: conn}, cfg, backoff, timeout), nil
}

// newSink starts the flushers of a sink that writes through w. cfg must
// already carry its defaults.
func newSink(w batchWriter, cfg ClickHouseConfig, backoff []time.Duration, timeout time.Duration) *ClickHouseSink {
	abortCtx, abort := context.WithCancel(context.Background())
	s := &ClickHouseSink{
		w: w,
		events: &table{
			name:  chschema.EventsTable,
			query: buildInsertSQL(cfg.Database, chschema.EventsTable, eventColumns),
			row:   eventRow,
			queue: make(chan *model.Event, cfg.Buffer),
		},
		checks: &table{
			name:  chschema.ChecksTable,
			query: buildInsertSQL(cfg.Database, chschema.ChecksTable, checkColumns),
			row:   checkRow,
			queue: make(chan *model.Event, cfg.Buffer),
		},
		batch:    cfg.Batch,
		flush:    cfg.Flush,
		backoff:  append([]time.Duration(nil), backoff...),
		timeout:  timeout,
		stop:     make(chan struct{}),
		abortCtx: abortCtx,
		abort:    abort,
	}
	s.wg.Add(2)
	go s.run(s.events)
	go s.run(s.checks)
	return s
}

// SendEvent enqueues a log event for the events table.
func (s *ClickHouseSink) SendEvent(event *model.Event) { s.send(s.events, event) }

// SendCheck enqueues a check for the checks table.
func (s *ClickHouseSink) SendCheck(event *model.Event) { s.send(s.checks, event) }

func (s *ClickHouseSink) send(t *table, event *model.Event) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		s.dropOne(t, DropClosed, event)
		return
	}
	// Counted before it is enqueued, so a flusher that takes and writes it
	// at once never lowers the count below the rows still to write.
	s.pending.Add(1)
	select {
	case t.queue <- event:
		s.mu.RUnlock()
	default:
		s.pending.Add(-1)
		s.mu.RUnlock()
		s.dropOne(t, DropBufferFull, event)
	}
}

// QueueDepth returns the rows not yet written, in both tables
// (sink_queue_depth): the queued rows and the rows of the batches the
// flushers hold, being inserted or waiting for a retry. A row leaves the
// count when it is written or dropped (and counted under its reason), so
// 0 with an unchanged drop count means that every row sent so far is in
// ClickHouse.
func (s *ClickHouseSink) QueueDepth() int { return int(s.pending.Load()) }

// Close stops accepting rows and drains both queues, retries included,
// within ctx's deadline. When ctx ends first, the insert in flight is
// cancelled and abandoned (the driver may still be dialling or handshaking,
// which it bounds only by its own dial timeout), every row not yet written
// is dropped and counted (shutdown) and Close returns an error, so it
// returns shortly after the deadline whatever the driver is doing. It then
// closes the connection pool. Later calls return the first call's result.
func (s *ClickHouseSink) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.stop)

		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			s.abort()
			<-done
			s.closeErr = fmt.Errorf("event sink drain cut short: %w", ctx.Err())
		}
		s.abort()
		if err := s.w.close(); err != nil && s.closeErr == nil {
			s.closeErr = fmt.Errorf("clickhouse close: %w", err)
		}
	})
	return s.closeErr
}

// run is a table's flusher: it collects rows from the queue and inserts a
// batch at s.batch rows, or s.flush after its last insert, and after Close
// drains the queue. The ticker restarts after every insert (a full batch's
// too), so a partial batch waits a whole interval after the last insert.
func (s *ClickHouseSink) run(t *table) {
	defer s.wg.Done()
	batch := make([]*model.Event, 0, s.batch)
	ticker := time.NewTicker(s.flush)
	defer ticker.Stop()

	write := func() {
		if len(batch) > 0 {
			s.insert(t, batch)
			batch = batch[:0]
			// Since Go 1.23 a Reset also discards a tick that fell during
			// the insert.
			ticker.Reset(s.flush)
		}
	}
	for {
		select {
		case ev := <-t.queue:
			batch = append(batch, ev)
			if len(batch) >= s.batch {
				write()
			}
		case <-ticker.C:
			write()
		case <-s.stop:
			// No send can enqueue any more (Close set closed under the
			// lock before closing stop): what is queued now is all there is.
			for {
				select {
				case ev := <-t.queue:
					batch = append(batch, ev)
					if len(batch) >= s.batch {
						write()
					}
				default:
					write()
					return
				}
			}
		}
	}
}

// errAbandoned is the reason logged for an insert attempt that Close's
// deadline cut off before it returned.
var errAbandoned = errors.New("insert abandoned: the drain deadline passed while it was still running")

// insert writes batch to t with the bounded retry. Every row ends written or
// counted under one drop reason. It keeps no reference to batch. The batch
// has one deduplication token for all its attempts.
func (s *ClickHouseSink) insert(t *table, batch []*model.Event) {
	rows := make([][]any, len(batch))
	for i, ev := range batch {
		rows[i] = t.row(ev)
	}
	token := newBatchToken()
	retries := 0
	for {
		if s.abortCtx.Err() != nil {
			s.dropRows(t, DropShutdown, len(rows), nil)
			return
		}
		abandoned, err := s.attempt(t, token, rows)
		if abandoned {
			// Counted here once; the abandoned attempt counts nothing when
			// it ends (it may still store the rows: at least once).
			s.dropRows(t, DropShutdown, len(rows), errAbandoned)
			return
		}
		if err == nil {
			s.pending.Add(-int64(len(rows)))
			return
		}

		var bad *rowError
		if errors.As(err, &bad) && bad.index >= 0 && bad.index < len(rows) {
			// One row the driver cannot encode: drop it alone and write the
			// rest at once. Not a retry: the batch got smaller.
			s.dropRows(t, DropInvalidRow, 1, bad)
			rows = append(rows[:bad.index], rows[bad.index+1:]...)
			if len(rows) == 0 {
				return
			}
			continue
		}
		if s.abortCtx.Err() != nil {
			s.dropRows(t, DropShutdown, len(rows), err)
			return
		}
		if retries == len(s.backoff) {
			s.dropRows(t, DropInsertFailed, len(rows), err)
			return
		}
		wait := s.backoff[retries]
		retries++
		slog.Warn("clickhouse insert failed, retrying",
			slog.String("table", t.name), slog.Int("rows", len(rows)),
			slog.Int("retry", retries), slog.Duration("backoff", wait), slog.String("err", err.Error()))
		if !s.sleep(wait) {
			s.dropRows(t, DropShutdown, len(rows), err)
			return
		}
	}
}

// attempt runs one write of rows, bounded by the per-attempt timeout, and
// returns its error. When Close's context ends first it returns at once
// with abandoned true, leaving the write to finish on its own: the driver
// bounds a dial and its handshake by its dial timeout only, so waiting
// would hold Close past its deadline. An abandoned write's result is
// discarded, and rows (which it may still read) is never touched again.
func (s *ClickHouseSink) attempt(t *table, token string, rows [][]any) (abandoned bool, err error) {
	ctx, cancel := context.WithTimeout(s.abortCtx, s.timeout)
	done := make(chan error, 1)
	go func() {
		defer cancel()
		done <- s.w.write(ctx, t.query, token, rows)
	}()
	select {
	case err := <-done:
		return false, err
	case <-s.abortCtx.Done():
		select {
		case err := <-done: // it returned at the same moment
			return false, err
		default:
			return true, nil
		}
	}
}

// sleep waits d, or less when Close's context ends; false then.
func (s *ClickHouseSink) sleep(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-s.abortCtx.Done():
		return false
	}
}

// dropRows counts n rows of t that a flusher held dropped for reason (they
// leave QueueDepth) and logs it once.
func (s *ClickHouseSink) dropRows(t *table, reason string, n int, err error) {
	obs.M.EventsDropped.Add(uint64(n), reason)
	s.pending.Add(-int64(n))
	attrs := []any{slog.String("table", t.name), slog.String("reason", reason), slog.Int("rows", n)}
	if err != nil {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	slog.Error("clickhouse sink dropped rows", attrs...)
}

// dropOne counts one row dropped on the send path; the warning is
// throttled.
func (s *ClickHouseSink) dropOne(t *table, reason string, event *model.Event) {
	obs.M.EventsDropped.Add(1, reason)
	if ok, suppressed := s.dropLog.allow(time.Now()); ok {
		slog.Warn("clickhouse sink dropped a row",
			slog.String("table", t.name), slog.String("reason", reason),
			slog.String("tenant_id", event.TenantID), slog.Uint64("suppressed_since_last", suppressed))
	}
}

// dropThrottle lets one warning through per dropLogEvery and counts the
// others.
type dropThrottle struct {
	next       atomic.Int64 // unix nanoseconds before which warnings are suppressed
	suppressed atomic.Uint64
}

// allow reports whether a warning may be logged at now, and how many were
// suppressed since the last one.
func (d *dropThrottle) allow(now time.Time) (bool, uint64) {
	n := d.next.Load()
	if now.UnixNano() >= n && d.next.CompareAndSwap(n, now.Add(dropLogEvery).UnixNano()) {
		return true, d.suppressed.Swap(0)
	}
	d.suppressed.Add(1)
	return false, 0
}

// buildInsertSQL constructs the INSERT statement for the given database, table,
// and column list. The result is used as the argument to PrepareBatch.
func buildInsertSQL(database, table string, columns []string) string {
	return fmt.Sprintf("INSERT INTO %s.%s (%s)", database, table, strings.Join(columns, ", "))
}

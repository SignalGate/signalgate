package sink

// Delivery against the real driver: a retried batch is stored once (its
// deduplication token), a row the driver refuses is dropped alone, Close
// returns within its deadline while the driver hangs in a handshake, and the
// timestamp column is UTC.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/testinfra"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// recordingWriter wraps the real chWriter: it records the token of every
// write, can report the first `lose` successful writes as failures (the
// batch was stored, its acknowledgement lost), and can corrupt one row of
// the first write so the driver refuses it.
type recordingWriter struct {
	inner batchWriter

	mu      sync.Mutex
	tokens  []string
	lose    int // successful writes still to report as failed
	corrupt int // index of the row to corrupt on the first write; -1 none
}

func (w *recordingWriter) write(ctx context.Context, query, token string, rows [][]any) error {
	w.mu.Lock()
	first := len(w.tokens) == 0
	w.tokens = append(w.tokens, token)
	corrupt := w.corrupt
	w.mu.Unlock()
	if first && corrupt >= 0 && corrupt < len(rows) {
		rows = slices.Clone(rows)
		bad := slices.Clone(rows[corrupt])
		bad[slices.Index(eventColumns, "ip")] = struct{ x int }{1} // no String encoding
		rows[corrupt] = bad
	}
	if err := w.inner.write(ctx, query, token, rows); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lose > 0 {
		w.lose--
		return errors.New("acknowledgement lost (the batch was stored)")
	}
	return nil
}

func (w *recordingWriter) close() error { return w.inner.close() }

func (w *recordingWriter) seen() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.tokens)
}

// realWriter opens the sink's own connection pool to database (no ping).
func realWriter(t *testing.T, ch *testinfra.ClickHouse, database string) (chWriter, ClickHouseConfig) {
	t.Helper()
	cfg, err := testConfig(ch, database).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := clickhouse.Open(clickHouseOptions(cfg))
	if err != nil {
		t.Fatal(err)
	}
	return chWriter{conn: conn}, cfg
}

// countUsers returns how many rows of table hold tenant, by user_id.
func countUsers(t *testing.T, ch *testinfra.ClickHouse, database, table, tenant string) map[string]int {
	t.Helper()
	conn := openConn(t, ch)
	rows, err := conn.Query(t.Context(), "SELECT user_id, count() FROM "+database+"."+table+" WHERE tenant_id = ? GROUP BY user_id", tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var user string
		var n uint64
		if err := rows.Scan(&user, &n); err != nil {
			t.Fatal(err)
		}
		out[user] = int(n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// sameEvents are three events with fixed values (so two sends of them are
// byte-identical blocks).
func sameEvents(tenant, ts string) []*model.Event {
	var out []*model.Event
	for i := 0; i < 3; i++ {
		e := fullEvent(tenant)
		e.Timestamp = ts
		e.UserID = fmt.Sprint("u", i)
		out = append(out, e)
	}
	return out
}

// TestClickHouseSink_RetriedBatchIsStoredOnce: a batch whose first insert
// was stored but reported as failed (a lost acknowledgement) is retried
// with the same deduplication token, and ClickHouse keeps one copy; the
// same rows sent again later are a new batch with a new token and are
// stored again (deduplication is by batch, not by content).
func TestClickHouseSink_RetriedBatchIsStoredOnce(t *testing.T) {
	ch := requireClickHouse(t)
	db := freshDatabase(t, ch)
	inner, cfg := realWriter(t, ch, db)
	cfg.Batch, cfg.Flush = 3, time.Hour
	w := &recordingWriter{inner: inner, lose: 1, corrupt: -1}
	s := newSink(w, cfg, []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}, 5*time.Second)
	before := dropCounts()

	const tenant = "sink-dedup"
	ts := recentTimestamp()
	for _, e := range sameEvents(tenant, ts) {
		s.SendEvent(e) // the third fills the batch: one insert, then its retry
	}
	eventually(t, "the retried batch", func() bool { return len(w.seen()) == 2 })
	for _, e := range sameEvents(tenant, ts) {
		s.SendEvent(e) // the same rows: a batch of their own
	}
	closeSink(t, s)

	tokens := w.seen()
	if len(tokens) != 3 || tokens[0] != tokens[1] || tokens[2] == tokens[0] {
		t.Fatalf("tokens = %v, want the first batch's token twice, then another", tokens)
	}
	if got, want := countUsers(t, ch, db, chschema.EventsTable, tenant), (map[string]int{"u0": 2, "u1": 2, "u2": 2}); !maps.Equal(got, want) {
		t.Errorf("stored rows by user = %v, want %v (the retry stored once, the second batch stored)", got, want)
	}
	if d := dropDelta(before); len(d) != 0 {
		t.Errorf("drops = %v, want none", d)
	}
}

// TestChWriter_RowErrorNamesTheRow: the real driver refuses a row it cannot
// encode at Append; chWriter reports it as a *rowError with that row's index
// and sends nothing of the batch.
func TestChWriter_RowErrorNamesTheRow(t *testing.T) {
	ch := requireClickHouse(t)
	db := freshDatabase(t, ch)
	w, cfg := realWriter(t, ch, db)
	t.Cleanup(func() { _ = w.close() })

	const tenant = "sink-row-error"
	var rows [][]any
	for _, e := range sameEvents(tenant, recentTimestamp()) {
		rows = append(rows, eventRow(e))
	}
	rows[1][slices.Index(eventColumns, "ip")] = struct{ x int }{1}
	err := w.write(t.Context(), buildInsertSQL(cfg.Database, chschema.EventsTable, eventColumns), newBatchToken(), rows)
	var bad *rowError
	if !errors.As(err, &bad) || bad.index != 1 {
		t.Fatalf("write = %v, want a *rowError for row 1", err)
	}
	if got := countUsers(t, ch, db, chschema.EventsTable, tenant); len(got) != 0 {
		t.Errorf("stored %v, want nothing of the refused batch", got)
	}
}

// TestClickHouseSink_RefusedRowIsDroppedAlone: through the sink and the
// real driver, one row the driver refuses costs only itself (invalid_row,
// counted once); the rest of its batch is re-sent at once and stored.
func TestClickHouseSink_RefusedRowIsDroppedAlone(t *testing.T) {
	ch := requireClickHouse(t)
	db := freshDatabase(t, ch)
	inner, cfg := realWriter(t, ch, db)
	cfg.Batch, cfg.Flush = 3, time.Hour
	w := &recordingWriter{inner: inner, corrupt: 1}
	s := newSink(w, cfg, []time.Duration{time.Hour}, 5*time.Second) // a retry would hang the test
	before := dropCounts()

	const tenant = "sink-refused-row"
	for _, e := range sameEvents(tenant, recentTimestamp()) {
		s.SendEvent(e)
	}
	closeSink(t, s)

	if d := dropDelta(before); len(d) != 1 || d[DropInvalidRow] != 1 {
		t.Errorf("drops = %v, want exactly 1 invalid_row", d)
	}
	if got, want := countUsers(t, ch, db, chschema.EventsTable, tenant), (map[string]int{"u0": 1, "u2": 1}); !maps.Equal(got, want) {
		t.Errorf("stored rows by user = %v, want %v (the refused u1 left out)", got, want)
	}
	if n := len(w.seen()); n != 2 {
		t.Errorf("writes = %d, want 2 (the refused batch, then the rest at once)", n)
	}
}

// TestClickHouseSink_CloseReturnsDuringAHungHandshake: when the flusher is
// opening a connection to a server that accepts TCP but never answers the
// native handshake (the driver bounds it by its 5 s dial timeout only),
// Close with a 50ms deadline still returns promptly, with the deadline
// error and the row counted once (shutdown).
func TestClickHouseSink_CloseReturnsDuringAHungHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	accepted := make(chan struct{}, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c) // held open, never answered
			mu.Unlock()
			accepted <- struct{}{}
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close() // ends the abandoned handshake
		}
	})

	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ClickHouseConfig{Host: host, Port: port, Database: "db", User: "u", Flush: 5 * time.Millisecond}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := clickhouse.Open(clickHouseOptions(cfg))
	if err != nil {
		t.Fatal(err)
	}
	s := newSink(chWriter{conn: conn}, cfg, RetryBackoff(), insertTimeout)
	before := dropCounts()
	s.SendEvent(ev("u1"))
	select {
	case <-accepted: // the flusher is in the handshake now
	case <-time.After(5 * time.Second):
		t.Fatal("the sink never dialled the listener")
	}
	time.Sleep(20 * time.Millisecond) // the client hello is sent; the read waits

	start := time.Now()
	err = closeWithin(t, s, 50*time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Close = %v, want the deadline error", err)
	}
	if elapsed > 50*time.Millisecond+time.Second {
		t.Errorf("Close took %s after a 50ms deadline, want at most the deadline plus 1s", elapsed)
	}
	if d := dropDelta(before); len(d) != 1 || d[DropShutdown] != 1 {
		t.Errorf("drops = %v, want exactly 1 shutdown", d)
	}
}

// TestSchema_TimestampIsUTC: the timestamp column is DateTime64(3, 'UTC'),
// so a row's partition and its day are the UTC ones even when the session
// runs in another time zone: an event at 20:00 UTC is in that UTC day's
// partition, not the next day's of a zone 14 hours ahead.
func TestSchema_TimestampIsUTC(t *testing.T) {
	ch := requireClickHouse(t)
	db := freshDatabase(t, ch)
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(20 * time.Hour)
	if at.After(time.Now()) {
		at = at.Add(-24 * time.Hour) // within the TTL, never in the future
	}
	s := newTestSink(t, t.Context(), ch, db)
	e := fullEvent("sink-utc")
	e.Timestamp = at.Format(time.RFC3339)
	check := fullEvent("sink-utc")
	check.Timestamp, check.Verdict = e.Timestamp, "allow"
	s.SendEvent(e)
	s.SendCheck(check)
	closeSink(t, s)

	conn := openConn(t, ch)
	ctx := clickhouse.Context(t.Context(), clickhouse.WithSettings(clickhouse.Settings{"session_timezone": "Pacific/Kiritimati"}))
	for _, table := range chschema.Tables() {
		var partition, typ, text string
		var day uint32
		err := conn.QueryRow(ctx, fmt.Sprintf(
			"SELECT _partition_id, toYYYYMMDD(timestamp), toTypeName(timestamp), toString(timestamp) FROM %s.%s WHERE tenant_id = 'sink-utc'", db, table)).
			Scan(&partition, &day, &typ, &text)
		if err != nil {
			t.Fatal(err)
		}
		want := at.Format("20060102")
		if partition != want || fmt.Sprint(day) != want {
			t.Errorf("%s: partition %s, toYYYYMMDD %d under a +14h session, want the UTC day %s", table, partition, day, want)
		}
		if typ != "DateTime64(3, 'UTC')" || text != at.Format("2006-01-02 15:04:05.000") {
			t.Errorf("%s: timestamp is %s %q, want DateTime64(3, 'UTC') %q", table, typ, text, at.Format("2006-01-02 15:04:05.000"))
		}
	}
}

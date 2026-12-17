package sink

// Queue, batching, retry, drop accounting and drain of the ClickHouse sink,
// against a fake batchWriter (no ClickHouse; the T1 tests are in
// clickhouse_integration_test.go). The drop counters are process-global, so
// the tests read their deltas and never run in parallel.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// fakeWriter records the rows of every successful write by table and lets a
// test fail or block writes.
type fakeWriter struct {
	mu      sync.Mutex
	calls   []time.Time
	tokens  []string            // the deduplication token of every write, in call order
	written map[string][]string // table -> user_id of every written row, in order
	closed  bool

	// fail decides the result of the n-th write (1-based); nil succeeds.
	fail func(n int, rows [][]any) error
	// gate, when set, makes every write wait for it (or for its context).
	gate chan struct{}
	// stuck, when set, makes every write wait for it and ignore its
	// context, as the driver's dial and handshake do; the write then
	// succeeds.
	stuck chan struct{}
	// delay is added to every write.
	delay time.Duration
}

func newFakeWriter() *fakeWriter { return &fakeWriter{written: map[string][]string{}} }

var userIDSlot = slices.Index(eventColumns, "user_id")

func (f *fakeWriter) write(ctx context.Context, query, token string, rows [][]any) error {
	f.mu.Lock()
	f.calls = append(f.calls, time.Now())
	f.tokens = append(f.tokens, token)
	n := len(f.calls)
	fail, gate, stuck, delay := f.fail, f.gate, f.stuck, f.delay
	f.mu.Unlock()

	if stuck != nil {
		<-stuck
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if fail != nil {
		if err := fail(n, rows); err != nil {
			return err
		}
	}
	table := chschema.EventsTable
	if query == buildInsertSQL("db", chschema.ChecksTable, checkColumns) {
		table = chschema.ChecksTable
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range rows {
		f.written[table] = append(f.written[table], r[userIDSlot].(string))
	}
	return nil
}

func (f *fakeWriter) close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeWriter) callTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tokens)
}

func (f *fakeWriter) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeWriter) callTimes() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeWriter) rows(table string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.written[table])
}

func (f *fakeWriter) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.written[chschema.EventsTable]) + len(f.written[chschema.ChecksTable])
}

// startFake starts a sink on w with the given queue settings and retry
// waits; the database is "db".
func startFake(t *testing.T, w *fakeWriter, buffer, batch int, flush time.Duration, backoff ...time.Duration) *ClickHouseSink {
	t.Helper()
	cfg, err := ClickHouseConfig{Database: "db", Buffer: buffer, Batch: batch, Flush: flush}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	return newSink(w, cfg, backoff, time.Second)
}

func ev(user string) *model.Event {
	return &model.Event{IP: "198.51.100.4", Method: "login", TenantID: "acme", Timestamp: "2024-01-01T00:00:00Z", UserID: user}
}

// dropCounts snapshots events_dropped_total by reason.
func dropCounts() map[string]uint64 {
	out := map[string]uint64{}
	for _, r := range DropReasons() {
		out[r] = obs.M.EventsDropped.Get(r)
	}
	return out
}

// dropDelta returns how many rows were dropped per reason since before.
func dropDelta(before map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for r, n := range dropCounts() {
		if d := n - before[r]; d != 0 {
			out[r] = d
		}
	}
	return out
}

func sumDrops(d map[string]uint64) int {
	n := 0
	for _, v := range d {
		n += int(v)
	}
	return n
}

// eventually fails the test unless cond holds within 5 s.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func closeWithin(t *testing.T, s *ClickHouseSink, d time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return s.Close(ctx)
}

// TestSink_FullQueueNeverBlocksASend: with the writer stuck, a send to a
// full queue returns at once and drops the row (buffer_full); every row
// sent is written or counted once the writer is released.
func TestSink_FullQueueNeverBlocksASend(t *testing.T) {
	w := newFakeWriter()
	w.gate = make(chan struct{})
	s := startFake(t, w, 4, 1, time.Hour)
	before := dropCounts()

	start := time.Now()
	for i := 0; i < 50; i++ {
		s.SendEvent(ev(fmt.Sprint("u", i)))
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("50 sends to a full queue took %s; a send must never block", d)
	}
	drops := dropDelta(before)
	if drops[DropBufferFull] < 45 || len(drops) != 1 {
		t.Errorf("drops = %v, want at least 45 buffer_full (queue 4, at most 1 in flight) and nothing else", drops)
	}

	close(w.gate)
	if err := closeWithin(t, s, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := w.total() + sumDrops(dropDelta(before)); got != 50 {
		t.Errorf("written %d + dropped %v = %d, want every one of the 50 rows accounted for", w.total(), dropDelta(before), got)
	}
}

// TestSink_BatchSizeTriggersAnInsert: a full batch is inserted at once, in
// one write, without waiting for the flush interval; a partial one waits.
func TestSink_BatchSizeTriggersAnInsert(t *testing.T) {
	w := newFakeWriter()
	s := startFake(t, w, 100, 3, time.Hour)
	for _, u := range []string{"a", "b", "c"} {
		s.SendCheck(ev(u))
	}
	eventually(t, "the full batch", func() bool { return len(w.rows(chschema.ChecksTable)) == 3 })
	if n := w.callCount(); n != 1 {
		t.Errorf("a batch of 3 took %d writes, want 1", n)
	}

	s.SendCheck(ev("d"))
	time.Sleep(50 * time.Millisecond)
	if got := w.rows(chschema.ChecksTable); len(got) != 3 {
		t.Errorf("a partial batch was written before the flush interval: %v", got)
	}
	if err := closeWithin(t, s, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := w.rows(chschema.ChecksTable); !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("checks written = %v, want a b c d in order", got)
	}
	if got := w.rows(chschema.EventsTable); len(got) != 0 {
		t.Errorf("a check was written to events: %v", got)
	}
}

// TestSink_FlushIntervalWritesAPartialBatch: a single row is inserted after
// the flush interval, long before Close.
func TestSink_FlushIntervalWritesAPartialBatch(t *testing.T) {
	w := newFakeWriter()
	s := startFake(t, w, 100, 100, 10*time.Millisecond)
	defer func() { _ = closeWithin(t, s, 5*time.Second) }()
	s.SendEvent(ev("solo"))
	eventually(t, "the flush", func() bool { return len(w.rows(chschema.EventsTable)) == 1 })
}

// TestSink_PartialBatchWaitsAWholeIntervalAfterAFullBatch: with the default
// interval (1 s), a full batch sent 0.7 s after the start is inserted at
// once, and a row sent right after it is inserted 1 s after that insert, not
// at the tick the start set (0.3 s later) and not a second interval later:
// the ticker restarts after a size-triggered insert.
func TestSink_PartialBatchWaitsAWholeIntervalAfterAFullBatch(t *testing.T) {
	w := newFakeWriter()
	s := startFake(t, w, 100, 3, 0)
	defer func() { _ = closeWithin(t, s, 5*time.Second) }()
	if s.flush != time.Second {
		t.Fatalf("flush = %s, want the default 1s", s.flush)
	}

	time.Sleep(700 * time.Millisecond)
	for _, u := range []string{"a", "b", "c"} {
		s.SendCheck(ev(u))
	}
	eventually(t, "the full batch", func() bool { return len(w.rows(chschema.ChecksTable)) == 3 })
	s.SendCheck(ev("d"))
	eventually(t, "the partial batch", func() bool { return len(w.rows(chschema.ChecksTable)) == 4 })

	calls := w.callTimes()
	if len(calls) != 2 {
		t.Fatalf("%d writes, want 2 (the full batch, then the partial one)", len(calls))
	}
	if gap := calls[1].Sub(calls[0]); gap < time.Second || gap >= 1900*time.Millisecond {
		t.Errorf("the partial batch was inserted %s after the full batch, want 1s (at least 1s, under 1.9s)", gap)
	}
	if got := w.rows(chschema.ChecksTable); !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("checks written = %v, want a b c d in order", got)
	}
}

// TestSink_RetriesAfterEachBackoffThenSucceeds: an insert that fails twice
// is retried after the first and second backoff and then written once,
// with nothing dropped.
func TestSink_RetriesAfterEachBackoffThenSucceeds(t *testing.T) {
	w := newFakeWriter()
	w.fail = func(n int, _ [][]any) error {
		if n <= 2 {
			return errors.New("connection reset")
		}
		return nil
	}
	backoff := []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, time.Hour}
	s := startFake(t, w, 100, 2, time.Hour, backoff...)
	before := dropCounts()
	s.SendEvent(ev("a"))
	s.SendEvent(ev("b"))
	eventually(t, "the retried batch", func() bool { return len(w.rows(chschema.EventsTable)) == 2 })
	if err := closeWithin(t, s, 5*time.Second); err != nil {
		t.Fatal(err)
	}

	w.mu.Lock()
	calls := slices.Clone(w.calls)
	w.mu.Unlock()
	if len(calls) != 3 {
		t.Fatalf("writes = %d, want 3 (two failures, then the success)", len(calls))
	}
	for i, want := range backoff[:2] {
		if gap := calls[i+1].Sub(calls[i]); gap < want {
			t.Errorf("retry %d came %s after the failure, want at least the backoff %s", i+1, gap, want)
		}
	}
	if d := dropDelta(before); len(d) != 0 {
		t.Errorf("drops = %v, want none", d)
	}
}

// TestSink_DropsABatchAfterThreeRetries: an insert that never succeeds is
// tried once and retried three times, then every row of the batch is
// dropped and counted (insert_failed).
func TestSink_DropsABatchAfterThreeRetries(t *testing.T) {
	w := newFakeWriter()
	w.fail = func(int, [][]any) error { return errors.New("table is read-only") }
	s := startFake(t, w, 100, 2, time.Hour, time.Millisecond, time.Millisecond, time.Millisecond)
	before := dropCounts()
	s.SendCheck(ev("a"))
	s.SendCheck(ev("b"))
	eventually(t, "the drop", func() bool { return dropDelta(before)[DropInsertFailed] == 2 })
	if err := closeWithin(t, s, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if n := w.callCount(); n != 4 {
		t.Errorf("writes = %d, want 4 (the insert and 3 retries)", n)
	}
	if d := dropDelta(before); len(d) != 1 || d[DropInsertFailed] != 2 {
		t.Errorf("drops = %v, want exactly 2 insert_failed", d)
	}
}

// TestSink_InvalidRowIsDroppedAloneWithoutABackoff: a row the driver refuses
// is dropped (invalid_row) and the rest of its batch is written right away,
// without waiting for a backoff and without using a retry.
func TestSink_InvalidRowIsDroppedAloneWithoutABackoff(t *testing.T) {
	w := newFakeWriter()
	w.fail = func(n int, rows [][]any) error {
		for i, r := range rows {
			if r[userIDSlot] == "bad" {
				return &rowError{index: i, err: errors.New("cannot encode")}
			}
		}
		return nil
	}
	s := startFake(t, w, 100, 3, time.Hour, time.Hour)
	before := dropCounts()
	for _, u := range []string{"a", "bad", "c"} {
		s.SendEvent(ev(u))
	}
	eventually(t, "the rest of the batch", func() bool { return len(w.rows(chschema.EventsTable)) == 2 })
	if err := closeWithin(t, s, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := w.rows(chschema.EventsTable); !slices.Equal(got, []string{"a", "c"}) {
		t.Errorf("written = %v, want a and c", got)
	}
	if d := dropDelta(before); len(d) != 1 || d[DropInvalidRow] != 1 {
		t.Errorf("drops = %v, want exactly 1 invalid_row", d)
	}
}

// TestSink_CloseDrainsEveryQueuedRow: Close writes everything queued in both
// tables before it returns, then closes the writer; the queues are empty.
func TestSink_CloseDrainsEveryQueuedRow(t *testing.T) {
	w := newFakeWriter()
	w.delay = 2 * time.Millisecond
	s := startFake(t, w, 100, 4, time.Hour)
	before := dropCounts()
	for i := 0; i < 30; i++ {
		s.SendEvent(ev(fmt.Sprint("e", i)))
		s.SendCheck(ev(fmt.Sprint("c", i)))
	}
	if err := closeWithin(t, s, 10*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if n := len(w.rows(chschema.EventsTable)); n != 30 {
		t.Errorf("events written = %d, want 30", n)
	}
	if n := len(w.rows(chschema.ChecksTable)); n != 30 {
		t.Errorf("checks written = %d, want 30", n)
	}
	if s.QueueDepth() != 0 {
		t.Errorf("QueueDepth after Close = %d, want 0", s.QueueDepth())
	}
	if !w.closed {
		t.Error("Close did not close the writer")
	}
	if d := dropDelta(before); len(d) != 0 {
		t.Errorf("drops = %v, want none", d)
	}
}

// TestSink_CloseDeadlineDropsWhatIsLeft: when Close's context ends while a
// batch waits for its retry (or an insert hangs), Close cancels it, drops
// and counts every row not written (shutdown), closes the writer and
// returns the context's error promptly.
func TestSink_CloseDeadlineDropsWhatIsLeft(t *testing.T) {
	for name, setup := range map[string]func(*fakeWriter){
		"waiting for a retry": func(w *fakeWriter) {
			w.fail = func(int, [][]any) error { return errors.New("unavailable") }
		},
		"insert hanging":                       func(w *fakeWriter) { w.gate = make(chan struct{}) },
		"insert hanging, ignoring its context": func(w *fakeWriter) { w.stuck = make(chan struct{}) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newFakeWriter()
			setup(w)
			s := startFake(t, w, 100, 2, time.Hour, time.Hour)
			before := dropCounts()
			for i := 0; i < 5; i++ {
				s.SendEvent(ev(fmt.Sprint("u", i)))
			}
			eventually(t, "the first insert", func() bool { return w.callCount() >= 1 })

			start := time.Now()
			err := closeWithin(t, s, 50*time.Millisecond)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Close = %v, want the deadline error", err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("Close took %s after a 50ms deadline", d)
			}
			if d := dropDelta(before); len(d) != 1 || d[DropShutdown] != 5 {
				t.Errorf("drops = %v, want exactly 5 shutdown", d)
			}
			if n := s.QueueDepth(); n != 0 {
				t.Errorf("QueueDepth after the cut-short drain = %d, want 0 (every row written or dropped)", n)
			}
			if !w.closed {
				t.Error("Close did not close the writer")
			}
			if again := closeWithin(t, s, time.Second); !errors.Is(again, context.DeadlineExceeded) {
				t.Errorf("a second Close = %v, want the first call's result", again)
			}
			if w.stuck != nil {
				// The abandoned write ends after Close: its rows were
				// already counted once (shutdown) and are not counted again.
				close(w.stuck)
				eventually(t, "the abandoned write", func() bool { return w.total() == 2 })
				if d := dropDelta(before); len(d) != 1 || d[DropShutdown] != 5 {
					t.Errorf("drops after the abandoned write ended = %v, want still exactly 5 shutdown", d)
				}
			}
		})
	}
}

// TestSink_ABatchKeepsItsTokenAcrossRetries: every attempt of one batch
// carries the same insert_deduplication_token (so ClickHouse stores a batch
// once even when a failed-looking attempt was stored), and each batch has a
// fresh one (so identical rows sent twice are both stored).
func TestSink_ABatchKeepsItsTokenAcrossRetries(t *testing.T) {
	w := newFakeWriter()
	w.fail = func(n int, _ [][]any) error {
		if n <= 2 {
			return errors.New("ack lost")
		}
		return nil
	}
	s := startFake(t, w, 10, 2, time.Hour, time.Millisecond, time.Millisecond, time.Millisecond)
	s.SendEvent(ev("a"))
	s.SendEvent(ev("b")) // a full batch: inserted at once, failing twice
	eventually(t, "the first batch", func() bool { return len(w.rows(chschema.EventsTable)) == 2 })
	s.SendEvent(ev("a"))
	s.SendEvent(ev("b")) // the same rows again: a batch of their own
	eventually(t, "the second batch", func() bool { return len(w.rows(chschema.EventsTable)) == 4 })
	if err := closeWithin(t, s, time.Second); err != nil {
		t.Fatal(err)
	}
	tokens := w.callTokens()
	if len(tokens) != 4 {
		t.Fatalf("writes = %d (%v), want 4: three attempts of the first batch and one of the second", len(tokens), tokens)
	}
	if tokens[0] != tokens[1] || tokens[1] != tokens[2] {
		t.Errorf("the retries of one batch carry tokens %v, want one token", tokens[:3])
	}
	if tokens[3] == tokens[0] {
		t.Errorf("the second batch reused the first batch's token %q", tokens[0])
	}
	for _, tok := range tokens {
		if len(tok) != 32 || strings.Trim(tok, "0123456789abcdef") != "" {
			t.Errorf("token %q is not 32 lower-case hex digits", tok)
		}
	}
}

// TestSink_SendAfterCloseIsCountedNotAPanic: a send after Close drops the
// row (closed) instead of panicking, and Close may be called again.
func TestSink_SendAfterCloseIsCountedNotAPanic(t *testing.T) {
	w := newFakeWriter()
	s := startFake(t, w, 10, 10, time.Hour)
	if err := closeWithin(t, s, time.Second); err != nil {
		t.Fatal(err)
	}
	before := dropCounts()
	s.SendEvent(ev("late"))
	s.SendCheck(ev("late"))
	if d := dropDelta(before); len(d) != 1 || d[DropClosed] != 2 {
		t.Errorf("drops = %v, want exactly 2 closed", d)
	}
	if err := closeWithin(t, s, time.Second); err != nil {
		t.Errorf("a second Close = %v, want nil", err)
	}
	if w.total() != 0 {
		t.Errorf("a row sent after Close was written")
	}
}

// TestSink_ConcurrentSendsAndCloseAccountForEveryRow: senders racing with
// Close never panic, and every row ends written or counted under exactly
// one drop reason.
func TestSink_ConcurrentSendsAndCloseAccountForEveryRow(t *testing.T) {
	w := newFakeWriter()
	s := startFake(t, w, 64, 16, time.Millisecond)
	before := dropCounts()
	const senders, each = 8, 500
	var wg sync.WaitGroup
	for g := 0; g < senders; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				e := ev(fmt.Sprintf("g%d-%d", g, i))
				if i%2 == 0 {
					s.SendEvent(e)
				} else {
					s.SendCheck(e)
				}
			}
		}(g)
	}
	time.Sleep(time.Millisecond)
	if err := closeWithin(t, s, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	d := dropDelta(before)
	if got := w.total() + sumDrops(d); got != senders*each {
		t.Errorf("written %d + dropped %v = %d, want %d", w.total(), d, got, senders*each)
	}
	for r := range d {
		if r != DropBufferFull && r != DropClosed {
			t.Errorf("unexpected drop reason %q (%d rows)", r, d[r])
		}
	}
	if n := s.QueueDepth(); n != 0 {
		t.Errorf("QueueDepth after Close = %d, want 0 (every row written or dropped)", n)
	}
}

// TestSink_QueueDepthCountsRowsNotYetWritten: QueueDepth counts every row
// that is not written yet: the queued ones, the batch a flusher holds in a
// slow insert and the rows of a partial batch it waits to fill; each row
// leaves the count once it is written.
func TestSink_QueueDepthCountsRowsNotYetWritten(t *testing.T) {
	w := newFakeWriter()
	w.gate = make(chan struct{})
	s := startFake(t, w, 100, 10, time.Hour)
	if n := s.QueueDepth(); n != 0 {
		t.Fatalf("QueueDepth of a new sink = %d", n)
	}
	for i := 0; i < 25; i++ {
		s.SendEvent(ev(fmt.Sprint("u", i)))
	}
	eventually(t, "the first insert", func() bool { return w.callCount() == 1 })
	if n := s.QueueDepth(); n != 25 {
		t.Errorf("QueueDepth during a slow insert = %d, want 25 (10 in the insert, 15 queued)", n)
	}
	close(w.gate)
	eventually(t, "two full batches written", func() bool { return w.total() == 20 })
	eventually(t, "the count to follow the writes", func() bool { return s.QueueDepth() == 5 })
	time.Sleep(20 * time.Millisecond)
	if n := s.QueueDepth(); n != 5 {
		t.Errorf("QueueDepth with a partial batch held = %d, want 5", n)
	}
	if err := closeWithin(t, s, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if n, total := s.QueueDepth(), w.total(); n != 0 || total != 25 {
		t.Errorf("after Close: QueueDepth %d, written %d; want 0 and 25", n, total)
	}
}

// TestSink_QueueDepthCoversARetriedBatch: a batch waiting for a retry is
// still counted (a drain wait that saw 0 here would let a flow run on part
// of the traffic); it leaves the count when the retry writes it, or when
// the last retry fails and it is dropped as insert_failed.
func TestSink_QueueDepthCoversARetriedBatch(t *testing.T) {
	w := newFakeWriter()
	var failing atomic.Bool
	failing.Store(true)
	w.fail = func(int, [][]any) error {
		if failing.Load() {
			return errors.New("unavailable")
		}
		return nil
	}
	s := startFake(t, w, 100, 5, time.Hour, 20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond)
	t.Cleanup(func() { _ = closeWithin(t, s, 5*time.Second) })
	before := dropCounts()
	for i := 0; i < 5; i++ {
		s.SendEvent(ev(fmt.Sprint("r", i)))
	}
	eventually(t, "a failed insert", func() bool { return w.callCount() >= 1 })
	if n := s.QueueDepth(); n != 5 {
		t.Errorf("QueueDepth while the batch waits for its retry = %d, want 5", n)
	}
	failing.Store(false)
	eventually(t, "the retry to write the batch", func() bool { return w.total() == 5 })
	eventually(t, "the count to follow", func() bool { return s.QueueDepth() == 0 })

	failing.Store(true)
	for i := 0; i < 5; i++ {
		s.SendEvent(ev(fmt.Sprint("d", i)))
	}
	eventually(t, "the batch dropped after its retries", func() bool { return dropDelta(before)[DropInsertFailed] == 5 })
	if n := s.QueueDepth(); n != 0 {
		t.Errorf("QueueDepth after the batch was dropped = %d, want 0", n)
	}
}

// TestSink_QueueDepthIsNotRaisedByAFullQueue: a row the full queue drops is
// not counted.
func TestSink_QueueDepthIsNotRaisedByAFullQueue(t *testing.T) {
	w := newFakeWriter()
	w.gate = make(chan struct{})
	s := startFake(t, w, 4, 1, time.Hour)
	for i := 0; i < 50; i++ {
		s.SendEvent(ev(fmt.Sprint("u", i)))
	}
	eventually(t, "the first insert", func() bool { return w.callCount() >= 1 })
	if n := s.QueueDepth(); n < 4 || n > 5 {
		t.Errorf("QueueDepth with a full queue of 4 and one row in the insert = %d, want 4 or 5", n)
	}
	close(w.gate)
	if err := closeWithin(t, s, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if n := s.QueueDepth(); n != 0 {
		t.Errorf("QueueDepth after Close = %d", n)
	}
}

// TestNoop_AcceptsAndDiscards: Noop is a Sink that takes every row and
// closes without error.
func TestNoop_AcceptsAndDiscards(t *testing.T) {
	var s Sink = Noop{}
	before := dropCounts()
	s.SendEvent(ev("a"))
	s.SendCheck(ev("b"))
	if err := s.Close(context.Background()); err != nil {
		t.Errorf("Noop.Close = %v", err)
	}
	s.SendEvent(ev("after close"))
	if d := dropDelta(before); len(d) != 0 {
		t.Errorf("Noop counted drops: %v", d)
	}
	if Noop.QueueDepth(Noop{}) != 0 {
		t.Error("Noop queue depth is not 0")
	}
}

// TestDropReasons_Labels pins the reason labels of events_dropped_total.
func TestDropReasons_Labels(t *testing.T) {
	want := []string{"buffer_full", "insert_failed", "invalid_row", "shutdown", "closed"}
	if got := DropReasons(); !slices.Equal(got, want) {
		t.Errorf("DropReasons() = %v, want %v", got, want)
	}
}

// TestRetryBackoff_IsHalfOneAndTwoSeconds pins the retry waits (three
// retries after the first insert) and the per-attempt bound.
func TestRetryBackoff_IsHalfOneAndTwoSeconds(t *testing.T) {
	want := []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
	if got := RetryBackoff(); !slices.Equal(got, want) {
		t.Errorf("RetryBackoff() = %v, want %v", got, want)
	}
	RetryBackoff()[0] = time.Hour
	if RetryBackoff()[0] != 500*time.Millisecond {
		t.Error("RetryBackoff returns a shared slice")
	}
	if insertTimeout != 5*time.Second {
		t.Errorf("insertTimeout = %s, want 5s", insertTimeout)
	}
}

// TestClickHouseConfig_Defaults: zero queue settings take the defaults
// (10000 rows, 10000 rows, 1s: about one insert a second per table), set
// ones are kept, negative ones refused before any connection is made.
func TestClickHouseConfig_Defaults(t *testing.T) {
	got, err := ClickHouseConfig{}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if got.Buffer != 10000 || got.Batch != 10000 || got.Flush != time.Second {
		t.Errorf("defaults = %d / %d / %s, want 10000 / 10000 / 1s", got.Buffer, got.Batch, got.Flush)
	}
	got, err = ClickHouseConfig{Buffer: 7, Batch: 3, Flush: 3 * time.Second}.withDefaults()
	if err != nil || got.Buffer != 7 || got.Batch != 3 || got.Flush != 3*time.Second {
		t.Errorf("set values = %+v (%v), want them kept", got, err)
	}
	// A zero batch is the default or the buffer when that is smaller; a set
	// batch above the buffer is kept.
	if got, err = (ClickHouseConfig{Buffer: 100}).withDefaults(); err != nil || got.Batch != 100 {
		t.Errorf("buffer 100 alone: batch %d (%v), want 100", got.Batch, err)
	}
	if got, err = (ClickHouseConfig{Buffer: 2, Batch: 5}).withDefaults(); err != nil || got.Batch != 5 {
		t.Errorf("buffer 2, batch 5: batch %d (%v), want 5", got.Batch, err)
	}
	for _, bad := range []ClickHouseConfig{{Buffer: -1}, {Batch: -1}, {Flush: -time.Millisecond}} {
		bad.Host, bad.Port = "127.0.0.1", "1"
		_, err := NewClickHouseSink(context.Background(), bad)
		if err == nil || !strings.Contains(err.Error(), "must not be negative") || strings.Contains(err.Error(), "ping") {
			t.Errorf("NewClickHouseSink(%+v) = %v, want the settings refused before dialing", bad, err)
		}
	}
}

// TestClickHouseOptions_TLSSendsTheHostAsServerName: with TLS the driver
// dials TLS 1.2 or later and sends the host as the server name (SNI);
// without it there is no TLS config. The address joins host and port (IPv6
// in brackets).
func TestClickHouseOptions_TLSSendsTheHostAsServerName(t *testing.T) {
	plain := clickHouseOptions(ClickHouseConfig{Host: "clickhouse", Port: "9000", Database: "signalgate"})
	if plain.TLS != nil {
		t.Errorf("TLS off: TLS config %+v, want nil", plain.TLS)
	}
	if !slices.Equal(plain.Addr, []string{"clickhouse:9000"}) || plain.Auth.Database != "signalgate" {
		t.Errorf("plain options: addr %v database %q", plain.Addr, plain.Auth.Database)
	}

	secure := clickHouseOptions(ClickHouseConfig{Host: "ch.example.test", Port: "9440", TLS: true})
	if secure.TLS == nil {
		t.Fatal("TLS on: no TLS config")
	}
	if secure.TLS.ServerName != "ch.example.test" {
		t.Errorf("ServerName = %q, want the host (SNI)", secure.TLS.ServerName)
	}
	if secure.TLS.MinVersion < 0x0303 {
		t.Errorf("MinVersion = %#x, want TLS 1.2 or later", secure.TLS.MinVersion)
	}
	if v6 := clickHouseOptions(ClickHouseConfig{Host: "::1", Port: "9440"}); !slices.Equal(v6.Addr, []string{net.JoinHostPort("::1", "9440")}) || v6.Addr[0] != "[::1]:9440" {
		t.Errorf("IPv6 addr = %v, want [::1]:9440", v6.Addr)
	}
}

// TestDropThrottle_OneWarningPerInterval: the first drop warns, the next
// ones within the interval are suppressed and counted, the first after it
// warns again and reports how many were suppressed.
func TestDropThrottle_OneWarningPerInterval(t *testing.T) {
	var d dropThrottle
	t0 := time.Unix(1_700_000_000, 0)
	if ok, n := d.allow(t0); !ok || n != 0 {
		t.Fatalf("first drop: allow = %v, %d", ok, n)
	}
	for i := 1; i <= 3; i++ {
		if ok, _ := d.allow(t0.Add(time.Duration(i) * time.Second)); ok {
			t.Fatalf("drop %d within the interval was not suppressed", i)
		}
	}
	if ok, n := d.allow(t0.Add(dropLogEvery)); !ok || n != 3 {
		t.Errorf("first drop after the interval: allow = %v, suppressed = %d, want true, 3", ok, n)
	}
}

// Package sink writes the server's events and checks to ClickHouse.
//
// Two implementations of Sink exist, chosen by EVENT_SINK: the ClickHouse
// batch sink (clickhouse) and Noop (none). The server always holds one of
// them: the port is never nil.
package sink

import (
	"context"

	"github.com/SignalGate/signalgate/internal/model"
)

// Sink is the port the data-plane handlers write to.
//
// SendCheck routes a check (Verdict, Rules, ProcessingTimeUS and CheckID
// set) to the checks table; SendEvent routes a log event (no verdict) to the
// events table. A send only enqueues: it never blocks the request and never
// reports an error to the handler. A row that cannot be written is dropped
// and counted in events_dropped_total{reason}. The sink keeps the event, so
// the caller must not change it after the send.
//
// Close stops accepting rows, drains what is queued within ctx's deadline,
// drops and counts what is left when ctx ends first (and then returns an
// error) without waiting for an insert the driver cannot cut short, and
// releases the connection. A send after Close is dropped and counted, never
// a panic. Close may be called more than once.
//
// Delivery is at least once: a retried batch keeps its deduplication token,
// so a retry after a lost acknowledgement does not store it twice, but a row
// can still be stored twice when the token has left the table's
// deduplication window, or stored although it was counted as dropped
// (insert_failed or shutdown after an attempt whose outcome was unclear).
// ClickHouseSink spells out the cases.
type Sink interface {
	SendCheck(event *model.Event)
	SendEvent(event *model.Event)
	Close(ctx context.Context) error
}

// Noop accepts and discards every row (EVENT_SINK=none): verdicts only,
// nothing is stored or mined.
type Noop struct{}

// SendCheck discards the check.
func (Noop) SendCheck(*model.Event) {}

// SendEvent discards the event.
func (Noop) SendEvent(*model.Event) {}

// Close does nothing.
func (Noop) Close(context.Context) error { return nil }

// QueueDepth is always 0: Noop queues nothing.
func (Noop) QueueDepth() int { return 0 }

var (
	_ Sink = Noop{}
	_ Sink = (*ClickHouseSink)(nil)
)

// Drop reasons: the reason label of events_dropped_total. Every row a send
// accepted is either written or counted under exactly one of them, once; a
// row counted as insert_failed or shutdown after an attempt whose outcome
// was unclear (a timeout, a reset connection, an attempt abandoned at Close)
// may have been stored all the same.
const (
	// DropBufferFull: the table's queue (SINK_BUFFER rows) was full.
	DropBufferFull = "buffer_full"
	// DropInsertFailed: the insert still failed after its retries.
	DropInsertFailed = "insert_failed"
	// DropInvalidRow: the driver refused to encode the row; the rest of its
	// batch is written without it.
	DropInvalidRow = "invalid_row"
	// DropShutdown: Close's context ended before the row was written.
	DropShutdown = "shutdown"
	// DropClosed: the row was sent after Close.
	DropClosed = "closed"
)

// DropReasons returns every reason label of events_dropped_total.
func DropReasons() []string {
	return []string{DropBufferFull, DropInsertFailed, DropInvalidRow, DropShutdown, DropClosed}
}

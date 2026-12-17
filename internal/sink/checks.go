package sink

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"

	"github.com/SignalGate/signalgate/internal/model"
)

// ErrCheckNotFound: no checks row of the tenant has the check id within the
// time bounds.
var ErrCheckNotFound = errors.New("check not found")

// ErrNoCheckStore is NoChecks' answer to every read: the server stores no
// checks (EVENT_SINK=none), so there is nothing to read back.
var ErrNoCheckStore = errors.New("no check store: the server runs with EVENT_SINK=none, which stores no checks")

// NoChecks is the check reader of a server without a check store
// (EVENT_SINK=none), the explicit no-op beside Noop: every read is
// ErrNoCheckStore, so the explain route answers its 500 naming
// EVENT_SINK=none and no caller treats a nil reader as "feature off".
type NoChecks struct{}

// ReadCheck returns ErrNoCheckStore.
func (NoChecks) ReadCheck(context.Context, string, uuid.UUID, time.Time, time.Time) (*StoredCheck, error) {
	return nil, ErrNoCheckStore
}

// readCheckTimeout bounds one explain read.
const readCheckTimeout = 5 * time.Second

// storedTimeLayout is how ClickHouse writes a DateTime64(3) in JSON (its
// default date_time_output_format), always UTC for the timestamp column.
const storedTimeLayout = "2006-01-02 15:04:05.000"

// CheckReader reads single rows of the checks table back: the explain read
// of the admin plane. It has its own small connection pool, apart from the
// sink's flushers.
type CheckReader struct {
	conn     driver.Conn
	database string
	query    string
}

// StoredCheck is one checks row read back: the event as the engine saw it
// (the request fields, the fingerprint fields, custom) with the server-set
// columns (verdict, the matched rule ids, the processing time, check_id and
// envelope_error), and the stored timestamp as a time.
type StoredCheck struct {
	Event model.Event
	At    time.Time
}

// NewCheckReader opens a connection pool to the checks table of
// cfg.Database and pings it; a failed ping is an error. ctx bounds the ping.
// Only the connection settings of cfg are used.
func NewCheckReader(ctx context.Context, cfg ClickHouseConfig) (*CheckReader, error) {
	opts := clickHouseOptions(cfg)
	opts.MaxOpenConns, opts.MaxIdleConns = 2, 1
	conn, err := clickhouse.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("clickhouse open: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := conn.Ping(pingCtx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clickhouse ping %s: %w", cfg.addr(), err)
	}
	return newCheckReader(conn, cfg.Database), nil
}

func newCheckReader(conn driver.Conn, database string) *CheckReader {
	// Every column of the row but custom (a JSON text column), as one JSON
	// object whose member names are the Event's JSON names; custom is read
	// beside it.
	var cols []string
	for _, c := range checkColumns {
		if c != "custom" {
			cols = append(cols, c)
		}
	}
	query := fmt.Sprintf(
		"SELECT formatRowNoNewline('JSONEachRow', %s), custom FROM %s.%s"+
			" WHERE tenant_id = ? AND check_id = toUUID(?)"+
			" AND timestamp BETWEEN fromUnixTimestamp64Milli(?, 'UTC') AND fromUnixTimestamp64Milli(?, 'UTC')"+
			" LIMIT 1",
		strings.Join(cols, ", "), database, chschema.ChecksTable)
	return &CheckReader{conn: conn, database: database, query: query}
}

// ReadCheck returns the tenant's checks row with the check id whose stored
// timestamp lies in [from, to] (both included, read to the millisecond).
// The bound lets ClickHouse read only the daily partitions of that span:
// check_id is in neither the partition nor the sort key. ErrCheckNotFound
// when there is no such row.
func (r *CheckReader) ReadCheck(ctx context.Context, tenantID string, checkID uuid.UUID, from, to time.Time) (*StoredCheck, error) {
	ctx, cancel := context.WithTimeout(ctx, readCheckTimeout)
	defer cancel()
	var line, custom string
	err := r.conn.QueryRow(ctx, r.query, tenantID, checkID.String(), from.UnixMilli(), to.UnixMilli()).Scan(&line, &custom)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCheckNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read the check: %w", err)
	}
	var stored StoredCheck
	if err := json.Unmarshal([]byte(line), &stored.Event); err != nil {
		return nil, fmt.Errorf("decode the check row: %w", err)
	}
	if custom != "" {
		// The sink stores custom as the JSON text of an object; a value it
		// cannot decode is shown without custom rather than failing explain.
		var m map[string]any
		if json.Unmarshal([]byte(custom), &m) == nil && len(m) > 0 {
			stored.Event.Custom = m
		}
	}
	at, err := time.ParseInLocation(storedTimeLayout, stored.Event.Timestamp, time.UTC)
	if err != nil {
		return nil, fmt.Errorf("decode the check row: timestamp %q: %w", stored.Event.Timestamp, err)
	}
	stored.At = at
	stored.Event.Timestamp = at.Format(time.RFC3339Nano)
	return &stored, nil
}

// Close closes the reader's connection pool.
func (r *CheckReader) Close() error { return r.conn.Close() }

package dataset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// Defaults of the worker's ClickHouse connection.
const (
	DefaultMaxOpenConns = 4
	DefaultQueryTimeout = 120 * time.Second
)

// ConnConfig is the worker's ClickHouse read connection: where it dials and
// how its pool and queries are bounded.
type ConnConfig struct {
	Host     string
	Port     string
	Database string
	User     string
	Password string
	TLS      bool // dial with TLS and SNI (usually port 9440)

	// MaxOpenConns is the pool size shared by every query of the process;
	// 0 means DefaultMaxOpenConns. The worker passes MAX_CONCURRENT_MINES
	// when that is larger.
	MaxOpenConns int
	// QueryTimeout is the driver's read timeout: it bounds the handshake,
	// the ping and any query run without a context deadline. A mining run's
	// wall_clock_budget deadline replaces it for that run's queries. 0 means
	// DefaultQueryTimeout.
	QueryTimeout time.Duration
	// Limits holds the server's per-query memory limit (CH_QUERY_MAX_MEMORY).
	Limits QueryLimits
}

// QueryLimits holds the per-query memory limit ClickHouse enforces on every
// query of the worker. A query over the limit fails on the server with an
// ordinary error (not a context deadline), so the run ends with status error.
// A zero field sends nothing and leaves the server's own setting in force.
// The server's max_execution_time is not in QueryLimits: the driver sends it
// for every query run under a deadline (the time left + 5s), which a mining
// run's wall_clock_budget sets.
type QueryLimits struct {
	// MaxMemoryUsage is the server's max_memory_usage for one query, in
	// bytes.
	MaxMemoryUsage int64
}

// IsZero reports whether no limit is set.
func (l QueryLimits) IsZero() bool {
	return l.MaxMemoryUsage <= 0
}

// clause returns the SETTINGS clause that applies the memory limit to one
// query, with a leading newline, or "" when no limit is set. The limit goes
// in the query text, not in the connection's settings, because the server
// applies a SETTINGS clause after the settings sent with the query (the
// connection's and a context's), so none of those can replace it.
func (l QueryLimits) clause() string {
	if l.MaxMemoryUsage <= 0 {
		return ""
	}
	return fmt.Sprintf("\nSETTINGS max_memory_usage = %d", l.MaxMemoryUsage)
}

// limitedConn applies QueryLimits to every query it runs. The worker's reads
// are single SELECT statements without their own SETTINGS or FORMAT clause
// (the ECLAT count and load, the CUBE mining and block-count queries), so
// appending the clause is safe for all of them. Select, Query and QueryRow
// are limited; every other method passes through unchanged.
type limitedConn struct {
	driver.Conn
	limits QueryLimits
}

// withLimits returns conn with limits applied to every query, or conn itself
// when no limit is set.
func withLimits(conn driver.Conn, limits QueryLimits) driver.Conn {
	if limits.IsZero() {
		return conn
	}
	return &limitedConn{Conn: conn, limits: limits}
}

func (c *limitedConn) Select(ctx context.Context, dest any, query string, args ...any) error {
	return c.Conn.Select(ctx, dest, query+c.limits.clause(), args...)
}

func (c *limitedConn) Query(ctx context.Context, query string, args ...any) (driver.Rows, error) {
	return c.Conn.Query(ctx, query+c.limits.clause(), args...)
}

func (c *limitedConn) QueryRow(ctx context.Context, query string, args ...any) driver.Row {
	return c.Conn.QueryRow(ctx, query+c.limits.clause(), args...)
}

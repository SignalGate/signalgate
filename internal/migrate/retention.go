package migrate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// TTL is a table's row TTL as the server reports it.
type TTL struct {
	// Raw is the TTL expression of the table's create query
	// (system.tables.create_table_query), "" when the table has no TTL.
	Raw string
	// Days is the retention when Raw has the schema's form,
	// toDateTime(timestamp) plus a whole number of days (at least 1); 0
	// otherwise.
	Days int
}

// Managed reports whether the TTL has the schema's form, the only one the
// retention reconcile changes.
func (t TTL) Managed() bool { return t.Days > 0 }

// String is the TTL for logs: "30d", "none", or the raw expression.
func (t TTL) String() string {
	switch {
	case t.Managed():
		return strconv.Itoa(t.Days) + "d"
	case t.Raw == "":
		return "none"
	default:
		return t.Raw
	}
}

// ttlClause finds the table TTL in a create query: after the ENGINE clause
// (so a column TTL never matches), up to the SETTINGS clause or the end.
var ttlClause = regexp.MustCompile(` TTL (.+?)(?: SETTINGS |$)`)

// schemaTTL is the schema's TTL as ClickHouse prints it (toIntervalDay(N))
// or as it is written (INTERVAL N DAY).
var schemaTTL = regexp.MustCompile(`^toDateTime\(timestamp\) \+ (?:toIntervalDay\(([0-9]+)\)|INTERVAL ([0-9]+) DAY)$`)

// ParseTTL reads the table TTL of a ClickHouse create query
// (system.tables.create_table_query).
func ParseTTL(createQuery string) TTL {
	engine := createQuery
	if i := strings.Index(createQuery, " ENGINE = "); i >= 0 {
		engine = createQuery[i:]
	}
	m := ttlClause.FindStringSubmatch(engine)
	if m == nil {
		return TTL{}
	}
	ttl := TTL{Raw: strings.TrimSpace(m[1])}
	if d := schemaTTL.FindStringSubmatch(ttl.Raw); d != nil {
		days := d[1] + d[2] // exactly one group matched
		if n, err := strconv.Atoi(days); err == nil && n >= 1 {
			ttl.Days = n
		}
	}
	return ttl
}

// readTTLs reads the TTL of every table of the schema in database. A table
// that does not exist is an error.
func readTTLs(ctx context.Context, conn driver.Conn, database string) (map[string]TTL, error) {
	rows, err := conn.Query(ctx, "SELECT name, create_table_query FROM system.tables WHERE database = ?", database)
	if err != nil {
		return nil, fmt.Errorf("clickhouse: read the tables of %s: %w", database, err)
	}
	defer func() { _ = rows.Close() }()
	queries := map[string]string{}
	for rows.Next() {
		var name, query string
		if err := rows.Scan(&name, &query); err != nil {
			return nil, fmt.Errorf("clickhouse: read the tables of %s: %w", database, err)
		}
		queries[name] = query
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("clickhouse: read the tables of %s: %w", database, err)
	}
	out := make(map[string]TTL, len(chschema.Tables()))
	for _, table := range chschema.Tables() {
		q, ok := queries[table]
		if !ok {
			return nil, fmt.Errorf("clickhouse database %q has no table %s: %w", database, table, ErrClickHouseSchemaMismatch)
		}
		out[table] = ParseTTL(q)
	}
	return out, nil
}

// RetentionChange is one table whose TTL the reconcile changed.
type RetentionChange struct {
	Table string
	From  TTL
	// ToDays is the new retention in days.
	ToDays int
}

// ShrinkError is ErrRetentionShrink for one table.
type ShrinkError struct {
	Table  string
	From   TTL
	ToDays int
}

func (e *ShrinkError) Error() string {
	from := "no TTL (rows are kept for ever)"
	if e.From.Managed() {
		from = fmt.Sprintf("a TTL of %d days", e.From.Days)
	}
	return fmt.Sprintf("clickhouse table %s has %s; CH_RETENTION_DAYS=%d would delete older rows that longer flows may read: set CH_RETENTION_ALLOW_SHRINK=true to shorten it, after shortening every longer analysis_window",
		e.Table, from, e.ToDays)
}

func (e *ShrinkError) Unwrap() error { return ErrRetentionShrink }

// ReconcileRetention sets the TTL of every table of the schema in
// target.Database to days (CH_RETENTION_DAYS, at least 1): ALTER TABLE …
// MODIFY TTL toDateTime(timestamp) + INTERVAL <days> DAY with
// materialize_ttl_after_modify=0, so no part is rewritten. A table already
// at days is left alone. Shortening a TTL, or giving a table without one a
// TTL, needs allowShrink (else a *ShrinkError); a TTL of another form is
// never changed (ErrUnmanagedTTL). Every table is checked before any is
// altered, so a refusal changes nothing.
//
// It takes no lock of its own: Run calls it under the Postgres advisory
// lock, after the migrations.
func ReconcileRetention(ctx context.Context, target ClickHouse, days int, allowShrink bool) ([]RetentionChange, error) {
	if days < 1 {
		return nil, fmt.Errorf("retention reconcile: days must be at least 1 (got %d)", days)
	}
	if err := target.validate(); err != nil {
		return nil, err
	}
	conn, err := target.open(ctx, target.Database)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	ttls, err := readTTLs(ctx, conn, target.Database)
	if err != nil {
		return nil, err
	}
	var (
		plan []RetentionChange
		errs []error
	)
	for _, table := range chschema.Tables() {
		cur := ttls[table]
		switch {
		case cur.Days == days:
			continue
		case cur.Raw != "" && !cur.Managed():
			errs = append(errs, fmt.Errorf("clickhouse table %s has the TTL %q, which signalgate does not change: change it by hand or set CH_RETENTION_DAYS=0: %w",
				table, cur.Raw, ErrUnmanagedTTL))
			continue
		case (cur.Raw == "" || days < cur.Days) && !allowShrink:
			errs = append(errs, &ShrinkError{Table: table, From: cur, ToDays: days})
			continue
		}
		plan = append(plan, RetentionChange{Table: table, From: cur, ToDays: days})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	alterCtx := clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{
		// Change the metadata only: existing parts keep the TTL they were
		// written with until they merge.
		"materialize_ttl_after_modify": 0,
	}))
	var done []RetentionChange
	for _, c := range plan {
		stmt := fmt.Sprintf("ALTER TABLE %s.%s MODIFY TTL toDateTime(timestamp) + INTERVAL %d DAY", target.Database, c.Table, c.ToDays)
		if err := conn.Exec(alterCtx, stmt); err != nil {
			return done, fmt.Errorf("clickhouse: set the TTL of %s to %d days: %w", c.Table, c.ToDays, err)
		}
		done = append(done, c)
	}
	return done, nil
}

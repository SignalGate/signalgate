package sink

// ─────────────────────────────────────────────────────────────────────────────
// ClickHouse column lockstep guard.
//
// The sink's column lists (eventColumns / checkColumns in clickhouse.go) must
// stay order-identical with the schema file
//   migrations/clickhouse/000001_init.up.sql
// There is no schema generator: a drift means rows land in the wrong column
// or the insert fails.
//
// This file pins two invariants:
//
//  1. STRUCTURAL: checkColumns == eventColumns followed by EXACTLY
//     [processing_time_us, verdict, rules, check_id] in that order,
//     eventColumns ends with the shared server-set envelope_error, and
//     eventColumns has no duplicate column names.
//
//  2. SCHEMA: the events and checks column lists declared in the schema file
//     equal eventColumns and checkColumns exactly (the sink writes every
//     column), and the two tables declare every shared column with the same
//     type.
//
// NOTE: the `contains` helper is defined in clickhouse_custom_test.go (same
// package) and reused here.
// ─────────────────────────────────────────────────────────────────────────────

import (
	"bufio"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// serverSetTail are the four columns checkColumns appends after the shared
// event columns, in order. eventColumns must NOT carry any of them.
var serverSetTail = []string{"processing_time_us", "verdict", "rules", "check_id"}

// schemaChecksTail are the columns the schema's checks table declares after
// the columns it shares with events, in order, with their types.
var schemaChecksTail = []ddlColumn{
	{Name: "processing_time_us", Type: "UInt32"},
	{Name: "verdict", Type: "LowCardinality(String)"},
	{Name: "rules", Type: "Array(String)"},
	{Name: "check_id", Type: "UUID"},
}

// schemaServerShared are the server-set columns the schema declares in both
// tables, at the end of the shared columns: they are neither request
// columns nor fingerprint fields.
var schemaServerShared = []ddlColumn{{Name: "envelope_error", Type: "LowCardinality(String)"}}

// TestColumns_CheckIsEventPlusServerSetTail pins invariant #1: checkColumns is
// eventColumns followed by exactly [processing_time_us, verdict, rules,
// check_id], and eventColumns closes with the shared server-set columns.
func TestColumns_CheckIsEventPlusServerSetTail(t *testing.T) {
	if len(checkColumns) != len(eventColumns)+len(serverSetTail) {
		t.Fatalf("len(checkColumns) = %d, want len(eventColumns)+%d = %d",
			len(checkColumns), len(serverSetTail), len(eventColumns)+len(serverSetTail))
	}

	// The leading slice of checkColumns must equal eventColumns, position by
	// position — a reorder of eventColumns relative to checkColumns fails here.
	for i := range eventColumns {
		if checkColumns[i] != eventColumns[i] {
			t.Errorf("checkColumns[%d] = %q, want eventColumns[%d] = %q (leading columns must match in order)",
				i, checkColumns[i], i, eventColumns[i])
		}
	}

	// The trailing four columns must be exactly the server-set tail, in order.
	for j, want := range serverSetTail {
		idx := len(eventColumns) + j
		if checkColumns[idx] != want {
			t.Errorf("checkColumns[%d] = %q, want %q (server-set tail, in order)", idx, checkColumns[idx], want)
		}
	}

	// The events insert must never carry the server-set tail.
	for _, tail := range serverSetTail {
		if contains(eventColumns, tail) {
			t.Errorf("eventColumns must NOT contain %q — that is a checks-only column", tail)
		}
	}

	// The shared server-set columns close eventColumns, so both tables
	// carry them.
	for j, want := range schemaServerShared {
		if got := eventColumns[len(eventColumns)-len(schemaServerShared)+j]; got != want.Name {
			t.Errorf("eventColumns server-set column %d = %q, want %q", j, got, want.Name)
		}
	}
}

// TestColumns_EventColumnsNoDuplicates pins that eventColumns has no duplicate
// names — a duplicate would silently shadow a column in the INSERT.
func TestColumns_EventColumnsNoDuplicates(t *testing.T) {
	seen := make(map[string]int, len(eventColumns))
	for i, c := range eventColumns {
		if first, dup := seen[c]; dup {
			t.Errorf("eventColumns[%d] = %q duplicates eventColumns[%d]", i, c, first)
			continue
		}
		seen[c] = i
	}
}

// TestColumns_MatchDDLEventOrder pins invariant #2 for events:
// eventColumns equals the column order the schema file declares, position by
// position.
func TestColumns_MatchDDLEventOrder(t *testing.T) {
	assertColumnOrder(t, chschema.EventsTable, schemaColumns(t, chschema.EventsTable), eventColumns)
}

// TestColumns_MatchDDLCheckOrder pins invariant #2 for checks:
// checkColumns equals the column order the schema file declares.
func TestColumns_MatchDDLCheckOrder(t *testing.T) {
	assertColumnOrder(t, chschema.ChecksTable, schemaColumns(t, chschema.ChecksTable), checkColumns)
}

// TestDDL_ChecksSharesEventColumnTypes: checks declares every events column
// with the same name, type and position (envelope_error last), then the
// server-set tail with the types the sink binds (UInt32, String,
// Array(String)) and check_id, a UUID.
func TestDDL_ChecksSharesEventColumnTypes(t *testing.T) {
	events := schemaColumns(t, chschema.EventsTable)
	checks := schemaColumns(t, chschema.ChecksTable)
	if len(checks) != len(events)+len(schemaChecksTail) {
		t.Fatalf("checks has %d columns, want events (%d) + %d", len(checks), len(events), len(schemaChecksTail))
	}
	for i, ev := range events {
		if checks[i] != ev {
			t.Errorf("column %d: events %+v, checks %+v (shared columns must be identical)", i, ev, checks[i])
		}
	}
	for j, want := range schemaServerShared {
		if got := events[len(events)-len(schemaServerShared)+j]; got != want {
			t.Errorf("events server-set column %d = %+v, want %+v", j, got, want)
		}
	}
	for j, want := range schemaChecksTail {
		if got := checks[len(events)+j]; got != want {
			t.Errorf("checks tail %d = %+v, want %+v", j, got, want)
		}
	}
	if len(events) != 62 || len(checks) != 66 {
		t.Errorf("events has %d columns and checks %d, want 62 and 66", len(events), len(checks))
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

// ddlColumn is one column declaration of a CREATE TABLE: its name and type
// (the DEFAULT clause is not part of the type).
type ddlColumn struct {
	Name string
	Type string
}

func assertColumnOrder(t *testing.T, table string, ddl []ddlColumn, cols []string) {
	t.Helper()
	if len(ddl) != len(cols) {
		t.Fatalf("sink has %d columns, schema %s has %d (drift) — sink=%v schema=%v",
			len(cols), table, len(ddl), cols, ddlNames(ddl))
	}
	for i := range ddl {
		if ddl[i].Name != cols[i] {
			t.Errorf("column %d drift: sink=%q, schema %s=%q (order must be identical)", i, cols[i], table, ddl[i].Name)
		}
	}
}

func ddlNames(cols []ddlColumn) []string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = c.Name
	}
	return out
}

// schemaColumns parses the columns of table from the embedded schema file
// and fails the test when the table is missing or empty.
func schemaColumns(t *testing.T, table string) []ddlColumn {
	t.Helper()
	raw, err := fs.ReadFile(chschema.FS, chschema.InitFile)
	if err != nil {
		t.Fatalf("read %s: %v", chschema.InitFile, err)
	}
	cols, err := parseTableColumns(string(raw), table)
	if err != nil {
		t.Fatalf("parse %s in %s: %v", table, chschema.InitFile, err)
	}
	if len(cols) == 0 {
		t.Fatalf("parsed 0 columns of %s from %s — parser or schema changed shape", table, chschema.InitFile)
	}
	return cols
}

// parseTableColumns extracts the column declarations, in order, of the
// `CREATE TABLE ... <table> ( ... )` statement in sql. It reads the first
// identifier on each non-comment, non-blank line inside the parenthesised
// column list as the name and the rest, up to DEFAULT or the trailing comma,
// as the type; it stops at the closing `)` that precedes ENGINE.
func parseTableColumns(sql, table string) ([]ddlColumn, error) {
	var cols []ddlColumn
	inTable := false   // inside the CREATE TABLE statement of table
	inColumns := false // past the opening '(' of the column list

	sc := bufio.NewScanner(strings.NewReader(sql))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())

		// Skip blank lines and full-line SQL comments.
		if line == "" || strings.HasPrefix(line, "--") {
			continue
		}

		if !inTable {
			// The CREATE TABLE line names the table as its last word
			// (case-insensitive, tolerant of IF NOT EXISTS); an exact word
			// match keeps events from matching events_x.
			fields := strings.Fields(strings.ToLower(line))
			if len(fields) >= 3 && fields[0] == "create" && fields[1] == "table" && fields[len(fields)-1] == strings.ToLower(table) {
				inTable = true
			}
			continue
		}

		if !inColumns {
			// The column list opens with a line that is (or begins with) "(".
			if strings.HasPrefix(line, "(") {
				inColumns = true
				continue
			}
			return nil, fmt.Errorf("%s: expected '(' after CREATE TABLE, got %q", table, line)
		}

		// End of the column list: a line beginning with ')' (precedes ENGINE).
		if strings.HasPrefix(line, ")") {
			return cols, sc.Err()
		}

		fields := strings.Fields(strings.TrimRight(line, ","))
		if len(fields) < 2 {
			return nil, fmt.Errorf("%s: column line without a type: %q", table, line)
		}
		var typ []string
		for _, f := range fields[1:] {
			if strings.EqualFold(f, "DEFAULT") {
				break
			}
			typ = append(typ, f)
		}
		cols = append(cols, ddlColumn{Name: fields[0], Type: strings.Join(typ, " ")})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !inTable {
		return nil, fmt.Errorf("no CREATE TABLE for %s", table)
	}
	return nil, fmt.Errorf("%s: column list not closed", table)
}

// TestParseTableColumns_Shapes pins the parser on a small schema: names,
// types without the DEFAULT clause, comments skipped, the exact table chosen
// and an unknown table refused.
func TestParseTableColumns_Shapes(t *testing.T) {
	const sql = `
CREATE TABLE events_x
(
    other String
)
ENGINE = MergeTree ORDER BY other;

-- a comment
CREATE TABLE IF NOT EXISTS events
(
    -- metadata
    ip       String,
    custom   String DEFAULT '',
    langs    Array(String) DEFAULT [],
    n        Nullable(UInt16)
)
ENGINE = MergeTree ORDER BY ip;
`
	got, err := parseTableColumns(sql, "events")
	if err != nil {
		t.Fatal(err)
	}
	want := []ddlColumn{{"ip", "String"}, {"custom", "String"}, {"langs", "Array(String)"}, {"n", "Nullable(UInt16)"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("parsed %v, want %v", got, want)
	}
	if _, err := parseTableColumns(sql, "checks"); err == nil {
		t.Fatal("a table the schema does not declare must be an error")
	}
}

package sink

import (
	"math"
	"regexp"
	"slices"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/fields"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// requestColumns are the leading columns of both tables that are not
// browser fields: the request metadata and the custom map, in the schema
// file's order.
var requestColumns = []string{"ip", "method", "tenant_id", "timestamp", "user_id", "custom"}

// columnTypeOf is the ClickHouse column type each field-table type may have.
var columnTypeOf = map[fields.Type]*regexp.Regexp{
	fields.TypeString:      regexp.MustCompile(`^(String|LowCardinality\(String\))$`),
	fields.TypeInt:         regexp.MustCompile(`^Nullable\(U?Int(8|16|32|64)\)$`),
	fields.TypeFloat:       regexp.MustCompile(`^Nullable\(Float(32|64)\)$`),
	fields.TypeBool:        regexp.MustCompile(`^Nullable\(Bool\)$`),
	fields.TypeStringArray: regexp.MustCompile(`^Array\(String\)$`),
}

// TestFieldTable_MatchesSchemaColumns is the drift guard between the
// canonical field table and migrations/clickhouse, in both directions, for
// events and checks: every column after the request columns, other than the
// server-set ones (envelope_error, and the checks tail), is a row of the
// table, every row is a column of both tables, and each column has a
// ClickHouse type of the row's type (a String for a string, a Nullable
// integer for an int, and so on), so that the miners' text rendering and the
// engine's agree on what the field holds.
func TestFieldTable_MatchesSchemaColumns(t *testing.T) {
	serverSet := map[string]bool{}
	for _, c := range append(append([]ddlColumn(nil), schemaServerShared...), schemaChecksTail...) {
		serverSet[c.Name] = true
	}
	for _, table := range chschema.Tables() {
		t.Run(table, func(t *testing.T) {
			cols := schemaColumns(t, table)
			var names []string
			for i, c := range cols {
				names = append(names, c.Name)
				switch {
				case i < len(requestColumns):
					if c.Name != requestColumns[i] {
						t.Errorf("column %d = %q, want the request column %q", i, c.Name, requestColumns[i])
					}
					if fields.IsField(c.Name) {
						t.Errorf("request column %q is a row of the field table", c.Name)
					}
				case serverSet[c.Name]:
					if table == chschema.EventsTable && slices.ContainsFunc(schemaChecksTail, func(d ddlColumn) bool { return d.Name == c.Name }) {
						t.Errorf("events has the checks-only column %q", c.Name)
					}
					if fields.IsField(c.Name) {
						t.Errorf("server-set column %q is a row of the field table", c.Name)
					}
				default:
					row, ok := fields.Lookup(c.Name)
					if !ok {
						t.Errorf("column %s.%s has no row in the field table", table, c.Name)
						continue
					}
					if row.Column != c.Name {
						t.Errorf("column %q belongs to row %q (column %q)", c.Name, row.Name, row.Column)
					}
					if !columnTypeOf[row.Type].MatchString(c.Type) {
						t.Errorf("column %s.%s is %s, not a column type for field type %s", table, c.Name, c.Type, row.Type)
					}
				}
			}
			for _, row := range fields.All() {
				if !slices.Contains(names, row.Column) {
					t.Errorf("field-table row %q has no column in %s", row.Name, table)
				}
			}
		})
	}
}

// TestEventColumns_BrowserPartIsTheFieldTable: the sink's insert column list
// carries every row of the field table once, between the request columns
// and the shared server-set columns, and nothing else, so a new row cannot
// be left out of the insert.
func TestEventColumns_BrowserPartIsTheFieldTable(t *testing.T) {
	if !slices.Equal(eventColumns[:len(requestColumns)], requestColumns) {
		t.Fatalf("eventColumns starts with %v, want %v", eventColumns[:len(requestColumns)], requestColumns)
	}
	browser := slices.Clone(eventColumns[len(requestColumns) : len(eventColumns)-len(schemaServerShared)])
	var want []string
	for _, row := range fields.All() {
		want = append(want, row.Column)
	}
	slices.Sort(browser)
	slices.Sort(want)
	if !slices.Equal(browser, want) {
		t.Errorf("browser columns of eventColumns =\n  %v\nwant the field table's\n  %v", browser, want)
	}
}

// columnRanges is the value range of each numeric ClickHouse column type
// (inside Nullable).
var columnRanges = map[string]fields.Range{
	"UInt8":   {Min: 0, Max: math.MaxUint8},
	"UInt16":  {Min: 0, Max: math.MaxUint16},
	"UInt32":  {Min: 0, Max: math.MaxUint32},
	"Int8":    {Min: math.MinInt8, Max: math.MaxInt8},
	"Int16":   {Min: math.MinInt16, Max: math.MaxInt16},
	"Int32":   {Min: math.MinInt32, Max: math.MaxInt32},
	"Float32": {Min: -math.MaxFloat32, Max: math.MaxFloat32},
	"Float64": {Min: -math.MaxFloat64, Max: math.MaxFloat64},
}

// TestFieldTable_RangesAreTheColumnTypes pins the range of every numeric row
// of the field table to its column's type in migrations/clickhouse, in both
// tables: a UInt16 column is [0, 65535], a Float32 column the finite float32
// range, and so on. So the envelope refuses exactly the values the column
// cannot hold (instead of the sink saturating them), and a retyped column
// fails here until the row follows it.
func TestFieldTable_RangesAreTheColumnTypes(t *testing.T) {
	nullable := regexp.MustCompile(`^Nullable\(((?:U?Int|Float)[0-9]+)\)$`)
	for _, table := range chschema.Tables() {
		t.Run(table, func(t *testing.T) {
			numeric := 0
			for _, c := range schemaColumns(t, table) {
				row, ok := fields.Lookup(c.Name)
				if !ok {
					continue
				}
				m := nullable.FindStringSubmatch(c.Type)
				if m == nil {
					if row.Range != (fields.Range{}) {
						t.Errorf("%s.%s is %s, yet its row has the range %+v", table, c.Name, c.Type, row.Range)
					}
					continue
				}
				numeric++
				want, ok := columnRanges[m[1]]
				if !ok {
					t.Errorf("%s.%s: no range known for %s", table, c.Name, m[1])
					continue
				}
				if row.Range != want {
					t.Errorf("%s.%s is %s: the row's range is %+v, want %+v", table, c.Name, c.Type, row.Range, want)
				}
			}
			if numeric != 28 {
				t.Errorf("%s has %d numeric field columns, want 28 (21 int and 7 float rows)", table, numeric)
			}
		})
	}
}

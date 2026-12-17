package sink

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/model"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// Float rendering parity: the miners read a float field as ClickHouse's
// toString prints its column, and the engine compares Event.FieldValue's
// text for the same value (fields.FormatFloat32 or FormatFloat64). These
// tests pin each float field's width to its column and both renderings to
// a real ClickHouse server.

// floatTextPath is the shared table of float renderings, read by relative
// path (internal/core/fields checks the Go side against the same cases).
const floatTextPath = "../core/fields/testdata/float-text.v1.json"

type floatTextCase struct {
	Value   string `json:"value"`
	Float32 string `json:"float32"`
	Float64 string `json:"float64"`
	Note    string `json:"note"`
}

func readFloatTextCases(t *testing.T) []floatTextCase {
	t.Helper()
	raw, err := os.ReadFile(floatTextPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Contract string          `json:"contract"`
		Version  int             `json:"version"`
		Cases    []floatTextCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Contract != "float-text" || doc.Version != 1 || len(doc.Cases) == 0 {
		t.Fatalf("%s: contract %q version %d with %d cases", floatTextPath, doc.Contract, doc.Version, len(doc.Cases))
	}
	return doc.Cases
}

// floatRows returns the float rows of the field table with the bit width of
// their column, which must be the same in events and checks.
func floatRows(t *testing.T) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, table := range chschema.Tables() {
		types := map[string]string{}
		for _, c := range schemaColumns(t, table) {
			types[c.Name] = c.Type
		}
		for _, row := range fields.All() {
			if row.Type != fields.TypeFloat {
				continue
			}
			var bits int
			switch types[row.Column] {
			case "Nullable(Float32)":
				bits = 32
			case "Nullable(Float64)":
				bits = 64
			default:
				t.Fatalf("%s.%s is %q, not a Nullable float column", table, row.Column, types[row.Column])
			}
			if prev, ok := out[row.Name]; ok && prev != bits {
				t.Fatalf("%s is Float%d in one table and Float%d in %s", row.Name, prev, bits, table)
			}
			out[row.Name] = bits
		}
	}
	if len(out) == 0 {
		t.Fatal("the field table has no float row")
	}
	return out
}

// formatAt renders v as a column of the given width does.
func formatAt(bits int, v float64) string {
	if bits == 32 {
		return fields.FormatFloat32(v)
	}
	return fields.FormatFloat64(v)
}

// setFloat sets the float field name of e to v the way an opened envelope's
// fields do (envelope.Fields.Into): a JSON number unmarshalled into the
// Event (the other fields are left as they are).
func setFloat(t *testing.T, e *model.Event, name string, v float64) {
	t.Helper()
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{%q: %s}`, name, strconv.FormatFloat(v, 'g', -1, 64))), e); err != nil {
		t.Fatalf("set %s: %v", name, err)
	}
	if _, ok := e.FieldValue(name); !ok {
		t.Fatalf("%s is not set", name)
	}
}

// eventWith returns an event whose float field name holds v (setFloat).
func eventWith(t *testing.T, name string, v float64) *model.Event {
	t.Helper()
	var e model.Event
	setFloat(t, &e, name, v)
	return &e
}

// TestFloatFields_RenderAtTheirColumnWidth: for every float row of the field
// table, Event.FieldValue renders the value at the width of the row's
// ClickHouse column (0.123456789 reads "0.12345679" from a Float32 column),
// and the sink binds a float32 for a Float32 column and a float64 for a
// Float64 one. Runs without Docker.
func TestFloatFields_RenderAtTheirColumnWidth(t *testing.T) {
	const probe = 0.123456789
	if fields.FormatFloat32(probe) == fields.FormatFloat64(probe) {
		t.Fatal("the probe does not tell the two widths apart")
	}
	widths := floatRows(t)
	for name, bits := range widths {
		e := eventWith(t, name, probe)
		got, ok := e.FieldValue(name)
		if !ok || got != formatAt(bits, probe) {
			t.Errorf("FieldValue(%s) = %q, %v; want %q (a Float%d column)", name, got, ok, formatAt(bits, probe), bits)
		}

		bound := eventRow(e)[slices.Index(eventColumns, name)]
		switch b := bound.(type) {
		case *float32:
			if bits != 32 || b == nil || *b != float32(probe) {
				t.Errorf("the sink binds %s as *float32 %v for a Float%d column", name, b, bits)
			}
		case *float64:
			if bits != 64 || b == nil || *b != probe {
				t.Errorf("the sink binds %s as *float64 %v for a Float%d column", name, b, bits)
			}
		default:
			t.Errorf("the sink binds %s as %T", name, bound)
		}
	}
	if n := len(widths); n != 7 {
		t.Errorf("%d float rows, want 7 (five Float32, two Float64)", n)
	}
}

// floatTextValues are the values of the ClickHouse comparison: every shared
// case and, from a fixed seed, random bit patterns of both widths (finite,
// subnormals included) and browser-sized decimals of up to 9 digits.
func floatTextValues(t *testing.T, cases []floatTextCase) []float64 {
	t.Helper()
	var values []float64
	for _, c := range cases {
		v, err := strconv.ParseFloat(c.Value, 64)
		if err != nil {
			t.Fatalf("case %q: %v", c.Value, err)
		}
		values = append(values, v)
	}
	rnd := rand.New(rand.NewPCG(7, 32))
	for len(values) < len(cases)+6000 {
		if v := math.Float64frombits(rnd.Uint64()); !math.IsNaN(v) && !math.IsInf(v, 0) {
			values = append(values, v)
		}
		if f := math.Float32frombits(rnd.Uint32()); !math.IsNaN(float64(f)) && !math.IsInf(float64(f), 0) {
			values = append(values, float64(f))
		}
		d, err := strconv.ParseFloat(strconv.Itoa(rnd.IntN(1_000_000_000))+"e"+strconv.Itoa(rnd.IntN(31)-18), 64)
		if err != nil {
			t.Fatal(err)
		}
		if rnd.IntN(2) == 0 {
			d = -d
		}
		values = append(values, d)
	}
	return values
}

// TestFloatText_MatchesClickHouse: every value of floatTextValues, written
// to a Float32 column (rounded to float32, as the sink writes one) and to a
// Float64 column through the native protocol, reads back through toString
// exactly as fields.FormatFloat32 and FormatFloat64 render it, and every
// shared case reads back as the table says (so the table itself is the
// server's behaviour: 0.123456789 in a Float32 column, 1e6, 2e-05, the
// edges of the exponent-free range, integers past float32 precision,
// subnormals, overflow, negative zero, the infinities and NaN).
func TestFloatText_MatchesClickHouse(t *testing.T) {
	ch := requireClickHouse(t)
	conn := openConn(t, ch)
	ctx := t.Context()
	cases := readFloatTextCases(t)
	values := floatTextValues(t, cases)

	table := freshDatabase(t, ch) + ".float_text"
	if err := conn.Exec(ctx, "CREATE TABLE "+table+" (i UInt32, f32 Float32, f64 Float64) ENGINE = Memory"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Exec(context.WithoutCancel(ctx), "DROP TABLE IF EXISTS "+table) })
	batch, err := conn.PrepareBatch(ctx, "INSERT INTO "+table+" (i, f32, f64)")
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range values {
		if err := batch.Append(uint32(i), float32(v), v); err != nil {
			t.Fatalf("append %v: %v", v, err)
		}
	}
	if err := batch.Send(); err != nil {
		t.Fatal(err)
	}

	got := readFloatText(t, conn, "SELECT i, toString(f32), toString(f64) FROM "+table+" ORDER BY i")
	if len(got) != len(values) {
		t.Fatalf("read %d rows, wrote %d", len(got), len(values))
	}
	mismatches := 0
	for i, v := range values {
		if want := fields.FormatFloat32(v); got[i][0] != want {
			mismatches++
			t.Errorf("Float32 %v (bits %08x): ClickHouse %q, FormatFloat32 %q", v, math.Float32bits(float32(v)), got[i][0], want)
		}
		if want := fields.FormatFloat64(v); got[i][1] != want {
			mismatches++
			t.Errorf("Float64 %v (bits %016x): ClickHouse %q, FormatFloat64 %q", v, math.Float64bits(v), got[i][1], want)
		}
		if mismatches > 20 {
			t.Fatal("too many mismatches")
		}
	}
	for i, c := range cases {
		if got[i][0] != c.Float32 || got[i][1] != c.Float64 {
			t.Errorf("case %s: ClickHouse prints %q and %q, the shared table says %q and %q (%s)",
				c.Value, got[i][0], got[i][1], c.Float32, c.Float64, c.Note)
		}
	}
}

// readFloatText runs q, whose rows are (UInt32, String, String), and returns
// the two strings of each row in order.
func readFloatText(t *testing.T, conn driver.Conn, q string, args ...any) [][2]string {
	t.Helper()
	rows, err := conn.Query(t.Context(), q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out [][2]string
	for rows.Next() {
		var (
			i    uint32
			a, b string
		)
		if err := rows.Scan(&i, &a, &b); err != nil {
			t.Fatal(err)
		}
		if int(i) != len(out) {
			t.Fatalf("row %d out of order (index %d)", len(out), i)
		}
		out = append(out, [2]string{a, b})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFieldValue_FloatFieldsMatchClickHouse: end to end through the sink.
// For every float field of the field table and every finite shared case (a
// JSON number the collector can send), an event carrying the value goes
// through the real sink into the events table, and the column reads back
// through the miners' expression exactly as Event.FieldValue renders the
// field, so a mined `equal` on the value matches the event it was mined
// from.
func TestFieldValue_FloatFieldsMatchClickHouse(t *testing.T) {
	ch := requireClickHouse(t)
	conn := openConn(t, ch)
	cases := readFloatTextCases(t)
	widths := floatRows(t)
	names := make([]string, 0, len(widths))
	for name := range widths {
		names = append(names, name)
	}
	slices.Sort(names)

	db := freshDatabase(t, ch)
	tenant := "float-parity"
	var values []float64
	s := newTestSink(t, t.Context(), ch, db)
	for _, c := range cases {
		v, err := strconv.ParseFloat(c.Value, 64)
		if err != nil {
			t.Fatal(err)
		}
		if math.IsNaN(v) || math.IsInf(v, 0) {
			continue // JSON has no such number
		}
		e := fullEvent(tenant)
		e.UserID = strconv.Itoa(len(values))
		for _, name := range names {
			setFloat(t, e, name, v)
		}
		values = append(values, v)
		s.SendEvent(e)
	}
	closeSink(t, s)

	for _, name := range names {
		// ifNull(toString(e.<field>), '') is the miners' read of a field
		// (dataset.ColumnExpr).
		q := fmt.Sprintf("SELECT toUInt32(user_id), ifNull(toString(e.%s), ''), '' FROM %s.%s AS e WHERE tenant_id = ? ORDER BY toUInt32(user_id)",
			name, db, chschema.EventsTable)
		got := readFloatText(t, conn, q, tenant)
		if len(got) != len(values) {
			t.Fatalf("%s: read %d rows, sent %d", name, len(got), len(values))
		}
		for i, v := range values {
			want, ok := eventWith(t, name, v).FieldValue(name)
			if !ok || got[i][0] != want {
				t.Errorf("%s (Float%d) = %v: ClickHouse %q, FieldValue %q", name, widths[name], v, got[i][0], want)
			}
		}
	}
}

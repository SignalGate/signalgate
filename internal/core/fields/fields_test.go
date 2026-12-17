package fields

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"testing"
)

// update rewrites testdata/fields.json from the table:
//
//	go test ./internal/core/fields -run TestFieldsJSON -update
//
// (make fields-json).
var update = flag.Bool("update", false, "rewrite testdata/fields.json from the field table")

// fixturePath is the JSON export of the table. The Go drift tests and the
// collector's tests read it by relative path.
const fixturePath = "testdata/fields.json"

// fieldNameRE is the shape of a field name: a lowercase identifier that is
// also a plain ClickHouse column name and a JSON key that needs no escaping.
var fieldNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// serverSet are the Event names the server sets itself or passes through;
// none of them is a field of the table or a predicate field.
var serverSet = []string{"timestamp", "verdict", "processing_time_us", "rules", "check_id", "envelope_error", "custom"}

// TestTable_Rows pins the shape of every row: 55 browser fields with unique
// lowercase names, a valid type and a column equal to the name; no row is a
// request field or a server-set name.
func TestTable_Rows(t *testing.T) {
	if len(table) != 55 {
		t.Fatalf("the field table has %d rows, want 55", len(table))
	}
	seen := map[string]bool{}
	for i, f := range table {
		if seen[f.Name] {
			t.Errorf("row %d: %q is listed twice", i, f.Name)
		}
		seen[f.Name] = true
		if !fieldNameRE.MatchString(f.Name) || len(f.Name) > 63 {
			t.Errorf("row %d: name %q is not a lowercase identifier of at most 63 bytes", i, f.Name)
		}
		if f.Column != f.Name {
			t.Errorf("row %q: column %q, want the name (one namespace end to end)", f.Name, f.Column)
		}
		if !f.Type.Valid() {
			t.Errorf("row %q: type %q is not a field type", f.Name, f.Type)
		}
		if slices.Contains(requestFields, f.Name) || slices.Contains(serverSet, f.Name) {
			t.Errorf("row %q is a request or server-set name", f.Name)
		}
	}
	if len(byName) != len(table) {
		t.Errorf("byName has %d names, the table %d rows", len(byName), len(table))
	}
}

// TestTable_Minable: exactly the two array fields are not minable, and every
// array field is not minable (a miner reads ClickHouse's rendering of an
// array, which differs from the joined value the engine matches).
func TestTable_Minable(t *testing.T) {
	var notMinable []string
	for _, f := range table {
		if !f.Minable {
			notMinable = append(notMinable, f.Name)
		}
		if f.Type == TypeStringArray && f.Minable {
			t.Errorf("array field %q is minable", f.Name)
		}
	}
	if want := []string{"languages", "webrtc_local_ips"}; !reflect.DeepEqual(notMinable, want) {
		t.Errorf("fields that are not minable = %v, want %v", notMinable, want)
	}
	if got := MinableNames(); len(got) != 53 || slices.Contains(got, "languages") || slices.Contains(got, "webrtc_local_ips") {
		t.Errorf("MinableNames = %d names %v, want the 53 others", len(got), got)
	}
	for _, name := range MinableNames() {
		if !Minable(name) {
			t.Errorf("Minable(%q) = false for a name of MinableNames", name)
		}
	}
}

// TestTable_TypeCounts pins how many rows have each type, so a changed type
// shows up in review next to the drift tests that check it against the
// Event and the ClickHouse columns.
func TestTable_TypeCounts(t *testing.T) {
	got := map[Type]int{}
	for _, f := range table {
		got[f.Type]++
	}
	want := map[Type]int{TypeString: 20, TypeInt: 21, TypeFloat: 7, TypeBool: 5, TypeStringArray: 2}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows per type = %v, want %v", got, want)
	}
}

// TestTable_Ranges: every int and float row has the range of a ClickHouse
// column type of its kind (an unsigned or signed integer width for an int,
// the finite range of Float32 or Float64 for a float), and no other row has
// one. internal/sink pins each row's range to its column in
// migrations/clickhouse.
func TestTable_Ranges(t *testing.T) {
	intRanges := []Range{rangeUInt8, rangeUInt16, rangeUInt32, rangeInt16}
	floatRanges := []Range{rangeFloat32, rangeFloat64}
	for _, f := range table {
		switch f.Type {
		case TypeInt:
			if !slices.Contains(intRanges, f.Range) {
				t.Errorf("int row %q: range %+v is not an integer column's range", f.Name, f.Range)
			}
			if f.Range.Min != math.Trunc(f.Range.Min) || f.Range.Max != math.Trunc(f.Range.Max) || f.Range.Max > 1<<53 {
				t.Errorf("int row %q: range %+v is not whole numbers a JSON reader keeps exactly", f.Name, f.Range)
			}
		case TypeFloat:
			if !slices.Contains(floatRanges, f.Range) {
				t.Errorf("float row %q: range %+v is not a float column's range", f.Name, f.Range)
			}
		default:
			if f.Range != (Range{}) {
				t.Errorf("%s row %q has a range %+v", f.Type, f.Name, f.Range)
			}
		}
	}
}

// TestRange_Contains: both bounds are inside, the next value out is not,
// NaN and the infinities never are.
func TestRange_Contains(t *testing.T) {
	cases := []struct {
		r   Range
		in  []float64
		out []float64
	}{
		{rangeUInt8, []float64{0, 1, 255}, []float64{-1, 256, 255.5}},
		{rangeUInt16, []float64{0, 65535}, []float64{-1, 65536, 70000}},
		{rangeUInt32, []float64{0, 4294967295}, []float64{-1, 4294967296, float64(math.MaxInt64)}},
		{rangeInt16, []float64{-32768, 0, 32767}, []float64{-32769, 32768}},
		{rangeFloat32, []float64{-math.MaxFloat32, 0, 1.5e-45, math.MaxFloat32}, []float64{3.5e38, -3.5e38, math.MaxFloat64}},
		{rangeFloat64, []float64{-math.MaxFloat64, 5e-324, math.MaxFloat64}, nil},
	}
	for _, c := range cases {
		for _, v := range c.in {
			if !c.r.Contains(v) {
				t.Errorf("%+v does not contain %g", c.r, v)
			}
		}
		for _, v := range append(c.out, math.NaN(), math.Inf(1), math.Inf(-1)) {
			if c.r.Contains(v) {
				t.Errorf("%+v contains %g", c.r, v)
			}
		}
	}
	if (Range{}).Contains(1) {
		t.Error("the zero Range contains 1")
	}
}

// TestTypes: Types lists exactly the valid types; anything else is invalid.
func TestTypes(t *testing.T) {
	for _, typ := range Types() {
		if !typ.Valid() {
			t.Errorf("%q from Types is not valid", typ)
		}
	}
	if len(Types()) != 5 {
		t.Errorf("Types has %d entries, want 5", len(Types()))
	}
	for _, bad := range []Type{"", "String", "integer", "number", "array", "string[]"} {
		if bad.Valid() {
			t.Errorf("%q is valid", bad)
		}
	}
}

// TestLookup_AndPredicateFields pins the lookups: a row resolves by its exact
// name only; the request fields are predicate fields but not rows and not
// minable; server-set names, misspellings, case variants and padding are
// none of these.
func TestLookup_AndPredicateFields(t *testing.T) {
	f, ok := Lookup("gpu_renderer")
	if !ok || f != (Field{Name: "gpu_renderer", Type: TypeString, Column: "gpu_renderer", Minable: true}) {
		t.Errorf("Lookup(gpu_renderer) = %+v, %v", f, ok)
	}
	f, ok = Lookup("languages")
	if !ok || f.Type != TypeStringArray || f.Minable {
		t.Errorf("Lookup(languages) = %+v, %v", f, ok)
	}
	f, ok = Lookup("screen_width")
	if !ok || f != (Field{Name: "screen_width", Type: TypeInt, Column: "screen_width", Minable: true, Range: Range{Min: 0, Max: 65535}}) {
		t.Errorf("Lookup(screen_width) = %+v, %v", f, ok)
	}

	for _, name := range Names() {
		if !IsField(name) || !IsPredicateField(name) {
			t.Errorf("row %q: IsField %v, IsPredicateField %v", name, IsField(name), IsPredicateField(name))
		}
	}
	if want := []string{"ip", "method", "tenant_id", "user_id"}; !reflect.DeepEqual(RequestFields(), want) {
		t.Errorf("RequestFields = %v, want %v", RequestFields(), want)
	}
	for _, name := range RequestFields() {
		if !IsPredicateField(name) || IsField(name) || Minable(name) {
			t.Errorf("request field %q: predicate %v, row %v, minable %v", name, IsPredicateField(name), IsField(name), Minable(name))
		}
		if _, ok := Lookup(name); ok {
			t.Errorf("Lookup(%q) found a row", name)
		}
	}
	others := append([]string{"", "gpu_rendrer", "GPU_RENDERER", "gpu_renderer ", " ip", "IP", "e.gpu_renderer"}, serverSet...)
	for _, name := range others {
		if IsField(name) || IsPredicateField(name) || Minable(name) {
			t.Errorf("%q: row %v, predicate %v, minable %v", name, IsField(name), IsPredicateField(name), Minable(name))
		}
	}
}

// TestAll_ReturnsCopies: changing what All, Names, MinableNames or
// RequestFields returned does not change the table.
func TestAll_ReturnsCopies(t *testing.T) {
	all := All()
	all[0].Name, all[0].Minable = "changed", false
	names := Names()
	names[0] = "changed"
	minable := MinableNames()
	minable[0] = "changed"
	req := RequestFields()
	req[0] = "changed"
	if table[0].Name != "color_depth" || !table[0].Minable || !IsPredicateField("ip") {
		t.Fatal("a returned slice aliases the table")
	}
	if !reflect.DeepEqual(All(), table) {
		t.Error("All differs from the table")
	}
}

// exportDoc is the shape of testdata/fields.json.
type exportDoc struct {
	Contract      string   `json:"contract"`
	Version       int      `json:"version"`
	Description   string   `json:"description"`
	RequestFields []string `json:"request_fields"`
	Fields        []Field  `json:"fields"`
}

const exportDescription = "The canonical field table of internal/core/fields, exported by its tests " +
	"(go test ./internal/core/fields -run TestFieldsJSON -update, or make fields-json); do not edit it by hand. " +
	"One row per browser field: name is the collector key, the Event JSON tag and the rule field; " +
	"type is string, int, float, bool or string_array; column is the ClickHouse column of the events and checks tables " +
	"and equals name; minable says whether flows may mine the field (the two array fields may not; every field may be " +
	"used in a manual rule); range, on int and float rows only, is the inclusive {min, max} of the column's type " +
	"(a value outside it is refused when an envelope is opened, and the collector drops it before sealing). " +
	"request_fields are the predicate fields the server takes from the request, not from the " +
	"collector; they are not rows. The Go drift tests and the collector's tests read this file."

// exportJSON renders the table as testdata/fields.json: a fixed header and
// one row per line, in table order.
func exportJSON() ([]byte, error) {
	str := func(s string) string {
		b, err := json.Marshal(s)
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	var b bytes.Buffer
	b.WriteString("{\n")
	fmt.Fprintf(&b, "  \"contract\": %s,\n", str("field-table"))
	b.WriteString("  \"version\": 1,\n")
	fmt.Fprintf(&b, "  \"description\": %s,\n", str(exportDescription))
	b.WriteString("  \"request_fields\": [")
	for i, name := range requestFields {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(str(name))
	}
	b.WriteString("],\n")
	b.WriteString("  \"fields\": [\n")
	num := func(v float64) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	for i, f := range table {
		fmt.Fprintf(&b, "    {\"name\": %s, \"type\": %s, \"column\": %s, \"minable\": %t",
			str(f.Name), str(string(f.Type)), str(f.Column), f.Minable)
		if f.Range != (Range{}) {
			fmt.Fprintf(&b, ", \"range\": {\"min\": %s, \"max\": %s}", num(f.Range.Min), num(f.Range.Max))
		}
		b.WriteString("}")
		if i < len(table)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ]\n}\n")
	if !json.Valid(b.Bytes()) {
		return nil, fmt.Errorf("the rendered export is not valid JSON")
	}
	return b.Bytes(), nil
}

// TestFieldsJSON_MatchesTable: testdata/fields.json is the export of the
// table byte for byte, and it decodes (strictly) back into the same rows and
// request fields. With -update the file is rewritten first.
func TestFieldsJSON_MatchesTable(t *testing.T) {
	want, err := exportJSON()
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.MkdirAll(filepath.Dir(fixturePath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fixturePath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read %s: %v (regenerate with -update)", fixturePath, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is not the export of the field table; regenerate it with\n  go test ./internal/core/fields -run TestFieldsJSON -update", fixturePath)
	}

	dec := json.NewDecoder(bytes.NewReader(got))
	dec.DisallowUnknownFields()
	var doc exportDoc
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode %s: %v", fixturePath, err)
	}
	if doc.Contract != "field-table" || doc.Version != 1 || doc.Description == "" {
		t.Errorf("header = %q, version %d, description %q", doc.Contract, doc.Version, doc.Description)
	}
	if !reflect.DeepEqual(doc.Fields, All()) {
		t.Error("the exported rows differ from All()")
	}
	if !reflect.DeepEqual(doc.RequestFields, RequestFields()) {
		t.Errorf("request_fields = %v, want %v", doc.RequestFields, RequestFields())
	}
}

// TestIsRequestField: the request fields are ip, method, tenant_id and
// user_id, by their exact names; a row of the table, a server-set name or
// another spelling is not one.
func TestIsRequestField(t *testing.T) {
	for _, name := range RequestFields() {
		if !IsRequestField(name) {
			t.Errorf("IsRequestField(%q) = false", name)
		}
	}
	others := append([]string{"", "IP", " user_id", "user", "gpu_renderer", "screen_width"}, serverSet...)
	others = append(others, Names()...)
	for _, name := range others {
		if IsRequestField(name) {
			t.Errorf("IsRequestField(%q) = true", name)
		}
	}
}

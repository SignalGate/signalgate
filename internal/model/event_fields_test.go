package model

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/fields"

	"github.com/google/uuid"
)

// serverSetNames are the Event names the server sets itself or passes
// through: none of them is a predicate field.
var serverSetNames = []string{"timestamp", "verdict", "processing_time_us", "rules", "check_id", "envelope_error", "custom"}

// fingerprintTags returns the JSON names of Event's optional fingerprint
// fields: every field after Custom, in declaration order.
func fingerprintTags(t *testing.T) []string {
	t.Helper()
	typ := reflect.TypeOf(Event{})
	var tags []string
	seenCustom := false
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "custom" {
			seenCustom = true
			continue
		}
		if seenCustom {
			tags = append(tags, name)
		}
	}
	if !seenCustom {
		t.Fatal("Event has no custom field")
	}
	return tags
}

// goTypeOf is the Go type an Event field of each field-table type has.
var goTypeOf = map[fields.Type]reflect.Type{
	fields.TypeString:      reflect.TypeOf(""),
	fields.TypeInt:         reflect.TypeOf((*int)(nil)),
	fields.TypeFloat:       reflect.TypeOf((*float64)(nil)),
	fields.TypeBool:        reflect.TypeOf((*bool)(nil)),
	fields.TypeStringArray: reflect.TypeOf([]string(nil)),
}

// TestEvent_FingerprintFieldTable is the drift guard between the Event and
// the canonical field table, in both directions: the fingerprint fields are
// exactly the table's rows, in its order, each with an omitempty JSON tag
// and the Go type of the row's type (a pointer for a number or a boolean, so
// that zero and false stay present).
func TestEvent_FingerprintFieldTable(t *testing.T) {
	rows := fields.Names()
	if len(rows) != 55 {
		t.Fatalf("the field table has %d rows, want 55", len(rows))
	}
	tags := fingerprintTags(t)
	for _, tag := range tags {
		if !fields.IsField(tag) {
			t.Errorf("Event field %q has no row in the field table", tag)
		}
	}
	for _, name := range rows {
		if !slices.Contains(tags, name) {
			t.Errorf("field-table row %q has no Event field", name)
		}
	}
	if !reflect.DeepEqual(tags, rows) {
		t.Errorf("Event fingerprint fields =\n  %v\nwant the field table's order\n  %v", tags, rows)
	}

	typ := reflect.TypeOf(Event{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		row, ok := fields.Lookup(name)
		if !ok {
			continue
		}
		if !strings.HasSuffix(f.Tag.Get("json"), ",omitempty") {
			t.Errorf("fingerprint field %s must be omitempty, tag %q", f.Name, f.Tag.Get("json"))
		}
		if want := goTypeOf[row.Type]; f.Type != want {
			t.Errorf("Event.%s (%s) is a %s, want %s for field-table type %s", f.Name, name, f.Type, want, row.Type)
		}
	}
}

// TestEvent_RequestFieldsPrecedeCustom: the request fields of the field
// package are Event fields declared before custom (set by the server from the
// request, never from the fingerprint), so they are not fingerprint fields.
func TestEvent_RequestFieldsPrecedeCustom(t *testing.T) {
	typ := reflect.TypeOf(Event{})
	var before []string
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if name == "custom" {
			break
		}
		before = append(before, name)
	}
	for _, name := range fields.RequestFields() {
		if !slices.Contains(before, name) {
			t.Errorf("request field %q is not an Event field before custom (fields before custom: %v)", name, before)
		}
	}
}

// setNonZero gives v (a settable field) a non-zero value of its type.
func setNonZero(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Ptr:
		p := reflect.New(v.Type().Elem())
		switch p.Elem().Kind() {
		case reflect.Int, reflect.Int64:
			p.Elem().SetInt(7)
		case reflect.Float64:
			p.Elem().SetFloat(1.5)
		case reflect.Bool:
			p.Elem().SetBool(true)
		default:
			t.Fatalf("unhandled pointer type %s", v.Type())
		}
		v.Set(p)
	case reflect.Slice:
		if v.Type().Elem().Kind() != reflect.String {
			t.Fatalf("unhandled slice type %s", v.Type())
		}
		v.Set(reflect.ValueOf([]string{"a", "b"}))
	case reflect.Int64:
		v.SetInt(7)
	case reflect.Map:
		v.Set(reflect.MakeMapWithSize(v.Type(), 1))
		v.SetMapIndex(reflect.ValueOf("k"), reflect.ValueOf("v"))
	case reflect.Array:
		if v.Type().Elem().Kind() != reflect.Uint8 || v.Len() == 0 {
			t.Fatalf("unhandled array type %s", v.Type())
		}
		v.Index(0).SetUint(1)
	default:
		t.Fatalf("unhandled field type %s", v.Type())
	}
}

// TestFieldValue_CoversEveryEngineField pins the FieldValue switch against
// the struct: every fingerprint field and the four engine-visible metadata
// fields (ip, method, tenant_id, user_id) resolve when set and are absent
// when zero — 59 names in all. The server-stamped and passthrough fields
// (timestamp, verdict, processing_time_us, rules, check_id, envelope_error,
// custom) are not predicate-addressable.
func TestFieldValue_CoversEveryEngineField(t *testing.T) {
	names := append(fields.RequestFields(), fingerprintTags(t)...)
	if len(names) != 59 {
		t.Errorf("engine-visible names = %d, want 59", len(names))
	}

	byTag := map[string]int{}
	typ := reflect.TypeOf(Event{})
	for i := 0; i < typ.NumField(); i++ {
		byTag[strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]] = i
	}

	var zero Event
	for _, name := range names {
		if _, ok := zero.FieldValue(name); ok {
			t.Errorf("FieldValue(%q) on a zero Event: ok = true, want false", name)
		}
		var e Event
		setNonZero(t, reflect.ValueOf(&e).Elem().Field(byTag[name]))
		got, ok := e.FieldValue(name)
		if !ok || got == "" {
			t.Errorf("FieldValue(%q) with the field set = (%q, %v), want a value", name, got, ok)
		}
	}

	var full Event
	full.Timestamp, full.Verdict = "t", "block"
	full.ProcessingTimeUS = 1
	full.Rules = []string{"r1"}
	full.CheckID = uuid.MustParse("01890a5d-ac96-774b-bcce-b302099a8057")
	full.EnvelopeError = "ENVELOPE_MISSING"
	full.Custom = map[string]interface{}{"k": "v"}
	for _, name := range serverSetNames {
		if v, ok := full.FieldValue(name); ok {
			t.Errorf("FieldValue(%q) = %q with the field set; it must stay unaddressable", name, v)
		}
	}
}

// TestFieldValue_EachNameReadsItsOwnField catches a case that returns the
// wrong field: with exactly one field set, only that field's name resolves.
func TestFieldValue_EachNameReadsItsOwnField(t *testing.T) {
	names := append(fields.RequestFields(), fingerprintTags(t)...)
	typ := reflect.TypeOf(Event{})
	byTag := map[string]int{}
	for i := 0; i < typ.NumField(); i++ {
		byTag[strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]] = i
	}
	for _, set := range names {
		var e Event
		setNonZero(t, reflect.ValueOf(&e).Elem().Field(byTag[set]))
		for _, name := range names {
			_, ok := e.FieldValue(name)
			if ok != (name == set) {
				t.Errorf("only %q set: FieldValue(%q) ok = %v", set, name, ok)
			}
		}
	}
}

// TestIsPredicateField_IsTheFieldValueSet: the field table's predicate set
// (fields.IsPredicateField, which the engine and the worker's rule store
// check) is exactly the 59 names FieldValue resolves: every Event field
// resolves when set if and only if it is a predicate field, and the
// server-stamped and passthrough fields, misspellings and case variants are
// not predicate fields (the engine rejects a rule that names one, so a
// `missing` predicate on it cannot match every event).
func TestIsPredicateField_IsTheFieldValueSet(t *testing.T) {
	typ := reflect.TypeOf(Event{})
	resolved := 0
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		var e Event
		setNonZero(t, reflect.ValueOf(&e).Elem().Field(i))
		_, ok := e.FieldValue(name)
		if ok != fields.IsPredicateField(name) {
			t.Errorf("%q: FieldValue resolves it = %v, IsPredicateField = %v", name, ok, fields.IsPredicateField(name))
		}
		if ok {
			resolved++
		}
	}
	if resolved != 59 {
		t.Errorf("FieldValue resolves %d Event fields, want 59", resolved)
	}
	for _, name := range append(slices.Clone(serverSetNames), "", "gpu_rendrer", "GPU_RENDERER", "ip ") {
		if fields.IsPredicateField(name) {
			t.Errorf("IsPredicateField(%q) = true, want false", name)
		}
		var e Event
		if _, ok := e.FieldValue(name); ok {
			t.Errorf("FieldValue(%q) resolves on a zero Event", name)
		}
	}
}

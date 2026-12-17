// Package fields is the canonical field table: one row per browser field of
// an event, with its value type, its ClickHouse column and whether flows may
// mine it.
//
// A field has one name end to end: the key the browser collector sends, the
// JSON tag of the server's Event, the column of the ClickHouse events and
// checks tables and the field of a rule predicate are the same string. The
// table is exported as testdata/fields.json, which the Go drift tests and the
// collector's tests both read, so a name that exists in one place and not in
// another fails a test.
//
// The four request fields (ip, method, tenant_id, user_id) come from the
// request body and the API key, not from the collector, so they are not rows
// of the table; rule predicates may name them (IsPredicateField) and flows may
// not mine them.
//
// The package does no I/O and imports nothing from the server or the worker.
package fields

import "math"

// Type is the value type of a field, as the collector sends it and the
// server's Event holds it. The engine compares every value as a string.
type Type string

// The value types of the field table.
const (
	// TypeString is a text value (hashes are 16 lowercase hex characters).
	// ClickHouse: String or LowCardinality(String), '' when absent.
	TypeString Type = "string"
	// TypeInt is a whole number. ClickHouse: a Nullable integer column.
	TypeInt Type = "int"
	// TypeFloat is a number that may have a fraction. ClickHouse: a
	// Nullable float column.
	TypeFloat Type = "float"
	// TypeBool is true or false. ClickHouse: Nullable(Bool).
	TypeBool Type = "bool"
	// TypeStringArray is a list of strings. ClickHouse: Array(String), []
	// when absent. The engine matches the elements joined with commas, while
	// a miner reads ClickHouse's own rendering of the array, so arrays are
	// never minable.
	TypeStringArray Type = "string_array"
)

// Types returns every field type, in a fixed order.
func Types() []Type {
	return []Type{TypeString, TypeInt, TypeFloat, TypeBool, TypeStringArray}
}

// Valid reports whether t is one of the field types.
func (t Type) Valid() bool {
	switch t {
	case TypeString, TypeInt, TypeFloat, TypeBool, TypeStringArray:
		return true
	}
	return false
}

// Field is one row of the field table.
type Field struct {
	// Name is the collector key, the Event JSON tag and the rule field.
	Name string `json:"name"`
	// Type is the value type.
	Type Type `json:"type"`
	// Column is the column of the ClickHouse events and checks tables; it
	// equals Name.
	Column string `json:"column"`
	// Minable reports whether flows may mine the field (list it in
	// included_fields). Every field may be used in a manual rule.
	Minable bool `json:"minable"`
	// Range is the inclusive value range of an int or float row: the range
	// of its ClickHouse column type. It is the zero Range for every other
	// type (omitted from the JSON export).
	Range Range `json:"range,omitzero"`
}

// Range is the inclusive value range of a numeric row, the range of its
// ClickHouse column type: [0, 65535] for a UInt16 column, [-32768, 32767]
// for an Int16 column, and the largest finite value of the width, either
// sign, for a Float32 or Float64 column. A value outside it is refused when
// an envelope is opened (ENVELOPE_FIELD_INVALID) and dropped by the
// collector before it seals, so the column never stores a saturated integer
// or an infinity that the engine would see differently.
type Range struct {
	Min float64 `json:"min"`
	Max float64 `json:"max"`
}

// Contains reports whether v lies in r, both bounds included (NaN never
// does). An integer is compared as a float64: every bound is exactly
// representable, and the conversion keeps the order.
func (r Range) Contains(v float64) bool { return v >= r.Min && v <= r.Max }

// The ranges of the column types the field table uses.
var (
	rangeUInt8   = Range{Min: 0, Max: math.MaxUint8}
	rangeUInt16  = Range{Min: 0, Max: math.MaxUint16}
	rangeUInt32  = Range{Min: 0, Max: math.MaxUint32}
	rangeInt16   = Range{Min: math.MinInt16, Max: math.MaxInt16}
	rangeFloat32 = Range{Min: -math.MaxFloat32, Max: math.MaxFloat32}
	rangeFloat64 = Range{Min: -math.MaxFloat64, Max: math.MaxFloat64}
)

// row is a minable field whose column has its name.
func row(name string, typ Type) Field {
	return Field{Name: name, Type: typ, Column: name, Minable: true}
}

// rowNotMinable is a field flows may not mine.
func rowNotMinable(name string, typ Type) Field {
	return Field{Name: name, Type: typ, Column: name, Minable: false}
}

// intRow is a minable int field whose column holds the values of r.
func intRow(name string, r Range) Field {
	f := row(name, TypeInt)
	f.Range = r
	return f
}

// floatRow is a minable float field whose column holds the values of r.
func floatRow(name string, r Range) Field {
	f := row(name, TypeFloat)
	f.Range = r
	return f
}

// table holds the rows, grouped by the browser detector that produces them
// (the grouping of the collector's event mapper and of the Event struct).
// The order carries no meaning on the wire; it is the order of All and of
// the JSON export.
var table = []Field{
	// screen
	intRow("color_depth", rangeUInt16),
	intRow("pixel_depth", rangeUInt16),
	intRow("screen_avail_height", rangeUInt16),
	intRow("screen_height", rangeUInt16),
	intRow("screen_width", rangeUInt16),

	// navigator
	row("cookie_enabled", TypeBool),
	floatRow("device_memory", rangeFloat32),
	intRow("hardware_concurrency", rangeUInt8),
	rowNotMinable("languages", TypeStringArray), // mine languages_length instead
	intRow("languages_length", rangeUInt8),
	row("main_language", TypeString),
	intRow("max_touch_points", rangeUInt8),
	row("user_agent_platform", TypeString),

	// connection
	floatRow("connection_downlink", rangeFloat32),
	row("connection_effective_type", TypeString),
	intRow("connection_rtt", rangeUInt32),

	// gpu
	floatRow("gpu_aliased_point_size_range_max", rangeFloat32),
	floatRow("gpu_max_anisotropy", rangeFloat32),
	intRow("gpu_max_combined_texture_image_units", rangeUInt16),
	intRow("gpu_max_renderbuffer_size", rangeUInt32),
	intRow("gpu_max_texture_size", rangeUInt32),
	intRow("gpu_max_varying_vectors", rangeUInt16),
	intRow("gpu_max_vertex_attribs", rangeUInt16),
	row("gpu_renderer", TypeString),
	row("gpu_shading_language_version", TypeString),
	row("gpu_vendor", TypeString),
	row("gpu_webgl2_supported", TypeBool),
	row("gpu_webgl_version", TypeString),

	// canvas
	row("canvas_fingerprint_hash", TypeString),

	// fonts
	intRow("fonts_count", rangeUInt16),
	row("fonts_hash", TypeString),

	// timezone
	row("timezone", TypeString),
	row("timezone_date_format_locale", TypeString),
	row("timezone_dst_supported", TypeBool),
	intRow("timezone_offset", rangeInt16),
	intRow("timezone_offset_jan", rangeInt16),
	intRow("timezone_offset_jun", rangeInt16),

	// user agent client hints
	row("ua_data_brands", TypeString),
	row("ua_data_platform", TypeString),

	// user agent high-entropy values
	row("user_agent_high_entropy_architecture", TypeString),
	row("user_agent_high_entropy_bitness", TypeString),
	row("user_agent_high_entropy_model", TypeString),
	row("user_agent_high_entropy_platform_version", TypeString),

	// audio
	row("audio_fingerprint_hash", TypeString),
	row("audio_frequency_data_hash", TypeString),
	floatRow("audio_oscillator_sum", rangeFloat64),
	floatRow("audio_base_latency", rangeFloat64),
	intRow("audio_channel_count", rangeUInt8),
	intRow("audio_max_channel_count", rangeUInt8),
	intRow("audio_sample_rate", rangeUInt32),

	// battery
	row("battery_charging", TypeBool),
	floatRow("battery_level", rangeFloat32),

	// webrtc
	rowNotMinable("webrtc_local_ips", TypeStringArray),
	row("webrtc_stun_reflexive_ip", TypeString),
	row("webrtc_supported", TypeBool),
}

// requestFields are the predicate fields the server takes from the request
// and the API key rather than from the collector.
var requestFields = []string{"ip", "method", "tenant_id", "user_id"}

// byName indexes table by Name.
var byName = func() map[string]int {
	m := make(map[string]int, len(table))
	for i, f := range table {
		m[f.Name] = i
	}
	return m
}()

// isRequestField indexes requestFields.
var isRequestField = func() map[string]bool {
	m := make(map[string]bool, len(requestFields))
	for _, f := range requestFields {
		m[f] = true
	}
	return m
}()

// All returns a copy of every row, in table order.
func All() []Field {
	return append([]Field(nil), table...)
}

// Names returns the name of every row, in table order.
func Names() []string {
	out := make([]string, len(table))
	for i, f := range table {
		out[i] = f.Name
	}
	return out
}

// MinableNames returns the name of every minable row, in table order.
func MinableNames() []string {
	out := make([]string, 0, len(table))
	for _, f := range table {
		if f.Minable {
			out = append(out, f.Name)
		}
	}
	return out
}

// Lookup returns the row named name.
func Lookup(name string) (Field, bool) {
	i, ok := byName[name]
	if !ok {
		return Field{}, false
	}
	return table[i], true
}

// IsField reports whether name is a row of the table (a browser field).
func IsField(name string) bool {
	_, ok := byName[name]
	return ok
}

// Minable reports whether flows may mine name: it is a row of the table and
// the row is minable. A request field or an unknown name is not minable.
func Minable(name string) bool {
	f, ok := Lookup(name)
	return ok && f.Minable
}

// RequestFields returns the request fields rule predicates may name besides
// the rows (ip, method, tenant_id, user_id), in a fixed order.
func RequestFields() []string {
	return append([]string(nil), requestFields...)
}

// IsRequestField reports whether name is a request field (ip, method,
// tenant_id, user_id): a predicate field the server has from the request and
// the API key, so a check has it whether or not its envelope opened.
func IsRequestField(name string) bool {
	return isRequestField[name]
}

// IsPredicateField reports whether a rule predicate may name the field: a
// row of the table or a request field. Server-set and passthrough names
// (timestamp, verdict, processing_time_us, rules, check_id, envelope_error,
// custom) and unknown names are not predicate fields; the server's engine
// and the worker's rule store drop a rule that names one.
func IsPredicateField(name string) bool {
	return IsField(name) || isRequestField[name]
}

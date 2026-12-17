package sink

// ── Two-table write path: events and checks ─────────────────────────
//
// These tests pin the sink's pure helpers, never a live ClickHouse (that is
// clickhouse_integration_test.go):
//
//   var eventColumns []string                      // column list for events  — NO verdict, envelope_error last
//   var checkColumns []string                      // column list for checks  — tail processing_time_us, verdict, rules, check_id (check_id LAST)
//   func eventRow(e *model.Event) []any            // value row for events  (len == len(eventColumns))
//   func checkRow(e *model.Event) []any            // value row for checks  (len == len(checkColumns), check_id last)
//   func buildInsertSQL(database, table string, columns []string) string
//                                                  // "INSERT INTO {db}.{table} ({cols})"
//
// They assert the observable column sets, value rows and INSERT target.

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/model"

	"github.com/google/uuid"
)

// realColumns is the set of true event columns shared by BOTH tables: the 5
// required-metadata columns, custom, the 55 fingerprint columns grouped by
// detector, then the server-set envelope_error. Both eventColumns and
// checkColumns must contain every one of these, in this order. (Hard-coded here, not derived from production, so the
// test is independent of the symbol the sink keeps.)
var realColumns = []string{
	// Required metadata
	"ip", "method", "tenant_id", "timestamp", "user_id",
	// Analytics passthrough (slot 5, after user_id)
	"custom",
	// screen
	"color_depth", "pixel_depth", "screen_avail_height", "screen_height", "screen_width",
	// navigator
	"cookie_enabled", "device_memory", "hardware_concurrency", "languages",
	"languages_length", "main_language", "max_touch_points", "user_agent_platform",
	// connection
	"connection_downlink", "connection_effective_type", "connection_rtt",
	// gpu
	"gpu_aliased_point_size_range_max", "gpu_max_anisotropy",
	"gpu_max_combined_texture_image_units", "gpu_max_renderbuffer_size",
	"gpu_max_texture_size", "gpu_max_varying_vectors", "gpu_max_vertex_attribs",
	"gpu_renderer", "gpu_shading_language_version", "gpu_vendor",
	"gpu_webgl2_supported", "gpu_webgl_version",
	// canvas
	"canvas_fingerprint_hash",
	// fonts
	"fonts_count", "fonts_hash",
	// timezone
	"timezone", "timezone_date_format_locale", "timezone_dst_supported",
	"timezone_offset", "timezone_offset_jan", "timezone_offset_jun",
	// user agent (UA-CH)
	"ua_data_brands", "ua_data_platform",
	// user agent high entropy
	"user_agent_high_entropy_architecture", "user_agent_high_entropy_bitness",
	"user_agent_high_entropy_model", "user_agent_high_entropy_platform_version",
	// audio
	"audio_fingerprint_hash", "audio_frequency_data_hash", "audio_oscillator_sum",
	"audio_base_latency", "audio_channel_count", "audio_max_channel_count",
	"audio_sample_rate",
	// battery
	"battery_charging", "battery_level",
	// webrtc
	"webrtc_local_ips", "webrtc_stun_reflexive_ip", "webrtc_supported",
	// server-set, both tables
	"envelope_error",
}

// sampleCheckID is the check id the check fixtures carry.
var sampleCheckID = uuid.MustParse("01890a5d-ac96-774b-bcce-b302099a8057")

// sampleEvent is a fully-populated-enough Event for the row builders. Verdict is
// set so checkRow can surface it; eventRow must ignore it.
func sampleEvent() *model.Event {
	return &model.Event{
		IP:        "198.51.100.4",
		Method:    "login",
		TenantID:  "acme",
		UserID:    "user-1",
		Timestamp: "2024-01-01T00:00:00Z",
		Custom:    map[string]interface{}{"campaign": "spring", "source": "auth"},
		Verdict:   "block",
	}
}

func contains(cols []string, name string) bool {
	for _, c := range cols {
		if c == name {
			return true
		}
	}
	return false
}

// colIndex returns the position of name in cols, failing the test when it
// is missing.
func colIndex(t *testing.T, cols []string, name string) int {
	t.Helper()
	i := slices.Index(cols, name)
	if i < 0 {
		t.Fatalf("column %q is not in %v", name, cols)
	}
	return i
}

// ── Events column set excludes the server-set columns ──────────────────────────

// TestEventColumns_ExcludeApiMethodAndVerdict pins that the events INSERT
// column list carries NONE of the checks-only columns (nor the retired
// api_method column), yet still carries every real column (ip …
// webrtc_supported, incl. custom, then envelope_error), in order.
func TestEventColumns_ExcludeApiMethodAndVerdict(t *testing.T) {
	if contains(eventColumns, "api_method") {
		t.Errorf("eventColumns must NOT contain \"api_method\" — table identity replaces it; got %v", eventColumns)
	}
	if contains(eventColumns, "verdict") {
		t.Errorf("eventColumns must NOT contain \"verdict\" — only checks carries a verdict; got %v", eventColumns)
	}
	// Still carries every real column, in the canonical order.
	if len(eventColumns) != len(realColumns) {
		t.Fatalf("len(eventColumns) = %d, want %d (the real columns only)", len(eventColumns), len(realColumns))
	}
	for i, want := range realColumns {
		if eventColumns[i] != want {
			t.Errorf("eventColumns[%d] = %q, want %q", i, eventColumns[i], want)
		}
	}
}

// ── Checks column set: tail order, no api_method ───────────────────────────────

// TestCheckColumns_TailOrderWithCheckIDLast_ExcludeApiMethod pins that the
// checks INSERT column list has the same real columns as events PLUS the
// server-set tail — processing_time_us, verdict, rules, check_id (check_id
// the FINAL column) — and never api_method.
func TestCheckColumns_TailOrderWithCheckIDLast_ExcludeApiMethod(t *testing.T) {
	if contains(checkColumns, "api_method") {
		t.Errorf("checkColumns must NOT contain \"api_method\" — the table IS the api_method now; got %v", checkColumns)
	}
	if !contains(checkColumns, "verdict") {
		t.Errorf("checkColumns must contain \"verdict\"; got %v", checkColumns)
	}
	// Same real columns as events, in order, then the server-set tail.
	tail := []string{"processing_time_us", "verdict", "rules", "check_id"}
	if len(checkColumns) != len(realColumns)+len(tail) {
		t.Fatalf("len(checkColumns) = %d, want %d (real columns + %v)", len(checkColumns), len(realColumns)+len(tail), tail)
	}
	if got := checkColumns[len(realColumns):]; !slices.Equal(got, tail) {
		t.Fatalf("checkColumns tail = %v, want %v (check_id the final column)", got, tail)
	}
	for i, want := range realColumns {
		if checkColumns[i] != want {
			t.Errorf("checkColumns[%d] = %q, want %q", i, checkColumns[i], want)
		}
	}
}

// TestEventAndCheckShareRealColumns pins that the two tables agree on the real
// columns — checks is exactly events + the server-set tail (processing_time_us,
// verdict, rules, check_id), nothing reordered.
func TestEventAndCheckShareRealColumns(t *testing.T) {
	if len(checkColumns) != len(eventColumns)+4 {
		t.Fatalf("checkColumns should be eventColumns + processing_time_us + verdict + rules + check_id: len check=%d event=%d", len(checkColumns), len(eventColumns))
	}
	for i := range eventColumns {
		if eventColumns[i] != checkColumns[i] {
			t.Errorf("column mismatch at %d: event=%q check=%q", i, eventColumns[i], checkColumns[i])
		}
	}
}

// ── Row builders align with their column lists ─────────────────────────────────

// TestEventRow_LengthMatchesEventColumns pins the events lockstep — value count
// must equal column count.
func TestEventRow_LengthMatchesEventColumns(t *testing.T) {
	row := eventRow(sampleEvent())
	if len(row) != len(eventColumns) {
		t.Fatalf("eventRow/eventColumns length mismatch: row=%d columns=%d", len(row), len(eventColumns))
	}
	// custom at slot 5, JSON-encoded.
	if eventColumns[5] != "custom" {
		t.Fatalf("eventColumns[5] = %q, want \"custom\"", eventColumns[5])
	}
	customVal, ok := row[5].(string)
	if !ok {
		t.Fatalf("eventRow[5] type = %T, want string", row[5])
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(customVal), &decoded); err != nil {
		t.Errorf("eventRow[5] is not valid JSON: %v (value=%q)", err, customVal)
	}
	if decoded["campaign"] != "spring" {
		t.Errorf("eventRow[5] missing campaign: %v", decoded)
	}
}

// TestEventRow_DoesNotEmitVerdict pins that the events row carries NO verdict
// value: it ends on envelope_error, the shared server-set column, whose
// value is the event's EnvelopeError, not the verdict, and the row length
// leaves no room for a verdict (covered by the lockstep above too).
func TestEventRow_DoesNotEmitVerdict(t *testing.T) {
	e := sampleEvent()
	e.Verdict = "block" // even with a verdict set on the struct, events must drop it
	e.EnvelopeError = "ENVELOPE_MISSING"
	row := eventRow(e)

	if got := eventColumns[len(eventColumns)-1]; got != "envelope_error" {
		t.Fatalf("final events column = %q, want \"envelope_error\"", got)
	}
	if got, ok := row[len(row)-1].(string); !ok || got != "ENVELOPE_MISSING" {
		t.Errorf("eventRow trailing value = %#v, want the envelope error %q", row[len(row)-1], "ENVELOPE_MISSING")
	}
	if p, ok := row[colIndex(t, eventColumns, "webrtc_supported")].(*bool); !ok || p != nil {
		t.Errorf("eventRow webrtc_supported = %#v, want a nil *bool (unset)", row[colIndex(t, eventColumns, "webrtc_supported")])
	}
	for _, banned := range []string{"processing_time_us", "verdict", "rules", "check_id", "api_method"} {
		if contains(eventColumns, banned) {
			t.Errorf("eventColumns must NOT contain the server-set column %q", banned)
		}
	}
	for i, v := range row {
		if s, isStr := v.(string); isStr && s == "block" {
			t.Errorf("eventRow[%d] (%s) = %q — events must NOT emit the verdict", i, eventColumns[i], s)
		}
	}
}

// TestEventRow_EnvelopeErrorEmptyWhenUnset: an event without an envelope
// error stores the empty string, never NULL (the column is not Nullable).
func TestEventRow_EnvelopeErrorEmptyWhenUnset(t *testing.T) {
	for name, row := range map[string][]any{"events": eventRow(sampleEvent()), "checks": checkRow(sampleEvent())} {
		cols := eventColumns
		if name == "checks" {
			cols = checkColumns
		}
		if got, ok := row[colIndex(t, cols, "envelope_error")].(string); !ok || got != "" {
			t.Errorf("%s envelope_error = %#v, want \"\"", name, row[colIndex(t, cols, "envelope_error")])
		}
	}
}

// TestCheckRow_LengthMatchesCheckColumns_VerdictInItsSlot pins the checks
// lockstep AND that the resolved verdict is present in the verdict slot,
// right before rules and check_id.
func TestCheckRow_LengthMatchesCheckColumns_VerdictInItsSlot(t *testing.T) {
	e := sampleEvent()
	e.Verdict = "dry_run_block"
	row := checkRow(e)
	if len(row) != len(checkColumns) {
		t.Fatalf("checkRow/checkColumns length mismatch: row=%d columns=%d", len(row), len(checkColumns))
	}
	verdictSlot := row[colIndex(t, checkColumns, "verdict")]
	got, ok := verdictSlot.(string)
	if !ok {
		t.Fatalf("checkRow verdict slot type = %T, want string (the verdict)", verdictSlot)
	}
	if got != "dry_run_block" {
		t.Errorf("checkRow verdict slot = %q, want %q", got, "dry_run_block")
	}
	if colIndex(t, checkColumns, "verdict") != len(checkColumns)-3 {
		t.Errorf("verdict must be third-to-last (before rules and check_id); columns %v", checkColumns)
	}
}

// TestCheckRow_CarriesProcessingTimeBeforeVerdict pins the processing_time_us
// slot: typed uint32 (the checks column is UInt32), immediately before the
// verdict, saturated at the UInt32 maximum and clamped at 0.
func TestCheckRow_CarriesProcessingTimeBeforeVerdict(t *testing.T) {
	e := sampleEvent()
	e.Verdict = "block"
	e.ProcessingTimeUS = 1500
	row := checkRow(e)
	slot := colIndex(t, checkColumns, "processing_time_us")
	got, ok := row[slot].(uint32)
	if !ok {
		t.Fatalf("checkRow processing_time_us slot type = %T, want uint32", row[slot])
	}
	if got != 1500 {
		t.Errorf("checkRow processing_time_us = %d, want 1500", got)
	}
	if v, _ := row[slot+1].(string); checkColumns[slot+1] != "verdict" || v != "block" {
		t.Errorf("verdict must remain immediately after processing_time_us; got %s = %v", checkColumns[slot+1], row[slot+1])
	}
	for in, want := range map[int64]uint32{-5: 0, 1 << 33: 4294967295} {
		e.ProcessingTimeUS = in
		if got := checkRow(e)[slot].(uint32); got != want {
			t.Errorf("processing_time_us %d stored as %d, want %d", in, got, want)
		}
	}
}

// TestCheckRow_RulesSlotCarriesStampedRuleIDs pins the rules slot: typed
// []string (clickhouse-go maps []string to Array(String)), carrying exactly
// the rule IDs stamped on the event.
func TestCheckRow_RulesSlotCarriesStampedRuleIDs(t *testing.T) {
	e := sampleEvent()
	e.Rules = []string{
		"0b6cd34e-3b3f-4f3a-9a7e-111111111111",
		"9c2ad81f-7e54-4f00-8a1b-222222222222",
	}
	row := checkRow(e)
	slot := colIndex(t, checkColumns, "rules")
	got, ok := row[slot].([]string)
	if !ok {
		t.Fatalf("checkRow rules slot type = %T, want []string", row[slot])
	}
	if len(got) != 2 || got[0] != e.Rules[0] || got[1] != e.Rules[1] {
		t.Errorf("checkRow rules slot = %v, want %v (the stamped rule IDs, in order)", got, e.Rules)
	}
}

// TestCheckRow_RulesNilCoalescesToEmptySlice pins the nil-coalescing: an event
// with no Rules set (nil) must still yield a non-nil empty []string{} in the
// rules slot — ClickHouse Array(String) rejects nil on a non-Nullable column.
func TestCheckRow_RulesNilCoalescesToEmptySlice(t *testing.T) {
	e := sampleEvent()
	e.Rules = nil
	row := checkRow(e)
	slot := colIndex(t, checkColumns, "rules")
	got, ok := row[slot].([]string)
	if !ok {
		t.Fatalf("checkRow rules slot with nil Rules: type = %T, want []string", row[slot])
	}
	if got == nil {
		t.Fatalf("checkRow rules slot with nil Rules must be a non-nil empty slice, got nil")
	}
	if len(got) != 0 {
		t.Errorf("checkRow rules slot with nil Rules = %v, want empty", got)
	}
}

// TestCheckRow_CheckIDIsTheFinalValue pins the check_id slot: the FINAL
// value in checkRow, typed uuid.UUID (the column is UUID), the event's
// CheckID; the zero UUID when unset.
func TestCheckRow_CheckIDIsTheFinalValue(t *testing.T) {
	e := sampleEvent()
	e.CheckID = sampleCheckID
	row := checkRow(e)
	got, ok := row[len(row)-1].(uuid.UUID)
	if !ok {
		t.Fatalf("checkRow final value type = %T, want uuid.UUID (check_id)", row[len(row)-1])
	}
	if got != sampleCheckID {
		t.Errorf("checkRow check_id = %s, want %s", got, sampleCheckID)
	}
	if got := checkRow(sampleEvent())[len(row)-1]; got != uuid.Nil {
		t.Errorf("checkRow check_id of an event without one = %v, want the zero UUID", got)
	}
}

// TestCheckRow_SharesEventRowPrefix pins that the check row is the event row plus
// the server-set tail (processing_time_us, verdict, rules, check_id) — the
// first len(eventColumns) values must equal eventRow's, so the two tables
// stay in lockstep on the shared columns.
func TestCheckRow_SharesEventRowPrefix(t *testing.T) {
	e := sampleEvent()
	e.EnvelopeError = "ENVELOPE_MISSING"
	evRow := eventRow(e)
	ckRow := checkRow(e)
	if len(ckRow) != len(evRow)+4 {
		t.Fatalf("checkRow should be eventRow + processing_time_us + verdict + rules + check_id: len check=%d event=%d", len(ckRow), len(evRow))
	}
	// Compare the shared prefix via fmt — values are heterogeneous (strings,
	// pointers, slices); a string render is a stable equality proxy here.
	for i := range evRow {
		gotE := renderVal(evRow[i])
		gotC := renderVal(ckRow[i])
		if gotE != gotC {
			t.Errorf("shared value mismatch at %d (col %q): event=%s check=%s", i, eventColumns[i], gotE, gotC)
		}
	}
}

func renderVal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "<unmarshalable>"
	}
	return string(b)
}

// ── INSERT target table ────────────────────────────────────────────────────────

// TestBuildInsertSQL_TargetsEventsTable pins that the events write path emits an
// INSERT against …events with the events column list (and no api_method/verdict).
func TestBuildInsertSQL_TargetsEventsTable(t *testing.T) {
	sql := buildInsertSQL("signalgate", "events", eventColumns)
	if !strings.Contains(sql, "INSERT INTO signalgate.events") {
		t.Errorf("events INSERT must target signalgate.events; got %q", sql)
	}
	if strings.Contains(sql, "api_method") {
		t.Errorf("events INSERT must not name api_method; got %q", sql)
	}
	if strings.Contains(sql, "verdict") {
		t.Errorf("events INSERT must not name verdict; got %q", sql)
	}
	if strings.Contains(sql, "rules") {
		t.Errorf("events INSERT must not name rules — only checks carries it; got %q", sql)
	}
	if strings.Contains(sql, "check_id") {
		t.Errorf("events INSERT must not name check_id — only checks carries it; got %q", sql)
	}
	if !strings.HasSuffix(sql, ", envelope_error)") {
		t.Errorf("events INSERT must end with envelope_error; got %q", sql)
	}
}

// TestBuildInsertSQL_TargetsChecksTable pins that the checks write path emits an
// INSERT against …checks with the verdict column present and api_method absent.
func TestBuildInsertSQL_TargetsChecksTable(t *testing.T) {
	sql := buildInsertSQL("signalgate", "checks", checkColumns)
	if !strings.Contains(sql, "INSERT INTO signalgate.checks") {
		t.Errorf("checks INSERT must target signalgate.checks; got %q", sql)
	}
	if !strings.Contains(sql, "verdict") {
		t.Errorf("checks INSERT must name the verdict column; got %q", sql)
	}
	if !strings.Contains(sql, "rules") {
		t.Errorf("checks INSERT must name the rules column; got %q", sql)
	}
	if !strings.HasSuffix(sql, ", envelope_error, processing_time_us, verdict, rules, check_id)") {
		t.Errorf("checks INSERT must end with envelope_error and the server-set tail; got %q", sql)
	}
	if strings.Contains(sql, "api_method") {
		t.Errorf("checks INSERT must not name api_method; got %q", sql)
	}
}

// ── custom fail-open ───────────────────────────────────────────────────────────

// TestEventRow_CustomNilFailOpen: nil Custom → "" at slot 5, never a type
// error and never a dropped row.
func TestEventRow_CustomNilFailOpen(t *testing.T) {
	e := &model.Event{
		IP:        "198.51.100.4",
		Method:    "telemetry",
		TenantID:  "acme",
		UserID:    "user-1",
		Timestamp: "2024-01-01T00:00:00Z",
		Custom:    nil,
	}
	row := eventRow(e)
	if len(row) != len(eventColumns) {
		t.Fatalf("len parity failed: row=%d eventColumns=%d", len(row), len(eventColumns))
	}
	val, ok := row[5].(string)
	if !ok {
		t.Fatalf("eventRow[5] with nil Custom: type = %T, want string", row[5])
	}
	if val != "" {
		t.Errorf("eventRow[5] with nil Custom = %q, want \"\" (fail-open)", val)
	}
}

// TestCheckRow_CustomNilFailOpen: the same fail-open on the checks row.
func TestCheckRow_CustomNilFailOpen(t *testing.T) {
	e := &model.Event{
		IP:        "198.51.100.4",
		Method:    "telemetry",
		TenantID:  "acme",
		UserID:    "user-1",
		Timestamp: "2024-01-01T00:00:00Z",
		Custom:    nil,
		Verdict:   "allow",
	}
	row := checkRow(e)
	if len(row) != len(checkColumns) {
		t.Fatalf("len parity failed: row=%d checkColumns=%d", len(row), len(checkColumns))
	}
	val, ok := row[5].(string)
	if !ok {
		t.Fatalf("checkRow[5] with nil Custom: type = %T, want string", row[5])
	}
	if val != "" {
		t.Errorf("checkRow[5] with nil Custom = %q, want \"\" (fail-open)", val)
	}
}

// TestNarrowingHelpers_SaturateRatherThanWrap pins that an out-of-range value
// clamps to the column maximum instead of wrapping.
//
// uint8(260) is 4 — a small, ordinary-looking number. For a count whose
// signal is that it is abnormally large, that is the worst possible failure:
// an extreme value would be stored as a clean-looking one. Saturation keeps
// an extreme value extreme.
func TestNarrowingHelpers_SaturateRatherThanWrap(t *testing.T) {
	i := func(v int) *int { return &v }

	if got := toU8(i(260)); got == nil || *got != 255 {
		t.Errorf("toU8(260) = %v, want 255 (saturate, never wrap to 4)", got)
	}
	if got := toU8(i(-1)); got == nil || *got != 0 {
		t.Errorf("toU8(-1) = %v, want 0", got)
	}
	if got := toU8(i(7)); got == nil || *got != 7 {
		t.Errorf("toU8(7) = %v, want 7 (in-range must pass through)", got)
	}
	if got := toU16(i(70000)); got == nil || *got != 65535 {
		t.Errorf("toU16(70000) = %v, want 65535", got)
	}
	if got := toU32(i(5000000000)); got == nil || *got != 4294967295 {
		t.Errorf("toU32(5000000000) = %v, want 4294967295", got)
	}
	if toU8(nil) != nil || toU16(nil) != nil || toU32(nil) != nil {
		t.Error("nil input must stay nil so the column receives NULL")
	}
}

// TestEncodeCustom: every key of the passthrough is stored in the custom
// column as JSON, an empty map stays "{}", a nil map is "", a value JSON
// cannot encode gives "" rather than a dropped row, and the event's own map
// is left as it was.
func TestEncodeCustom(t *testing.T) {
	custom := map[string]interface{}{"campaign": "spring", "n": 3}
	got := encodeCustom(custom)
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(got), &decoded); err != nil {
		t.Fatalf("encodeCustom = %q, not JSON: %v", got, err)
	}
	if len(decoded) != 2 || decoded["campaign"] != "spring" || decoded["n"] != float64(3) {
		t.Errorf("encodeCustom = %q, want both keys", got)
	}
	if len(custom) != 2 {
		t.Errorf("encodeCustom modified the event's map: %v", custom)
	}
	if got := encodeCustom(map[string]interface{}{}); got != "{}" {
		t.Errorf("empty map: encodeCustom = %q, want \"{}\"", got)
	}
	if got := encodeCustom(nil); got != "" {
		t.Errorf("nil map: encodeCustom = %q, want \"\"", got)
	}
	if got := encodeCustom(map[string]interface{}{"bad": func() {}}); got != "" {
		t.Errorf("unencodable value: encodeCustom = %q, want \"\"", got)
	}
}

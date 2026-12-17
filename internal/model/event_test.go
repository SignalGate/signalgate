package model

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/fields"
)

func intPtr(v int) *int             { return &v }
func float64Ptr(v float64) *float64 { return &v }
func boolPtr(v bool) *bool          { return &v }

func TestFieldValue_RequiredMetadata(t *testing.T) {
	e := &Event{
		IP:       "198.51.100.4",
		Method:   "login",
		TenantID: "acme",
		UserID:   "user-1",
	}

	tests := []struct {
		field string
		want  string
		ok    bool
	}{
		{"ip", "198.51.100.4", true},
		{"method", "login", true},
		{"tenant_id", "acme", true},
		{"user_id", "user-1", true},
	}

	for _, tt := range tests {
		got, ok := e.FieldValue(tt.field)
		if ok != tt.ok {
			t.Errorf("FieldValue(%q) ok = %v, want %v", tt.field, ok, tt.ok)
		}
		if got != tt.want {
			t.Errorf("FieldValue(%q) = %q, want %q", tt.field, got, tt.want)
		}
	}
}

func TestFieldValue_EmptyStringReturnsNotOk(t *testing.T) {
	e := &Event{}
	_, ok := e.FieldValue("ip")
	if ok {
		t.Error("empty string field should return ok=false")
	}
}

func TestFieldValue_OptionalPointerFields(t *testing.T) {
	e := &Event{
		ScreenWidth:         intPtr(1920),
		DeviceMemory:        float64Ptr(8.0),
		CookieEnabled:       boolPtr(true),
		HardwareConcurrency: intPtr(8),
	}

	val, ok := e.FieldValue("screen_width")
	if !ok || val != "1920" {
		t.Errorf("screen_width: got %q ok=%v, want 1920 ok=true", val, ok)
	}

	val, ok = e.FieldValue("device_memory")
	if !ok || val != "8" {
		t.Errorf("device_memory: got %q ok=%v, want 8 ok=true", val, ok)
	}

	val, ok = e.FieldValue("cookie_enabled")
	if !ok || val != "true" {
		t.Errorf("cookie_enabled: got %q ok=%v, want true ok=true", val, ok)
	}

	val, ok = e.FieldValue("hardware_concurrency")
	if !ok || val != "8" {
		t.Errorf("hardware_concurrency: got %q ok=%v, want 8 ok=true", val, ok)
	}
}

func TestFieldValue_NilPointersReturnNotOk(t *testing.T) {
	e := &Event{} // all pointer fields are nil

	nilFields := []string{
		"screen_width", "screen_height", "color_depth",
		"device_memory", "cookie_enabled", "hardware_concurrency",
		"battery_charging", "webrtc_supported",
	}

	for _, field := range nilFields {
		_, ok := e.FieldValue(field)
		if ok {
			t.Errorf("FieldValue(%q) on nil pointer should return ok=false", field)
		}
	}
}

func TestFieldValue_UnknownField(t *testing.T) {
	e := &Event{IP: "192.0.2.1"}
	_, ok := e.FieldValue("nonexistent_field")
	if ok {
		t.Error("unknown field should return ok=false")
	}
}

func TestFieldValue_StringSliceFields(t *testing.T) {
	e := &Event{
		Languages:      []string{"en", "fr", "de"},
		WebRTCLocalIPs: []string{"192.0.2.10", "192.0.2.11"},
	}

	val, ok := e.FieldValue("languages")
	if !ok || val != "en,fr,de" {
		t.Errorf("languages: got %q ok=%v, want en,fr,de ok=true", val, ok)
	}

	val, ok = e.FieldValue("webrtc_local_ips")
	if !ok || val != "192.0.2.10,192.0.2.11" {
		t.Errorf("webrtc_local_ips: got %q ok=%v", val, ok)
	}
}

func TestFieldValue_EmptySlicesReturnNotOk(t *testing.T) {
	e := &Event{}
	_, ok := e.FieldValue("languages")
	if ok {
		t.Error("empty languages slice should return ok=false")
	}
	_, ok = e.FieldValue("webrtc_local_ips")
	if ok {
		t.Error("empty webrtc_local_ips slice should return ok=false")
	}
}

func TestFieldValue_NewFields(t *testing.T) {
	e := &Event{
		WebRTCSTUNReflexiveIP: "203.0.113.5",
		UAHighEntropyModel:    "Pixel 7",
	}

	val, ok := e.FieldValue("webrtc_stun_reflexive_ip")
	if !ok || val != "203.0.113.5" {
		t.Errorf("webrtc_stun_reflexive_ip: got %q ok=%v", val, ok)
	}

	val, ok = e.FieldValue("user_agent_high_entropy_model")
	if !ok || val != "Pixel 7" {
		t.Errorf("user_agent_high_entropy_model: got %q ok=%v", val, ok)
	}
}

// TestFieldValue_FloatFieldsRenderAsClickHouse: a float field reads as its
// ClickHouse column prints the value, not as Go's %g: the five Float32
// columns keep the float32 value (0.123456789 is "0.12345679"), the two
// Float64 ones the float64, and neither writes an exponent from 1e6 up or
// down to 1e-6. internal/sink pins the widths to the schema and the text to
// a real server.
func TestFieldValue_FloatFieldsRenderAsClickHouse(t *testing.T) {
	float32Fields := []string{"device_memory", "connection_downlink", "gpu_aliased_point_size_range_max", "gpu_max_anisotropy", "battery_level"}
	float64Fields := []string{"audio_oscillator_sum", "audio_base_latency"}
	cases := []struct {
		v       float64
		at32    string
		at64    string
		whatFor string
	}{
		{0.123456789, "0.12345679", "0.123456789", "a Float32 column keeps about 7 significant digits"},
		{1e6, "1000000", "1000000", "no exponent from 1e6 up"},
		{2e-05, "0.00002", "0.00002", "no exponent down to 1e-6"},
		{1e-7, "1e-7", "1e-7", "the exponent form below 1e-6, no zero padding"},
		{1e21, "1e21", "1e21", "the exponent form from 1e21, no plus sign"},
		{16777217, "16777216", "16777217", "a Float32 column rounds to float32"},
		{8, "8", "8", "a whole number has no point"},
		{0.57, "0.57", "0.57", "a browser value reads as sent"},
	}
	for _, c := range cases {
		for _, name := range float32Fields {
			e := &Event{}
			if err := json.Unmarshal([]byte(`{"`+name+`":`+strconv.FormatFloat(c.v, 'g', -1, 64)+`}`), e); err != nil {
				t.Fatal(err)
			}
			if got, ok := e.FieldValue(name); !ok || got != c.at32 {
				t.Errorf("%s = %v: FieldValue %q, %v; want %q (%s)", name, c.v, got, ok, c.at32, c.whatFor)
			}
		}
		for _, name := range float64Fields {
			e := &Event{}
			if err := json.Unmarshal([]byte(`{"`+name+`":`+strconv.FormatFloat(c.v, 'g', -1, 64)+`}`), e); err != nil {
				t.Fatal(err)
			}
			if got, ok := e.FieldValue(name); !ok || got != c.at64 {
				t.Errorf("%s = %v: FieldValue %q, %v; want %q (%s)", name, c.v, got, ok, c.at64, c.whatFor)
			}
		}
	}
	var floats []string
	for _, f := range fields.All() {
		if f.Type == fields.TypeFloat {
			floats = append(floats, f.Name)
		}
	}
	if want := append(append([]string(nil), float32Fields...), float64Fields...); !sameSet(floats, want) {
		t.Errorf("the float rows of the field table are %v, the test covers %v", floats, want)
	}
}

// sameSet reports whether a and b hold the same strings.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, s := range a {
		seen[s]++
	}
	for _, s := range b {
		seen[s]--
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return true
}

// TestCustomFieldJSONMarshal asserts that Custom is included in JSON when
// non-nil and omitted when nil (omitempty).
func TestCustomFieldJSONMarshal(t *testing.T) {
	// With custom — must appear in JSON output
	e := &Event{
		IP:     "198.51.100.4",
		Method: "login",
		Custom: map[string]interface{}{"k": "v"},
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	js := string(b)
	if !contains(js, `"custom"`) {
		t.Errorf("JSON missing 'custom' key: %s", js)
	}

	// Without custom — must NOT appear in JSON (omitempty)
	e2 := &Event{
		IP:     "198.51.100.4",
		Method: "login",
	}
	b2, err := json.Marshal(e2)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	js2 := string(b2)
	if contains(js2, `"custom"`) {
		t.Errorf("JSON should NOT contain 'custom' when nil (omitempty): %s", js2)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsStr(s, sub))
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

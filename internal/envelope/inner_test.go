package envelope

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/model"
)

// eventJSONNames returns the JSON name of every field of model.Event.
func eventJSONNames(t *testing.T) []string {
	t.Helper()
	var out []string
	rt := reflect.TypeOf(model.Event{})
	for i := 0; i < rt.NumField(); i++ {
		name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			t.Fatalf("Event.%s has no JSON name", rt.Field(i).Name)
		}
		out = append(out, name)
	}
	return out
}

// TestServerSetNames_AreTheEventsOtherNames is the allowlist's drift guard:
// every JSON name of the server's Event is either a field-table row (kept
// from fp) or a server-set name (dropped from fp), never both, and every
// server-set name is an Event name. A new server-side Event field fails
// here until it is listed.
func TestServerSetNames_AreTheEventsOtherNames(t *testing.T) {
	event := map[string]bool{}
	for _, n := range eventJSONNames(t) {
		event[n] = true
		if fields.IsField(n) == isServerSet(n) {
			t.Errorf("Event name %q: field-table row %v, server-set %v (want exactly one)", n, fields.IsField(n), isServerSet(n))
		}
	}
	for _, n := range ServerSetNames() {
		if !event[n] {
			t.Errorf("server-set name %q is not an Event name", n)
		}
	}
	for _, n := range fields.RequestFields() {
		if !isServerSet(n) {
			t.Errorf("request field %q is not server-set", n)
		}
	}
}

// TestFields_Into: every field-table value an envelope carries lands in the
// Event field of the same name, with the value the engine then sees, and
// nothing else of the Event changes.
func TestFields_Into(t *testing.T) {
	f, dropped, err := DecodeFields([]byte(fpText(t, fields.Names(), sampleFields)))
	if err != nil || dropped != nil {
		t.Fatalf("DecodeFields: %v, dropped %v", err, dropped)
	}
	ev := model.Event{IP: "198.51.100.4", Method: "signup", TenantID: "acme", UserID: "u1", Verdict: "allow"}
	if err := f.Into(&ev); err != nil {
		t.Fatalf("Into: %v", err)
	}
	if ev.IP != "198.51.100.4" || ev.Method != "signup" || ev.TenantID != "acme" || ev.UserID != "u1" || ev.Verdict != "allow" {
		t.Errorf("Into changed request or server fields: %+v", ev)
	}
	raw, _ := json.Marshal(ev)
	var back map[string]any
	json.Unmarshal(raw, &back)
	for _, row := range fields.All() {
		want, _ := json.Marshal(sampleFields[row.Name])
		got, _ := json.Marshal(back[row.Name])
		if string(got) != string(want) {
			t.Errorf("%s: the Event holds %s, the envelope %s", row.Name, got, want)
		}
		if v, ok := ev.FieldValue(row.Name); !ok || v == "" {
			t.Errorf("%s: FieldValue = (%q, %v)", row.Name, v, ok)
		}
	}
	var empty model.Event
	if err := (Fields{}).Into(&empty); err != nil || !reflect.DeepEqual(empty, model.Event{}) {
		t.Errorf("empty Fields changed the Event: %v", err)
	}
}

// TestDecodeFields_Types: each row type accepts exactly its JSON form.
func TestDecodeFields_Types(t *testing.T) {
	ok := []struct {
		fp   string
		name string
		want any
	}{
		{`{"gpu_vendor":""}`, "gpu_vendor", ""},
		{`{"gpu_vendor":"été"}`, "gpu_vendor", "été"},
		{`{"screen_width":0}`, "screen_width", int64(0)},
		{`{"timezone_offset":-60}`, "timezone_offset", int64(-60)},
		{`{"fonts_count":65535}`, "fonts_count", int64(65535)},
		{`{"timezone_offset":-32768}`, "timezone_offset", int64(-32768)},
		{`{"connection_rtt":4294967295}`, "connection_rtt", int64(4294967295)},
		{`{"battery_level":3.4028234663852886e38}`, "battery_level", math.MaxFloat32},
		{`{"audio_oscillator_sum":-1.7976931348623157e308}`, "audio_oscillator_sum", -math.MaxFloat64},
		{`{"battery_level":1}`, "battery_level", 1.0},
		{`{"battery_level":-0.5e-3}`, "battery_level", -0.0005},
		{`{"device_memory":1E2}`, "device_memory", 100.0},
		{`{"cookie_enabled":false}`, "cookie_enabled", false},
		{`{"languages":[]}`, "languages", []string{}},
		{`{"languages":["en-US","en"]}`, "languages", []string{"en-US", "en"}},
	}
	for _, c := range ok {
		f, _, err := DecodeFields([]byte(c.fp))
		if err != nil {
			t.Errorf("%s: %v", c.fp, err)
			continue
		}
		if !reflect.DeepEqual(f[c.name], c.want) {
			t.Errorf("%s: %s = %#v, want %#v", c.fp, c.name, f[c.name], c.want)
		}
	}
	if strconv.IntSize == 64 {
		if _, _, err := DecodeFields([]byte(`{"fonts_count":9223372036854775808}`)); CodeOf(err) != CodeFieldInvalid {
			t.Errorf("an int beyond int64: %v", err)
		}
	}
	for _, fp := range []string{
		`{"gpu_vendor":true}`, `{"gpu_vendor":["a"]}`, `{"gpu_vendor":{}}`,
		`{"screen_width":-0.0}`, `{"screen_width":1.0}`, `{"screen_width":true}`, `{"screen_width":null}`,
		`{"battery_level":null}`, `{"battery_level":[1]}`,
		`{"cookie_enabled":null}`, `{"cookie_enabled":"false"}`,
		`{"languages":null}`, `{"languages":[null]}`, `{"languages":[["en"]]}`,
	} {
		if _, _, err := DecodeFields([]byte(fp)); CodeOf(err) != CodeFieldInvalid {
			t.Errorf("%s: %v, want %s", fp, err, CodeFieldInvalid)
		} else if !strings.Contains(err.Error(), "must be of type") {
			t.Errorf("%s: %q does not name the expected type", fp, err)
		}
	}
	for _, fp := range []string{``, `[]`, `null`, `{"a":1`, `{"a":1} {}`, `{"gpu_vendor":"x","gpu_vendor":"y"}`, `{"languages":["a"`,
		`{"gpu_vendor":"Ex` + "\xff" + `ample"}`, `{"x` + "\xc3" + `":1}`} {
		if _, _, err := DecodeFields([]byte(fp)); CodeOf(err) != CodeInnerInvalid {
			t.Errorf("%q: %v, want %s", fp, err, CodeInnerInvalid)
		}
	}
}

// TestDecodeFields_Ranges: an int or float outside its column's range (the
// row's Range) is ENVELOPE_FIELD_INVALID naming the field and the range,
// never the value; the bounds themselves are accepted (TestDecodeFields_Types).
func TestDecodeFields_Ranges(t *testing.T) {
	for _, c := range []struct{ fp, field string }{
		{`{"fonts_count":65536}`, "fonts_count"},
		{fmt.Sprintf(`{"fonts_count":%d}`, int64(math.MaxInt64)), "fonts_count"},
		{`{"color_depth":-5}`, "color_depth"},
		{`{"screen_width":70000}`, "screen_width"},
		{`{"hardware_concurrency":256}`, "hardware_concurrency"},
		{`{"timezone_offset":-32769}`, "timezone_offset"},
		{`{"timezone_offset_jun":32768}`, "timezone_offset_jun"},
		{`{"connection_rtt":4294967296}`, "connection_rtt"},
		{`{"audio_sample_rate":-1}`, "audio_sample_rate"},
		{`{"battery_level":3.5e38}`, "battery_level"},
		{`{"device_memory":-1e39}`, "device_memory"},
	} {
		_, _, err := DecodeFields([]byte(c.fp))
		if CodeOf(err) != CodeFieldInvalid {
			t.Errorf("%s: %v, want %s", c.fp, err, CodeFieldInvalid)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, "fp field "+c.field+" is outside its column's range [") {
			t.Errorf("%s: %q does not name the field and its range", c.fp, msg)
		}
		value := strings.TrimSuffix(strings.SplitN(c.fp, ":", 2)[1], "}")
		if head, _, _ := strings.Cut(msg, "["); strings.Contains(head, value) {
			t.Errorf("%s: %q repeats the value", c.fp, msg)
		}
	}
	// every numeric row refuses the value just past each bound
	for _, row := range fields.All() {
		if row.Type != fields.TypeInt {
			continue
		}
		for _, v := range []int64{int64(row.Range.Min) - 1, int64(row.Range.Max) + 1} {
			fp := fmt.Sprintf(`{%q:%d}`, row.Name, v)
			if _, _, err := DecodeFields([]byte(fp)); CodeOf(err) != CodeFieldInvalid {
				t.Errorf("%s: %v, want %s", fp, err, CodeFieldInvalid)
			}
		}
	}
}

// TestDecodeFields_Drops: names outside the field table are dropped and
// counted, server-set names apart from unknown ones, whatever their value.
func TestDecodeFields_Drops(t *testing.T) {
	f, dropped, err := DecodeFields([]byte(`{"user_id":"u","timestamp":"x","custom":{"a":1},"rules":["r"],"processing_time_us":5,` +
		`"envelope_error":"","tenant_id":"t","method":"m","ip":"198.51.100.1","verdict":"block","check_id":"c",` +
		`"Screen_Width":1,"next":null,"x":[1,{"y":2}],"screen_width":1920}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 1 || f["screen_width"] != int64(1920) {
		t.Errorf("kept %v", f)
	}
	if dropped[DropServerSet] != len(ServerSetNames()) || dropped[DropUnknown] != 3 {
		t.Errorf("dropped %v, want %d server-set and 3 unknown", dropped, len(ServerSetNames()))
	}
}

// TestDecodeInner_Members: member names are compared after JSON unescaping
// (so an escaped duplicate is still a duplicate), case matters, and ts may
// be 0 (the replay guard refuses it, not the decoder).
func TestDecodeInner_Members(t *testing.T) {
	n := "aZ19bCde3fGhMem1"
	in, err := decodeInner([]byte(fmt.Sprintf(`{"cid":%q,"ts":0,"nonce":%q,"fp":{}}`, vectorCID, n)))
	if err != nil || in.CID != vectorCID || in.TS != 0 || in.Nonce != n || len(in.Fields) != 0 {
		t.Errorf("escaped member name: (%+v, %v)", in, err)
	}
	if _, err := decodeInner([]byte(fmt.Sprintf(`{"cid":%q,"cid":%q,"ts":1,"nonce":%q,"fp":{}}`, vectorCID, vectorCID, n))); CodeOf(err) != CodeInnerInvalid {
		t.Errorf("escaped duplicate: %v", err)
	}
	if _, err := decodeInner([]byte(fmt.Sprintf(`{"cid":%q,"Ts":1,"nonce":%q,"fp":{}}`, vectorCID, n))); CodeOf(err) != CodeInnerInvalid {
		t.Errorf("Ts: %v", err)
	}
	// Whitespace around and inside the object is JSON and accepted.
	if _, err := decodeInner([]byte(fmt.Sprintf(" \n{ \"cid\" : %q , \"ts\" : 1 , \"nonce\" : %q , \"fp\" : { } }\n ", vectorCID, n))); err != nil {
		t.Errorf("whitespace: %v", err)
	}
	if _, err := decodeInner([]byte(fmt.Sprintf(`{"cid":%q,"ts":9223372036854775808,"nonce":%q,"fp":{}}`, vectorCID, n))); CodeOf(err) != CodeInnerInvalid {
		t.Errorf("ts beyond int64: %v", err)
	}
}

package signalgate_test

import (
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"sort"
	"strings"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// sentBody checks ev through a stub and returns the body the stub received,
// decoded with every number kept as json.Number.
func sentBody(t *testing.T, ev signalgate.Event) map[string]any {
	t.Helper()
	s := newStub(t, checkOrLog)
	client, _ := newClient(t, s.URL())
	if _, err := client.Check(ev); err != nil {
		t.Fatalf("Check: %v", err)
	}
	reqs := s.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	v, err := decodeNumbers(reqs[0].Body)
	if err != nil {
		t.Fatalf("body %s: %v", reqs[0].Body, err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("body %s is not an object", reqs[0].Body)
	}
	return m
}

// An explicitly empty (non-nil) Custom map is sent as "custom":{}; a nil one
// is left out.
func TestCustomEmptyMapEmittedOnWire(t *testing.T) {
	ev := sampleEvent()
	ev.Custom = map[string]any{}
	custom, present := sentBody(t, ev)["custom"]
	if m, ok := custom.(map[string]any); !present || !ok || len(m) != 0 {
		t.Errorf(`body["custom"] = %#v (present %v), want {}`, custom, present)
	}
}

func TestCustomOmittedWhenNil(t *testing.T) {
	ev := sampleEvent()
	ev.Custom = nil
	if body := sentBody(t, ev); body["custom"] != nil {
		t.Errorf("body carries custom when it is nil: %#v", body)
	}
}

// Custom integers keep every digit: an int64 beyond 2^53, the largest
// uint64 and a json.Number are sent as written, never through a float.
func TestCustomLargeIntPreserved(t *testing.T) {
	ev := sampleEvent()
	ev.Custom = map[string]any{
		"big":    int64(9007199254740993),
		"max":    uint64(math.MaxUint64),
		"number": json.Number("123456789012345678901234567890"),
	}
	custom, _ := sentBody(t, ev)["custom"].(map[string]any)
	for k, want := range map[string]string{"big": "9007199254740993", "max": "18446744073709551615", "number": "123456789012345678901234567890"} {
		if got, _ := custom[k].(json.Number); got.String() != want {
			t.Errorf("custom.%s = %#v, want %s", k, custom[k], want)
		}
	}
}

// The body carries the event's members only: user_id, ip, method,
// timestamp, envelope and custom (no tenant, score or payload member).
func TestWireCarriesOnlyTheEventMembers(t *testing.T) {
	body := sentBody(t, sampleEvent())
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got := strings.Join(keys, ","); got != "custom,envelope,ip,method,timestamp,user_id" {
		t.Errorf("body members %s", got)
	}
	if body["envelope"] != "sgo1.opaque-test-envelope" {
		t.Errorf("envelope = %#v, want the event's string verbatim", body["envelope"])
	}
}

// An explicit timestamp in any zone is sent in UTC with milliseconds and Z.
func TestTimestampIsUTCWithMilliseconds(t *testing.T) {
	ev := sampleEvent()
	ev.Timestamp = time.Date(2026, 4, 1, 16, 8, 50, 123456789, time.FixedZone("UTC+3", 3*3600))
	if got := sentBody(t, ev)["timestamp"]; got != "2026-04-01T13:08:50.123Z" {
		t.Errorf("timestamp = %#v, want 2026-04-01T13:08:50.123Z", got)
	}
}

// panicMarshaler is a Custom value whose MarshalJSON panics.
type panicMarshaler struct{}

func (panicMarshaler) MarshalJSON() ([]byte, error) { panic("boom") }

// badEvents are events the client cannot send.
func badEvents() map[string]signalgate.Event {
	ev := func(f func(*signalgate.Event)) signalgate.Event {
		e := sampleEvent()
		f(&e)
		return e
	}
	return map[string]signalgate.Event{
		"no user_id":            ev(func(e *signalgate.Event) { e.UserID = "" }),
		"no ip":                 ev(func(e *signalgate.Event) { e.IP = "" }),
		"no method":             ev(func(e *signalgate.Event) { e.Method = "" }),
		"user_id not UTF-8":     ev(func(e *signalgate.Event) { e.UserID = "u\xff" }),
		"envelope not UTF-8":    ev(func(e *signalgate.Event) { e.Envelope = "sgo1.\xc3" }),
		"custom channel":        ev(func(e *signalgate.Event) { e.Custom = map[string]any{"c": make(chan int)} }),
		"custom func":           ev(func(e *signalgate.Event) { e.Custom = map[string]any{"f": func() {}} }),
		"custom NaN":            ev(func(e *signalgate.Event) { e.Custom = map[string]any{"x": math.NaN()} }),
		"custom +Inf":           ev(func(e *signalgate.Event) { e.Custom = map[string]any{"x": math.Inf(1)} }),
		"custom bad number":     ev(func(e *signalgate.Event) { e.Custom = map[string]any{"x": json.Number("1e")} }),
		"custom panicking JSON": ev(func(e *signalgate.Event) { e.Custom = map[string]any{"x": panicMarshaler{}} }),
		"timestamp year 10000":  ev(func(e *signalgate.Event) { e.Timestamp = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }),
	}
}

// Check refuses an event it cannot send with a *ConfigError and no request;
// Log drops it as invalid_event with a WARN, without panicking or sending.
func TestBadEventsAreRefused(t *testing.T) {
	for name, ev := range badEvents() {
		s := newStub(t, checkOrLog)
		client, logs := newClient(t, s.URL())
		_, err := client.Check(ev)
		var ce *signalgate.ConfigError
		if !errors.As(err, &ce) {
			t.Errorf("%s: Check error = %v, want *ConfigError", name, err)
		}
		client.Log(ev)
		m := client.Metrics()
		if got := m.Get("log_dropped_total", labels("reason", "invalid_event")); got != 1 {
			t.Errorf("%s: log_dropped_total{invalid_event} = %d, want 1", name, got)
		}
		if got := logs.count(slog.LevelWarn); got != 1 {
			t.Errorf("%s: %d WARN lines, want one for the dropped log", name, got)
		}
		_ = client.Close(time.Second)
		if s.count() != 0 {
			t.Errorf("%s: %d requests for an event that cannot be sent", name, s.count())
		}
	}
}

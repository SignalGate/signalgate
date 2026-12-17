package dataplane

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// detail is the field and issue of a VALIDATION_FAILED detail.
type detail struct{ field, issue string }

// TestIntake_Validation: each request-field rule of the data plane, on both
// routes: a refused body is 400 VALIDATION_FAILED with one detail per
// field (all of them at once), nothing is stored and the envelope is never
// opened; unknown fields are ignored.
func TestIntake_Validation(t *testing.T) {
	long := strings.Repeat("é", MaxIDLength) // 128 characters, 256 bytes
	keys16 := map[string]any{}
	keys17 := map[string]any{}
	for i := 0; i < 17; i++ {
		if i < 16 {
			keys16[string(rune('a'+i))] = i
		}
		keys17[string(rune('a'+i))] = i
	}
	for _, tc := range []struct {
		name string
		mod  func(map[string]any)
		want []detail // nil: accepted
	}{
		{"valid", func(map[string]any) {}, nil},
		{"unknown fields are ignored", func(b map[string]any) { b["referrer"] = "x"; b["v"] = 2 }, nil},
		{"user_id of 128 characters", func(b map[string]any) { b["user_id"] = long; b["method"] = long }, nil},
		{"custom of 16 keys", func(b map[string]any) { b["custom"] = keys16 }, nil},
		{"custom null", func(b map[string]any) { b["custom"] = nil }, nil},
		{"user_id of 129 characters", func(b map[string]any) { b["user_id"] = long + "x" }, []detail{{"user_id", "out_of_range"}}},
		{"method of 129 characters", func(b map[string]any) { b["method"] = long + "x" }, []detail{{"method", "out_of_range"}}},
		{"everything missing", func(b map[string]any) {
			for _, k := range []string{"user_id", "ip", "method", "timestamp"} {
				delete(b, k)
			}
		}, []detail{{"user_id", "required"}, {"ip", "required"}, {"method", "required"}, {"timestamp", "required"}}},
		{"empty and null", func(b map[string]any) { b["user_id"] = ""; b["ip"] = nil }, []detail{{"user_id", "required"}, {"ip", "required"}}},
		{"wrong types", func(b map[string]any) {
			b["user_id"] = 5
			b["ip"] = []string{"198.51.100.7"}
			b["timestamp"] = 1767225600
			b["custom"] = []any{1}
		}, []detail{{"user_id", "invalid"}, {"ip", "invalid"}, {"timestamp", "invalid"}, {"custom", "invalid"}}},
		{"ip with a zone", func(b map[string]any) { b["ip"] = "fe80::1%eth0" }, []detail{{"ip", "invalid"}}},
		{"ip list", func(b map[string]any) { b["ip"] = "192.0.2.4, 203.0.113.8" }, []detail{{"ip", "invalid"}}},
		{"ip with a port", func(b map[string]any) { b["ip"] = "198.51.100.7:443" }, []detail{{"ip", "invalid"}}},
		{"ip with spaces", func(b map[string]any) { b["ip"] = " 198.51.100.7" }, []detail{{"ip", "invalid"}}},
		{"ip with leading zeros", func(b map[string]any) { b["ip"] = "198.051.100.7" }, []detail{{"ip", "invalid"}}},
		{"ip a host name", func(b map[string]any) { b["ip"] = "localhost" }, []detail{{"ip", "invalid"}}},
		{"timestamp without a zone", func(b map[string]any) { b["timestamp"] = "2026-11-23T10:00:00" }, []detail{{"timestamp", "invalid"}}},
		{"custom of 17 keys", func(b map[string]any) { b["custom"] = keys17 }, []detail{{"custom", "out_of_range"}}},
		{"custom over 1 KiB", func(b map[string]any) { b["custom"] = map[string]any{"n": strings.Repeat("n", MaxCustomBytes)} }, []detail{{"custom", "out_of_range"}}},
		{"custom a string", func(b map[string]any) { b["custom"] = "utm=ads" }, []detail{{"custom", "invalid"}}},
	} {
		for _, path := range []string{"/v1/check", "/v1/log"} {
			hs := newHarness(t)
			acme := hs.tenants["acme"]
			b := body("u1", "")
			tc.mod(b)
			opened := obs.M.EnvelopesRejected.Get("missing")
			rec := hs.post(path, acme, b)
			if tc.want == nil {
				if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
					t.Errorf("%s %s: %d %s, want accepted", tc.name, path, rec.Code, rec.Body.String())
				}
				continue
			}
			e := errorAnswer(t, rec)
			var got []detail
			for _, d := range e.Details {
				got = append(got, detail{d.Field, d.Issue})
				if d.Message == "" {
					t.Errorf("%s: detail %s without a message", tc.name, d.Field)
				}
			}
			if rec.Code != http.StatusBadRequest || e.Code != middleware.CodeValidationFailed || !equalDetails(got, tc.want) {
				t.Errorf("%s %s: %d %s %v, want 400 VALIDATION_FAILED %v", tc.name, path, rec.Code, e.Code, got, tc.want)
			}
			if checks, events := hs.sink.rows(); len(checks)+len(events) != 0 {
				t.Errorf("%s: a refused request was stored", tc.name)
			}
			if obs.M.EnvelopesRejected.Get("missing") != opened {
				t.Errorf("%s: the envelope was opened for a refused body", tc.name)
			}
		}
	}
}

func equalDetails(a, b []detail) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestIntake_BodyNotAnObject: a body that is not one JSON object is
// VALIDATION_FAILED on the body.
func TestIntake_BodyNotAnObject(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	for _, raw := range []string{"", "not json", "null", "[]", `"text"`, `{"user_id":"u1"} {}`, `{"user_id":`} {
		req := httptest.NewRequest(http.MethodPost, "/v1/check", strings.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+acme.key)
		req.Header.Set("Content-Type", "application/json")
		rec := hs.serve(req, true)
		e := errorAnswer(t, rec)
		if rec.Code != http.StatusBadRequest || len(e.Details) != 1 || e.Details[0].Field != "body" || e.Details[0].Issue != middleware.IssueMalformed {
			t.Errorf("body %q: %d %+v, want 400 with a body/malformed detail", raw, rec.Code, e)
		}
	}
}

// TestIntake_IPIsCanonical: the stored, mined and matched ip is the
// canonical literal: an IPv4-mapped address is unmapped (and matched by an
// IPv4 mask rule), IPv6 is lower case and compressed.
func TestIntake_IPIsCanonical(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	hs.engine.Reload(rule.PartitionKey("acme", "signup"), []rule.Rule{{
		ID: "r-mask", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 10, Enabled: true,
		Predicates: map[string]rule.Predicate{"ip": {Operator: rule.OpMask, Value: "192.0.2.0/24"}}}})
	for _, tc := range []struct {
		sent, stored string
		action       rule.Action
	}{
		{"::ffff:192.0.2.4", "192.0.2.4", rule.ActionBlock},
		{"192.0.2.4", "192.0.2.4", rule.ActionBlock},
		{"2001:DB8::1", "2001:db8::1", rule.ActionAllow},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", rule.ActionAllow},
		{"::FFFF:198.51.100.7", "198.51.100.7", rule.ActionAllow},
	} {
		b := body("u1", hs.seal(acme, fp, time.Time{}))
		b["ip"] = tc.sent
		got := checkAnswer(t, hs.post("/v1/check", acme, b))
		checks, _ := hs.sink.rows()
		if stored := checks[len(checks)-1].IP; stored != tc.stored || got.Action != tc.action {
			t.Errorf("ip %q: stored %q, action %s; want %q, %s", tc.sent, stored, got.Action, tc.stored, tc.action)
		}
		hs.post("/v1/log", acme, b)
		if _, events := hs.sink.rows(); events[len(events)-1].IP != tc.stored {
			t.Errorf("ip %q on /v1/log: stored %q", tc.sent, events[len(events)-1].IP)
		}
	}
}

// TestIntake_TimestampWindow: the request timestamp must lie within the
// outer window of the server's clock on both routes (inclusive),
// else 422 TIMESTAMP_OUT_OF_WINDOW, decided before the envelope is opened
// (no key opens it, nothing is stored).
func TestIntake_TimestampWindow(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	hs := newHarness(t, withConfig(Config{Version: "0.1.0", OuterWindow: time.Minute}), withOptions(WithClock(func() time.Time { return now })))
	acme := hs.tenants["acme"]
	for _, tc := range []struct {
		offset time.Duration
		ok     bool
	}{
		{0, true}, {-time.Minute, true}, {time.Minute, true},
		{-time.Minute - time.Millisecond, false}, {time.Minute + time.Millisecond, false}, {-time.Hour, false}, {24 * time.Hour, false},
	} {
		for _, path := range []string{"/v1/check", "/v1/log"} {
			b := body("u1", hs.seal(acme, fp, time.Time{}))
			b["timestamp"] = now.Add(tc.offset).Format(time.RFC3339Nano)
			opened := obs.M.EnvelopesOpened.Get(envelope.TestOnlyKID)
			before := totalRows(hs)
			rec := hs.post(path, acme, b)
			if tc.ok {
				if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
					t.Errorf("%s offset %s: %d %s, want accepted", path, tc.offset, rec.Code, rec.Body.String())
				}
				continue
			}
			if e := errorAnswer(t, rec); rec.Code != http.StatusUnprocessableEntity || e.Code != middleware.CodeTimestampOutOfWindow {
				t.Errorf("%s offset %s: %d %+v, want 422 TIMESTAMP_OUT_OF_WINDOW", path, tc.offset, rec.Code, e)
			}
			if obs.M.EnvelopesOpened.Get(envelope.TestOnlyKID) != opened {
				t.Errorf("%s offset %s: the envelope was opened", path, tc.offset)
			}
			if totalRows(hs) != before {
				t.Errorf("%s offset %s: a refused request was stored", path, tc.offset)
			}
		}
	}
}

func totalRows(hs *harness) int { c, e := hs.sink.rows(); return len(c) + len(e) }

// TestIntake_BodyLimit: a body over 64 KiB is 413 PAYLOAD_TOO_LARGE on
// both routes, without a length (chunked) too; a body of exactly the limit
// is read (and refused for its content, not its size).
func TestIntake_BodyLimit(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	for _, path := range []string{"/v1/check", "/v1/log"} {
		for _, size := range []int{middleware.DataPlaneBodyLimit + 1, 1 << 20} {
			for _, chunked := range []bool{false, true} {
				req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(bytes.Repeat([]byte(" "), size)))
				if chunked {
					req.ContentLength = -1
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+acme.key)
				rec := hs.serve(req, true)
				if e := errorAnswer(t, rec); rec.Code != http.StatusRequestEntityTooLarge || e.Code != middleware.CodePayloadTooLarge {
					t.Errorf("%s %d bytes chunked %v: %d %+v, want 413", path, size, chunked, rec.Code, e)
				}
			}
		}
		b, _ := json.Marshal(body("u1", ""))
		padded := append(b[:len(b)-1], []byte(`,"pad":"`)...)
		padded = append(padded, bytes.Repeat([]byte("x"), middleware.DataPlaneBodyLimit-len(padded)-2)...)
		padded = append(padded, '"', '}')
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(padded))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+acme.key)
		if rec := hs.serve(req, true); rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
			t.Errorf("%s: a body of exactly %d bytes: %d %s", path, len(padded), rec.Code, rec.Body.String())
		}
	}
}

// TestIntake_AuthBeforeBody: an unauthenticated request is refused before
// its body is read, so an oversized or malformed body still gets 401.
func TestIntake_AuthBeforeBody(t *testing.T) {
	hs := newHarness(t)
	for _, raw := range [][]byte{bytes.Repeat([]byte("x"), 2*middleware.DataPlaneBodyLimit), []byte("not json")} {
		req := httptest.NewRequest(http.MethodPost, "/v1/check", bytes.NewReader(raw))
		rec := hs.serve(req, true)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%d bytes without a key: %d, want 401", len(raw), rec.Code)
		}
	}
}

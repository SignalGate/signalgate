package signalgate_test

import (
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// An envelope longer than the server accepts is replaced on the wire. The
// server bounds the envelope at 48 KiB and the whole body at 64 KiB: sent as
// given, an envelope a browser made of about 64 KiB or more would get the
// body refused with a 413 (Check returns a *ServerError, Log drops it as
// rejected), so the event would escape both its verdict and its cohort. The
// client therefore measures the envelope as the body carries it (the JSON
// string's content as encoding/json writes it, escapes included and quotes
// excluded) and replaces one longer than 48 KiB by a fixed envelope one byte
// over the bound, which the server answers as an envelope it cannot use: a
// verdict on Check, a stored event on Log. Every case goes through the real
// transport to a stub with the server's body cap.

// maxEnvelope is the server's bound on the envelope (48 KiB).
const maxEnvelope = 48 << 10

// oversized is the envelope the client sends in place of a longer one.
var oversized = "sgo1." + strings.Repeat("A", maxEnvelope+1-len("sgo1."))

var envelopeCases = []struct {
	name     string
	envelope string
	replaced bool
}{
	{"exactly 48 KiB", "sgo1." + strings.Repeat("A", maxEnvelope-5), false},
	{"one byte over", "sgo1." + strings.Repeat("B", maxEnvelope+1-5), true},
	{"70,000 bytes", "sgo1." + strings.Repeat("B", 70000-5), true},
	{"50,000 NUL characters", strings.Repeat("\x00", 50000), true},
	{"two-byte characters at the bound", strings.Repeat("é", maxEnvelope/2), false},
	{"two-byte characters one over", strings.Repeat("é", maxEnvelope/2) + "A", true},
	{"escaped quotes at the bound", strings.Repeat(`"`, maxEnvelope/2), false},
	{"escaped quotes over the bound", strings.Repeat(`"`, maxEnvelope/2+1), true},
	// encoding/json writes U+2028 as   (six bytes) whatever the HTML
	// escaping, so this client measures six bytes where its three-byte
	// UTF-8 form would pass.
	{"line separators at the bound", strings.Repeat(" ", maxEnvelope/6), false},
	{"line separators over the bound", strings.Repeat(" ", maxEnvelope/6+1), true},
	{"HTML characters, not escaped", strings.Repeat("<", maxEnvelope), false},
}

// sentEnvelope is the envelope member of a request body.
func sentEnvelope(t *testing.T, body []byte) string {
	t.Helper()
	var w struct {
		Envelope string `json:"envelope"`
	}
	if err := json.Unmarshal(body, &w); err != nil {
		t.Fatalf("the body is not JSON: %v", err)
	}
	return w.Envelope
}

// At or under the bound the envelope is sent as it is; over it, the body
// carries the fixed oversized envelope (and stays under the 64 KiB body cap),
// the call goes on (Check returns the server's verdict, Log is delivered),
// and the replacement is warned once, naming the bound and never the
// envelope.
func TestEnvelopeOver48KiBIsReplaced(t *testing.T) {
	if len(oversized) != maxEnvelope+1 {
		t.Fatalf("the oversized envelope is %d bytes", len(oversized))
	}
	for _, tc := range envelopeCases {
		for _, route := range []string{"check", "log"} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				s := newStub(t, withBodyCap(checkOrLog))
				client, logs := newClient(t, s.URL())
				ev := sampleEvent()
				ev.Envelope = tc.envelope
				if route == "check" {
					res, err := client.Check(ev)
					if err != nil || res.FailedOpen || res.Action != signalgate.ActionBlock {
						t.Fatalf("Check = (%+v, %v), want the stub's block", res, err)
					}
				} else {
					client.Log(ev)
					if !waitFor(5*time.Second, func() bool { return s.count() == 1 }) {
						t.Fatalf("the stub received no log: %v", client.Metrics().Snapshot())
					}
					if err := client.Close(time.Second); err != nil {
						t.Fatal(err)
					}
					if dropped(client.Metrics()) != 0 {
						t.Fatalf("the log was dropped: %v", client.Metrics().Snapshot())
					}
				}
				reqs := s.requests()
				if len(reqs) != 1 {
					t.Fatalf("%d requests, want 1", len(reqs))
				}
				if tc.replaced && len(reqs[0].Body) > serverBodyCap {
					t.Errorf("the body is %d bytes, over the server's cap", len(reqs[0].Body))
				}
				want := tc.envelope
				if tc.replaced {
					want = oversized
				}
				if got := sentEnvelope(t, reqs[0].Body); got != want {
					t.Errorf("sent an envelope of %d bytes, want %d (replaced %v)", len(got), len(want), tc.replaced)
				}
				wantWarn := 0
				if tc.replaced {
					wantWarn = 1
				}
				var warned []logRecord
				for _, r := range logs.records() {
					if r.Level == slog.LevelWarn {
						warned = append(warned, r)
					}
				}
				if len(warned) != wantWarn {
					t.Fatalf("%d WARN lines, want %d: %+v", len(warned), wantWarn, warned)
				}
				if tc.replaced {
					line := warned[0].text()
					if !strings.Contains(line, "was replaced") || warned[0].Attrs["max_bytes"] != "49152" || warned[0].Attrs["server"] != s.URL() {
						t.Errorf("the WARN line %q does not name the replacement, the bound and the server", line)
					}
					if strings.Contains(line, "BBBB") || strings.Contains(line, "éé") {
						t.Errorf("the WARN line carries the envelope: %.200q", line)
					}
				}
			})
		}
	}
}

// Every envelope is replaced, on both calls, and only the first replacement
// is warned.
func TestEnvelopeReplacementIsWarnedOnce(t *testing.T) {
	s := newStub(t, withBodyCap(checkOrLog))
	client, logs := newClient(t, s.URL())
	ev := sampleEvent()
	ev.Envelope = strings.Repeat("\x00", 50000)
	for i := 0; i < 2; i++ {
		if res, err := client.Check(ev); err != nil || res.FailedOpen {
			t.Fatalf("Check = (%+v, %v)", res, err)
		}
	}
	client.Log(ev)
	if !waitFor(5*time.Second, func() bool { return s.count() == 3 }) {
		t.Fatalf("the stub received %d requests, want 3", s.count())
	}
	for i, r := range s.requests() {
		if got := sentEnvelope(t, r.Body); got != oversized {
			t.Errorf("request %d sent an envelope of %d bytes, want the oversized one", i+1, len(got))
		}
	}
	if n := logs.count(slog.LevelWarn); n != 1 {
		t.Errorf("%d WARN lines, want 1", n)
	}
}

// An envelope that is not UTF-8 is a bad event at any length: Check returns
// a *ConfigError and Log drops it as invalid_event, nothing is sent and
// nothing is replaced.
func TestEnvelopeNotUTF8IsRefusedAtAnyLength(t *testing.T) {
	for _, env := range []string{"sgo1.\xff", "sgo1." + strings.Repeat("\xff", 70000)} {
		s := newStub(t, withBodyCap(checkOrLog))
		client, logs := newClient(t, s.URL())
		ev := sampleEvent()
		ev.Envelope = env
		var ce *signalgate.ConfigError
		if _, err := client.Check(ev); !errors.As(err, &ce) {
			t.Errorf("Check(%d bytes not UTF-8) = %v, want *ConfigError", len(env), err)
		}
		client.Log(ev)
		m := client.Metrics()
		if m.Get("log_dropped_total", labels("reason", "invalid_event")) != 1 || s.count() != 0 {
			t.Errorf("counters %v, %d requests: want one invalid_event drop and no request", m.Snapshot(), s.count())
		}
		for _, r := range logs.records() {
			if strings.Contains(r.Msg, "was replaced") {
				t.Errorf("a bad envelope was replaced: %s", r.text())
			}
		}
	}
}

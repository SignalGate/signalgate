package signalgate_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// The tests of this file feed the shared contract fixtures through the real
// HTTP transport: every answer comes from a local stub server.

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// TestContract_Requests: every event of requests.v1.json, given to Check and
// to Log, reaches the stub as exactly the fixture's wire body, at the
// fixture's path, with the fixture's headers on every attempt and none of the
// forbidden ones. The log side answers 503 first, so the retry is seen to
// resend the same bytes (the defaulted timestamp included) with a fresh
// X-Request-Id. The stub refuses a body over the server's 64 KiB cap with its
// 413, so an envelope sent as given where the fixture replaces it fails here
// as it would against the server; the replacement is warned for the case
// whose wire envelope is not the event's.
func TestContract_Requests(t *testing.T) {
	f := loadRequests(t)
	if f.Paths.Check != "/v1/check" || f.Paths.Log != "/v1/log" {
		t.Fatalf("paths %+v, want /v1/check and /v1/log", f.Paths)
	}
	for _, c := range f.Cases {
		for _, route := range []string{"check", "log"} {
			c, route := c, route
			t.Run(route+"/"+c.Name, func(t *testing.T) {
				t.Parallel()
				now := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
				s := newStub(t, withBodyCap(func(w http.ResponseWriter, r *http.Request, n int) {
					switch {
					case route == "check":
						verdict(w, r, "allow", "")
					case n == 1:
						errorAnswer(w, r, http.StatusServiceUnavailable, "INTERNAL_ERROR", "try again")
					default:
						accepted(w, r)
					}
				}))
				client, logs := newClient(t, s.URL(), signalgate.WithLogRetryBaseMS(1))
				ev := fixtureEvent(t, c.Event, now, func(s string) string { return resolveFill(t, s) })

				before := time.Now()
				wantAttempts := 1
				if route == "check" {
					res, err := client.Check(ev)
					if err != nil || res.FailedOpen || res.CheckID != testCheckID {
						t.Fatalf("Check = (%+v, %v), want the stub's verdict", res, err)
					}
				} else {
					wantAttempts = 2
					client.Log(ev)
					if !waitFor(5*time.Second, func() bool { return s.count() == wantAttempts }) {
						t.Fatalf("the stub received %d attempts, want %d: %v", s.count(), wantAttempts, client.Metrics().Snapshot())
					}
				}
				after := time.Now()

				reqs := s.requests()
				if len(reqs) != wantAttempts {
					t.Fatalf("%d requests, want %d", len(reqs), wantAttempts)
				}
				path := f.Paths.Check
				if route == "log" {
					path = f.Paths.Log
				}
				for i, r := range reqs {
					if r.Method != http.MethodPost || r.Path != path {
						t.Errorf("attempt %d: %s %s, want POST %s", i+1, r.Method, r.Path, path)
					}
					checkHeaders(t, f, r.Header)
					checkWire(t, c.Wire, r.Body, now, before, after)
				}
				var wire struct {
					Envelope string `json:"envelope"`
				}
				if err := json.Unmarshal(c.Wire, &wire); err != nil {
					t.Fatal(err)
				}
				replaced := 0
				if wire.Envelope != "" && resolveFill(t, wire.Envelope) != ev.Envelope {
					replaced = 1
				}
				warned := 0
				for _, r := range logs.records() {
					if r.Level == slog.LevelWarn && strings.Contains(r.Msg, "was replaced by a fixed oversized one") {
						warned++
					}
				}
				if warned != replaced {
					t.Errorf("%d WARN lines of a replaced envelope, want %d", warned, replaced)
				}
				if route == "log" {
					if !bytes.Equal(reqs[0].Body, reqs[1].Body) {
						t.Errorf("the retry sent another body:\n%s\n%s", reqs[0].Body, reqs[1].Body)
					}
					if reqs[0].Header.Get("X-Request-Id") == reqs[1].Header.Get("X-Request-Id") {
						t.Errorf("the retry reused X-Request-Id %q", reqs[0].Header.Get("X-Request-Id"))
					}
				}
			})
		}
	}
}

// checkHeaders compares one request's headers with the fixture's.
func checkHeaders(t *testing.T, f requestsFixture, h http.Header) {
	t.Helper()
	for name, want := range f.Headers {
		got := h.Get(name)
		switch name {
		case "Authorization":
			if want != "Bearer $api_key" || got != "Bearer "+testAPIKey {
				t.Errorf("Authorization = %q, want %q with the client's key", got, want)
			}
		case "Content-Type":
			mt, _, err := mime.ParseMediaType(got)
			if err != nil || mt != want {
				t.Errorf("Content-Type = %q, want the media type %q", got, want)
			}
		case "User-Agent":
			// The fixture's value is the first product of the header; a
			// comment ("(go/<version>; <os>)") may follow it.
			product := strings.NewReplacer("$lang", "go", "$version", signalgate.Version).Replace(want)
			if got != product && !strings.HasPrefix(got, product+" ") {
				t.Errorf("User-Agent = %q, want the product %q first", got, product)
			}
		case "X-Request-Id":
			if want != "$request_id" || !requestIDPattern.MatchString(got) {
				t.Errorf("X-Request-Id = %q, want a fresh 1 to 64 characters of [A-Za-z0-9._-]", got)
			}
		default:
			t.Errorf("header %q: no rule in this test for the fixture's value %q", name, want)
		}
	}
	for _, name := range f.ForbiddenHeaders {
		if _, ok := h[http.CanonicalHeaderKey(name)]; ok {
			t.Errorf("forbidden header %s sent: %q", name, h.Get(name))
		}
	}
}

// checkWire compares a request body with the fixture's wire: "$now" is now
// in the client form, "$client_now" the client's own clock between before
// and after (within 5 s).
func checkWire(t *testing.T, wireRaw json.RawMessage, body []byte, now, before, after time.Time) {
	t.Helper()
	want, err := decodeNumbers(wireRaw)
	if err != nil {
		t.Fatalf("wire: %v", err)
	}
	got, err := decodeNumbers(body)
	if err != nil {
		t.Fatalf("the body is not one JSON value: %v\n%.300s", err, body)
	}
	wm, _ := want.(map[string]any)
	gm, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("the body is not an object: %.300s", body)
	}
	if env, ok := wm["envelope"].(string); ok {
		wm["envelope"] = resolveFill(t, env)
	}
	switch wm["timestamp"] {
	case "$now":
		wm["timestamp"] = now.Format(clientTimeLayout)
	case "$client_now":
		s, _ := gm["timestamp"].(string)
		ts, err := time.Parse(clientTimeLayout, s)
		if err != nil || ts.Format(clientTimeLayout) != s {
			t.Errorf("timestamp %q is not UTC RFC 3339 with three fractional digits and Z", s)
		} else if ts.Before(before.Add(-5*time.Second)) || ts.After(after.Add(5*time.Second)) {
			t.Errorf("timestamp %s is not the client's now (call between %s and %s)", s, before, after)
		}
		wm["timestamp"] = s
	}
	if err := jsonEqual("body", want, got); err != nil {
		t.Errorf("%.600v\n got: %.600s", err, body)
	}
}

// TestContract_Responses: every answer of responses.v1.json, served by the
// stub, gives the fixture's outcome: the result or the error of Check (twice,
// so a "once" warning is seen not to repeat), or the fate of a Log after
// Close, with the attempts, the WARN lines and the two counters, derived from
// the fixture's result.failed_open, log and reason. The log retry base is
// 1 ms (the attempt count is the default 3 retries); every other option is
// the default.
func TestContract_Responses(t *testing.T) {
	f := loadResponses(t)
	for _, c := range f.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			body := c.answerBody(t)
			if c.BodyBytes > 0 && len(body) != c.BodyBytes {
				t.Fatalf("answer of %d bytes, want %d", len(body), c.BodyBytes)
			}
			wantPath := "/v1/" + c.Route
			if c.Path != "" {
				wantPath = c.Path
			}
			s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
				if r.URL.Path != wantPath {
					t.Errorf("request to %s, want %s", r.URL.Path, wantPath)
				}
				answer(w, c.Status, c.Headers, body)
			})
			client, logs := newClient(t, s.URL()+c.prefix(t), signalgate.WithLogRetryBaseMS(1))
			m := client.Metrics()
			var errs []string
			switch c.Route {
			case "check":
				res, err := client.Check(sampleEvent())
				errs = append(errs, checkResultOutcome(c.Expect, f.Hint, res, err)...)
				errs = append(errs, failedOpenOutcome(c.Expect, 1, m)...)
				if c.Expect.Attempts != 0 && s.count() != c.Expect.Attempts {
					errs = append(errs, fmt.Sprintf("%d requests, want %d", s.count(), c.Expect.Attempts))
				}
				first := logs.count(slog.LevelWarn)
				res, err = client.Check(sampleEvent())
				for _, e := range checkResultOutcome(c.Expect, f.Hint, res, err) {
					errs = append(errs, "second call: "+e)
				}
				errs = append(errs, warnOutcome(c.Expect.Warn, first, logs.count(slog.LevelWarn))...)
			case "log":
				client.Log(sampleEvent())
				// A drop shows in its counter; a send, at the stub.
				attempts := max(c.Expect.Attempts, 1)
				if !waitFor(10*time.Second, func() bool {
					return dropped(m) > 0 || (c.Expect.Log == "sent" && s.count() >= attempts)
				}) {
					t.Fatalf("the log reached no outcome: %d requests, %v", s.count(), m.Snapshot())
				}
				if err := client.Close(2 * time.Second); err != nil {
					t.Fatal(err)
				}
				errs = append(errs, logOutcome(c.Expect, 1, m)...)
				if c.Expect.Attempts != 0 && s.count() != c.Expect.Attempts {
					errs = append(errs, fmt.Sprintf("%d requests, want %d", s.count(), c.Expect.Attempts))
				}
				n := logs.count(slog.LevelWarn)
				errs = append(errs, warnOutcome(c.Expect.Warn, n, n)...)
			default:
				t.Fatalf("unknown route %q", c.Route)
			}
			for _, e := range errs {
				t.Error(e)
			}
		})
	}
}

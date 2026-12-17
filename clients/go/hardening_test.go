package signalgate_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// The tests of this file pin the client's hardening guarantees: each runs
// the real transport against a local stub.

// One Custom map reused and changed across 200 Log calls: each event is
// encoded when Log is called, so the worker never reads the caller's map
// (the race detector reports nothing) and every delivered body carries the
// value the map held at its call.
func TestCustomMapReuseIsRaceFree(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { accepted(w, r) })
	client, _ := newClient(t, s.URL())
	custom := map[string]any{"n": 0, "nested": map[string]any{"n": 0}}
	for i := 0; i < 200; i++ {
		custom["n"] = i
		custom["nested"].(map[string]any)["n"] = i
		ev := sampleEvent()
		ev.Custom = custom
		client.Log(ev)
	}
	custom["n"] = -1
	_ = client.Close(10 * time.Second)

	seen := map[int]bool{}
	for _, r := range s.requests() {
		var body struct {
			Custom struct {
				N      int `json:"n"`
				Nested struct {
					N int `json:"n"`
				} `json:"nested"`
			} `json:"custom"`
		}
		if err := json.Unmarshal(r.Body, &body); err != nil {
			t.Fatal(err)
		}
		if body.Custom.N != body.Custom.Nested.N || seen[body.Custom.N] {
			t.Errorf("body %s: not the map as it was at one call", r.Body)
		}
		seen[body.Custom.N] = true
	}
	if len(seen) != 200 {
		t.Errorf("%d distinct values delivered, want 200", len(seen))
	}
}

// A redirect is never followed: for every redirect status, Check raises
// REDIRECT_REFUSED with the hint and Log drops the event as rejected, and the
// redirect's target (another server) receives nothing, so the bearer key is
// never forwarded.
func TestRedirectIsNeverFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		verdict(w, r, "block", "")
	}))
	defer other.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			answer(w, status, map[string]string{"Location": other.URL + r.URL.Path}, "")
		})
		client, _ := newClient(t, s.URL(), signalgate.WithLogRetryBaseMS(1))
		_, err := client.Check(sampleEvent())
		var se *signalgate.ServerError
		if !errors.As(err, &se) || se.StatusCode != status || se.Code != "REDIRECT_REFUSED" || se.Hint != signalgate.BaseURLHint {
			t.Errorf("%d: Check error = %v, want REDIRECT_REFUSED with the hint", status, err)
		}
		if se != nil && strings.Contains(se.Error(), other.URL) {
			t.Errorf("%d: the error repeats the redirect's target: %s", status, se.Error())
		}
		client.Log(sampleEvent())
		m := client.Metrics()
		if !waitFor(2*time.Second, func() bool { return dropped(m) == 1 }) {
			t.Fatalf("%d: the log was not dropped: %v", status, m.Snapshot())
		}
		if got := m.Get("log_dropped_total", labels("reason", "rejected")); got != 1 {
			t.Errorf("%d: log_dropped_total{rejected} = %d, want 1", status, got)
		}
		if s.count() != 2 {
			t.Errorf("%d: %d requests to the stub, want 2 (one check, one log, no retry)", status, s.count())
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the redirect target got %d requests, want none", n)
	}
}

// proxyChildEnv marks the child process of TestProxyFromEnvironment.
const proxyChildEnv = "SG_GO_CLIENT_PROXY_CHILD"

// The client honours HTTP_PROXY and NO_PROXY: a child test process (the
// standard library reads the variables once per process) built for a host
// that does not resolve reaches the server through the proxy given in
// HTTP_PROXY, and goes direct (failing open, the proxy unasked) when the
// host is in NO_PROXY.
func TestProxyFromEnvironment(t *testing.T) {
	if os.Getenv(proxyChildEnv) != "" {
		proxyChild()
		return
	}
	var proxied atomic.Int32
	var gotURI, gotAuth atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		gotURI.Store(r.RequestURI)
		gotAuth.Store(r.Header.Get("Authorization"))
		verdict(w, r, "block", "")
	}))
	defer proxy.Close()

	for _, tc := range []struct {
		name, noProxy, want string
		proxied             int32
	}{
		{"through HTTP_PROXY", "", "block", 1},
		{"NO_PROXY goes direct", "signalgate-proxy-test.invalid", "failed-open", 0},
	} {
		proxied.Store(0)
		cmd := exec.Command(os.Args[0], "-test.run=^TestProxyFromEnvironment$", "-test.count=1")
		cmd.Env = append(proxyFreeEnv(), proxyChildEnv+"=1", "HTTP_PROXY="+proxy.URL, "NO_PROXY="+tc.noProxy)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: child: %v\n%s", tc.name, err, out)
		}
		if !strings.Contains(string(out), "verdict="+tc.want+"\n") {
			t.Errorf("%s: child output %q, want verdict=%s", tc.name, out, tc.want)
		}
		if got := proxied.Load(); got != tc.proxied {
			t.Errorf("%s: the proxy got %d requests, want %d", tc.name, got, tc.proxied)
		}
	}
	if uri, _ := gotURI.Load().(string); uri != "http://signalgate-proxy-test.invalid:8080/v1/check" {
		t.Errorf("proxied request URI %q, want the absolute check URL", uri)
	}
	if auth, _ := gotAuth.Load().(string); auth != "Bearer "+testAPIKey {
		t.Errorf("proxied Authorization %q", auth)
	}
}

// proxyChild is the child of TestProxyFromEnvironment: one check, its
// outcome printed.
func proxyChild() {
	client, err := signalgate.New("http://signalgate-proxy-test.invalid:8080", testAPIKey, signalgate.WithCheckTimeoutMS(2000))
	if err != nil {
		fmt.Println("new:", err)
		os.Exit(2)
	}
	res, err := client.Check(sampleEvent())
	_ = client.Close(time.Second)
	switch {
	case err != nil:
		fmt.Println("error:", err)
	case res.FailedOpen:
		fmt.Println("verdict=failed-open")
	default:
		fmt.Printf("verdict=%s\n", res.Action)
	}
}

// proxyFreeEnv is the environment without any proxy variable.
func proxyFreeEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "REQUEST_METHOD":
			continue
		}
		env = append(env, kv)
	}
	return env
}

// The check deadline covers the answer's body: a server that sends a 200's
// headers and then dribbles the body, a byte every 20 ms, makes Check fail
// open as a timeout within the timeout plus a small margin.
func TestCheckDeadlineCoversTheBody(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true,"data":{"check_id":"`+testCheckID+`","action":"block"`)
		w.(http.Flusher).Flush()
		for i := 0; i < 200; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := io.WriteString(w, " "); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		_, _ = io.WriteString(w, "}}")
	})
	const timeout = 200 * time.Millisecond
	client, logs := newClient(t, s.URL(), signalgate.WithCheckTimeoutMS(int(timeout/time.Millisecond)))
	start := time.Now()
	res, err := client.Check(sampleEvent())
	elapsed := time.Since(start)
	if err != nil || !res.FailedOpen || res.IsBlock() {
		t.Fatalf("Check = (%+v, %v), want a failed-open allow", res, err)
	}
	if elapsed > timeout+150*time.Millisecond {
		t.Errorf("Check took %v with a %v timeout", elapsed, timeout)
	}
	assertFailedOpenType(t, logs, "TimeoutError")

	// A log attempt's timeout covers the body too; a 2xx counts as sent: one
	// attempt and no drop once Close has drained the queue.
	ls := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		w.WriteHeader(http.StatusAccepted)
		w.(http.Flusher).Flush()
		hold(r)
	})
	lc, _ := newClient(t, ls.URL(), signalgate.WithLogTimeoutMS(100))
	lc.Log(sampleEvent())
	if err := lc.Close(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	if m := lc.Metrics(); ls.count() != 1 || dropped(m) != 0 {
		t.Errorf("a 202 with a stalled body: %d log attempts and %v, want one attempt and no drop", ls.count(), m.Snapshot())
	}
}

// At most 64 KiB of an answer is read: an answer that never ends is cut at
// the cap at once (a 2xx is malformed and fails open; a 4xx raises with no
// code), instead of being read until the timeout.
func TestAnswerBodyIsCapped(t *testing.T) {
	endless := func(status int) func(http.ResponseWriter, *http.Request, int) {
		return func(w http.ResponseWriter, r *http.Request, _ int) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"ok":true,"data":{"check_id":"`+testCheckID+`","action":"block","pad":"`)
			chunk := strings.Repeat("x", 32<<10)
			for r.Context().Err() == nil {
				if _, err := io.WriteString(w, chunk); err != nil {
					return
				}
			}
		}
	}
	s := newStub(t, endless(http.StatusOK))
	client, logs := newClient(t, s.URL(), signalgate.WithCheckTimeoutMS(5000))
	start := time.Now()
	res, err := client.Check(sampleEvent())
	if err != nil || !res.FailedOpen {
		t.Fatalf("Check = (%+v, %v), want a failed-open allow", res, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Check took %v: the body was not cut at the cap", d)
	}
	assertFailedOpenType(t, logs, "MalformedResponse")

	s4 := newStub(t, endless(http.StatusBadRequest))
	c4, _ := newClient(t, s4.URL(), signalgate.WithCheckTimeoutMS(5000))
	_, err = c4.Check(sampleEvent())
	var se *signalgate.ServerError
	if !errors.As(err, &se) || se.StatusCode != 400 || se.Code != "" {
		t.Errorf("4xx over the cap: error = %v, want a *ServerError with no code", err)
	}

	tr := signalgate.NewHTTPTransport(testAPIKey, signalgate.UserAgent())
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := tr.Post(ctx, s.URL()+"/v1/check", []byte(`{}`), signalgate.PostOptions{RequestID: "rid-1"})
	if err != nil || !resp.Truncated || resp.Body != nil || resp.BodyErr != nil || resp.StatusCode != 200 {
		t.Errorf("transport answer = (status %d, truncated %v, %d body bytes, %v), want truncated with no body",
			resp.StatusCode, resp.Truncated, len(resp.Body), err)
	}
}

// The log backoff is interrupted by Close: an event waiting out a 10 s
// backoff is dropped as closed when Close's 200 ms deadline passes, Close
// returns in time, and no attempt follows.
func TestLogBackoffIsInterruptedByClose(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		errorAnswer(w, r, http.StatusServiceUnavailable, "INTERNAL_ERROR", "down")
	})
	client, _ := newClient(t, s.URL(), signalgate.WithLogRetryBaseMS(10000))
	client.Log(sampleEvent())
	if !waitFor(2*time.Second, func() bool { return s.count() == 1 }) {
		t.Fatal("no first attempt")
	}
	start := time.Now()
	_ = client.Close(200 * time.Millisecond)
	if d := time.Since(start); d > 200*time.Millisecond+300*time.Millisecond {
		t.Errorf("Close took %v with a 200 ms deadline", d)
	}
	m := client.Metrics()
	if got := m.Get("log_dropped_total", labels("reason", "closed")); got != 1 {
		t.Errorf("log_dropped_total{closed} = %d, want 1 (%v)", got, m.Snapshot())
	}
	if got := m.Get("log_dropped_total", labels("reason", "retry_exhausted")); got != 0 {
		t.Errorf("log_dropped_total{retry_exhausted} = %d, want 0", got)
	}
	time.Sleep(300 * time.Millisecond)
	if s.count() != 1 {
		t.Errorf("%d attempts, want no attempt after Close", s.count())
	}
}

// Close's deadline also aborts an attempt in flight: a server that never
// answers holds one event; Close(100 ms) returns in time and counts it as
// closed, with the queued rest.
func TestCloseAbortsTheAttemptInFlight(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { hold(r) })
	client, _ := newClient(t, s.URL(), signalgate.WithLogTimeoutMS(5000))
	for i := 0; i < 5; i++ {
		client.Log(sampleEvent())
	}
	if !waitFor(2*time.Second, func() bool { return s.count() == 1 }) {
		t.Fatal("no attempt in flight")
	}
	start := time.Now()
	_ = client.Close(100 * time.Millisecond)
	if d := time.Since(start); d > 100*time.Millisecond+300*time.Millisecond {
		t.Errorf("Close took %v with a 100 ms deadline", d)
	}
	m := client.Metrics()
	if got := m.Get("log_dropped_total", labels("reason", "closed")); got != 5 {
		t.Errorf("log_dropped_total{closed} = %d, want 5 (%v)", got, m.Snapshot())
	}
	if s.count() != 1 {
		t.Errorf("%d attempts, want 1", s.count())
	}
}

// CheckContext ends when the caller's context does: a cancel or a deadline
// returns at once with an error that wraps ctx.Err(), never a failed-open
// allow; an already-ended context sends nothing.
func TestCheckContextCancel(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { hold(r) })
	client, _ := newClient(t, s.URL())

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	res, err := client.CheckContext(ctx, sampleEvent())
	var ne *signalgate.NetworkError
	if !errors.As(err, &ne) || !errors.Is(err, context.Canceled) || res != (signalgate.CheckResult{}) {
		t.Errorf("cancelled: CheckContext = (%+v, %v), want a *NetworkError wrapping context.Canceled", res, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("cancelled: CheckContext took %v", d)
	}

	dctx, dcancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer dcancel()
	res, err = client.CheckContext(dctx, sampleEvent())
	var te *signalgate.TimeoutError
	if !errors.As(err, &te) || !errors.Is(err, context.DeadlineExceeded) || res.FailedOpen {
		t.Errorf("deadline: CheckContext = (%+v, %v), want a *TimeoutError wrapping context.DeadlineExceeded", res, err)
	}

	n := s.count()
	_, err = client.CheckContext(ctx, sampleEvent())
	if !errors.Is(err, context.Canceled) || s.count() != n {
		t.Errorf("ended context: error %v and %d new requests, want context.Canceled and none", err, s.count()-n)
	}
	if got := client.Metrics().Get("check_failed_open_total", nil); got != 0 {
		t.Errorf("check_failed_open_total = %d, want 0", got)
	}
}

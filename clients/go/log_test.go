package signalgate_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// Log returns fast: under 5 ms, and the event is delivered (the stub
// receives it).
func TestLogReturnsFast(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { accepted(w, r) })
	client, _ := newClient(t, s.URL())

	start := time.Now()
	client.Log(sampleEvent())
	if elapsed := time.Since(start); elapsed > 5*time.Millisecond {
		t.Errorf("Log took %v, want < 5ms (must not block the hot path)", elapsed)
	}
	if !waitFor(2*time.Second, func() bool { return s.count() == 1 }) {
		t.Fatalf("the stub never received the log, got %d requests", s.count())
	}
}

// Log retries a 5xx, then wins: first attempt 503, second 202; two attempts
// and no drop, the same body on both and a fresh X-Request-Id on each.
func TestLogRetriesOn5xxThenWins(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			errorAnswer(w, r, http.StatusServiceUnavailable, "UNAVAILABLE", "try again")
			return
		}
		accepted(w, r)
	})
	client, _ := newClient(t, s.URL(), signalgate.WithLogRetryBaseMS(1))
	m := client.Metrics()

	ev := sampleEvent()
	ev.Timestamp = time.Time{} // defaulted at enqueue: the retry must keep it
	client.Log(ev)
	if !waitFor(2*time.Second, func() bool { return s.count() == 2 }) {
		t.Fatalf("the stub received %d attempts, want 2", s.count())
	}
	if err := client.Close(time.Second); err != nil {
		t.Fatal(err)
	}
	if got := dropped(m); got != 0 {
		t.Errorf("%d drops, want the event sent by the retry: %v", got, m.Snapshot())
	}
	reqs := s.requests()
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2 (one retry)", len(reqs))
	}
	if !bytes.Equal(reqs[0].Body, reqs[1].Body) {
		t.Errorf("the retry changed the body:\n%s\n%s", reqs[0].Body, reqs[1].Body)
	}
	r0, r1 := reqs[0].Header.Get("X-Request-Id"), reqs[1].Header.Get("X-Request-Id")
	if r0 == "" || r1 == "" || r0 == r1 {
		t.Errorf("X-Request-Id %q then %q, want a fresh one per attempt", r0, r1)
	}
}

// A log 4xx is not retried: one attempt, log_dropped_total{reason=rejected}
// == 1 and a WARN naming the code.
func TestLog4xxNotRetried(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		errorAnswer(w, r, http.StatusUnprocessableEntity, "TIMESTAMP_OUT_OF_WINDOW", "timestamp is more than 10m0s away")
	})
	client, logs := newClient(t, s.URL(), signalgate.WithLogRetryBaseMS(1))
	m := client.Metrics()

	client.Log(sampleEvent())
	if !waitFor(2*time.Second, func() bool { return m.Get("log_dropped_total", labels("reason", "rejected")) == 1 }) {
		t.Fatalf("log_dropped_total{reason=rejected} never reached 1: %v", m.Snapshot())
	}
	_ = client.Close(time.Second)
	if got := s.count(); got != 1 {
		t.Errorf("requests = %d, want 1 (a 4xx is not retried)", got)
	}
	var warned bool
	for _, r := range logs.records() {
		if r.Level == slog.LevelWarn && r.Attrs["code"] == "TIMESTAMP_OUT_OF_WINDOW" && r.Attrs["status"] == "422" {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no WARN for the refused log: %+v", logs.records())
	}
}

// Queue-full drop: an over-capacity burst gives
// log_dropped_total{reason=queue_full} > 0, warned once.
func TestLogDropsWhenQueueFull(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { hold(r) })
	client, logs := newClient(t, s.URL(), signalgate.WithLogQueueCapacity(1))
	m := client.Metrics()

	for i := 0; i < 20; i++ {
		start := time.Now()
		client.Log(sampleEvent())
		if d := time.Since(start); d > 5*time.Millisecond {
			t.Errorf("Log %d took %v with a full queue", i, d)
		}
	}
	if got := m.Get("log_dropped_total", labels("reason", "queue_full")); got < 18 {
		t.Errorf("log_dropped_total{reason=queue_full} = %d, want at least 18", got)
	}
	if got := logs.count(slog.LevelWarn); got != 1 {
		t.Errorf("%d WARN lines, want one for the first queue-full drop", got)
	}
	_ = client.Close(100 * time.Millisecond)
}

// Close drains the queue within its deadline: after a burst of 100, the stub
// received all 100 and nothing was dropped.
func TestCloseDrainsTheQueue(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		time.Sleep(time.Millisecond)
		accepted(w, r)
	})
	client, _ := newClient(t, s.URL(), signalgate.WithLogQueueCapacity(200))
	m := client.Metrics()

	for i := 0; i < 100; i++ {
		client.Log(sampleEvent())
	}
	_ = client.Close(5 * time.Second)

	if got := dropped(m); got != 0 {
		t.Errorf("%d drops, want none (Close drains within its deadline): %v", got, m.Snapshot())
	}
	if got := s.count(); got != 100 {
		t.Errorf("requests = %d, want 100", got)
	}
}

// Log after Close drops the event as closed, without a request.
func TestLogAfterClose(t *testing.T) {
	s := newStub(t, checkOrLog)
	client, _ := newClient(t, s.URL())
	_ = client.Close(time.Second)
	client.Log(sampleEvent())
	if got := client.Metrics().Get("log_dropped_total", labels("reason", "closed")); got != 1 {
		t.Errorf(`log_dropped_total{reason="closed"} = %d, want 1`, got)
	}
	if s.count() != 0 {
		t.Errorf("%d requests after Close", s.count())
	}
}

// Close is idempotent and returns at once when nothing is queued.
func TestCloseIdempotent(t *testing.T) {
	s := newStub(t, checkOrLog)
	client, _ := newClient(t, s.URL())
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := client.Close(5 * time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Close took %v with an empty queue", d)
	}
}

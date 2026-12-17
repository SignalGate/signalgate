package signalgate_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// panicTransport is an injected Transport whose first Post panics (a failure
// no real transport has) and whose later ones answer 202.
type panicTransport struct{ calls atomic.Int32 }

func (p *panicTransport) Post(_ context.Context, _ string, _ []byte, _ signalgate.PostOptions) (signalgate.HTTPResponse, error) {
	if p.calls.Add(1) == 1 {
		panic("simulated transport panic")
	}
	return signalgate.HTTPResponse{StatusCode: http.StatusAccepted, Header: http.Header{}}, nil
}

func (p *panicTransport) Close() error { return nil }

// Worker robustness: a transport whose Post panics must not take the worker
// down, and the event it was sending must not vanish. The worker recovers
// and keeps draining, so the next event still reaches the transport (which
// answers it 202), and the panicked one is counted as log_dropped_total{reason=
// "retry_exhausted"}, the only drop.
func TestWorkerSurvivesPanicAndCountsJob(t *testing.T) {
	tr := &panicTransport{}
	client, _ := newClient(t, "http://localhost:8080", signalgate.WithTransport(tr), signalgate.WithLogRetryBaseMS(1))
	m := client.Metrics()

	client.Log(sampleEvent()) // Post panics
	client.Log(sampleEvent()) // must still be delivered

	if !waitFor(2*time.Second, func() bool { return tr.calls.Load() == 2 }) {
		t.Fatalf("the next event was never delivered; the worker died on the panic: %v", m.Snapshot())
	}
	_ = client.Close(2 * time.Second)

	if got := m.Get("log_dropped_total", labels("reason", "retry_exhausted")); got != 1 {
		t.Errorf(`log_dropped_total{reason="retry_exhausted"} = %d, want 1`, got)
	}
	if got := dropped(m); got != 1 {
		t.Errorf("%d drops after a panicking event, want only it (%v)", got, m.Snapshot())
	}
}

// An injected transport is not closed by Close; the client's own is.
func TestCloseLeavesAnInjectedTransportOpen(t *testing.T) {
	tr := &closeTransport{}
	client, _ := newClient(t, "http://localhost:8080", signalgate.WithTransport(tr))
	_ = client.Close(time.Second)
	if tr.closed.Load() {
		t.Errorf("Close closed the injected transport")
	}
}

type closeTransport struct{ closed atomic.Bool }

func (c *closeTransport) Post(context.Context, string, []byte, signalgate.PostOptions) (signalgate.HTTPResponse, error) {
	return signalgate.HTTPResponse{StatusCode: http.StatusAccepted, Header: http.Header{}}, nil
}
func (c *closeTransport) Close() error { c.closed.Store(true); return nil }

package signalgate

import (
	"context"
	"sync"
	"time"
)

// maxBackoff caps one retry wait, whatever the retry count and base.
const maxBackoff = time.Minute

// closeGrace is how long Close waits, after its deadline cancelled the work
// in flight, for the worker to finish the event in flight.
const closeGrace = 100 * time.Millisecond

// logWorker is the single goroutine that delivers the bounded log queue with
// retries. Each queued body was encoded by Log on the caller's goroutine and
// is sent unchanged on every attempt.
//
// Every accepted event ends exactly once by the time Close has returned: it
// is sent, or it is dropped and counted in
// log_dropped_total{reason=retry_exhausted|rejected|closed}.
type logWorker struct {
	transport     Transport
	url           string
	origin        string
	metrics       *Metrics
	maxRetries    int
	retryBase     time.Duration
	timeout       time.Duration
	logger        loggerFunc
	queueFullOnce sync.Once

	queue chan []byte
	done  chan struct{}

	// halt ends the work in flight: Close cancels it at its deadline, which
	// aborts an attempt and interrupts a backoff wait.
	halt       context.Context
	cancelHalt context.CancelFunc

	mu      sync.Mutex
	stopped bool
}

func newLogWorker(transport Transport, url, origin string, metrics *Metrics, capacity, maxRetries int,
	retryBase, timeout time.Duration, logger loggerFunc) *logWorker {
	halt, cancel := context.WithCancel(context.Background())
	w := &logWorker{
		transport:  transport,
		url:        url,
		origin:     origin,
		metrics:    metrics,
		maxRetries: maxRetries,
		retryBase:  retryBase,
		timeout:    timeout,
		logger:     logger,
		queue:      make(chan []byte, capacity),
		done:       make(chan struct{}),
		halt:       halt,
		cancelHalt: cancel,
	}
	go w.run()
	return w
}

// enqueue is the non-blocking send behind Client.Log: a full queue or a
// stopped worker drops at once.
func (w *logWorker) enqueue(body []byte) {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		w.drop("closed")
		return
	}
	select {
	case w.queue <- body:
		w.mu.Unlock()
	default:
		w.mu.Unlock()
		w.metrics.inc("log_dropped_total", map[string]string{"reason": "queue_full"})
		w.queueFullOnce.Do(func() {
			w.logger().Warn("signalgate: log dropped: the queue is full (warned once; every drop is counted in log_dropped_total)",
				"server", w.origin, "capacity", cap(w.queue))
		})
	}
}

// drop counts a drop for reason and logs it at DEBUG.
func (w *logWorker) drop(reason string) {
	w.metrics.inc("log_dropped_total", map[string]string{"reason": reason})
	w.logger().Debug("signalgate: log dropped", "server", w.origin, "reason", reason)
}

// run drains the queue until Close closes it. After Close's deadline every
// remaining event is counted as closed without being sent.
func (w *logWorker) run() {
	defer close(w.done)
	for body := range w.queue {
		if w.halt.Err() != nil {
			w.drop("closed")
			continue
		}
		w.deliverSafe(body)
	}
}

// deliverSafe keeps one failing event from taking the worker down: a panic
// (possible only in an injected Transport) is recovered and the event counted
// as retry_exhausted.
func (w *logWorker) deliverSafe(body []byte) {
	defer func() {
		if r := recover(); r != nil {
			w.metrics.inc("log_dropped_total", map[string]string{"reason": "retry_exhausted"})
			w.logger().Error("signalgate: log transport panicked", "server", w.origin, "panic", r)
		}
	}()
	w.deliver(body)
}

// deliver runs the attempts for one event: up to maxRetries+1, each with a
// fresh X-Request-Id and its own timeout, with an exponential backoff between
// them. Only network errors and 5xx answers are retried; a 3xx or 4xx is
// dropped at once as rejected, with a WARN.
func (w *logWorker) deliver(body []byte) {
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithTimeout(w.halt, w.timeout)
		requestID := newRequestID()
		resp, err := w.transport.Post(ctx, w.url, body, PostOptions{RequestID: requestID})
		cancel()
		if err == nil {
			switch {
			case resp.StatusCode/100 == 2:
				return
			case resp.StatusCode < 500:
				w.metrics.inc("log_dropped_total", map[string]string{"reason": "rejected"})
				se := serverError(resp)
				attrs := []any{"server", w.origin, "status", se.StatusCode, "code", se.Code, "error", se.Error()}
				if se.RequestID != "" {
					attrs = append(attrs, "request_id", se.RequestID)
				}
				w.logger().Warn("signalgate: log dropped: the server refused it", attrs...)
				return
			}
		} else if w.halt.Err() != nil {
			w.drop("closed")
			return
		}
		if attempt >= w.maxRetries {
			w.drop("retry_exhausted")
			return
		}
		w.logger().Debug("signalgate: log attempt failed; retrying", "server", w.origin, "attempt", attempt+1, "request_id", requestID)
		t := time.NewTimer(backoff(w.retryBase, attempt))
		select {
		case <-t.C:
		case <-w.halt.Done():
			t.Stop()
			w.drop("closed")
			return
		}
	}
}

// backoff is base × 2^attempt, capped at maxBackoff.
func backoff(base time.Duration, attempt int) time.Duration {
	d := base
	for i := 0; i < attempt && d < maxBackoff; i++ {
		d *= 2
	}
	if d > maxBackoff {
		d = maxBackoff
	}
	return d
}

// stop is the idempotent shutdown behind Client.Close: no new events are
// accepted; the worker keeps delivering (retries and backoff included) until
// the queue is empty or deadline has passed; then the attempt or backoff in
// flight is interrupted and every event left is counted as closed. stop
// returns within deadline plus closeGrace and leaves no timer running.
func (w *logWorker) stop(deadline time.Duration) {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	w.stopped = true
	close(w.queue)
	w.mu.Unlock()
	defer w.cancelHalt()

	t := time.NewTimer(deadline)
	select {
	case <-w.done:
		t.Stop()
		return
	case <-t.C:
	}
	w.cancelHalt()
	// The worker and this loop both receive from the closed queue; each
	// event is received, and counted, by exactly one of them.
	for range w.queue {
		w.drop("closed")
	}
	g := time.NewTimer(closeGrace)
	select {
	case <-w.done:
	case <-g.C:
	}
	g.Stop()
}

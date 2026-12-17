package signalgate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// Default configuration values, the same in the Go, Node and Python clients.
const (
	DefaultCheckTimeoutMS   = 3000
	DefaultLogTimeoutMS     = 1000
	DefaultLogQueueCapacity = 10000
	DefaultLogMaxRetries    = 3
	DefaultLogRetryBaseMS   = 200
	DefaultFailOpen         = true
)

// clientOptions is the internal config that Option funcs fill in.
type clientOptions struct {
	checkTimeoutMS   int
	logTimeoutMS     int
	logQueueCapacity int
	logMaxRetries    int
	logRetryBaseMS   int
	failOpen         bool
	transport        Transport
	logger           *slog.Logger
}

// Option configures a Client at construction. See the With* functions.
type Option func(*clientOptions)

// WithCheckTimeoutMS sets the deadline of one Check, the answer's body
// included (default 3000; at least 1).
func WithCheckTimeoutMS(ms int) Option { return func(o *clientOptions) { o.checkTimeoutMS = ms } }

// WithLogTimeoutMS sets the deadline of each log delivery attempt, the
// answer's body included (default 1000; at least 1).
func WithLogTimeoutMS(ms int) Option { return func(o *clientOptions) { o.logTimeoutMS = ms } }

// WithLogQueueCapacity sets the bounded log-queue size (default 10000; at
// least 1).
func WithLogQueueCapacity(n int) Option { return func(o *clientOptions) { o.logQueueCapacity = n } }

// WithLogMaxRetries sets the retries after the first log attempt (default 3,
// so 4 attempts; at least 0).
func WithLogMaxRetries(n int) Option { return func(o *clientOptions) { o.logMaxRetries = n } }

// WithLogRetryBaseMS sets the base of the exponential backoff between log
// attempts in ms (default 200, then 400 and 800; at least 0).
func WithLogRetryBaseMS(ms int) Option { return func(o *clientOptions) { o.logRetryBaseMS = ms } }

// WithFailOpen toggles fail-open for Check (default true). With false, Check
// returns the error instead of an allow.
func WithFailOpen(v bool) Option { return func(o *clientOptions) { o.failOpen = v } }

// WithTransport injects a Transport, chiefly so tests can substitute a fake
// for the network. The Client does not own an injected transport and does not
// close it.
func WithTransport(t Transport) Option { return func(o *clientOptions) { o.transport = t } }

// WithLogger sets the logger (default: slog.Default() at the time of each
// line). To silence the client, pass
// slog.New(slog.NewTextHandler(io.Discard, nil)).
func WithLogger(l *slog.Logger) Option { return func(o *clientOptions) { o.logger = l } }

// Client calls one SignalGate Open Source server. It is safe for concurrent
// use: construct one with New, share it, and Close it at shutdown to drain the
// queued Log events. The zero Client is not usable.
type Client struct {
	checkURL     string
	origin       string
	checkTimeout time.Duration
	logTimeout   time.Duration
	failOpen     bool
	logger       loggerFunc
	metrics      *Metrics
	transport    Transport
	ownsTrans    bool
	worker       *logWorker

	envelopeWarned onceSet
	actionWarned   onceSet
	replaceWarned  atomic.Bool

	closed atomic.Bool
}

// New constructs a Client for the SignalGate Open Source server at baseURL,
// for example "http://localhost:8080". baseURL is required: an absolute http
// or https URL without user info, query or fragment (a path prefix is kept).
// A baseURL that holds an "@" anywhere is refused; write an "@" of a path as
// %40.
// The client calls only baseURL + "/v1/check" and baseURL + "/v1/log".
//
// apiKey is the server's API key for your tenant (sent as Authorization:
// Bearer); it must be non-empty visible ASCII. Each timeout must be at least
// 1 ms, the retry count and base at least 0 and the queue capacity at least
// 1. An invalid configuration returns a *ConfigError, whose message never
// repeats the base URL or the key.
//
// New logs the server's scheme://host:port once at INFO and starts one
// goroutine for the log queue, so pair it with Close.
func New(baseURL, apiKey string, opts ...Option) (*Client, error) {
	ep, err := parseBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if apiKey == "" {
		return nil, &ConfigError{Message: "api_key must be a non-empty string"}
	}
	for i := 0; i < len(apiKey); i++ {
		if apiKey[i] <= ' ' || apiKey[i] > '~' {
			return nil, &ConfigError{Message: "api_key must be visible ASCII, with no space or control character"}
		}
	}

	o := &clientOptions{
		checkTimeoutMS:   DefaultCheckTimeoutMS,
		logTimeoutMS:     DefaultLogTimeoutMS,
		logQueueCapacity: DefaultLogQueueCapacity,
		logMaxRetries:    DefaultLogMaxRetries,
		logRetryBaseMS:   DefaultLogRetryBaseMS,
		failOpen:         DefaultFailOpen,
	}
	for _, opt := range opts {
		opt(o)
	}
	for _, n := range []struct {
		name  string
		value int
		min   int
	}{
		{"check_timeout_ms", o.checkTimeoutMS, 1},
		{"log_timeout_ms", o.logTimeoutMS, 1},
		{"log_queue_capacity", o.logQueueCapacity, 1},
		{"log_max_retries", o.logMaxRetries, 0},
		{"log_retry_base_ms", o.logRetryBaseMS, 0},
	} {
		if n.value < n.min {
			return nil, &ConfigError{Message: fmt.Sprintf("%s must be at least %d, got %d", n.name, n.min, n.value)}
		}
	}

	transport, owns := o.transport, false
	if transport == nil {
		transport, owns = NewHTTPTransport(apiKey, UserAgent()), true
	}
	logger := newLoggerFunc(o.logger)
	metrics := newMetrics()
	c := &Client{
		checkURL:     ep.check,
		origin:       ep.origin,
		checkTimeout: time.Duration(o.checkTimeoutMS) * time.Millisecond,
		logTimeout:   time.Duration(o.logTimeoutMS) * time.Millisecond,
		failOpen:     o.failOpen,
		logger:       logger,
		metrics:      metrics,
		transport:    transport,
		ownsTrans:    owns,
	}
	c.worker = newLogWorker(transport, ep.log, ep.origin, metrics, o.logQueueCapacity, o.logMaxRetries,
		time.Duration(o.logRetryBaseMS)*time.Millisecond, c.logTimeout, logger)
	logger().Info("signalgate: client ready", "server", ep.origin, "version", Version)
	return c, nil
}

// Check is CheckContext with context.Background().
func (c *Client) Check(ev Event) (CheckResult, error) {
	return c.CheckContext(context.Background(), ev)
}

// CheckContext is the synchronous gate: call it before the action you are
// gating and act on the verdict (only IsBlock blocks). It makes one attempt,
// never retried, within the check timeout (or ctx's deadline, if earlier).
//
// With fail-open on (the default), a timeout, no connection, a 5xx or a
// malformed 2xx returns an allow with FailedOpen set and a nil error, so an
// outage cannot block your traffic. A 3xx (never followed) or a 4xx returns a
// *ServerError: the request is wrong (a bad API key, a base URL that is not
// this server, a bad event), and the error says so; do not treat it as an
// allow. An event that cannot be sent returns a *ConfigError without a
// request.
//
// When ctx ends first, CheckContext returns at once with a *TimeoutError
// (deadline) or *NetworkError (cancel) that wraps ctx.Err(), never a
// failed-open allow: the caller stopped waiting, the server did not fail.
func (c *Client) CheckContext(ctx context.Context, ev Event) (CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.closed.Load() {
		return CheckResult{}, &ConfigError{Message: "client is closed"}
	}
	body, replaced, err := encodeEvent(ev, time.Now())
	if err != nil {
		return CheckResult{}, err
	}
	c.warnReplaced(replaced)
	if ctx.Err() != nil {
		return c.callerDone(ctx)
	}
	actx, cancel := context.WithTimeout(ctx, c.checkTimeout)
	defer cancel()
	requestID := newRequestID()
	resp, err := c.transport.Post(actx, c.checkURL, body, PostOptions{RequestID: requestID})
	if err != nil {
		if ctx.Err() != nil {
			return c.callerDone(ctx)
		}
		return c.failOpenOn(errType(err), err, "")
	}
	answerID := resp.Header.Get("X-Request-Id")
	switch {
	case resp.StatusCode >= 500:
		return c.failOpenOn("ServerError", serverError(resp), answerID)
	case resp.StatusCode >= 300: // a 3xx (never followed) or a 4xx
		return CheckResult{}, serverError(resp)
	}
	if resp.BodyErr != nil {
		if ctx.Err() != nil {
			return c.callerDone(ctx)
		}
		return c.failOpenOn(errType(resp.BodyErr), resp.BodyErr, answerID)
	}
	result, ok := parseVerdict(resp)
	if !ok {
		return c.failOpenOn("MalformedResponse", &ServerError{
			StatusCode: resp.StatusCode,
			Code:       "MALFORMED_RESPONSE",
			Message:    "the answer has no string action and check_id, or is longer than 64 KiB",
			RequestID:  answerID,
		}, answerID)
	}
	if result.EnvelopeError != "" {
		code := result.EnvelopeError
		if c.envelopeWarned.first(code) {
			c.logger().Warn("signalgate: check answered with an envelope_error; the verdict is the tenant's invalid_envelope_action or a stricter one from a rule on request fields (warned once per code)",
				"server", c.origin, "envelope_error", code, "request_id", answerID)
		}
	}
	if !knownAction(result.Action) && c.actionWarned.first(string(result.Action)) {
		c.logger().Warn("signalgate: check answered with an unknown action; it is passed through and does not block (warned once per action)",
			"server", c.origin, "action", string(result.Action), "request_id", answerID)
	}
	return result, nil
}

// callerDone is CheckContext's answer when ctx ended before the verdict.
func (c *Client) callerDone(ctx context.Context) (CheckResult, error) {
	cause := ctx.Err()
	if errors.Is(cause, context.DeadlineExceeded) {
		return CheckResult{}, &TimeoutError{Message: "the caller's context ended before the check finished: " + cause.Error(), err: cause}
	}
	return CheckResult{}, &NetworkError{Message: "the caller's context ended before the check finished: " + cause.Error(), err: cause}
}

// failOpenOn either makes up the failed-open allow (keeping the answer's
// request id), counts it and logs errType at DEBUG, or, with fail-open off,
// returns err.
func (c *Client) failOpenOn(errType string, err error, answerID string) (CheckResult, error) {
	if !c.failOpen {
		return CheckResult{}, err
	}
	c.metrics.inc("check_failed_open_total", nil)
	c.logger().Debug("signalgate: check failed open", "server", c.origin, "error_type", errType, "error", err.Error())
	return CheckResult{Action: ActionAllow, RequestID: answerID, FailedOpen: true}, nil
}

// errType is the type name of a transport error, as the DEBUG line's
// error_type shows it.
func errType(err error) string {
	var te *TimeoutError
	if errors.As(err, &te) {
		return "TimeoutError"
	}
	return "NetworkError"
}

// parseVerdict reads a 2xx check answer: {"data": {"check_id", "action",
// "processing_time_us"?, "envelope_error"?}} with unknown members ignored. It
// is malformed (ok false) when it is not one JSON object, has no data object,
// or lacks a string action or check_id, or was longer than MaxAnswerBytes.
func parseVerdict(resp HTTPResponse) (CheckResult, bool) {
	if resp.Truncated {
		return CheckResult{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(resp.Body))
	dec.UseNumber()
	var top map[string]any
	if err := dec.Decode(&top); err != nil {
		return CheckResult{}, false
	}
	if len(bytes.TrimSpace(resp.Body[dec.InputOffset():])) != 0 {
		return CheckResult{}, false // data after the object
	}
	data, _ := top["data"].(map[string]any)
	action, okAction := data["action"].(string)
	checkID, okID := data["check_id"].(string)
	if !okAction || !okID {
		return CheckResult{}, false
	}
	r := CheckResult{
		CheckID:   checkID,
		Action:    Action(action),
		RequestID: resp.Header.Get("X-Request-Id"),
	}
	if n, ok := data["processing_time_us"].(json.Number); ok {
		if v, err := n.Int64(); err == nil {
			r.ProcessingTimeUS = v
		}
	}
	r.EnvelopeError, _ = data["envelope_error"].(string)
	return r, true
}

// errorBody is the error answer of a SignalGate Open Source server.
type errorBody struct {
	Error *struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
		Details   []struct {
			Field   string `json:"field"`
			Issue   string `json:"issue"`
			Message string `json:"message"`
		} `json:"details"`
	} `json:"error"`
}

// serverError builds the *ServerError of a non-2xx answer. A 3xx is
// REDIRECT_REFUSED. A body that is not a SignalGate error (another kind of
// server, an unreadable body or one over MaxAnswerBytes) gives an empty Code.
// A 401, a 404 and a 3xx carry BaseURLHint.
func serverError(resp HTTPResponse) *ServerError {
	se := &ServerError{StatusCode: resp.StatusCode, RequestID: resp.Header.Get("X-Request-Id"), Details: []Detail{}}
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		se.Code = "REDIRECT_REFUSED"
		se.Message = fmt.Sprintf("the server answered %d, a redirect, which this client never follows (the API key is not sent to another URL)", resp.StatusCode)
	case resp.BodyErr == nil && !resp.Truncated:
		var b errorBody
		if json.Unmarshal(resp.Body, &b) == nil && b.Error != nil {
			se.Code = b.Error.Code
			se.Message = b.Error.Message
			if b.Error.RequestID != "" {
				se.RequestID = b.Error.RequestID
			}
			for _, d := range b.Error.Details {
				se.Details = append(se.Details, Detail{Field: d.Field, Issue: d.Issue, Message: d.Message})
			}
		}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound ||
		(resp.StatusCode >= 300 && resp.StatusCode < 400) {
		se.Hint = BaseURLHint
	}
	return se
}

// Log is the fire-and-forget telemetry call: call it after the action
// completes. It encodes the event on the caller's goroutine, enqueues it and
// returns at once; it never blocks, never panics and never returns an error.
// Each drop is counted in Metrics as log_dropped_total{reason}: queue_full,
// closed, retry_exhausted, rejected, invalid_event; a refused or unencodable
// event is also logged at WARN.
func (c *Client) Log(ev Event) {
	defer func() {
		if r := recover(); r != nil {
			c.metrics.inc("log_dropped_total", map[string]string{"reason": "invalid_event"})
			c.logger().Warn("signalgate: log dropped: the event cannot be sent", "server", c.origin, "panic", fmt.Sprint(r))
		}
	}()
	if c.closed.Load() {
		c.worker.drop("closed")
		return
	}
	body, replaced, err := encodeEvent(ev, time.Now())
	if err != nil {
		c.metrics.inc("log_dropped_total", map[string]string{"reason": "invalid_event"})
		c.logger().Warn("signalgate: log dropped: the event cannot be sent", "server", c.origin, "error", err.Error())
		return
	}
	c.warnReplaced(replaced)
	c.worker.enqueue(body)
}

// warnReplaced warns the first time encodeEvent replaced an envelope; the
// line never carries any part of the envelope.
func (c *Client) warnReplaced(replaced bool) {
	if replaced && c.replaceWarned.CompareAndSwap(false, true) {
		c.logger().Warn("signalgate: an envelope longer than the server accepts was replaced by a fixed oversized one, which the server answers as an invalid envelope (warned once)",
			"server", c.origin, "max_bytes", maxEnvelopeBytes)
	}
}

// Close shuts the client down: Log stops accepting events, the queued ones
// are delivered (retries included) until the queue is empty or deadline has
// passed, and then the attempt or backoff in flight is interrupted and every
// event left is counted as log_dropped_total{reason="closed"}. Close returns
// within deadline plus 100 ms. A deadline of 0 or less means five times the
// log timeout. Close is idempotent, and closes the transport only if the
// client owns it (see WithTransport). After Close, Check returns a
// *ConfigError.
func (c *Client) Close(deadline time.Duration) error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if deadline <= 0 {
		deadline = 5 * c.logTimeout
	}
	c.worker.stop(deadline)
	if c.ownsTrans {
		return c.transport.Close()
	}
	return nil
}

// Metrics returns the client's counters, for reading via Get or Snapshot.
func (c *Client) Metrics() *Metrics {
	return c.metrics
}

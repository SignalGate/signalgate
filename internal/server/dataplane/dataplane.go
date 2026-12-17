// Package dataplane serves the data listener (SIGNALGATE_ADDR): POST
// /v1/check and POST /v1/log for an integrator's backend, the browser
// collector at /v1/collector/<X.Y.Z>.js and /v1/collector.js, /healthz and
// /readyz, and a 404 API_VERSION_UNSUPPORTED for every /v0 path the
// listener does not route.
//
// /v1/check and /v1/log share one order (ARCHITECTURE 4.4): the API key and
// its tenant (internal/server/middleware), the body (64 KiB, a JSON object,
// the request fields checked and the ip canonical), the request timestamp
// against the outer window (422 before the envelope is opened), then the
// sgo1 envelope through internal/envelope. Only caller bugs are 4xx: a
// missing envelope and every failure to open one is a verdict with the
// tenant's invalid_envelope_action and the sanitised code in
// envelope_error. Only the rules whose every predicate names a request
// field still apply to it, and they can make that verdict stricter, never
// laxer. /v1/check answers the verdict with a fresh UUIDv7 check_id and
// sends the row to checks; /v1/log answers 202 and sends the row to
// events, the table the worker mines, with envelope_error and no
// fingerprint fields when the envelope did not open, except after a
// replay-guard refusal, which is counted and not stored.
package dataplane

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/sink"
)

// Opener opens an envelope for a tenant; *envelope.Opener implements it.
// Every failure is an *envelope.Error (envelope.CodeOf).
type Opener interface {
	Open(ctx context.Context, env string, t envelope.Tenant) (*envelope.Opened, error)
}

// Evaluator resolves the verdict of an event; *engine.Engine implements
// it.
type Evaluator interface {
	Evaluate(tenantID, method string, event *model.Event) (rule.Action, []engine.MatchedRule)
}

// ReadyState is the body of /readyz.
type ReadyState string

// The states of /readyz.
const (
	// Ready: Postgres answers at the expected schema version and the first
	// full rule sync succeeded.
	Ready ReadyState = "ok"
	// Degraded: ready, but the replay guard fails open (no Valkey, or
	// Valkey failing); still 200, so a proxy keeps the server.
	Degraded ReadyState = "degraded"
	// NotReady: 503.
	NotReady ReadyState = "not_ready"
)

// Readiness decides /readyz.
type Readiness interface {
	Ready(ctx context.Context) ReadyState
}

// Deps are the ports of the data plane; none may be nil (Shares and
// CollectorRequests excepted: nil makes a fresh one).
type Deps struct {
	Opener    Opener
	Evaluator Evaluator
	// Sink receives the checks and events rows (sink.Noop with
	// EVENT_SINK=none).
	Sink sink.Sink
	// Collector holds the embedded collector builds.
	Collector *browser.Bundle
	Readiness Readiness
	// Shares records the invalid-envelope share of /v1/check per tenant.
	Shares *EnvelopeShares
	// CollectorRequests records the collector scripts served over the
	// last 24 hours, by version label.
	CollectorRequests *CollectorRequests
}

// Config holds the data plane's settings.
type Config struct {
	// Version is the binary's version; the collector routes serve the
	// builds that version carries.
	Version string
	// OuterWindow is how far a request's own timestamp may be from the
	// server's clock; zero means DefaultOuterWindow.
	OuterWindow time.Duration
}

// DefaultOuterWindow is the outer window when Config.OuterWindow is zero.
const DefaultOuterWindow = 10 * time.Minute

// Handler serves the data-plane routes. It is safe for concurrent use.
type Handler struct {
	deps       Deps
	cfg        Config
	now        func() time.Time
	newCheckID func() (uuid.UUID, error)
}

// Option changes a Handler (test seams).
type Option func(*Handler)

// WithClock sets the clock of the request-timestamp window.
func WithClock(now func() time.Time) Option { return func(h *Handler) { h.now = now } }

// WithCheckIDs sets the check id generator (uuid.NewV7 by default).
func WithCheckIDs(f func() (uuid.UUID, error)) Option {
	return func(h *Handler) { h.newCheckID = f }
}

// New returns a Handler. It panics on a nil port: ports are never nil.
func New(deps Deps, cfg Config, opts ...Option) *Handler {
	if deps.Opener == nil || deps.Evaluator == nil || deps.Sink == nil || deps.Collector == nil || deps.Readiness == nil {
		panic("dataplane.New: every port is required (pass sink.Noop{} when nothing is stored)")
	}
	if deps.Shares == nil {
		deps.Shares = NewEnvelopeShares()
	}
	if deps.CollectorRequests == nil {
		deps.CollectorRequests = NewCollectorRequests()
	}
	if cfg.OuterWindow <= 0 {
		cfg.OuterWindow = DefaultOuterWindow
	}
	h := &Handler{deps: deps, cfg: cfg, now: time.Now, newCheckID: uuid.NewV7}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// Shares returns the per-tenant invalid-envelope counts (for the admin
// status).
func (h *Handler) Shares() *EnvelopeShares { return h.deps.Shares }

// CollectorRequests returns the collector scripts served over the last 24
// hours (for the admin status).
func (h *Handler) CollectorRequests() *CollectorRequests { return h.deps.CollectorRequests }

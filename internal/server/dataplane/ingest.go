package dataplane

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// CheckData is the data of a /v1/check answer. It never lists the matched
// rules or the tenant: an application that echoes it to a browser would
// give away a rule oracle (explain by check_id is admin-only).
type CheckData struct {
	// CheckID is the id the check row is stored under (a UUIDv7).
	CheckID uuid.UUID `json:"check_id"`
	// Action is allow, dry_run_block or block; only block blocks.
	Action rule.Action `json:"action"`
	// ProcessingTimeUS is the whole request's server time, in
	// microseconds.
	ProcessingTimeUS int64 `json:"processing_time_us"`
	// EnvelopeError is set when the envelope was missing or did not open:
	// one of the four public codes, INVALID_PAYLOAD or REQUEST_REJECTED.
	EnvelopeError string `json:"envelope_error,omitempty"`
}

// Check is POST /v1/check: a verdict for one request. The engine evaluates
// the tenant:method partition. When the envelope is missing or did not
// open, the event has no fingerprint field: only the matched rules whose
// every predicate names a request field (engine.MatchedRule.RequestOnly)
// are kept, and the verdict is the stricter of the tenant's
// invalid_envelope_action and the action those rules resolve to, so a
// request-field block still blocks and no rule lowers the tenant's action.
// A rule that also tests a fingerprint field is not applied then, since its
// missing predicates would match the empty event by accident. The answer
// carries a fresh UUIDv7 check_id, which the checks row is stored under
// with the verdict, the ids of the matched (or, after an envelope failure,
// the kept) rules, the processing time and the raw envelope code. Each
// answer is counted in check_requests_total{verdict} and its processing
// time recorded in check_latency_seconds.
func (h *Handler) Check(c *gin.Context) {
	start := middleware.StartedAt(c)
	if start.IsZero() {
		start = time.Now()
	}
	caller, req, ok := h.intake(c)
	if !ok {
		return
	}
	event, code, ok := h.assemble(c, caller, req)
	if !ok {
		return
	}
	checkID, err := h.newCheckID()
	if err != nil {
		slog.Error("check id", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("err", err.Error()))
		middleware.Abort(c, http.StatusInternalServerError, middleware.CodeInternalError, "internal error")
		return
	}

	action, matched := h.deps.Evaluator.Evaluate(caller.TenantID, req.Method, event)
	if code != "" {
		kept := make([]engine.MatchedRule, 0, len(matched))
		for _, m := range matched {
			if m.RequestOnly {
				kept = append(kept, m)
			}
		}
		matched = kept
		action = engine.Stricter(caller.InvalidEnvelopeAction, engine.ResolveAction(kept))
	}
	rules := make([]string, 0, len(matched))
	for _, m := range matched {
		rules = append(rules, m.RuleID)
	}
	// At least 1 µs: a real request always takes longer, and 0 would read
	// as "not measured".
	elapsed := max(time.Since(start).Microseconds(), 1)

	data := CheckData{CheckID: checkID, Action: action, ProcessingTimeUS: elapsed}
	if code != "" {
		data.EnvelopeError = envelope.PublicCode(code)
	}
	c.JSON(http.StatusOK, middleware.Response{OK: true, Data: data})

	event.Verdict = string(action)
	event.Rules = rules
	event.ProcessingTimeUS = elapsed
	event.CheckID = checkID
	h.deps.Sink.SendCheck(event)
	obs.M.CheckRequests.Inc(string(action))
	obs.M.CheckLatency.Observe(float64(elapsed) / 1e6)
	h.deps.Shares.Record(caller.TenantID, code != "")
}

// Log is POST /v1/log: one event for the miners, answered 202 {ok: true}
// whatever the envelope gave. Its row goes to events, with envelope_error
// and no fingerprint fields when the envelope was missing or did not open;
// a replay-guard refusal is counted (envelopes_rejected_total) and not
// stored, because a client's log retry resends the same envelope after a
// lost answer and the row would duplicate a real event.
func (h *Handler) Log(c *gin.Context) {
	caller, req, ok := h.intake(c)
	if !ok {
		return
	}
	event, code, ok := h.assemble(c, caller, req)
	if !ok {
		return
	}
	c.JSON(http.StatusAccepted, middleware.Response{OK: true})
	if code != "" && envelope.IsReplay(code) {
		return
	}
	h.deps.Sink.SendEvent(event)
}

// intake runs the steps before the envelope: the caller the middleware
// authenticated, the body (413, and 415 when it is not sent as JSON) and
// its fields (400) and the request timestamp (422). On a refusal it has answered and ok is false.
func (h *Handler) intake(c *gin.Context) (middleware.Caller, request, bool) {
	caller, ok := middleware.CallerFrom(c)
	if !ok {
		// The route was mounted without APIKeyAuth: a wiring bug.
		middleware.Abort(c, http.StatusInternalServerError, middleware.CodeInternalError, "internal error")
		return middleware.Caller{}, request{}, false
	}
	body, ok := middleware.ReadBody(c)
	if !ok {
		return middleware.Caller{}, request{}, false
	}
	req, details := parseRequest(body)
	if len(details) > 0 {
		middleware.Abort(c, http.StatusBadRequest, middleware.CodeValidationFailed, "the request body breaks the data-plane schema", details...)
		return middleware.Caller{}, request{}, false
	}
	if skew := h.now().Sub(req.At); skew > h.cfg.OuterWindow || skew < -h.cfg.OuterWindow {
		middleware.Abort(c, http.StatusUnprocessableEntity, middleware.CodeTimestampOutOfWindow,
			fmt.Sprintf("timestamp is more than %s away from the server's clock", h.cfg.OuterWindow))
		return middleware.Caller{}, request{}, false
	}
	return caller, req, true
}

// assemble builds the event from the request fields and opens the envelope
// for the caller's tenant. code is "" when the envelope opened (its fields
// are on the event), else the raw code, which is on the event as
// envelope_error and has gone to the log and to envelopes_rejected_total
// (counted by the opener). ok is false only when it answered 500.
func (h *Handler) assemble(c *gin.Context, caller middleware.Caller, req request) (*model.Event, string, bool) {
	event := &model.Event{
		IP:        req.IP,
		Method:    req.Method,
		TenantID:  caller.TenantID,
		Timestamp: req.Timestamp,
		UserID:    req.UserID,
		Custom:    req.Custom,
	}
	// The replay guard claims the nonce on this context's values but not
	// its cancellation: once the body is read, a client that hangs up
	// cancels the request context, and its retry of the same envelope must
	// still meet a claimed nonce.
	opened, err := h.deps.Opener.Open(c.Request.Context(), req.Envelope,
		envelope.Tenant{ID: caller.TenantID, CollectorID: caller.CollectorID})
	if err != nil {
		code := envelope.CodeOf(err)
		if code == "" {
			slog.Error("envelope open", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("err", err.Error()))
			middleware.Abort(c, http.StatusInternalServerError, middleware.CodeInternalError, "internal error")
			return nil, "", false
		}
		// The raw code and its reason (the error text never holds envelope
		// content) go on the request's access-log record, which is written
		// at INFO for every refusal, never sampled: one record per request.
		middleware.AddEnvelopeRefusal(c, code, envelope.Reason(code))
		event.EnvelopeError = code
		return event, code, true
	}
	if err := opened.Fields.Into(event); err != nil {
		slog.Error("envelope fields", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("err", err.Error()))
		middleware.Abort(c, http.StatusInternalServerError, middleware.CodeInternalError, "internal error")
		return nil, "", false
	}
	return event, "", true
}

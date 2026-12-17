package admin

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// NotYetVisibleFor is how long after the time in a check_id a check that is
// not found is answered 404 NOT_YET_VISIBLE (the sink writes checks in
// batches) rather than 404 NOT_FOUND.
const NotYetVisibleFor = 60 * time.Second

// Messages of explain.
const (
	msgCheckNotFound     = "check not found"
	msgCheckNotYet       = "the check is not visible yet: the event sink writes checks in batches; retry in a few seconds"
	msgExplainNoSink     = "explain reads the checks table in ClickHouse, and this server runs with EVENT_SINK=none, which stores no checks"
	msgExplainClickHouse = "explain could not read the checks table in ClickHouse (see the server log for this request id)"
)

// matchView is one rule a verdict matched: its id, its current definition
// (soft-deleted rules included, with deleted_at; null when the tenant has
// no rule with the id), and the values the event had for each field the
// rule tests (null for an absent field). Evaluate adds the action and
// priority the engine matched with; a check row stores only the ids.
type matchView struct {
	RuleID   string             `json:"rule_id"`
	Action   rule.Action        `json:"action,omitempty"`
	Priority *int               `json:"priority,omitempty"`
	Rule     *ruleView          `json:"rule"`
	Values   map[string]*string `json:"values"`
}

// matches builds the matchViews of ids from the rules' definitions and the
// event.
func matches(ids []string, defs []storage.StoredRule, ev *model.Event, now time.Time) []matchView {
	byID := make(map[string]storage.StoredRule, len(defs))
	for _, d := range defs {
		byID[d.ID] = d
	}
	out := make([]matchView, 0, len(ids))
	for _, id := range ids {
		m := matchView{RuleID: id, Values: map[string]*string{}}
		if d, ok := byID[id]; ok {
			v := viewRule(d, now)
			m.Rule = &v
			for field := range d.Predicates {
				if val, present := ev.FieldValue(field); present {
					m.Values[field] = &val
				} else {
					m.Values[field] = nil
				}
			}
		}
		out = append(out, m)
	}
	return out
}

// explainView is the data of explain.
type explainView struct {
	CheckID   string    `json:"check_id"`
	Timestamp time.Time `json:"timestamp"`
	Method    string    `json:"method"`
	UserID    string    `json:"user_id"`
	IP        string    `json:"ip"`
	// Verdict is the action the check answered.
	Verdict string `json:"verdict"`
	// EnvelopeError is the raw envelope code when the envelope was refused
	// (only the rules whose every predicate names a request field applied
	// then, and Matched lists those).
	EnvelopeError    string      `json:"envelope_error,omitempty"`
	ProcessingTimeUS int64       `json:"processing_time_us"`
	Matched          []matchView `json:"matched"`
}

// ExplainSlack widens explain's lower bound beyond the open's longest wait
// (envelope.NonceClaimTimeout): the RSA unwrap, the decryption and the
// scheduling between the window check and the check_id draw.
const ExplainSlack = 5 * time.Second

// ExplainBounds is the stored-timestamp span explain reads for a check_id
// whose time is at: [at − (window + envelope.NonceClaimTimeout +
// ExplainSlack), at + window], with window the outer window. The data
// plane accepts a request timestamp within window of its clock at intake,
// and draws the check_id only after the envelope opened (the nonce claim
// may take up to envelope.NonceClaimTimeout), so the check_id's time can be
// later than the intake instant by that gap: a request at the window's far
// past edge is still inside the bound. It never reads a later time than
// window ahead (the check_id is never drawn before the intake).
func ExplainBounds(at time.Time, window time.Duration) (from, to time.Time) {
	return at.Add(-(window + envelope.NonceClaimTimeout + ExplainSlack)), at.Add(window)
}

// parseCheckID reads a check_id: a UUIDv7 in its canonical text form (any
// letter case).
func parseCheckID(s string) (uuid.UUID, bool) {
	id, err := uuid.Parse(s)
	if err != nil || id.String() != strings.ToLower(s) || id.Version() != 7 || id.Variant() != uuid.RFC4122 {
		return uuid.Nil, false
	}
	return id, true
}

// checkIDTime is the time a UUIDv7 carries: its first 48 bits, Unix
// milliseconds.
func checkIDTime(id uuid.UUID) time.Time {
	var ms int64
	for _, b := range id[:6] {
		ms = ms<<8 | int64(b)
	}
	return time.UnixMilli(ms).UTC()
}

// Explain is GET …/checks/{check_id}: why a check got its verdict, from its
// one checks row. The time t inside the UUIDv7 bounds the ClickHouse read to
// timestamp in ExplainBounds(t, Config.OuterWindow), about t ± 10m
// (the stored timestamp is the integrator's request
// time, within that window of the server's at intake), so it reads one
// daily partition, two around midnight UTC.
// The answer carries the verdict, the envelope error if any, and each
// matched rule with its definition (rules soft-deleted since the check
// included, with deleted_at) and the field values the event had for it.
//
// A check_id that is not a UUIDv7 is 400 VALIDATION_FAILED. No row is 404
// NOT_YET_VISIBLE while t is less than NotYetVisibleFor ago (the sink
// writes in batches; retry), 404 NOT_FOUND after that. ClickHouse
// unreachable, or a server that stores no checks (EVENT_SINK=none), is 500
// INTERNAL_ERROR naming the cause. 404 when the tenant does not exist or
// was deleted.
func (h *Handler) Explain(c *gin.Context) {
	t, found := h.liveTenant(c)
	if !found {
		return
	}
	id, valid := parseCheckID(c.Param("check_id"))
	if !valid {
		validationFailed(c, "the path's check_id is not a check id",
			middleware.Detail{Field: "check_id", Issue: middleware.IssueInvalid, Message: "a check_id is the UUIDv7 /v1/check returned"})
		return
	}
	at := checkIDTime(id)
	from, to := ExplainBounds(at, h.cfg.OuterWindow)
	stored, err := h.deps.Checks.ReadCheck(c.Request.Context(), t.ID, id, from, to)
	switch {
	case errors.Is(err, sink.ErrNoCheckStore):
		middleware.Abort(c, http.StatusInternalServerError, middleware.CodeInternalError, msgExplainNoSink)
		return
	case errors.Is(err, sink.ErrCheckNotFound):
		if h.now().Sub(at) < NotYetVisibleFor {
			middleware.Abort(c, http.StatusNotFound, middleware.CodeNotYetVisible, msgCheckNotYet)
		} else {
			middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgCheckNotFound)
		}
		return
	case err != nil:
		logInternal(c, "read the check", err)
		middleware.Abort(c, http.StatusInternalServerError, middleware.CodeInternalError, msgExplainClickHouse)
		return
	}
	ev := &stored.Event
	defs, err := h.deps.Rules.Definitions(c.Request.Context(), t.ID, ev.Rules)
	if err != nil {
		internalError(c, "read the matched rules", err)
		return
	}
	ok(c, http.StatusOK, explainView{
		CheckID:          id.String(),
		Timestamp:        stored.At,
		Method:           ev.Method,
		UserID:           ev.UserID,
		IP:               ev.IP,
		Verdict:          ev.Verdict,
		EnvelopeError:    ev.EnvelopeError,
		ProcessingTimeUS: ev.ProcessingTimeUS,
		Matched:          matches(ev.Rules, defs, ev, h.now()),
	})
}

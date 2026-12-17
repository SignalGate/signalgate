package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// MaxUserIDLength bounds evaluate's user_id, in characters (the data
// plane's bound).
const MaxUserIDLength = 128

// evaluateBody is the body of POST …/evaluate: the request fields of a
// check, in plaintext, and the fingerprint fields by field-table name.
type evaluateBody struct {
	Method middleware.Optional[string] `json:"method"`
	UserID middleware.Optional[string] `json:"user_id"`
	IP     middleware.Optional[string] `json:"ip"`
	Fields map[string]json.RawMessage  `json:"fields"`
}

// evaluateView is the data of evaluate: the verdict the engine gives the
// fields now, and the rules it matched.
type evaluateView struct {
	Action  rule.Action `json:"action"`
	Matched []matchView `json:"matched"`
}

// decodeEvalFields checks the fingerprint fields the way the envelope opener
// checks an envelope's fp (a value of the row's type within its column's
// range) and returns them; every other name is refused, since the caller
// writes this body by hand.
func decodeEvalFields(raw map[string]json.RawMessage) (envelope.Fields, []middleware.Detail) {
	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}
	sort.Strings(names)
	out := envelope.Fields{}
	var details []middleware.Detail
	for _, name := range names {
		field := "fields." + name
		if !fields.IsField(name) {
			msg := fmt.Sprintf("%q is not a field of the field table (GET /admin/v1/schema/fields lists them)", name)
			if fields.IsPredicateField(name) {
				msg = fmt.Sprintf("%s is a request field: send it at the top level of the body", name)
			}
			details = append(details, middleware.Detail{Field: field, Issue: middleware.IssueUnknownField, Message: msg})
			continue
		}
		one, err := json.Marshal(map[string]json.RawMessage{name: raw[name]})
		if err != nil {
			details = append(details, middleware.Detail{Field: field, Issue: middleware.IssueInvalid, Message: "not valid JSON"})
			continue
		}
		got, _, err := envelope.DecodeFields(one)
		if err != nil {
			// The opener's text: "<code>: fp field <name> must be …", never
			// the value.
			msg := err.Error()
			if _, rest, cut := strings.Cut(msg, ": "); cut {
				msg = strings.TrimPrefix(rest, "fp ")
			}
			details = append(details, middleware.Detail{Field: field, Issue: middleware.IssueInvalid, Message: msg})
			continue
		}
		for k, v := range got {
			out[k] = v
		}
	}
	return out, details
}

// Evaluate is POST …/evaluate {method, user_id?, ip?, fields?}: the verdict
// the engine gives these plaintext fields now, as /v1/check would for an
// envelope that opened with them, and the rules it matched (with their
// action and priority, their definitions and the values they tested).
// Nothing is stored, counted or published. ip follows the data plane's rule
// (one IP literal without a zone, canonicalised); fields holds fingerprint
// fields by field-table name, each a value of the field's type within its
// column's range. 404 when the tenant does not exist or was deleted.
func (h *Handler) Evaluate(c *gin.Context) {
	t, found := h.liveTenant(c)
	if !found {
		return
	}
	var body evaluateBody
	if !middleware.DecodeJSON(c, &body) {
		return
	}
	var details []middleware.Detail
	details = checkMethod(details, "method", body.Method)
	ev := model.Event{TenantID: t.ID, Method: body.Method.Value}
	switch {
	case body.UserID.Null:
		details = append(details, middleware.Detail{Field: "user_id", Issue: middleware.IssueInvalid, Message: "user_id is a string"})
	case utf8.RuneCountInString(body.UserID.Value) > MaxUserIDLength:
		details = append(details, middleware.Detail{Field: "user_id", Issue: middleware.IssueOutOfRange,
			Message: fmt.Sprintf("user_id is at most %d characters", MaxUserIDLength)})
	default:
		ev.UserID = body.UserID.Value
	}
	if body.IP.Set {
		ip, err := canonicalIP(body.IP.Value)
		if body.IP.Null || err != nil {
			details = append(details, middleware.Detail{Field: "ip", Issue: middleware.IssueInvalid, Message: "ip is one IPv4 or IPv6 literal without a zone"})
		}
		ev.IP = ip
	}
	fp, fieldDetails := decodeEvalFields(body.Fields)
	details = append(details, fieldDetails...)
	if len(details) > 0 {
		validationFailed(c, "the fields are not valid", details...)
		return
	}
	if err := fp.Into(&ev); err != nil {
		internalError(c, "assemble the event", err)
		return
	}
	action, matched := h.deps.Engine.Evaluate(t.ID, ev.Method, &ev)
	ids := make([]string, len(matched))
	for i, m := range matched {
		ids[i] = m.RuleID
	}
	defs, err := h.deps.Rules.Definitions(c.Request.Context(), t.ID, ids)
	if err != nil {
		internalError(c, "read the matched rules", err)
		return
	}
	views := matches(ids, defs, &ev, h.now())
	for i, m := range matched {
		views[i].Action = m.Action
		p := m.Priority
		views[i].Priority = &p
	}
	ok(c, http.StatusOK, evaluateView{Action: action, Matched: views})
}

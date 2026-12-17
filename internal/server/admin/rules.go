package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// Bounds and defaults of a manual rule (the rule schemas of docs/api/openapi.yaml).
const (
	// DefaultManualRulePriority is a manual rule's priority when the create
	// leaves it out: above a flow's default (20), so a manual allow
	// overrides the flow's block.
	DefaultManualRulePriority = rule.DefaultManualPriority
	// MaxInValues bounds the values of an in predicate.
	MaxInValues = 1000
	// MaxDescriptionLength bounds a manual rule's description, in
	// characters.
	MaxDescriptionLength = 1024
	// MaxMethodLength bounds a rule's method, in characters (the data
	// plane's bound on the request method).
	MaxMethodLength = flowspec.MaxMethodLength
)

// Messages of the rule routes.
const (
	msgRuleNotFound     = "rule not found"
	msgRuleAutoReadonly = "the rule was mined by a flow and is read-only: the flow's next run would overwrite a change. " +
		"To override it, add a manual allow rule with a higher priority; to remove it, pause or delete the flow"
)

// apiPredicate is a predicate in the rules API's shape:
// {"operator":"in","values":[…]}, {"operator":"missing"}, or
// {"operator":<op>,"value":"…"} for equal, prefix, mask, regex, gt and lt.
type apiPredicate struct {
	Operator rule.Operator `json:"operator"`
	Value    *string       `json:"value,omitempty"`
	Values   []string      `json:"values,omitempty"`
}

// viewPredicate turns a stored predicate into the API shape. A stored in
// value that does not parse (the engine drops such a rule) is shown as it
// is stored, in value.
func viewPredicate(p rule.Predicate) apiPredicate {
	switch p.Operator {
	case rule.OpMissing:
		return apiPredicate{Operator: p.Operator}
	case rule.OpIn:
		if values, err := rule.ParseInValues(p.Value); err == nil {
			return apiPredicate{Operator: p.Operator, Values: values}
		}
	}
	v := p.Value
	return apiPredicate{Operator: p.Operator, Value: &v}
}

// ruleView is a rule as the rules API, explain, evaluate and the export
// show it.
type ruleView struct {
	ID         string                  `json:"id"`
	Type       string                  `json:"type"`
	Method     string                  `json:"method"`
	Predicates map[string]apiPredicate `json:"predicates"`
	Action     rule.Action             `json:"action"`
	Priority   int                     `json:"priority"`
	Enabled    bool                    `json:"enabled"`
	// Active: enabled, not expired and not deleted (the engine matches
	// it).
	Active      bool       `json:"active"`
	Description string     `json:"description"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	// SourceFlow names the flow that mined an auto rule.
	SourceFlow string     `json:"source_flow,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	DeletedAt  *time.Time `json:"deleted_at,omitempty"`
}

// viewRule returns the API view of a stored rule at now.
func viewRule(r storage.StoredRule, now time.Time) ruleView {
	preds := make(map[string]apiPredicate, len(r.Predicates))
	for f, p := range r.Predicates {
		preds[f] = viewPredicate(p)
	}
	return ruleView{
		ID:          r.ID,
		Type:        r.RuleType,
		Method:      r.Method,
		Predicates:  preds,
		Action:      r.Action,
		Priority:    r.Priority,
		Enabled:     r.Enabled,
		Active:      r.Enabled && r.DeletedAt == nil && (r.ExpirationTime == nil || r.ExpirationTime.After(now)),
		Description: r.Description,
		ExpiresAt:   r.ExpirationTime,
		SourceFlow:  r.SourceFlow,
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
		DeletedAt:   r.DeletedAt,
	}
}

func rulePosition(r storage.StoredRule) storage.Position {
	return storage.Position{CreatedAt: r.CreatedAt, ID: r.ID}
}

// checkMethod adds the detail of a bad method: required, at most
// MaxMethodLength characters, no surrounding white space and no control
// character.
func checkMethod(details []middleware.Detail, field string, m middleware.Optional[string]) []middleware.Detail {
	switch {
	case m.Null:
		return append(details, middleware.Detail{Field: field, Issue: middleware.IssueInvalid, Message: field + " is a string"})
	case !m.Set || m.Value == "":
		return append(details, middleware.Detail{Field: field, Issue: middleware.IssueRequired, Message: field + " is required"})
	case strings.TrimSpace(m.Value) != m.Value || strings.IndexFunc(m.Value, unicode.IsControl) >= 0:
		return append(details, middleware.Detail{Field: field, Issue: middleware.IssueInvalid,
			Message: field + " must not start or end with white space or hold a control character"})
	case utf8.RuneCountInString(m.Value) > MaxMethodLength:
		return append(details, middleware.Detail{Field: field, Issue: middleware.IssueOutOfRange,
			Message: fmt.Sprintf("%s is at most %d characters", field, MaxMethodLength)})
	}
	return details
}

// checkPriority adds the detail of a bad priority: a manual rule's bounds,
// rule.MinManualPriority to rule.MaxManualPriority (0 to 10000), wider than
// a flow's (0 to 1000), so a manual allow can outrank every auto rule.
func checkPriority(details []middleware.Detail, p middleware.Optional[int]) []middleware.Detail {
	switch {
	case p.Null:
		return append(details, middleware.Detail{Field: "priority", Issue: middleware.IssueInvalid, Message: "priority is a whole number"})
	case p.Value < rule.MinManualPriority || p.Value > rule.MaxManualPriority:
		return append(details, middleware.Detail{Field: "priority", Issue: middleware.IssueOutOfRange,
			Message: fmt.Sprintf("a manual rule's priority is from %d to %d (a flow's is %d to %d)",
				rule.MinManualPriority, rule.MaxManualPriority, flowspec.MinPriority, flowspec.MaxPriority)})
	}
	return details
}

// checkRuleAction adds the detail of a bad action (allow, dry_run_block or
// block).
func checkRuleAction(details []middleware.Detail, a middleware.Optional[string], required bool) ([]middleware.Detail, rule.Action) {
	act := rule.Action(a.Value)
	switch {
	case !a.Set && required:
		return append(details, middleware.Detail{Field: "action", Issue: middleware.IssueRequired, Message: "action is required"}), act
	case a.Null || !act.Valid():
		return append(details, middleware.Detail{Field: "action", Issue: middleware.IssueInvalid,
			Message: "action is one of allow, dry_run_block, block"}), act
	}
	return details, act
}

// checkDescription adds the detail of a bad description: required, at most
// MaxDescriptionLength characters, no NUL.
func checkDescription(details []middleware.Detail, d middleware.Optional[string]) []middleware.Detail {
	switch {
	case d.Null:
		return append(details, middleware.Detail{Field: "description", Issue: middleware.IssueInvalid, Message: "description is a string"})
	case !d.Set || d.Value == "":
		return append(details, middleware.Detail{Field: "description", Issue: middleware.IssueRequired, Message: "description is required: say why the rule exists"})
	case strings.ContainsRune(d.Value, 0):
		return append(details, middleware.Detail{Field: "description", Issue: middleware.IssueInvalid, Message: "description must not hold a NUL character"})
	case utf8.RuneCountInString(d.Value) > MaxDescriptionLength:
		return append(details, middleware.Detail{Field: "description", Issue: middleware.IssueOutOfRange,
			Message: fmt.Sprintf("description is at most %d characters", MaxDescriptionLength)})
	}
	return details
}

// checkExpiresAt parses an expires_at member: an RFC 3339 time after now
// (UTC). nil means none (absent or null).
func checkExpiresAt(details []middleware.Detail, e middleware.Optional[string], now time.Time) ([]middleware.Detail, *time.Time) {
	if !e.Set || e.Null {
		return details, nil
	}
	at, err := time.Parse(time.RFC3339, e.Value)
	switch {
	case err != nil:
		return append(details, middleware.Detail{Field: "expires_at", Issue: middleware.IssueInvalid,
			Message: "expires_at is an RFC 3339 time such as 2030-01-31T12:00:00Z"}), nil
	case !at.After(now):
		return append(details, middleware.Detail{Field: "expires_at", Issue: middleware.IssueOutOfRange,
			Message: "expires_at must be in the future"}), nil
	}
	at = at.UTC()
	return details, &at
}

// predicateField is the detail field of a predicate.
func predicateField(name string) string { return "predicates." + name }

// parsePredicates reads the predicates of a manual rule in the API's shape
// and returns them in their stored form, canonicalised: an ip value of equal
// and in is the canonical address (unmapped, as netip writes it), a mask is
// its masked prefix with an IPv4-mapped prefix written as IPv4, and an in
// list is the compact JSON array of its deduplicated values. Every
// predicate must name a field of the field table or a request field and
// compile in the engine. The details name each predicate that does not.
func parsePredicates(raw map[string]json.RawMessage) (map[string]rule.Predicate, []middleware.Detail) {
	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make(map[string]rule.Predicate, len(raw))
	var details []middleware.Detail
	for _, name := range names {
		p, d := parsePredicate(name, raw[name])
		if d != nil {
			details = append(details, *d)
			continue
		}
		out[name] = p
	}
	return out, details
}

// parsePredicate reads one predicate; a non-nil detail says what is wrong.
func parsePredicate(name string, raw json.RawMessage) (rule.Predicate, *middleware.Detail) {
	field := predicateField(name)
	bad := func(issue, format string, args ...any) (rule.Predicate, *middleware.Detail) {
		return rule.Predicate{}, &middleware.Detail{Field: field, Issue: issue, Message: fmt.Sprintf(format, args...)}
	}
	if !fields.IsPredicateField(name) {
		return bad(middleware.IssueUnknownField, "%q is not a field of the field table or a request field (ip, method, tenant_id, user_id)", name)
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || members == nil {
		return bad(middleware.IssueInvalid, `a predicate is an object such as {"operator":"equal","value":"…"}`)
	}
	for k := range members {
		if k != "operator" && k != "value" && k != "values" {
			return bad(middleware.IssueInvalid, "a predicate has the members operator, value (or values for in); %q is none of them", k)
		}
	}
	var op rule.Operator
	if json.Unmarshal(members["operator"], &op) != nil || op == "" {
		return bad(middleware.IssueInvalid, "operator is required: one of %s", operatorList())
	}
	known := false
	for _, o := range rule.Operators() {
		known = known || o == op
	}
	if !known {
		return bad(middleware.IssueInvalid, "operator %q is not one of %s", op, operatorList())
	}
	rawValue, hasValue := members["value"]
	rawValues, hasValues := members["values"]

	var p rule.Predicate
	switch op {
	case rule.OpMissing:
		if hasValue || hasValues {
			return bad(middleware.IssueInvalid, `missing takes no value: send {"operator":"missing"}`)
		}
		p = rule.Predicate{Operator: op}
	case rule.OpIn:
		if hasValue || !hasValues {
			return bad(middleware.IssueInvalid, `in takes values, an array of strings: {"operator":"in","values":["a","b"]}`)
		}
		var values []string
		if json.Unmarshal(rawValues, &values) != nil || values == nil {
			return bad(middleware.IssueInvalid, "values is an array of strings")
		}
		if len(values) == 0 || len(values) > MaxInValues {
			return bad(middleware.IssueOutOfRange, "in takes 1 to %d values (got %d)", MaxInValues, len(values))
		}
		for i, v := range values {
			if v == "" {
				return bad(middleware.IssueInvalid, "value %d is empty (an absent value is the operator missing)", i)
			}
			if strings.ContainsRune(v, 0) {
				return bad(middleware.IssueInvalid, "value %d holds a NUL character", i)
			}
			if name == "ip" {
				ip, err := canonicalIP(v)
				if err != nil {
					return bad(middleware.IssueInvalid, "value %d: %v", i, err)
				}
				values[i] = ip
			}
		}
		stored, err := rule.FormatInValues(values)
		if err != nil {
			return bad(middleware.IssueInvalid, "%v", err)
		}
		p = rule.Predicate{Operator: op, Value: stored}
	default:
		if hasValues || !hasValue {
			return bad(middleware.IssueInvalid, `%s takes value, a string: {"operator":%q,"value":"…"}`, op, op)
		}
		var v string
		if json.Unmarshal(rawValue, &v) != nil {
			return bad(middleware.IssueInvalid, "value is a string")
		}
		if v == "" {
			return bad(middleware.IssueInvalid, "value is empty (an absent value is the operator missing)")
		}
		if strings.ContainsRune(v, 0) {
			return bad(middleware.IssueInvalid, "value holds a NUL character")
		}
		switch {
		case op == rule.OpMask:
			prefix, err := canonicalPrefix(v)
			if err != nil {
				return bad(middleware.IssueInvalid, "%v", err)
			}
			v = prefix
		case op == rule.OpEqual && name == "ip":
			ip, err := canonicalIP(v)
			if err != nil {
				return bad(middleware.IssueInvalid, "%v", err)
			}
			v = ip
		}
		p = rule.Predicate{Operator: op, Value: v}
	}
	// The engine's own compile (rule.ParsePredicate inside): a regex that
	// is not RE2, a threshold that is not a finite number.
	if _, err := engine.CompilePredicate(p.Operator, p.Value); err != nil {
		var ie *rule.InvalidError
		if errors.As(err, &ie) && ie.Err != nil {
			return bad(middleware.IssueInvalid, "%s: %v", ie.Reason, ie.Err)
		}
		return bad(middleware.IssueInvalid, "%v", err)
	}
	return p, nil
}

// operatorList names the operators for a message.
func operatorList() string {
	names := make([]string, 0, len(rule.Operators()))
	for _, o := range rule.Operators() {
		names = append(names, string(o))
	}
	return strings.Join(names, ", ")
}

// canonicalIP is the request ip's rule (ARCHITECTURE 3.12): exactly one IP
// literal without a zone, unmapped, in netip's form.
func canonicalIP(s string) (string, error) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("%q is not one IPv4 or IPv6 literal", s)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("%q carries an IPv6 zone", s)
	}
	return addr.Unmap().String(), nil
}

// canonicalPrefix is a mask's value: a CIDR prefix (no zone), masked, and
// an IPv4-mapped IPv6 prefix of at least 96 bits written as the IPv4 prefix
// it covers, so one rule covers both forms of an address.
func canonicalPrefix(s string) (string, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("%q is not a CIDR prefix such as 192.0.2.0/24", s)
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked().String(), nil
}

// createRuleBody is the body of POST …/rules.
type createRuleBody struct {
	Method      middleware.Optional[string]                     `json:"method"`
	Predicates  middleware.Optional[map[string]json.RawMessage] `json:"predicates"`
	Action      middleware.Optional[string]                     `json:"action"`
	Priority    middleware.Optional[int]                        `json:"priority"`
	ExpiresAt   middleware.Optional[string]                     `json:"expires_at"`
	Description middleware.Optional[string]                     `json:"description"`
}

// answerRuleDetails answers the details of a refused rule body: 400
// INVALID_PREDICATE when only predicates are wrong, VALIDATION_FAILED
// otherwise (with every detail).
func answerRuleDetails(c *gin.Context, details, predicateDetails []middleware.Detail) {
	if len(details) == 0 {
		middleware.Abort(c, http.StatusBadRequest, middleware.CodeInvalidPredicate,
			"a predicate is not one the rules API takes", predicateDetails...)
		return
	}
	validationFailed(c, "the rule is not valid", append(details, predicateDetails...)...)
}

// CreateRule is POST …/rules {method, predicates: {<field>: PRED}, action,
// priority?, expires_at?, description}: 201 with the new manual rule,
// enabled. priority defaults to DefaultManualRulePriority (100) and is from
// 0 to 10000 (rule.MaxManualPriority, above every flow's 0 to 1000);
// expires_at is an RFC 3339 time in the future (absent or null:
// never), stored as expiration_time and checked by the engine at match
// time. A predicate in another shape, on an unknown field, or one that does
// not compile in the engine is 400 INVALID_PREDICATE; other bad members are
// 400 VALIDATION_FAILED. 404 when the tenant does not exist or was deleted.
// tenant:method is published so the servers reload the partition at once.
func (h *Handler) CreateRule(c *gin.Context) {
	tenantID, valid := pathTenant(c)
	if !valid {
		return
	}
	var body createRuleBody
	if !middleware.DecodeJSON(c, &body) {
		return
	}
	var details, predDetails []middleware.Detail
	details = checkMethod(details, "method", body.Method)
	var preds map[string]rule.Predicate
	switch {
	case body.Predicates.Null:
		details = append(details, middleware.Detail{Field: "predicates", Issue: middleware.IssueInvalid, Message: "predicates is an object of field: predicate"})
	case !body.Predicates.Set || len(body.Predicates.Value) == 0:
		details = append(details, middleware.Detail{Field: "predicates", Issue: middleware.IssueRequired,
			Message: `a rule has at least one predicate, such as {"ip":{"operator":"equal","value":"192.0.2.4"}}`})
	default:
		preds, predDetails = parsePredicates(body.Predicates.Value)
	}
	details, action := checkRuleAction(details, body.Action, true)
	priority := DefaultManualRulePriority
	if body.Priority.Set {
		details = checkPriority(details, body.Priority)
		priority = body.Priority.Value
	}
	var expiresAt *time.Time
	details, expiresAt = checkExpiresAt(details, body.ExpiresAt, h.now())
	details = checkDescription(details, body.Description)
	if len(details) > 0 || len(predDetails) > 0 {
		answerRuleDetails(c, details, predDetails)
		return
	}
	created, err := h.deps.Rules.Create(c.Request.Context(), tenantID, storage.ManualRule{
		Method: body.Method.Value, Predicates: preds, Action: action, Priority: priority, Enabled: true,
		ExpiresAt: expiresAt, Description: body.Description.Value,
	})
	switch {
	case errors.Is(err, storage.ErrTenantNotFound):
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgTenantNotFound)
		return
	case errors.Is(err, storage.ErrInvalidRule):
		middleware.Abort(c, http.StatusBadRequest, middleware.CodeInvalidPredicate, err.Error())
		return
	case err != nil:
		internalError(c, "create the rule", err)
		return
	}
	h.publishRuleInvalidations(c, tenantID, []string{created.Method})
	slog.Info("rule created", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("rule_id", created.ID), slog.String("method", created.Method), slog.String("action", string(created.Action)))
	ok(c, http.StatusCreated, viewRule(*created, h.now()))
}

// ruleFilter reads the list filters ?type=auto|manual, ?flow=, ?method= and
// ?active=true|false; ok is false when it answered 400.
func ruleFilter(c *gin.Context) (storage.RuleFilter, bool) {
	var (
		f       storage.RuleFilter
		details []middleware.Detail
	)
	if v, set := c.GetQuery("type"); set {
		if v != rule.RuleTypeAuto && v != rule.RuleTypeManual {
			details = append(details, middleware.Detail{Field: "type", Issue: middleware.IssueInvalid, Message: "type is auto or manual"})
		}
		f.Type = v
	}
	if v, set := c.GetQuery("flow"); set {
		if !validFlowName(v) {
			details = append(details, middleware.Detail{Field: "flow", Issue: middleware.IssueInvalid, Message: "a flow name matches " + FlowNamePattern})
		}
		f.Flow = v
	}
	if v, set := c.GetQuery("method"); set {
		details = checkMethod(details, "method", middleware.Optional[string]{Set: true, Value: v})
		f.Method = v
	}
	if v, set := c.GetQuery("active"); set {
		b, err := strconv.ParseBool(v)
		if err != nil || (v != "true" && v != "false") {
			details = append(details, middleware.Detail{Field: "active", Issue: middleware.IssueInvalid, Message: "active is true or false"})
		}
		f.Active = &b
	}
	if len(details) > 0 {
		validationFailed(c, "bad query parameters", details...)
		return storage.RuleFilter{}, false
	}
	return f, true
}

// ListRules is GET …/rules: one page of the tenant's live rules, auto and
// manual, in (created_at, id) order, narrowed by ?type=auto|manual,
// ?flow=<source flow>, ?method= and ?active=true|false (active: enabled
// and not expired). Soft-deleted rules are not listed. 404 when the tenant
// does not exist or was deleted.
func (h *Handler) ListRules(c *gin.Context) {
	t, found := h.liveTenant(c)
	if !found {
		return
	}
	f, valid := ruleFilter(c)
	if !valid {
		return
	}
	p, valid := parsePage(c, validKeyID)
	if !valid {
		return
	}
	rows, err := h.deps.Rules.ListPage(c.Request.Context(), t.ID, f, p.after, p.limit+1)
	if err != nil {
		internalError(c, "list the rules", err)
		return
	}
	now := h.now()
	ok(c, http.StatusOK, pageOf(rows, p.limit, func(r storage.StoredRule) ruleView { return viewRule(r, now) }, rulePosition))
}

// ruleReadError answers the store errors of a rule read: 404 for an
// unknown, deleted or other tenant's rule, 500 otherwise.
func ruleReadError(c *gin.Context, what string, err error) {
	if errors.Is(err, storage.ErrRuleNotFound) {
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgRuleNotFound)
		return
	}
	internalError(c, what, err)
}

// ruleWriteError answers the store errors of a rule change or delete: 409
// for an auto rule, 400 for a change the store's validation refuses, and
// those of a read.
func ruleWriteError(c *gin.Context, what string, err error) {
	switch {
	case errors.Is(err, storage.ErrRuleAutoReadonly):
		middleware.Abort(c, http.StatusConflict, middleware.CodeRuleAutoReadonly, msgRuleAutoReadonly)
	case errors.Is(err, storage.ErrInvalidRule):
		validationFailed(c, err.Error())
	default:
		ruleReadError(c, what, err)
	}
}

// GetRule is GET …/rules/{id}: one live rule, auto or manual. An unknown
// id, another tenant's rule and a soft-deleted rule are the same 404.
func (h *Handler) GetRule(c *gin.Context) {
	tenantID, valid := pathTenant(c)
	if !valid {
		return
	}
	r, err := h.deps.Rules.Get(c.Request.Context(), tenantID, c.Param("id"))
	if err != nil {
		ruleReadError(c, "read the rule", err)
		return
	}
	ok(c, http.StatusOK, viewRule(*r, h.now()))
}

// patchRuleBody is the body of PATCH …/rules/{id}.
type patchRuleBody struct {
	Enabled     middleware.Optional[bool]   `json:"enabled"`
	Priority    middleware.Optional[int]    `json:"priority"`
	Action      middleware.Optional[string] `json:"action"`
	ExpiresAt   middleware.Optional[string] `json:"expires_at"`
	Description middleware.Optional[string] `json:"description"`
}

// PatchRule is PATCH …/rules/{id} {enabled?, priority?, action?,
// expires_at?, description?} (at least one; expires_at null removes the
// expiry, null is no value of the others): 200 with the changed manual
// rule. An auto rule is 409 RULE_AUTO_READONLY with nothing written.
// tenant:method is published.
func (h *Handler) PatchRule(c *gin.Context) {
	tenantID, valid := pathTenant(c)
	if !valid {
		return
	}
	var body patchRuleBody
	if !middleware.DecodeJSON(c, &body) {
		return
	}
	var (
		details []middleware.Detail
		patch   storage.RulePatch
	)
	if body.Enabled.Set {
		if body.Enabled.Null {
			details = append(details, middleware.Detail{Field: "enabled", Issue: middleware.IssueInvalid, Message: "enabled is true or false"})
		}
		e := body.Enabled.Value
		patch.Enabled = &e
	}
	if body.Priority.Set {
		details = checkPriority(details, body.Priority)
		p := body.Priority.Value
		patch.Priority = &p
	}
	if body.Action.Set {
		var a rule.Action
		details, a = checkRuleAction(details, body.Action, false)
		patch.Action = &a
	}
	if body.ExpiresAt.Set {
		patch.SetExpiresAt = true
		details, patch.ExpiresAt = checkExpiresAt(details, body.ExpiresAt, h.now())
	}
	if body.Description.Set {
		details = checkDescription(details, body.Description)
		d := body.Description.Value
		patch.Description = &d
	}
	if !body.Enabled.Set && !body.Priority.Set && !body.Action.Set && !body.ExpiresAt.Set && !body.Description.Set {
		details = append(details, middleware.Detail{Field: "body", Issue: middleware.IssueRequired,
			Message: "set at least one of enabled, priority, action, expires_at, description"})
	}
	if len(details) > 0 {
		validationFailed(c, "the change is not valid", details...)
		return
	}
	r, err := h.deps.Rules.Update(c.Request.Context(), tenantID, c.Param("id"), patch)
	if err != nil {
		ruleWriteError(c, "change the rule", err)
		return
	}
	h.publishRuleInvalidations(c, tenantID, []string{r.Method})
	slog.Info("rule changed", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("rule_id", r.ID), slog.String("method", r.Method))
	ok(c, http.StatusOK, viewRule(*r, h.now()))
}

// DeleteRule is DELETE …/rules/{id}: 204; the manual rule is soft-deleted
// (explain still shows it, with deleted_at). An auto rule is 409
// RULE_AUTO_READONLY: the flow's next run would mine it again. tenant:method
// is published.
func (h *Handler) DeleteRule(c *gin.Context) {
	tenantID, valid := pathTenant(c)
	if !valid {
		return
	}
	r, err := h.deps.Rules.Delete(c.Request.Context(), tenantID, c.Param("id"))
	if err != nil {
		ruleWriteError(c, "delete the rule", err)
		return
	}
	h.publishRuleInvalidations(c, tenantID, []string{r.Method})
	slog.Info("rule deleted", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("rule_id", r.ID), slog.String("method", r.Method))
	c.Status(http.StatusNoContent)
}

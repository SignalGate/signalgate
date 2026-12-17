package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// FlowNamePattern is the form of a flow name: safe to put in a path, a log
// line and a metric label.
const FlowNamePattern = `^[a-z0-9-]{3,64}$`

var flowNameRE = regexp.MustCompile(FlowNamePattern)

// validFlowName reports whether s is a flow name.
func validFlowName(s string) bool { return flowNameRE.MatchString(s) }

// Messages of the flow routes.
const (
	msgFlowNotFound    = "flow not found"
	msgPreviewNotFound = "the flow has no preview"
	msgGuardTripped    = "the flow's last run tripped the blast-radius guard, so it cannot switch to block; " +
		"fix the flow and wait for a run that passes, or retry with ?force=true"
)

// flowView is a flow as the admin plane shows it: its stored spec (every
// field, defaults applied) and the outcome of its last scheduled run.
type flowView struct {
	Name      string          `json:"name"`
	Enabled   bool            `json:"enabled"`
	Spec      json.RawMessage `json:"spec"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
	// The run-status fields the worker writes after each run (absent
	// before the first one).
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	LastRunStatus *string    `json:"last_run_status,omitempty"`
	LastError     *string    `json:"last_error,omitempty"`
	// LastRunMetrics is the RunMetrics JSON of the last run that ended ok,
	// zero_rules or guard_tripped, as the worker stored it.
	LastRunMetrics json.RawMessage `json:"last_run_metrics,omitempty"`
}

func viewFlow(r model.FlowSpecRow) flowView {
	return flowView{
		Name:           r.Name,
		Enabled:        r.Enabled,
		Spec:           r.Spec,
		CreatedAt:      r.CreatedAt,
		UpdatedAt:      r.UpdatedAt,
		LastRunAt:      r.LastRunAt,
		LastRunStatus:  r.LastRunStatus,
		LastError:      r.LastError,
		LastRunMetrics: r.LastRunMetrics,
	}
}

func flowPosition(r model.FlowSpecRow) storage.Position {
	return storage.Position{CreatedAt: r.CreatedAt, ID: r.Name}
}

// flowBody is a POST or PUT body of …/flows in either of its two shapes:
//
//   - flat, the minimal form: {"name": "signup", "method": "signup",
//     "target_method": "signup_verified", "enabled"?: bool, …any other spec
//     field}; every member but name and enabled is a spec field;
//   - nested: {"name": …, "enabled"?: bool, "spec": {…}}, where spec.name,
//     if present, must equal name (the form an export carries).
//
// Every spec field left out takes its default (internal/core/flowspec).
type flowBody struct {
	Name    string
	HasName bool
	Enabled *bool
	Spec    json.RawMessage
	// SpecName is spec.name of the nested form, nil when absent (or the
	// flat form).
	SpecName *string
}

// parseFlowBody reads a flow write body; the details name what is wrong with
// its shape (the spec itself is checked by flowspec).
func parseFlowBody(raw []byte) (flowBody, []middleware.Detail) {
	trimmed := bytes.TrimSpace(raw)
	var top map[string]json.RawMessage
	if len(trimmed) == 0 {
		return flowBody{}, []middleware.Detail{{Field: "body", Issue: middleware.IssueRequired, Message: "a JSON object is required"}}
	}
	if trimmed[0] != '{' || json.Unmarshal(trimmed, &top) != nil {
		return flowBody{}, []middleware.Detail{{Field: "body", Issue: middleware.IssueMalformed, Message: "the request body must be one JSON object"}}
	}
	var (
		b       flowBody
		details []middleware.Detail
	)
	if v, ok := top["name"]; ok && !isNull(v) {
		b.HasName = true
		if err := json.Unmarshal(v, &b.Name); err != nil {
			details = append(details, middleware.Detail{Field: "name", Issue: middleware.IssueInvalid, Message: "name is a string"})
		}
	}
	if v, ok := top["enabled"]; ok {
		var enabled bool
		if isNull(v) || json.Unmarshal(v, &enabled) != nil {
			details = append(details, middleware.Detail{Field: "enabled", Issue: middleware.IssueInvalid, Message: "enabled is true or false"})
		} else {
			b.Enabled = &enabled
		}
	}
	if spec, nested := top["spec"]; nested {
		for key := range top {
			if key != "name" && key != "enabled" && key != "spec" {
				details = append(details, middleware.Detail{Field: key, Issue: middleware.IssueUnknownField,
					Message: "send the spec fields either flat or inside spec, not both"})
			}
		}
		b.Spec = spec
		var probe struct {
			Name *string `json:"name"`
		}
		if json.Unmarshal(spec, &probe) == nil && probe.Name != nil {
			b.SpecName = probe.Name
			if b.HasName && *probe.Name != b.Name {
				details = append(details, middleware.Detail{Field: "spec.name", Issue: middleware.IssueInvalid, Message: "spec.name must equal name"})
			}
		}
		return b, details
	}
	delete(top, "enabled")
	b.Spec, _ = json.Marshal(top)
	return b, details
}

func isNull(raw json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }

// specTenant returns the spec's tenant_id member when it has a non-empty
// one.
func specTenant(spec json.RawMessage) (string, bool) {
	var probe struct {
		TenantID string `json:"tenant_id"`
	}
	if json.Unmarshal(spec, &probe) != nil || probe.TenantID == "" {
		return "", false
	}
	return probe.TenantID, true
}

// flowSpecError answers a spec that fails flowspec's decoding or validation:
// 400 VALIDATION_FAILED, or FIELD_NOT_MINABLE when an included field is not
// minable, with one detail per issue. Any other error is a 500.
func flowSpecError(c *gin.Context, err error) {
	ve, ok := flowspec.AsValidationError(err)
	if !ok {
		internalError(c, "validate the flow spec", err)
		return
	}
	code := middleware.CodeValidationFailed
	if ve.Has(flowspec.IssueNotMinable) {
		code = middleware.CodeFieldNotMinable
	}
	details := make([]middleware.Detail, 0, len(ve.Issues))
	for _, is := range ve.Issues {
		details = append(details, middleware.Detail{Field: is.Field, Issue: is.Code, Message: is.Message})
	}
	middleware.Abort(c, http.StatusBadRequest, code, "flow spec validation failed: "+ve.Error(), details...)
}

// guardTripped answers a go-live the store refused because the flow's last
// run tripped the blast-radius guard: 409 GUARD_TRIPPED with one detail on
// action whose message is the stored reason (last_error).
func guardTripped(c *gin.Context, err error) {
	reason := ""
	var gt *storage.GuardTrippedError
	if errors.As(err, &gt) {
		reason = gt.LastError
	}
	middleware.Abort(c, http.StatusConflict, middleware.CodeGuardTripped, msgGuardTripped,
		middleware.Detail{Field: "action", Issue: "guard_tripped", Message: reason})
}

// parseForce reads ?force= (true or false, default false); ok is false when
// it answered 400.
func parseForce(c *gin.Context) (force, ok bool) {
	v, set := c.GetQuery("force")
	if !set {
		return false, true
	}
	b, err := strconv.ParseBool(v)
	if err != nil || (v != "true" && v != "false") {
		validationFailed(c, "bad query parameter", middleware.Detail{Field: "force", Issue: middleware.IssueInvalid, Message: "force is true or false"})
		return false, false
	}
	return b, true
}

// pathFlow returns the path's tenant and flow name. A name that is not a
// flow name is 404 NOT_FOUND: no flow has it.
func pathFlow(c *gin.Context) (tenantID, name string, ok bool) {
	tenantID, valid := pathTenant(c)
	if !valid {
		return "", "", false
	}
	name = c.Param("name")
	if !validFlowName(name) {
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgFlowNotFound)
		return "", "", false
	}
	return tenantID, name, true
}

// flowReadError answers the store errors of a flow read (and of a preview
// request, which refuses nothing else): 404 for a missing flow, 500
// otherwise.
func flowReadError(c *gin.Context, what string, err error) {
	if errors.Is(err, storage.ErrFlowNotFound) {
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgFlowNotFound)
		return
	}
	internalError(c, what, err)
}

// flowWriteError answers the store errors of a flow replace or patch: 404
// for a missing flow, 409 for a refused go-live, 500 otherwise.
func flowWriteError(c *gin.Context, what string, err error) {
	if errors.Is(err, storage.ErrGuardTripped) {
		guardTripped(c, err)
		return
	}
	flowReadError(c, what, err)
}

// CreateFlow is POST …/flows: 201 with the new flow. The minimal body is
// {"name", "method", "target_method"}; every other spec field takes its
// default, so a new flow is enabled and in shadow (action dry_run_block).
// The spec must pass flowspec's Validate under the deployment's limits (400
// VALIDATION_FAILED or FIELD_NOT_MINABLE with one detail per issue). A
// spec tenant_id other than the path's is 400; a name the tenant already
// uses is 409 CONFLICT; a tenant that does not exist or was deleted is 404.
// After the insert flows_changed is published, so the worker spawns the
// flow's runner (and runs it at once) without waiting for its reconcile.
func (h *Handler) CreateFlow(c *gin.Context) {
	tenantID, valid := pathTenant(c)
	if !valid {
		return
	}
	raw, read := middleware.ReadBody(c)
	if !read {
		return
	}
	body, details := parseFlowBody(raw)
	if len(details) == 0 {
		switch {
		case !body.HasName:
			details = append(details, middleware.Detail{Field: "name", Issue: middleware.IssueRequired, Message: "name is required"})
		case !validFlowName(body.Name):
			details = append(details, middleware.Detail{Field: "name", Issue: middleware.IssueInvalid, Message: "a flow name matches " + FlowNamePattern})
		}
		if t, set := specTenant(body.Spec); set && t != tenantID {
			details = append(details, middleware.Detail{Field: "tenant_id", Issue: middleware.IssueInvalid, Message: "tenant_id must be the path's tenant"})
		}
	}
	if len(details) > 0 {
		validationFailed(c, "the flow is not valid", details...)
		return
	}
	key := flowspec.FlowKey{TenantID: tenantID, Name: body.Name}
	_, canonical, err := flowspec.DecodeAndValidate(key, body.Spec, h.cfg.FlowLimits)
	if err != nil {
		flowSpecError(c, err)
		return
	}
	enabled := flowspec.DefaultEnabled
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	row, err := h.deps.Flows.Create(c.Request.Context(), tenantID, body.Name, enabled, canonical)
	switch {
	case errors.Is(err, storage.ErrFlowNameTaken):
		middleware.Abort(c, http.StatusConflict, middleware.CodeConflict, "the tenant has a flow named "+body.Name+" already")
		return
	case errors.Is(err, storage.ErrTenantNotFound):
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgTenantNotFound)
		return
	case err != nil:
		internalError(c, "create the flow", err)
		return
	}
	h.publishFlowsChanged(c, key)
	slog.Info("flow created", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("flow", body.Name), slog.Bool("enabled", enabled))
	ok(c, http.StatusCreated, viewFlow(*row))
}

// ListFlows is GET …/flows: one page of the tenant's flows in (created_at,
// name) order. 404 when the tenant does not exist or was deleted.
func (h *Handler) ListFlows(c *gin.Context) {
	t, found := h.liveTenant(c)
	if !found {
		return
	}
	p, valid := parsePage(c, validFlowName)
	if !valid {
		return
	}
	rows, err := h.deps.Flows.ListPage(c.Request.Context(), t.ID, p.after, p.limit+1)
	if err != nil {
		internalError(c, "list the flows", err)
		return
	}
	ok(c, http.StatusOK, pageOf(rows, p.limit, viewFlow, flowPosition))
}

// GetFlow is GET …/flows/{name}: the flow, 404 when the tenant has no such
// flow.
func (h *Handler) GetFlow(c *gin.Context) {
	tenantID, name, valid := pathFlow(c)
	if !valid {
		return
	}
	row, err := h.deps.Flows.Get(c.Request.Context(), tenantID, name)
	if err != nil {
		flowReadError(c, "read the flow", err)
		return
	}
	ok(c, http.StatusOK, viewFlow(*row))
}

// ReplaceFlow is PUT …/flows/{name}: a full replace, through the same
// Defaults and Validate as a create, so every spec field the body leaves
// out goes back to its default. enabled is required; name and the nested
// form's spec.name, when present, must be the path's (the name is the
// flow's id: another one is 400 VALIDATION_FAILED, issue immutable on the
// member that carries it). method is fixed at
// create: a different one is 400 VALIDATION_FAILED with issue immutable on
// method, and nothing is written. A body whose action differs from the
// stored one takes the PATCH {action} path in the same transaction (the
// live auto rules get the new action, and their tenant:method partitions
// are invalidated after the commit); a switch to block while the last run
// is guard_tripped is 409 GUARD_TRIPPED unless ?force=true. Every other
// field, priority included, reaches the rules at the next run. 200 with the
// flow; flows_changed is published.
func (h *Handler) ReplaceFlow(c *gin.Context) {
	tenantID, name, valid := pathFlow(c)
	if !valid {
		return
	}
	force, valid := parseForce(c)
	if !valid {
		return
	}
	raw, read := middleware.ReadBody(c)
	if !read {
		return
	}
	body, details := parseFlowBody(raw)
	if len(details) == 0 {
		if body.HasName && body.Name != name {
			details = append(details, middleware.Detail{Field: "name", Issue: flowspec.IssueImmutable,
				Message: "the name is the flow's id and cannot change: create a new flow instead"})
		}
		// The nested form may carry the name in spec.name alone: it is the
		// flow's id there too.
		if body.SpecName != nil && *body.SpecName != name {
			details = append(details, middleware.Detail{Field: "spec.name", Issue: flowspec.IssueImmutable,
				Message: "the name is the flow's id and cannot change: create a new flow instead"})
		}
		if body.Enabled == nil {
			details = append(details, middleware.Detail{Field: "enabled", Issue: middleware.IssueRequired,
				Message: "a replace states enabled (true or false)"})
		}
		if t, set := specTenant(body.Spec); set && t != tenantID {
			details = append(details, middleware.Detail{Field: "tenant_id", Issue: middleware.IssueInvalid, Message: "tenant_id must be the path's tenant"})
		}
	}
	if len(details) > 0 {
		validationFailed(c, "the flow is not valid", details...)
		return
	}
	key := flowspec.FlowKey{TenantID: tenantID, Name: name}
	_, canonical, err := flowspec.DecodeAndValidate(key, body.Spec, h.cfg.FlowLimits)
	if err != nil {
		flowSpecError(c, err)
		return
	}
	w, err := h.deps.Flows.Update(c.Request.Context(), tenantID, name, *body.Enabled, canonical, force)
	if err != nil {
		var changed *storage.MethodChangedError
		switch {
		case errors.As(err, &changed):
			flowSpecError(c, flowspec.MethodChanged(changed.Stored, changed.Requested))
		case errors.Is(err, storage.ErrFlowMethodImmutable):
			flowSpecError(c, flowspec.MethodChanged("", ""))
		default:
			flowWriteError(c, "replace the flow", err)
		}
		return
	}
	h.publishRuleInvalidations(c, tenantID, w.Methods)
	h.publishFlowsChanged(c, key)
	slog.Info("flow replaced", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("flow", name), slog.Bool("action_changed", w.ActionChanged), slog.Int64("rules_updated", w.RulesUpdated),
		slog.Bool("force", force))
	ok(c, http.StatusOK, viewFlow(*w.Row))
}

// patchFlowBody is the body of PATCH …/flows/{name}.
type patchFlowBody struct {
	Enabled middleware.Optional[bool]   `json:"enabled"`
	Action  middleware.Optional[string] `json:"action"`
}

// PatchFlow is PATCH …/flows/{name} {enabled?, action?} (at least one; null
// is not a value of either):
//   - enabled false pauses the flow (the worker's next reconcile stops its
//     runner and soft-deletes its auto rules), true resumes it;
//   - action (block or dry_run_block) takes effect at once: one transaction
//     rewrites spec.action and then the action of the flow's live auto
//     rules, and the tenant:method partitions of the rules it changed are
//     invalidated after the commit. A run in flight cannot write the old
//     action back (the worker reads it from the flow row). block while the
//     last run is guard_tripped is 409 GUARD_TRIPPED unless ?force=true; a
//     rollback to dry_run_block is always allowed.
//
// 200 with the flow; flows_changed is published.
func (h *Handler) PatchFlow(c *gin.Context) {
	tenantID, name, valid := pathFlow(c)
	if !valid {
		return
	}
	force, valid := parseForce(c)
	if !valid {
		return
	}
	var body patchFlowBody
	if !middleware.DecodeJSON(c, &body) {
		return
	}
	var details []middleware.Detail
	patch := storage.FlowPatch{Force: force}
	if body.Enabled.Set {
		if body.Enabled.Null {
			details = append(details, middleware.Detail{Field: "enabled", Issue: middleware.IssueInvalid, Message: "enabled is true or false"})
		} else {
			e := body.Enabled.Value
			patch.Enabled = &e
		}
	}
	if body.Action.Set {
		a := rule.Action(body.Action.Value)
		if body.Action.Null || flowspec.ValidateAction(a) != nil {
			details = append(details, middleware.Detail{Field: "action", Issue: middleware.IssueInvalid, Message: "action is block or dry_run_block"})
		} else {
			patch.Action = &a
		}
	}
	if !body.Enabled.Set && !body.Action.Set {
		details = append(details, middleware.Detail{Field: "body", Issue: middleware.IssueRequired, Message: "set enabled, action or both"})
	}
	if len(details) > 0 {
		validationFailed(c, "the change is not valid", details...)
		return
	}
	w, err := h.deps.Flows.Patch(c.Request.Context(), tenantID, name, patch)
	if err != nil {
		flowWriteError(c, "change the flow", err)
		return
	}
	h.publishRuleInvalidations(c, tenantID, w.Methods)
	h.publishFlowsChanged(c, flowspec.FlowKey{TenantID: tenantID, Name: name})
	slog.Info("flow changed", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("flow", name), slog.Bool("enabled_set", body.Enabled.Set), slog.String("action", body.Action.Value),
		slog.Int64("rules_updated", w.RulesUpdated), slog.Bool("force", force))
	ok(c, http.StatusOK, viewFlow(*w.Row))
}

// DeleteFlow is DELETE …/flows/{name}: 204. One transaction soft-deletes
// the flow's auto rules and removes the flow (its preview goes with it), so
// an enabled flow may be deleted without the worker. Then the full rule
// reload ("*") and flows_changed are published. 404 when the tenant has no
// such flow.
func (h *Handler) DeleteFlow(c *gin.Context) {
	tenantID, name, valid := pathFlow(c)
	if !valid {
		return
	}
	existed, autoDeleted, err := h.deps.Flows.Delete(c.Request.Context(), tenantID, name)
	if err != nil {
		internalError(c, "delete the flow", err)
		return
	}
	if !existed {
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgFlowNotFound)
		return
	}
	ctx, cancel := detached(c, publishTimeout)
	if err := h.deps.Publisher.PublishFullInvalidation(ctx); err != nil {
		slog.Warn("flow deleted: publish the full rule reload failed; the periodic rule sync drops its rules",
			slog.String("tenant", tenantID), slog.String("flow", name), slog.String("err", err.Error()))
	}
	cancel()
	h.publishFlowsChanged(c, flowspec.FlowKey{TenantID: tenantID, Name: name})
	slog.Info("flow deleted", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("flow", name), slog.Int64("auto_rules_deleted", autoDeleted))
	c.Status(http.StatusNoContent)
}

// publishFlowsChanged tells the worker that a flow changed, after the
// commit and best effort: a lost message waits for the worker's periodic
// reconcile.
func (h *Handler) publishFlowsChanged(c *gin.Context, key flowspec.FlowKey) {
	ctx, cancel := detached(c, publishTimeout)
	defer cancel()
	if err := h.deps.Publisher.PublishFlowsChanged(ctx, key); err != nil {
		slog.Warn("publish "+flowspec.FlowsChangedChannel+" failed; the worker's periodic reconcile picks the change up",
			slog.String("flow", key.String()), slog.String("err", err.Error()))
	}
}

// publishRuleInvalidations publishes tenant:method on rule_invalidation for
// each method whose rules a write changed, after the commit and best
// effort: a lost message waits for the periodic full reload.
func (h *Handler) publishRuleInvalidations(c *gin.Context, tenantID string, methods []string) {
	for _, method := range methods {
		ctx, cancel := detached(c, publishTimeout)
		if err := h.deps.Publisher.PublishInvalidation(ctx, tenantID, method); err != nil {
			slog.Warn("publish a rule invalidation failed; the periodic rule sync picks the change up",
				slog.String("partition", rule.FormatInvalidation(tenantID, method)), slog.String("err", err.Error()))
		}
		cancel()
	}
}

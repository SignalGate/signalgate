package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// tenantView is a tenant as the admin plane shows it.
type tenantView struct {
	ID                    string      `json:"id"`
	Name                  string      `json:"name"`
	CollectorID           string      `json:"collector_id"`
	InvalidEnvelopeAction rule.Action `json:"invalid_envelope_action"`
	CreatedAt             time.Time   `json:"created_at"`
}

func viewTenant(t *model.Tenant) tenantView {
	return tenantView{
		ID:                    t.ID,
		Name:                  t.Name,
		CollectorID:           t.CollectorID,
		InvalidEnvelopeAction: t.InvalidEnvelopeAction,
		CreatedAt:             t.CreatedAt,
	}
}

func tenantPosition(t model.Tenant) storage.Position {
	return storage.Position{CreatedAt: t.CreatedAt, ID: t.ID}
}

// invalidEnvelopeActions is the message of a bad invalid_envelope_action.
func invalidEnvelopeActions() string {
	var names []string
	for _, a := range tenant.InvalidEnvelopeActions() {
		names = append(names, string(a))
	}
	return "invalid_envelope_action is one of " + strings.Join(names, ", ")
}

// checkName adds the detail of a bad name (shared by tenants and API keys).
func checkName(details []middleware.Detail, name string) []middleware.Detail {
	if err := tenant.ValidateName(name); err != nil {
		issue := middleware.IssueInvalid
		if strings.Contains(err.Error(), "at most") {
			issue = middleware.IssueOutOfRange
		}
		details = append(details, middleware.Detail{Field: "name", Issue: issue, Message: err.Error()})
	}
	return details
}

// checkEnvelopeAction adds the detail of a bad invalid_envelope_action and
// returns the action.
func checkEnvelopeAction(details []middleware.Detail, o middleware.Optional[string]) ([]middleware.Detail, rule.Action) {
	a := rule.Action(o.Value)
	if o.Null || !tenant.ValidInvalidEnvelopeAction(a) {
		details = append(details, middleware.Detail{Field: "invalid_envelope_action", Issue: middleware.IssueInvalid,
			Message: invalidEnvelopeActions()})
	}
	return details, a
}

// ListTenants is GET /admin/v1/tenants: one page of the live tenants in
// (created_at, id) order. It is a deployment-wide route (Authorize with
// AllTenants).
func (h *Handler) ListTenants(c *gin.Context) {
	if !authorizeDeployment(c) {
		return
	}
	p, valid := parsePage(c, tenant.ValidID)
	if !valid {
		return
	}
	rows, err := h.deps.Tenants.ListPage(c.Request.Context(), p.after, p.limit+1)
	if err != nil {
		internalError(c, "list the tenants", err)
		return
	}
	ok(c, http.StatusOK, pageOf(rows, p.limit, func(t model.Tenant) tenantView { return viewTenant(&t) }, tenantPosition))
}

// createTenantBody is the body of POST /admin/v1/tenants.
type createTenantBody struct {
	ID                    string                      `json:"id"`
	Name                  middleware.Optional[string] `json:"name"`
	InvalidEnvelopeAction middleware.Optional[string] `json:"invalid_envelope_action"`
}

// CreateTenant is POST /admin/v1/tenants {id, name?, invalid_envelope_action?}:
// 201 with the tenant and its fresh collector_id. The name defaults to the
// id and the action to dry_run_block. An id that exists, or existed and was
// deleted, is 409 CONFLICT: a tenant id (and a collector id) is never
// handed out again.
func (h *Handler) CreateTenant(c *gin.Context) {
	if !authorizeDeployment(c) {
		return
	}
	var body createTenantBody
	if !middleware.DecodeJSON(c, &body) {
		return
	}
	var details []middleware.Detail
	switch {
	case body.ID == "":
		details = append(details, middleware.Detail{Field: "id", Issue: middleware.IssueRequired, Message: "id is required"})
	case !tenant.ValidID(body.ID):
		details = append(details, middleware.Detail{Field: "id", Issue: middleware.IssueInvalid, Message: "a tenant id matches " + tenant.IDPattern})
	}
	in := storage.TenantCreate{ID: body.ID}
	if body.Name.Set {
		if body.Name.Null {
			details = append(details, middleware.Detail{Field: "name", Issue: middleware.IssueInvalid, Message: "name is a string"})
		} else {
			details = checkName(details, body.Name.Value)
			in.Name = body.Name.Value
		}
	}
	if body.InvalidEnvelopeAction.Set {
		details, in.InvalidEnvelopeAction = checkEnvelopeAction(details, body.InvalidEnvelopeAction)
	}
	if len(details) > 0 {
		validationFailed(c, "the tenant is not valid", details...)
		return
	}
	t, err := h.deps.Tenants.Create(c.Request.Context(), in)
	switch {
	case errors.Is(err, storage.ErrTenantExists):
		middleware.Abort(c, http.StatusConflict, middleware.CodeConflict,
			"tenant "+body.ID+" exists or was deleted: a tenant id is never reused")
		return
	case errors.Is(err, storage.ErrInvalidTenant):
		validationFailed(c, err.Error())
		return
	case err != nil:
		internalError(c, "create the tenant", err)
		return
	}
	slog.Info("tenant created", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", t.ID))
	ok(c, http.StatusCreated, viewTenant(t))
}

// GetTenant is GET /admin/v1/tenants/{tenant}: the live tenant, 404 for an
// unknown or deleted one.
func (h *Handler) GetTenant(c *gin.Context) {
	t, found := h.liveTenant(c)
	if !found {
		return
	}
	ok(c, http.StatusOK, t)
}

// patchTenantBody is the body of PATCH /admin/v1/tenants/{tenant}.
type patchTenantBody struct {
	Name                  middleware.Optional[string] `json:"name"`
	InvalidEnvelopeAction middleware.Optional[string] `json:"invalid_envelope_action"`
}

// PatchTenant is PATCH /admin/v1/tenants/{tenant} {name?,
// invalid_envelope_action?}: 200 with the changed tenant. At least one
// member; null is not a value of either (an empty name means the id). The
// tenant's keys are dropped from the key cache and api_keys_changed is
// published, so the next check reads the changed tenant.
func (h *Handler) PatchTenant(c *gin.Context) {
	id, valid := pathTenant(c)
	if !valid {
		return
	}
	var body patchTenantBody
	if !middleware.DecodeJSON(c, &body) {
		return
	}
	var details []middleware.Detail
	var patch storage.TenantPatch
	if body.Name.Set {
		if body.Name.Null {
			details = append(details, middleware.Detail{Field: "name", Issue: middleware.IssueInvalid, Message: "name is a string"})
		} else {
			details = checkName(details, body.Name.Value)
			name := body.Name.Value
			patch.Name = &name
		}
	}
	if body.InvalidEnvelopeAction.Set {
		var a rule.Action
		details, a = checkEnvelopeAction(details, body.InvalidEnvelopeAction)
		patch.InvalidEnvelopeAction = &a
	}
	if !body.Name.Set && !body.InvalidEnvelopeAction.Set {
		details = append(details, middleware.Detail{Field: "body", Issue: middleware.IssueRequired,
			Message: "set name, invalid_envelope_action or both"})
	}
	if len(details) > 0 {
		validationFailed(c, "the change is not valid", details...)
		return
	}
	t, err := h.deps.Tenants.Update(c.Request.Context(), id, patch)
	switch {
	case errors.Is(err, storage.ErrTenantNotFound):
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgTenantNotFound)
		return
	case errors.Is(err, storage.ErrInvalidTenant):
		validationFailed(c, err.Error())
		return
	case err != nil:
		internalError(c, "update the tenant", err)
		return
	}
	slog.Info("tenant changed", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", id),
		slog.Bool("name", body.Name.Set), slog.Bool("invalid_envelope_action", body.InvalidEnvelopeAction.Set))
	// The data plane reads the tenant's invalid_envelope_action with its
	// keys.
	h.keysChanged(c, id)
	ok(c, http.StatusOK, viewTenant(t))
}

// DeleteTenant is DELETE /admin/v1/tenants/{tenant}: 204. In one
// transaction the tenant is marked deleted, its active API keys are
// revoked, its flows and their previews are removed and its live rules,
// auto and manual, are soft-deleted (storage.TenantStore.Delete); then its
// keys are dropped from the key cache and api_keys_changed, the full rule
// reload ("*") and flows_changed are published, so the servers refuse its
// keys and drop its rules and the worker stops the flows at once. The id
// and the collector id are never handed out again. 404 for an unknown or
// deleted tenant.
func (h *Handler) DeleteTenant(c *gin.Context) {
	id, valid := pathTenant(c)
	if !valid {
		return
	}
	del, err := h.deps.Tenants.Delete(c.Request.Context(), id)
	switch {
	case errors.Is(err, storage.ErrTenantNotFound):
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgTenantNotFound)
		return
	case err != nil:
		internalError(c, "delete the tenant", err)
		return
	}
	slog.Info("tenant deleted", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", id),
		slog.Int64("keys_revoked", del.KeysRevoked), slog.Int64("flows_deleted", del.FlowsDeleted),
		slog.Int64("rules_deleted", del.RulesDeleted))
	h.keysChanged(c, id)
	h.publishTenantDeleted(c, id)
	c.Status(http.StatusNoContent)
}

// publishTenantDeleted announces a committed tenant delete: "*" on
// rule_invalidation and "tenant:*" on flows_changed, each best effort.
func (h *Handler) publishTenantDeleted(c *gin.Context, id string) {
	ctx, cancel := detached(c, publishTimeout)
	defer cancel()
	if err := h.deps.Publisher.PublishFullInvalidation(ctx); err != nil {
		slog.Warn("tenant deleted: publish the full rule reload failed; the periodic rule sync drops its rules",
			slog.String("tenant", id), slog.String("err", err.Error()))
	}
	if err := h.deps.Publisher.PublishFlowsChanged(ctx, flowspec.AllFlowsOf(id)); err != nil {
		slog.Warn("tenant deleted: publish "+flowspec.FlowsChangedChannel+" failed; the worker's periodic reconcile stops its flows",
			slog.String("tenant", id), slog.String("err", err.Error()))
	}
}

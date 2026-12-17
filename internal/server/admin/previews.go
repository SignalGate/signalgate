package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// previewView is a flow's latest preview: the request and, once the worker
// ran it, its outcome. result is the worker's JSON as stored
// (internal/core/preview Result: the pass's RunMetrics, the guard's verdict
// and the strongest candidate rules with their support and conversion).
type previewView struct {
	Name        string          `json:"name"`
	RequestedAt time.Time       `json:"requested_at"`
	Status      string          `json:"status"`
	Override    json.RawMessage `json:"override"`
	Spec        json.RawMessage `json:"spec"`
	Result      json.RawMessage `json:"result,omitempty"`
	Error       *string         `json:"error,omitempty"`
	RanAt       *time.Time      `json:"ran_at,omitempty"`
}

func viewPreview(r *model.FlowPreviewRow) previewView {
	return previewView{
		Name:        r.Name,
		RequestedAt: r.RequestedAt,
		Status:      r.Status,
		Override:    r.Override,
		Spec:        r.Spec,
		Result:      r.Result,
		Error:       r.Error,
		RanAt:       r.RanAt,
	}
}

// previewBody is the body of POST …/preview: an optional partial spec
// override (a JSON object of spec fields; null means none).
type previewBody struct {
	Override json.RawMessage `json:"override"`
}

// RequestPreview is POST …/flows/{name}/preview: it asks the worker for one
// mining pass of the flow, enabled or paused, with an optional partial spec
// override, for example {"override": {"conversion_threshold": 0.01}}. The
// body may be empty (no override). The stored spec with the override
// applied must pass flowspec's validation (400 VALIDATION_FAILED or
// FIELD_NOT_MINABLE with per-field details; name, tenant_id and method
// cannot be overridden). The request replaces the flow's previous preview,
// whose pass, if still running, is then discarded. 201 with the pending
// preview; GET on the same path reads the outcome. flows_changed is
// published so the worker picks the request up at once (its reconcile poll
// does too). A preview never writes rules, publishes an invalidation or
// changes the flow's last_run_*.
func (h *Handler) RequestPreview(c *gin.Context) {
	tenantID, name, valid := pathFlow(c)
	if !valid {
		return
	}
	raw, read := middleware.ReadBody(c)
	if !read {
		return
	}
	var override json.RawMessage
	if len(bytes.TrimSpace(raw)) > 0 {
		c.Request.Body = io.NopCloser(bytes.NewReader(raw))
		var body previewBody
		if !middleware.DecodeJSON(c, &body) {
			return
		}
		if len(body.Override) > 0 && !isNull(body.Override) {
			if bytes.TrimSpace(body.Override)[0] != '{' {
				validationFailed(c, "the preview request is not valid", middleware.Detail{Field: "override", Issue: middleware.IssueInvalid,
					Message: `override is a JSON object of spec fields, such as {"conversion_threshold": 0.01}`})
				return
			}
			override = body.Override
		}
	}
	key := flowspec.FlowKey{TenantID: tenantID, Name: name}
	limits := h.cfg.FlowLimits
	row, err := h.deps.Previews.Request(c.Request.Context(), tenantID, name,
		func(stored []byte) ([]byte, []byte, error) {
			_, spec, canonicalOverride, err := flowspec.PreviewSpec(key, stored, override, limits)
			return canonicalOverride, spec, err
		})
	if err != nil {
		if _, isSpec := flowspec.AsValidationError(err); isSpec {
			flowSpecError(c, err)
			return
		}
		flowReadError(c, "store the preview request", err)
		return
	}
	h.publishFlowsChanged(c, key)
	slog.Info("flow preview requested", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("flow", name), slog.Time("requested_at", row.RequestedAt), slog.String("override", string(row.Override)))
	ok(c, http.StatusCreated, viewPreview(row))
}

// GetPreview is GET …/flows/{name}/preview: the flow's latest preview,
// pending or with its outcome (status, and result or error). 404 NOT_FOUND
// when the tenant has no such flow, or the flow no preview.
func (h *Handler) GetPreview(c *gin.Context) {
	tenantID, name, valid := pathFlow(c)
	if !valid {
		return
	}
	row, err := h.deps.Previews.Get(c.Request.Context(), tenantID, name)
	switch {
	case errors.Is(err, storage.ErrPreviewNotFound):
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgPreviewNotFound)
		return
	case err != nil:
		flowReadError(c, "read the preview", err)
		return
	}
	ok(c, http.StatusOK, viewPreview(row))
}

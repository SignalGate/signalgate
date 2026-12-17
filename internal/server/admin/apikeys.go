package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// apiKeyView is an API key as the admin plane lists it: never the raw key
// or its hash.
type apiKeyView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	Status    string     `json:"status"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// createdAPIKey is the answer to a create: the view plus the raw key, shown
// this once.
type createdAPIKey struct {
	apiKeyView
	Key string `json:"key"`
}

func viewAPIKey(k model.APIKey) apiKeyView {
	return apiKeyView{
		ID:        k.ID,
		Name:      k.Name,
		Prefix:    k.Prefix,
		Status:    k.Status,
		CreatedAt: k.CreatedAt,
		ExpiresAt: k.ExpiresAt,
		RevokedAt: k.RevokedAt,
	}
}

func apiKeyPosition(k model.APIKey) storage.Position {
	return storage.Position{CreatedAt: k.CreatedAt, ID: k.ID}
}

// validKeyID reports whether s is a key id (a UUID) in the form the store
// returns.
func validKeyID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.String() == s
}

// createAPIKeyBody is the body of POST …/api-keys.
type createAPIKeyBody struct {
	Name      middleware.Optional[string] `json:"name"`
	ExpiresAt middleware.Optional[string] `json:"expires_at"`
}

// msgKeyNotFound is the one message of a revoke 404: an unknown id, another
// tenant's key and a key already revoked give the same answer, so the route
// cannot probe key ids.
const msgKeyNotFound = "API key not found"

// CreateAPIKey is POST /admin/v1/tenants/{tenant}/api-keys {name,
// expires_at?}: 201 with the new sgk_ key, shown this once (only its
// SHA-256 hash and its first 12 characters are stored). name is required
// (at most 256 characters); expires_at is an RFC 3339 time in the future
// (null or absent: the key does not expire), from which on the data plane
// refuses the key like a revoked one. 404 when the tenant does not exist or
// was deleted.
func (h *Handler) CreateAPIKey(c *gin.Context) {
	id, valid := pathTenant(c)
	if !valid {
		return
	}
	var body createAPIKeyBody
	if !middleware.DecodeJSON(c, &body) {
		return
	}
	var details []middleware.Detail
	switch {
	case body.Name.Null:
		details = append(details, middleware.Detail{Field: "name", Issue: middleware.IssueInvalid, Message: "name is a string"})
	case !body.Name.Set || body.Name.Value == "":
		details = append(details, middleware.Detail{Field: "name", Issue: middleware.IssueRequired, Message: "name is required"})
	default:
		details = checkName(details, body.Name.Value)
	}
	var expiresAt *time.Time
	if body.ExpiresAt.Set && !body.ExpiresAt.Null {
		at, err := time.Parse(time.RFC3339, body.ExpiresAt.Value)
		switch {
		case err != nil:
			details = append(details, middleware.Detail{Field: "expires_at", Issue: middleware.IssueInvalid,
				Message: "expires_at is an RFC 3339 time such as 2030-01-31T12:00:00Z"})
		case !at.After(h.now()):
			details = append(details, middleware.Detail{Field: "expires_at", Issue: middleware.IssueOutOfRange,
				Message: "expires_at must be in the future"})
		default:
			at = at.UTC()
			expiresAt = &at
		}
	}
	if len(details) > 0 {
		validationFailed(c, "the API key is not valid", details...)
		return
	}

	raw, err := h.newKey()
	if err != nil {
		internalError(c, "generate an API key", err)
		return
	}
	if err := credential.Check(credential.APIKey, raw); err != nil {
		internalError(c, "generate an API key", err)
		return
	}
	k, err := h.deps.APIKeys.Create(c.Request.Context(), id, body.Name.Value, credential.Hash(raw), credential.DisplayPrefix(raw), expiresAt)
	switch {
	case errors.Is(err, storage.ErrTenantNotFound):
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgTenantNotFound)
		return
	case err != nil:
		internalError(c, "store the API key", err)
		return
	}
	slog.Info("api key created", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", id),
		slog.String("key_id", k.ID), slog.String("prefix", k.Prefix))
	ok(c, http.StatusCreated, createdAPIKey{apiKeyView: viewAPIKey(*k), Key: raw})
}

// ListAPIKeys is GET /admin/v1/tenants/{tenant}/api-keys: one page of the
// tenant's keys, revoked ones included, in (created_at, id) order. 404 when
// the tenant does not exist or was deleted.
func (h *Handler) ListAPIKeys(c *gin.Context) {
	t, found := h.liveTenant(c)
	if !found {
		return
	}
	p, valid := parsePage(c, validKeyID)
	if !valid {
		return
	}
	rows, err := h.deps.APIKeys.ListPage(c.Request.Context(), t.ID, p.after, p.limit+1)
	if err != nil {
		internalError(c, "list the API keys", err)
		return
	}
	ok(c, http.StatusOK, pageOf(rows, p.limit, viewAPIKey, apiKeyPosition))
}

// RevokeAPIKey is DELETE /admin/v1/tenants/{tenant}/api-keys/{id}: 204;
// this server's data plane refuses the key from the next request on (the
// tenant's cached keys are dropped before the answer), and the other
// servers once the api_keys_changed message reaches them, within 30 s at
// the latest. The statement carries the tenant: an id of another tenant's
// key, an unknown id, an id that is not a key id and a key already revoked
// are the same 404. A tenant's last key may be revoked.
func (h *Handler) RevokeAPIKey(c *gin.Context) {
	tenantID, valid := pathTenant(c)
	if !valid {
		return
	}
	keyID := c.Param("id")
	err := h.deps.APIKeys.Revoke(c.Request.Context(), tenantID, keyID)
	switch {
	case errors.Is(err, storage.ErrAPIKeyNotFound):
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgKeyNotFound)
		return
	case err != nil:
		internalError(c, "revoke the API key", err)
		return
	}
	slog.Info("api key revoked", slog.String("request_id", middleware.RequestIDFrom(c)), slog.String("tenant", tenantID),
		slog.String("key_id", keyID))
	h.keysChanged(c, tenantID)
	c.Status(http.StatusNoContent)
}

// keysChanged follows a committed write that changes what the data plane's
// key lookup reads (a key revoke, a tenant change, a tenant delete): it
// drops the tenant's keys from this process's key cache, so this server's
// next check of each reads Postgres, then publishes api_keys_changed for
// the other servers, best effort. A server that misses the message reads
// the keys again within 30 s (middleware.KeyCacheFresh).
func (h *Handler) keysChanged(c *gin.Context, tenantID string) {
	h.deps.KeyCache.InvalidateTenant(tenantID)
	ctx, cancel := detached(c, publishTimeout)
	defer cancel()
	if err := h.deps.Publisher.PublishKeysChanged(ctx, tenantID); err != nil {
		slog.Warn("publish "+tenant.KeysChangedChannel+" failed; the other servers read the tenant's keys again within 30 s",
			slog.String("tenant", tenantID), slog.String("err", err.Error()))
	}
}

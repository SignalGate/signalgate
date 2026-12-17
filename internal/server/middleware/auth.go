package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/storage"
)

// KeyLookup is the data plane's per-call key lookup: an API key by its
// stored hash with its tenant. *storage.APIKeyStore implements it with one
// Postgres query, and *KeyCache in front of another KeyLookup (serve puts
// it in front of the store, so most calls read no Postgres);
// storage.ErrAPIKeyNotFound means no key has the hash, any other error is a
// lookup failure. APIKeyAuth gives each lookup a context that ends after
// KeyLookupTimeout, and an implementation must return when its context ends
// (pgx does).
type KeyLookup interface {
	FindWithTenant(ctx context.Context, keyHash string) (*storage.KeyTenant, error)
}

// KeyLookupTimeout bounds how long one API-key lookup waits: for a pooled
// connection or a new one, and for the query's answer, together. A lookup
// that takes longer is a lookup failure, so a stalled Postgres costs a call
// at most this long, well inside the clients' 3 s default timeout; a lookup
// normally takes a few milliseconds. Behind serve's KeyCache such a failure
// answers 500 (fail closed) for a key the server has not read in the last
// KeyCacheStale, and the cached row answers for the others. The deadline
// stops the wait, not a dial: a new connection the pool had started to open
// goes on in the background, bounded by the DSN's connect_timeout.
const KeyLookupTimeout = time.Second

// Caller is the authenticated tenant of a data-plane request: what the
// handlers need from its API key.
type Caller struct {
	// APIKeyID is the id of the key that authenticated the request.
	APIKeyID string
	// TenantID is the key's tenant.
	TenantID string
	// CollectorID is the tenant's public collector id, which an envelope's
	// cid must equal.
	CollectorID string
	// InvalidEnvelopeAction is the tenant's verdict for a request whose
	// envelope is missing or does not open.
	InvalidEnvelopeAction rule.Action
}

// CallerFrom returns the caller APIKeyAuth stored, false on a route without
// it.
func CallerFrom(c *gin.Context) (Caller, bool) {
	v, ok := c.Get(callerKey)
	if !ok {
		return Caller{}, false
	}
	caller, ok := v.(Caller)
	return caller, ok
}

// The messages of a data-plane 401. A bearer this server could not have
// issued (credential.Check refuses its shape, checksum or kind, or it is a
// documented example) gets MsgExpectedAPIKey, so a key with another prefix
// or a mistyped paste is named as such; every other refusal (no or a
// non-Bearer header, an unknown, revoked or expired key, a deleted tenant)
// gets MsgInvalidAPIKey, so the message never tells whether a well-formed
// key exists (the KeyCache in serve can, to a caller that already has the
// key: see KeyCache).
const (
	MsgExpectedAPIKey = "expected an sgk_ API key issued by this server"
	MsgInvalidAPIKey  = "Invalid API key"
	msgInternal       = "internal error"
)

// APIKeyAuth authenticates a data-plane request by its
// `Authorization: Bearer sgk_…` header: the format and checksum offline
// (credential.Check, no lookup for a value that fails), then one lookup of
// the key's hash with its tenant (through the KeyCache in serve). The
// status, expiry and tenant checks run on whatever row the lookup returns,
// a cached one included. A missing or non-Bearer header, a value that fails
// the check and an unknown, revoked or expired key or a deleted tenant all
// answer the same 401 UNAUTHORIZED (with MsgExpectedAPIKey for the format
// failures); the reason goes to the access log only. A lookup error is 500
// INTERNAL_ERROR, logged at ERROR, and so is a lookup still unanswered
// after KeyLookupTimeout. Behind serve's KeyCache, a Postgres outage or
// stall is a lookup error, and so fails closed, only for a key the server
// has not read in the last KeyCacheStale: the cache answers the others with
// their cached row. When the request context had already ended (the client
// hung up, the server is stopping) the same abort is logged at INFO
// ("request cancelled during the key lookup"). On success the Caller is in
// the context.
func APIKeyAuth(keys KeyLookup) gin.HandlerFunc {
	return apiKeyAuth(keys, time.Now)
}

// apiKeyAuth is APIKeyAuth on the given clock (a test seam).
func apiKeyAuth(keys KeyLookup, now func() time.Time) gin.HandlerFunc {
	return func(c *gin.Context) {
		// The reason goes to the request's access-log line, never the
		// value.
		refuse := func(message, reason string) {
			AddLogAttrs(c, slog.String("reason", reason))
			Abort(c, http.StatusUnauthorized, CodeUnauthorized, message)
		}

		header := c.GetHeader("Authorization")
		if header == "" {
			refuse(MsgInvalidAPIKey, "no Authorization header")
			return
		}
		const bearer = "Bearer "
		if !strings.HasPrefix(header, bearer) {
			refuse(MsgInvalidAPIKey, "the Authorization header is not a Bearer credential")
			return
		}
		raw := strings.TrimPrefix(header, bearer)
		// The error names the reason (shape, checksum, kind, example) and
		// never the value.
		if err := credential.Check(credential.APIKey, raw); err != nil {
			refuse(MsgExpectedAPIKey, err.Error())
			return
		}

		lookupCtx, cancel := context.WithTimeout(c.Request.Context(), KeyLookupTimeout)
		kt, err := keys.FindWithTenant(lookupCtx, credential.Hash(raw))
		cancel()
		switch {
		case errors.Is(err, storage.ErrAPIKeyNotFound):
			refuse(MsgInvalidAPIKey, "no API key has this hash")
			return
		case err != nil && c.Request.Context().Err() != nil:
			// The request context ended first: the client hung up, or the
			// server is shutting down. That is no server error, so it is
			// logged at INFO (and so is the access record); the request is
			// still aborted, and nothing is stored or claimed.
			const reason = "request cancelled during the key lookup"
			slog.Info(reason,
				slog.String("request_id", RequestIDFrom(c)),
				slog.String("route", c.FullPath()),
				slog.String("err", err.Error()))
			AddLogAttrs(c, slog.String("reason", reason))
			c.Set(logInfoKey, true)
			Abort(c, http.StatusInternalServerError, CodeInternalError, msgInternal)
			return
		case err != nil:
			// A lookup cut off by KeyLookupTimeout lands here too, its
			// error naming the context deadline.
			slog.Error("api key lookup failed",
				slog.String("request_id", RequestIDFrom(c)),
				slog.String("route", c.FullPath()),
				slog.String("err", err.Error()))
			Abort(c, http.StatusInternalServerError, CodeInternalError, msgInternal)
			return
		}
		key, tenant := kt.Key, kt.Tenant
		switch {
		case key.Status != "active" || key.RevokedAt != nil:
			refuse(MsgInvalidAPIKey, "the API key is revoked")
			return
		case key.ExpiresAt != nil && !now().Before(*key.ExpiresAt):
			refuse(MsgInvalidAPIKey, "the API key is expired")
			return
		case tenant.DeletedAt != nil:
			refuse(MsgInvalidAPIKey, "the API key's tenant is deleted")
			return
		}
		c.Set(callerKey, Caller{
			APIKeyID:              key.ID,
			TenantID:              key.TenantID,
			CollectorID:           tenant.CollectorID,
			InvalidEnvelopeAction: tenant.InvalidEnvelopeAction,
		})
		c.Next()
	}
}

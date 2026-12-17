package admin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// Messages shared by several routes.
const (
	msgTenantNotFound = "tenant not found"
	msgInternal       = "internal error (see the server log for this request id)"
	msgNoSuchRoute    = "no such route"
)

// publishTimeout bounds one Valkey publish after a committed write.
const publishTimeout = 2 * time.Second

// NoRoute answers a request no admin route serves: 404 NOT_FOUND (also a
// known path with another method).
func NoRoute(c *gin.Context) {
	middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgNoSuchRoute)
}

// ok answers status with data in the success envelope.
func ok(c *gin.Context, status int, data any) {
	c.JSON(status, middleware.Response{OK: true, Data: data})
}

// internalError logs a failure the caller cannot fix and answers 500
// INTERNAL_ERROR (Postgres down or anything unexpected).
func internalError(c *gin.Context, what string, err error) {
	logInternal(c, what, err)
	middleware.Abort(c, http.StatusInternalServerError, middleware.CodeInternalError, msgInternal)
}

// logInternal logs a failure the caller cannot fix with the request id (the
// answer's message points at it), never in the answer.
func logInternal(c *gin.Context, what string, err error) {
	slog.Error("admin: "+what,
		slog.String("request_id", middleware.RequestIDFrom(c)),
		slog.String("route", c.FullPath()),
		slog.String("err", err.Error()))
}

// validationFailed answers 400 VALIDATION_FAILED with the given details.
func validationFailed(c *gin.Context, message string, details ...middleware.Detail) {
	middleware.Abort(c, http.StatusBadRequest, middleware.CodeValidationFailed, message, details...)
}

// authorizeDeployment checks the caller against the deployment-wide scope
// (middleware.AllTenants: the tenant list and create, the keyring, the
// field table, the status) and answers a refusal itself with 401
// UNAUTHORIZED. It returns false when it answered.
func authorizeDeployment(c *gin.Context) bool {
	p, _ := middleware.PrincipalFrom(c)
	if err := middleware.Authorize(p, middleware.AllTenants); err != nil {
		middleware.Abort(c, http.StatusUnauthorized, middleware.CodeUnauthorized, "the admin credential does not cover this deployment-wide route")
		return false
	}
	return true
}

// authorizeTenant checks the caller against one tenant and answers a
// refusal itself with 404 NOT_FOUND, the same answer as a tenant that does
// not exist. It returns false when it answered.
func authorizeTenant(c *gin.Context, id string) bool {
	p, _ := middleware.PrincipalFrom(c)
	if err := middleware.Authorize(p, id); err != nil {
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgTenantNotFound)
		return false
	}
	return true
}

// pathTenant returns the :tenant path parameter once it is a tenant id
// (400 VALIDATION_FAILED otherwise) and the caller may act on it (404
// otherwise); ok is false when it answered.
func pathTenant(c *gin.Context) (id string, ok bool) {
	id = c.Param("tenant")
	if !tenant.ValidID(id) {
		validationFailed(c, "the path's tenant is not a tenant id",
			middleware.Detail{Field: "tenant", Issue: middleware.IssueInvalid, Message: "a tenant id matches " + tenant.IDPattern})
		return "", false
	}
	if !authorizeTenant(c, id) {
		return "", false
	}
	return id, true
}

// liveTenant reads the path tenant and answers 404 when it does not exist
// or was deleted (500 on a store failure).
func (h *Handler) liveTenant(c *gin.Context) (*tenantView, bool) {
	id, valid := pathTenant(c)
	if !valid {
		return nil, false
	}
	t, err := h.deps.Tenants.Get(c.Request.Context(), id)
	switch {
	case errors.Is(err, storage.ErrTenantNotFound):
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgTenantNotFound)
		return nil, false
	case err != nil:
		internalError(c, "read the tenant", err)
		return nil, false
	}
	v := viewTenant(t)
	return &v, true
}

// detached is a context for work that follows a committed write: it keeps
// the request's values, not its cancellation, and ends after timeout.
func detached(c *gin.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(c.Request.Context()), timeout)
}

// Pagination of the list routes (docs/api/openapi.yaml): ?limit= and ?cursor=,
// items in (created_at, id) order.
const (
	DefaultPageLimit = 50
	MaxPageLimit     = 500
)

// page is a parsed ?limit= and ?cursor=.
type page struct {
	limit int
	after *storage.Position
}

// listData is the data of a list route: one page of items and the cursor
// of the next page, null on the last one.
type listData[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// base64URLChars is the alphabet of a cursor (unpadded base64url).
var base64URLChars = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// encodeCursor returns the opaque cursor of a position: the unpadded
// base64url of the JSON array [created_at as RFC 3339 with nanoseconds in
// UTC, id].
func encodeCursor(p storage.Position) string {
	b, _ := json.Marshal([2]string{p.CreatedAt.UTC().Format(time.RFC3339Nano), p.ID})
	return base64.RawURLEncoding.EncodeToString(b)
}

// decodeCursor is encodeCursor's inverse; validID checks the id part (a
// tenant id, a key id). Anything else is an error.
func decodeCursor(s string, validID func(string) bool) (*storage.Position, error) {
	if !base64URLChars.MatchString(s) {
		return nil, errors.New("not unpadded base64url")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("not unpadded base64url")
	}
	var parts []string
	if err := json.Unmarshal(raw, &parts); err != nil || len(parts) != 2 {
		return nil, errors.New("not a cursor of this list")
	}
	at, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil || !validID(parts[1]) {
		return nil, errors.New("not a cursor of this list")
	}
	return &storage.Position{CreatedAt: at, ID: parts[1]}, nil
}

// parsePage reads ?limit= (default DefaultPageLimit, 1 to MaxPageLimit, a
// plain decimal) and ?cursor= (from a next_cursor of the same list) and
// answers 400 VALIDATION_FAILED itself for a bad one; ok is false when it
// answered.
func parsePage(c *gin.Context, validID func(string) bool) (page, bool) {
	p := page{limit: DefaultPageLimit}
	var details []middleware.Detail
	if raw, set := c.GetQuery("limit"); set {
		n, err := strconv.Atoi(raw)
		switch {
		case err != nil || strconv.Itoa(n) != raw:
			details = append(details, middleware.Detail{Field: "limit", Issue: middleware.IssueInvalid,
				Message: "limit is a whole number from 1 to " + strconv.Itoa(MaxPageLimit)})
		case n < 1 || n > MaxPageLimit:
			details = append(details, middleware.Detail{Field: "limit", Issue: middleware.IssueOutOfRange,
				Message: "limit is a whole number from 1 to " + strconv.Itoa(MaxPageLimit)})
		default:
			p.limit = n
		}
	}
	if raw, set := c.GetQuery("cursor"); set {
		after, err := decodeCursor(raw, validID)
		if err != nil {
			details = append(details, middleware.Detail{Field: "cursor", Issue: middleware.IssueMalformed,
				Message: "cursor must be a next_cursor this list returned: " + err.Error()})
		} else {
			p.after = after
		}
	}
	if len(details) > 0 {
		validationFailed(c, "bad pagination parameters", details...)
		return page{}, false
	}
	return p, true
}

// pageOf turns the rows a store returned for limit+1 into one page: the
// first limit items and, when there were more, the cursor of the last one
// kept.
func pageOf[R, T any](rows []R, limit int, view func(R) T, pos func(R) storage.Position) listData[T] {
	out := listData[T]{Items: make([]T, 0, min(len(rows), limit))}
	if len(rows) > limit {
		next := encodeCursor(pos(rows[limit-1]))
		out.NextCursor = &next
		rows = rows[:limit]
	}
	for _, r := range rows {
		out.Items = append(out.Items, view(r))
	}
	return out
}

package middleware

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// AdminBodyLimit bounds the body of every admin route (1 MiB).
const AdminBodyLimit = 1 << 20

// Error codes of the admin plane beyond the shared ones (ARCHITECTURE
// 10.8). Admin errors are never sanitised: the message says what is wrong.
const (
	// CodeInvalidPredicate: a manual rule's predicate has a shape the API
	// does not take.
	CodeInvalidPredicate = "INVALID_PREDICATE"
	// CodeFieldNotMinable: a flow lists a field flows may not mine.
	CodeFieldNotMinable = "FIELD_NOT_MINABLE"
	// CodeNotYetVisible: a check row the sink has not flushed yet.
	CodeNotYetVisible = "NOT_YET_VISIBLE"
	// CodeConflict: a duplicate flow name, or a tenant id (or collector id)
	// that exists or was deleted.
	CodeConflict = "CONFLICT"
	// CodeGuardTripped: a switch to block while the flow's last run
	// tripped the blast-radius guard.
	CodeGuardTripped = "GUARD_TRIPPED"
	// CodeRuleAutoReadonly: a write to a mined rule.
	CodeRuleAutoReadonly = "RULE_AUTO_READONLY"
)

// IssueUnknownField is the VALIDATION_FAILED issue of a body member the
// route does not take (the admin plane's JSON is strict).
const IssueUnknownField = "unknown_field"

// Principal is the authenticated caller of an admin route. In v0.1 the only
// credential is the deployment's admin token, a superuser over every
// tenant; tenant-scoped tokens will be principals with fewer rights, and
// Authorize is the one place that decides.
type Principal struct {
	// Superuser covers every tenant and the deployment-wide routes.
	Superuser bool
}

// ErrForbidden is Authorize's refusal.
var ErrForbidden = errors.New("the admin credential does not cover this tenant")

// AllTenants is the scope of a deployment-wide route (the tenant list and
// create, the keyring, the field table, the status) for Authorize.
const AllTenants = ""

// Authorize decides whether p may act on tenant (AllTenants for a
// deployment-wide route): nil when it may, ErrForbidden otherwise. Every
// admin route calls it before it touches a store.
func Authorize(p Principal, tenant string) error {
	if p.Superuser {
		return nil
	}
	return ErrForbidden
}

// principalKey is where AdminAuth stores the Principal.
const principalKey = "sg_principal"

// PrincipalFrom returns the principal AdminAuth stored, false on a route
// without it.
func PrincipalFrom(c *gin.Context) (Principal, bool) {
	v, ok := c.Get(principalKey)
	if !ok {
		return Principal{}, false
	}
	p, ok := v.(Principal)
	return p, ok
}

// SetPrincipal stores p as the caller of the request: AdminAuth's result,
// and the seam a test uses to run the admin routes as another principal.
func SetPrincipal(c *gin.Context, p Principal) { c.Set(principalKey, p) }

// The messages of an admin 401. A bearer that is not an admin token at all
// (no or a non-Bearer header, the wrong shape or checksum, an API key) gets
// MsgExpectedAdminToken, which names what the plane takes; a well-formed
// admin token that is not this deployment's gets MsgInvalidAdminToken.
const (
	MsgExpectedAdminToken = "expected the sga_ admin token of this deployment (Authorization: Bearer sga_…)"
	MsgInvalidAdminToken  = "invalid admin token"
)

// AdminAuth authenticates an admin request by its
// `Authorization: Bearer sga_…` header against the deployment's token: the
// shape and checksum offline (credential.Check, which involves no secret),
// then credential.Equal, a constant-time comparison of the two values'
// digests. Every refusal is 401 UNAUTHORIZED; the reason goes to the
// access log (AccessLog), never the value. On success the request's Principal is the superuser.
// token must be a valid admin token (the server checks it at boot); an
// empty token refuses every request.
func AdminAuth(token string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// The reason goes to the request's access-log line, never the
		// value.
		refuse := func(message, reason string) {
			AddLogAttrs(c, slog.String("reason", reason))
			Abort(c, http.StatusUnauthorized, CodeUnauthorized, message)
		}
		header := c.GetHeader("Authorization")
		if header == "" {
			refuse(MsgExpectedAdminToken, "no Authorization header")
			return
		}
		const bearer = "Bearer "
		if !strings.HasPrefix(header, bearer) {
			refuse(MsgExpectedAdminToken, "the Authorization header is not a Bearer credential")
			return
		}
		raw := strings.TrimPrefix(header, bearer)
		if err := credential.Check(credential.AdminToken, raw); err != nil {
			refuse(MsgExpectedAdminToken, err.Error())
			return
		}
		if token == "" || !credential.Equal(raw, token) {
			refuse(MsgInvalidAdminToken, "not this deployment's admin token")
			return
		}
		SetPrincipal(c, Principal{Superuser: true})
		c.Next()
	}
}

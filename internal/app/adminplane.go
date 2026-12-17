package app

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/server/admin"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
)

// The listeners the roles open, as the listen seam names them: serve opens
// all three, the worker only ops.
const (
	listenerData  = "data"
	listenerAdmin = "admin"
	listenerOps   = "ops"
)

// devTokenOut is where dev mode prints its ephemeral admin token (stderr,
// never through slog; a test seam).
var devTokenOut io.Writer = os.Stderr

// newAdminToken draws dev mode's ephemeral admin token (a test seam).
var newAdminToken = func() (string, error) { return credential.New(credential.AdminToken) }

// resolveAdminToken returns the admin token serve accepts: SIGNALGATE_ADMIN_TOKEN
// when it is set (ValidateSecurityConfig has checked it), else, in dev mode
// only, a fresh token printed once to stderr with a dev-only warning. It
// never logs the token.
func resolveAdminToken(configured string, dev bool) (string, error) {
	if configured != "" {
		return configured, nil
	}
	if !dev {
		// ValidateSecurityConfig refuses this first; kept as a backstop.
		return "", errors.New("SIGNALGATE_ADMIN_TOKEN is not set")
	}
	tok, err := newAdminToken()
	if err != nil {
		return "", fmt.Errorf("draw an ephemeral admin token: %w", err)
	}
	if _, err := fmt.Fprintf(devTokenOut,
		"signalgate serve: dev only: SIGNALGATE_ADMIN_TOKEN is not set, so this process accepts an ephemeral admin token until it exits. "+
			"Never run a deployment in dev mode. The token:\n%s\n", tok); err != nil {
		return "", fmt.Errorf("print the ephemeral admin token: %w", err)
	}
	return tok, nil
}

// serveKeyring is the keyring serve loads: the data plane opens envelopes
// with it and the admin plane lists it. *envelope.DirKeyring and
// *envelope.Ring (dev mode's ephemeral key) implement it.
type serveKeyring interface {
	envelope.Keyring
	admin.Keyring
}

// newAdminRouter builds the routes of the admin listener: /admin/v1 behind
// the admin token, and nothing else (every other path is 404 NOT_FOUND).
// No data-plane route is mounted here, and no admin route on the data
// listener.
func newAdminRouter(h *admin.Handler, token string) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.RedirectTrailingSlash = false
	r.RedirectFixedPath = false
	r.Use(middleware.RequestID(), middleware.AccessLog(listenerAdmin), middleware.Recovery())
	h.Register(r, middleware.AdminAuth(token))
	return r
}

// queueDepth is the sink's queued rows for the status; a sink without the
// method reports 0.
type queueDepth struct{ s sink.Sink }

func (q queueDepth) QueueDepth() int {
	if d, ok := q.s.(interface{ QueueDepth() int }); ok {
		return d.QueueDepth()
	}
	return 0
}

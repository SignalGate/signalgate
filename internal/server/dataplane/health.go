package dataplane

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// readyTimeout bounds one readiness decision (a Postgres ping, a schema
// read and a Valkey ping).
const readyTimeout = 2 * time.Second

// status is the body of /healthz and /readyz: the state alone, nothing
// that tells an outsider about the deployment.
type status struct {
	Status ReadyState `json:"status"`
}

// Healthz is GET /healthz: a bare 200 while the process serves HTTP.
func (h *Handler) Healthz(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, status{Status: Ready})
}

// Readyz is GET /readyz: 503 {"status":"not_ready"} until Postgres answers
// at the expected schema version and the first full rule sync has
// succeeded; then 200 {"status":"ok"}, or 200 {"status":"degraded"} while
// the replay guard fails open (a 503 there would make a proxy drop the
// server and turn weakened replay protection into none).
func (h *Handler) Readyz(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), readyTimeout)
	defer cancel()
	state := h.deps.Readiness.Ready(ctx)
	code := http.StatusOK
	if state != Ready && state != Degraded {
		state, code = NotReady, http.StatusServiceUnavailable
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(code, status{Status: state})
}

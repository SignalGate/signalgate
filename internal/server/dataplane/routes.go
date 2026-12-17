package dataplane

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// MsgAPIVersionUnsupported is the message of a /v0 path (ARCHITECTURE
// 10.3): a client built for another API gets a clear 404 instead of a
// half-working call.
const MsgAPIVersionUnsupported = "this server serves /v1; use a SignalGate Open Source client"

// Register mounts the data-plane routes on r. auth authenticates /v1/check
// and /v1/log (middleware.APIKeyAuth); the body limit follows it, so an
// unauthenticated request never has its body read. r must already run
// middleware.RequestID. Register also sets r's NoRoute: any /v0 path that
// no other route serves is 404 API_VERSION_UNSUPPORTED, any other unknown
// path 404 NOT_FOUND (a wrong method on a known path included).
func (h *Handler) Register(r *gin.Engine, auth gin.HandlerFunc) {
	limit := middleware.BodyLimit(middleware.DataPlaneBodyLimit)
	v1 := r.Group("/v1")
	v1.POST("/check", auth, limit, h.Check)
	v1.POST("/log", auth, limit, h.Log)
	v1.GET("/collector.js", h.CollectorLatest)
	v1.GET("/collector/:file", h.CollectorVersioned)
	r.GET("/healthz", h.Healthz)
	r.GET("/readyz", h.Readyz)
	r.NoRoute(NoRoute)
}

// NoRoute answers a request no route serves: 404 API_VERSION_UNSUPPORTED
// for /v0 and every path under it, 404 NOT_FOUND otherwise.
func NoRoute(c *gin.Context) {
	p := c.Request.URL.Path
	if p == "/v0" || strings.HasPrefix(p, "/v0/") {
		middleware.Abort(c, http.StatusNotFound, middleware.CodeAPIVersionUnsupported, MsgAPIVersionUnsupported)
		return
	}
	middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, "no such route")
}

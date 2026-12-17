package dataplane

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// The collector routes' constants.
const (
	scriptContentType = "text/javascript; charset=utf-8"
	// cacheImmutable: a versioned URL's bytes never change (SRI pins them).
	cacheImmutable = "public, max-age=31536000, immutable"
	// latestLabel is the version label of the unversioned alias.
	latestLabel          = LatestLabel
	msgCollectorNotBuilt = "this binary was built without the browser collector: run make collector before make build"
	msgNoCollector       = "this server serves no collector of that version"
)

// CollectorVersioned is GET /v1/collector/<X.Y.Z>.js: the IIFE build for
// SRI-pinned script tags. It serves the current build for the binary's own
// release version and for every earlier patch or pre-release of its own
// X.Y, and the previous-minor slot's build for that slot's version
// (browser.Bundle.Versioned); anything else is 404, and a binary without a
// build answers 503 COLLECTOR_NOT_BUILT. A dev binary has no versioned
// build of its own (use /v1/collector.js). The answer may be cached for a
// year and loaded from any origin.
func (h *Handler) CollectorVersioned(c *gin.Context) {
	b := h.deps.Collector
	if !b.Built() {
		middleware.Abort(c, http.StatusServiceUnavailable, middleware.CodeCollectorNotBuilt, msgCollectorNotBuilt)
		return
	}
	version, ok := strings.CutSuffix(c.Param("file"), ".js")
	if !ok {
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgNoCollector)
		return
	}
	script, ok := b.Versioned(h.cfg.Version, version)
	if !ok {
		middleware.Abort(c, http.StatusNotFound, middleware.CodeNotFound, msgNoCollector)
		return
	}
	label := script.Version
	if label == "" {
		// The current build: counted under the binary's own version (an
		// earlier patch's URL served by it included), so the label set
		// stays bounded whatever versions are requested.
		label, _ = browser.ReleaseVersion(h.cfg.Version)
	}
	scriptHeaders(c)
	c.Header("Cache-Control", cacheImmutable)
	obs.M.CollectorRequests.Inc(label)
	h.deps.CollectorRequests.Record(label)
	c.Data(http.StatusOK, scriptContentType, script.Body)
}

// CollectorLatest is GET /v1/collector.js, the unversioned alias of the
// current build for development and curl: never cached without a check
// (no-cache) and validated by an ETag of the build's SRI hash, so a
// matching If-None-Match is 304. Never shown with SRI. Without a build it
// is 503 COLLECTOR_NOT_BUILT.
func (h *Handler) CollectorLatest(c *gin.Context) {
	script, ok := h.deps.Collector.Current()
	if !ok {
		middleware.Abort(c, http.StatusServiceUnavailable, middleware.CodeCollectorNotBuilt, msgCollectorNotBuilt)
		return
	}
	etag := `"` + script.Integrity + `"`
	scriptHeaders(c)
	c.Header("Cache-Control", "no-cache")
	c.Header("ETag", etag)
	obs.M.CollectorRequests.Inc(latestLabel)
	h.deps.CollectorRequests.Record(latestLabel)
	if etagMatches(c.GetHeader("If-None-Match"), etag) {
		c.Status(http.StatusNotModified)
		return
	}
	c.Data(http.StatusOK, scriptContentType, script.Body)
}

// scriptHeaders lets any page load the script (it is public and carries no
// credentials) and keeps browsers from sniffing another type.
func scriptHeaders(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Cross-Origin-Resource-Policy", "cross-origin")
	c.Header("X-Content-Type-Options", "nosniff")
}

// etagMatches implements If-None-Match against one strong ETag: "*" or a
// comma-separated list holding it (a weak W/ form compares equal, as the
// weak comparison of RFC 9110 says).
func etagMatches(header, etag string) bool {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "*" || strings.TrimPrefix(part, "W/") == etag {
			return true
		}
	}
	return false
}

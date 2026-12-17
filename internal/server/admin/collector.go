package admin

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/collector/browser"
)

// collectorConfigView is the data of GET …/collector-config.
type collectorConfigView struct {
	TenantID    string `json:"tenant_id"`
	CollectorID string `json:"collector_id"`
	// KID is the id of the keyring key the config names (the newest).
	KID string `json:"kid"`
	// Config is the public sgc1_ collector config for createCollector.
	Config string `json:"config"`
	// ScriptTag loads the versioned collector script of this release from
	// SIGNALGATE_PUBLIC_URL, pinned by its SRI hash; empty when Warning
	// says why there is none.
	ScriptTag string `json:"script_tag,omitempty"`
	Warning   string `json:"warning,omitempty"`
}

// The warnings of a collector config without a script tag.
const (
	warnNotBuilt = "this binary embeds no collector build, so there is no script tag: run make collector, then build the binary again " +
		"(or load the collector from your own bundle with createCollector and this config)"
	warnNotRelease = "this binary has no release version, so there is no versioned script tag: " +
		"during development load <SIGNALGATE_PUBLIC_URL>/v1/collector.js, or use a release build"
)

// CollectorConfig is GET /admin/v1/tenants/{tenant}/collector-config: the
// tenant's public sgc1_ collector config for the newest key of the keyring
// and the ready <script> tag of this release's versioned collector URL on
// SIGNALGATE_PUBLIC_URL with its integrity hash. When the binary embeds no
// collector build, or has no release version, the config comes with a
// warning instead of the tag. 404 when the tenant does not exist or was
// deleted.
func (h *Handler) CollectorConfig(c *gin.Context) {
	t, found := h.liveTenant(c)
	if !found {
		return
	}
	key := h.deps.Keyring.Newest()
	cfg, err := key.CollectorConfig(t.CollectorID)
	if err != nil {
		internalError(c, "build the collector config", err)
		return
	}
	encoded, err := cfg.Encode()
	if err != nil {
		internalError(c, "encode the collector config", err)
		return
	}
	out := collectorConfigView{TenantID: t.ID, CollectorID: t.CollectorID, KID: key.KID.String(), Config: encoded}
	tag, err := h.deps.Collector.Tag(h.cfg.PublicURL, h.cfg.Version)
	switch {
	case err == nil:
		out.ScriptTag = tag
	case errors.Is(err, browser.ErrNotBuilt):
		out.Warning = warnNotBuilt
	case errors.Is(err, browser.ErrNotReleaseVersion):
		out.Warning = warnNotRelease
	default:
		out.Warning = "no script tag: " + err.Error()
	}
	ok(c, http.StatusOK, out)
}

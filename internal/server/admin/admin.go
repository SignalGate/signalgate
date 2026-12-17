// Package admin serves the admin plane, /admin/v1, on the admin listener
// (SIGNALGATE_ADMIN_ADDR, loopback by default). The data listener never
// mounts it.
//
// Every route runs behind middleware.AdminAuth (the deployment's sga_
// token, compared in constant time, gives a middleware.Principal) and the
// 1 MiB body limit, and calls middleware.Authorize with the path tenant (or
// middleware.AllTenants on a deployment-wide route) before it touches a
// store. The tenant comes from the path only, and every by-id statement the
// stores run carries it. Bodies are strict JSON (an unknown member is 400),
// answers use the {ok, data, error{code, message, request_id, details[]}}
// envelope with the error codes of ARCHITECTURE 10.8, never sanitised;
// creates answer 201, reads and updates 200, deletes 204; lists are pages
// of {items, next_cursor} in (created_at, id) order.
//
// Routes of this package: the tenants (list, create, get, patch, delete),
// a tenant's API keys (create, list, revoke) and collector config, its
// flows (create, list, get, replace, patch, delete) and their previews, its
// rules (list auto and manual; create, change and soft-delete manual ones),
// explain by check_id, evaluate and export; the keyring with its use
// (/keys), the field table (/schema/fields) and the process status
// (/status).
package admin

import (
	"context"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// TenantStore is the tenants table; *storage.TenantStore implements it.
type TenantStore interface {
	Create(ctx context.Context, in storage.TenantCreate) (*model.Tenant, error)
	Get(ctx context.Context, id string) (*model.Tenant, error)
	ListPage(ctx context.Context, after *storage.Position, limit int) ([]model.Tenant, error)
	Update(ctx context.Context, id string, p storage.TenantPatch) (*model.Tenant, error)
	Delete(ctx context.Context, id string) (*storage.TenantDeletion, error)
}

// APIKeyStore is the api_keys table; *storage.APIKeyStore implements it.
// Every method is scoped by the tenant: Revoke of another tenant's key is
// storage.ErrAPIKeyNotFound, like an unknown id.
type APIKeyStore interface {
	Create(ctx context.Context, tenantID, name, keyHash, keyPrefix string, expiresAt *time.Time) (*model.APIKey, error)
	ListPage(ctx context.Context, tenantID string, after *storage.Position, limit int) ([]model.APIKey, error)
	Revoke(ctx context.Context, tenantID, id string) error
}

// FlowStore is the flow_specs table; *storage.FlowSpecStore implements it.
// Every method is scoped by the tenant (the primary key is (tenant_id,
// name)). Update refuses a changed method (storage.ErrFlowMethodImmutable);
// Update with a changed action and Patch with an action rewrite the
// action of the flow's live auto rules in the same transaction and report
// their methods; a switch to block while the last run is guard_tripped is
// storage.ErrGuardTripped unless forced.
type FlowStore interface {
	Create(ctx context.Context, tenantID, name string, enabled bool, specJSON []byte) (*model.FlowSpecRow, error)
	Get(ctx context.Context, tenantID, name string) (*model.FlowSpecRow, error)
	ListPage(ctx context.Context, tenantID string, after *storage.Position, limit int) ([]model.FlowSpecRow, error)
	List(ctx context.Context, filter storage.ListFilter) ([]model.FlowSpecRow, error)
	Update(ctx context.Context, tenantID, name string, enabled bool, specJSON []byte, force bool) (*storage.FlowWrite, error)
	Patch(ctx context.Context, tenantID, name string, p storage.FlowPatch) (*storage.FlowWrite, error)
	Delete(ctx context.Context, tenantID, name string) (existed bool, autoDeleted int64, err error)
}

// PreviewStore is the flow_previews table; *storage.FlowPreviewStore
// implements it. Request reads the flow's stored spec in its own
// transaction, hands it to build and stores what build returns as the
// flow's new pending request (storage.ErrFlowNotFound when the flow does
// not exist; build's error as it is). Get returns the latest preview
// (storage.ErrFlowNotFound, storage.ErrPreviewNotFound).
type PreviewStore interface {
	Request(ctx context.Context, tenantID, name string, build storage.PreviewBuilder) (*model.FlowPreviewRow, error)
	Get(ctx context.Context, tenantID, name string) (*model.FlowPreviewRow, error)
}

// RuleStore is the admin plane's view of the rules table;
// *storage.RuleAdminStore implements it. Every method is scoped by the
// tenant; writes reach manual rules only (storage.ErrRuleAutoReadonly).
type RuleStore interface {
	Create(ctx context.Context, tenantID string, in storage.ManualRule) (*storage.StoredRule, error)
	Get(ctx context.Context, tenantID, id string) (*storage.StoredRule, error)
	ListPage(ctx context.Context, tenantID string, f storage.RuleFilter, after *storage.Position, limit int) ([]storage.StoredRule, error)
	Update(ctx context.Context, tenantID, id string, p storage.RulePatch) (*storage.StoredRule, error)
	Delete(ctx context.Context, tenantID, id string) (*storage.StoredRule, error)
	Definitions(ctx context.Context, tenantID string, ids []string) ([]storage.StoredRule, error)
	ListManual(ctx context.Context, tenantID string) ([]storage.StoredRule, error)
}

// CheckReader reads one checks row back from ClickHouse, the explain read;
// *sink.CheckReader implements it (sink.ErrCheckNotFound when there is no
// row), and sink.NoChecks is the reader of a server that stores no checks
// (EVENT_SINK=none: sink.ErrNoCheckStore).
type CheckReader interface {
	ReadCheck(ctx context.Context, tenantID string, checkID uuid.UUID, from, to time.Time) (*sink.StoredCheck, error)
}

// KeyUsageStore is the key_usage table, the keys' last use as flushed by
// every server process; *storage.KeyUsageStore implements it.
type KeyUsageStore interface {
	List(ctx context.Context) ([]storage.KeyUsage, error)
}

// Keyring is the RSA keyring the data plane opens envelopes with:
// *envelope.DirKeyring and *envelope.Ring implement it.
type Keyring interface {
	Keys() []*envelope.Key
	Newest() *envelope.Key
}

// KeyUsageSource is this process's in-memory key use since boot;
// *envelope.Opener implements it.
type KeyUsageSource interface {
	Usage() []envelope.KeyUsage
}

// Publisher announces writes on Valkey: a partition reload
// ("tenant:method"), a full rule reload ("*"), a flows_changed message and
// an api_keys_changed message (the tenant id).
// *storage.RuleCache implements it, and storage.NoPublisher is the publisher
// of a server without Valkey (dev mode). A failed publish is logged and not
// retried: the periodic rule sync, flow reconcile and key cache refresh
// pick the change up.
type Publisher interface {
	PublishInvalidation(ctx context.Context, tenantID, method string) error
	PublishFullInvalidation(ctx context.Context) error
	PublishFlowsChanged(ctx context.Context, key flowspec.FlowKey) error
	PublishKeysChanged(ctx context.Context, tenantID string) error
}

// KeyCache is this process's cache of the data plane's API-key lookups;
// *middleware.KeyCache implements it. InvalidateTenant drops the tenant's
// cached keys, so the next check of each reads Postgres.
type KeyCache interface {
	InvalidateTenant(tenantID string)
}

// Engine is the in-memory rule index the verdicts use; *engine.Engine
// implements it. Evaluate is the verdict of /v1/check (evaluate runs it on
// plaintext fields).
type Engine interface {
	Evaluate(tenantID, method string, event *model.Event) (rule.Action, []engine.MatchedRule)
	PartitionCounts() []engine.PartitionCount
	TotalRuleCount() int
	LastReload() (time.Time, bool)
}

// QueueDepth reports the event sink's queued rows; both sinks implement it.
type QueueDepth interface {
	QueueDepth() int
}

// Shares are the per-tenant invalid-envelope counts of /v1/check;
// *dataplane.EnvelopeShares implements it.
type Shares interface {
	All() []dataplane.TenantShare
	Of(tenant string) dataplane.TenantShare
}

// CollectorRequests are the collector scripts the data plane served over
// the last 24 hours, by version label; *dataplane.CollectorRequests
// implements it.
type CollectorRequests interface {
	Last24h() map[string]uint64
}

// Deps are the ports of the admin plane. Every one is required: a missing
// dependency is an explicit no-op, never nil (sink.NoChecks for a server
// that stores no checks, EVENT_SINK=none; storage.NoPublisher for a server
// without Valkey, dev mode).
type Deps struct {
	Tenants   TenantStore
	APIKeys   APIKeyStore
	Flows     FlowStore
	Previews  PreviewStore
	Rules     RuleStore
	Checks    CheckReader
	KeyUsage  KeyUsageStore
	Keyring   Keyring
	Usage     KeyUsageSource
	Publisher Publisher
	// KeyCache is the data plane's key cache in this process: a key revoke,
	// a tenant change and a tenant delete drop the tenant's keys from it
	// before they answer, then publish api_keys_changed for the other
	// servers.
	KeyCache KeyCache
	// Collector holds the embedded collector builds (for the script tag of
	// the collector config).
	Collector *browser.Bundle
	Engine    Engine
	Health    HealthProbe
	Sink      QueueDepth
	Shares    Shares
	// CollectorRequests feeds the status's collector member.
	CollectorRequests CollectorRequests
}

// Config holds the admin plane's settings.
type Config struct {
	// Version is the binary's version (the status, the collector tag).
	Version string
	// PublicURL is SIGNALGATE_PUBLIC_URL, the base of the collector tag.
	PublicURL string
	// Started is when the process booted (the status's uptime); zero means
	// when New ran.
	Started time.Time
	// FlowLimits are the deployment settings flow writes and previews are
	// validated against (config.Common.FlowLimits(), the worker loader's
	// too); the zero value means CH_RETENTION_DAYS=0 (a 90-day bound).
	FlowLimits flowspec.Limits
	// OuterWindow is how far the data plane lets a request timestamp (the
	// stored check timestamp) be from its clock: explain reads that span
	// around the time in the check_id, widened below by the longest gap
	// between the window check and the check_id (ExplainBounds). Zero means
	// the default (10m).
	OuterWindow time.Duration
	// ReplayMaxAge and ReplayClockSkew are REPLAY_MAX_AGE and
	// REPLAY_CLOCK_SKEW, which the status reports beside OuterWindow (for
	// `signalgate doctor`'s clock check). Zero means the default.
	ReplayMaxAge    time.Duration
	ReplayClockSkew time.Duration
}

// DefaultOuterWindow is the explain bound when Config.OuterWindow is zero
// (the data plane's window).
const DefaultOuterWindow = 10 * time.Minute

// Handler serves the admin routes. It is safe for concurrent use.
type Handler struct {
	deps   Deps
	cfg    Config
	now    func() time.Time
	newKey func() (string, error)
}

// Option changes a Handler (test seams).
type Option func(*Handler)

// WithClock sets the clock of expires_at and of the uptime.
func WithClock(now func() time.Time) Option { return func(h *Handler) { h.now = now } }

// WithKeyGenerator sets the API-key generator (credential.New for an API
// key by default).
func WithKeyGenerator(f func() (string, error)) Option { return func(h *Handler) { h.newKey = f } }

// New returns a Handler. It panics on a missing port.
func New(deps Deps, cfg Config, opts ...Option) *Handler {
	if deps.Tenants == nil || deps.APIKeys == nil || deps.Flows == nil || deps.Previews == nil ||
		deps.Rules == nil || deps.Checks == nil || deps.KeyUsage == nil || deps.Keyring == nil ||
		deps.Usage == nil || deps.Publisher == nil || deps.KeyCache == nil || deps.Collector == nil || deps.Engine == nil ||
		deps.Health == nil || deps.Sink == nil || deps.Shares == nil || deps.CollectorRequests == nil {
		panic("admin.New: every port is required (wire sink.NoChecks or storage.NoPublisher for a missing dependency)")
	}
	h := &Handler{
		deps:   deps,
		cfg:    cfg,
		now:    time.Now,
		newKey: func() (string, error) { return credential.New(credential.APIKey) },
	}
	for _, opt := range opts {
		opt(h)
	}
	if h.cfg.Started.IsZero() {
		h.cfg.Started = h.now()
	}
	if h.cfg.OuterWindow <= 0 {
		h.cfg.OuterWindow = DefaultOuterWindow
	}
	if h.cfg.ReplayMaxAge <= 0 {
		h.cfg.ReplayMaxAge = config.DefaultReplayMaxAge
	}
	if h.cfg.ReplayClockSkew <= 0 {
		h.cfg.ReplayClockSkew = config.DefaultReplayClockSkew
	}
	return h
}

// Register mounts the admin routes on r behind auth (middleware.AdminAuth)
// and the admin body limit, and sets r's NoRoute: any other path or method
// is 404 NOT_FOUND, with no redirect to a path with or without a trailing
// slash. r must already run middleware.RequestID. The tenant path parameter
// is :tenant; a flow is :name, a rule or an API key :id, a check :check_id.
func (h *Handler) Register(r *gin.Engine, auth gin.HandlerFunc) {
	r.RedirectTrailingSlash = false
	r.RedirectFixedPath = false
	g := r.Group("/admin/v1", auth, middleware.BodyLimit(middleware.AdminBodyLimit))
	g.GET("/tenants", h.ListTenants)
	g.POST("/tenants", h.CreateTenant)
	g.GET("/tenants/:tenant", h.GetTenant)
	g.PATCH("/tenants/:tenant", h.PatchTenant)
	g.DELETE("/tenants/:tenant", h.DeleteTenant)
	g.POST("/tenants/:tenant/api-keys", h.CreateAPIKey)
	g.GET("/tenants/:tenant/api-keys", h.ListAPIKeys)
	g.DELETE("/tenants/:tenant/api-keys/:id", h.RevokeAPIKey)
	g.GET("/tenants/:tenant/collector-config", h.CollectorConfig)
	g.POST("/tenants/:tenant/flows", h.CreateFlow)
	g.GET("/tenants/:tenant/flows", h.ListFlows)
	g.GET("/tenants/:tenant/flows/:name", h.GetFlow)
	g.PUT("/tenants/:tenant/flows/:name", h.ReplaceFlow)
	g.PATCH("/tenants/:tenant/flows/:name", h.PatchFlow)
	g.DELETE("/tenants/:tenant/flows/:name", h.DeleteFlow)
	g.POST("/tenants/:tenant/flows/:name/preview", h.RequestPreview)
	g.GET("/tenants/:tenant/flows/:name/preview", h.GetPreview)
	g.GET("/tenants/:tenant/rules", h.ListRules)
	g.POST("/tenants/:tenant/rules", h.CreateRule)
	g.GET("/tenants/:tenant/rules/:id", h.GetRule)
	g.PATCH("/tenants/:tenant/rules/:id", h.PatchRule)
	g.DELETE("/tenants/:tenant/rules/:id", h.DeleteRule)
	g.GET("/tenants/:tenant/checks/:check_id", h.Explain)
	g.POST("/tenants/:tenant/evaluate", h.Evaluate)
	g.GET("/tenants/:tenant/export", h.Export)
	g.GET("/keys", h.Keys)
	g.GET("/schema/fields", h.Fields)
	g.GET("/status", h.Status)
	r.NoRoute(NoRoute)
}

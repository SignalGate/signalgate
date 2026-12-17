package admin

import (
	"context"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
)

// Health is what the status route reports about the process's
// dependencies, gathered by a HealthProbe.
type Health struct {
	// Ready is the /readyz decision: ok or degraded.
	Ready bool
	// Postgres answered a ping.
	Postgres bool
	// Valkey answered a ping (false without a Valkey client).
	Valkey bool
	// ClickHouse answered and holds this build's schema; nil when the
	// server does not use ClickHouse (EVENT_SINK=none).
	ClickHouse *bool
	// MigrationsApplied: Postgres (and ClickHouse when used) is at the
	// schema version this build expects.
	MigrationsApplied bool
	// FirstRuleSync: the first full rule load succeeded.
	FirstRuleSync bool
	// PostgresVersion is the applied Postgres schema version, nil when it
	// could not be read.
	PostgresVersion *uint
	// ClickHouseVersion is the applied ClickHouse schema version, nil when
	// it could not be read or ClickHouse is not used.
	ClickHouseVersion *uint
	// ClickHouseTTLDays is the events table's TTL in days, nil when it is
	// not one signalgate manages, could not be read, or ClickHouse is not
	// used.
	ClickHouseTTLDays *int
	// ReplayFailOpen: the replay guard's nonce check fails open now (no
	// Valkey, or the last claim failed).
	ReplayFailOpen bool
	// ClickHouseMemoryLimitErrors is how many times ClickHouse hit a
	// memory limit since it started (in merges, inserts or queries), nil
	// when it could not be read or ClickHouse is not used.
	ClickHouseMemoryLimitErrors *uint64
	// ClickHouseMemoryLimitErrorLast is when the last of them happened, in
	// UTC; nil when there was none or the count is nil.
	ClickHouseMemoryLimitErrorLast *time.Time
	// ValkeyUsedMemory is the bytes Valkey's data takes (INFO used_memory),
	// ValkeyMaxMemory its maxmemory in bytes (0: no limit) and
	// ValkeyEvictedKeys the keys it evicted since it started; each nil when
	// it could not be read (no Valkey client, or Valkey did not answer).
	ValkeyUsedMemory  *uint64
	ValkeyMaxMemory   *uint64
	ValkeyEvictedKeys *uint64
}

// HealthProbe gathers the Health of the process; the server implements it
// with its pools and clients. Health must return within its context, and
// each check reports its own dependency: one that hangs is reported down
// without making another read as down (the server checks them at the same
// time, each within its own deadline).
type HealthProbe interface {
	Health(ctx context.Context) Health
}

// StatusProbeTimeout bounds the dependency probes of one status call (the
// context the route passes to Health).
const StatusProbeTimeout = 3 * time.Second

// statusData is the body of GET /admin/v1/status (ARCHITECTURE 7.5), plus
// the members `signalgate doctor` reads: the server's time, Valkey's memory
// and evictions, the replay settings and the collector's builds and
// requests.
type statusData struct {
	Version        string          `json:"version"`
	UptimeS        int64           `json:"uptime_s"`
	Time           time.Time       `json:"time"`
	Ready          bool            `json:"ready"`
	Checks         statusChecks    `json:"checks"`
	Schema         statusSchema    `json:"schema"`
	ReplayFailOpen bool            `json:"replay_fail_open"`
	Valkey         statusValkey    `json:"valkey"`
	Replay         statusReplay    `json:"replay"`
	Sink           statusSink      `json:"sink"`
	Engine         statusEngine    `json:"engine"`
	Collector      statusCollector `json:"collector"`
	Tenants        []statusTenant  `json:"tenants"`
}

// statusValkey is Valkey's memory, in bytes, and the keys it evicted since
// it started (replay nonces dropped before their TTL), each null when not
// read.
type statusValkey struct {
	UsedMemory  *uint64 `json:"used_memory"`
	MaxMemory   *uint64 `json:"maxmemory"`
	EvictedKeys *uint64 `json:"evicted_keys"`
}

// statusReplay is the replay protection's windows, in seconds:
// REPLAY_MAX_AGE, REPLAY_CLOCK_SKEW and the outer window (10m).
type statusReplay struct {
	MaxAgeS      float64 `json:"max_age_s"`
	ClockSkewS   float64 `json:"clock_skew_s"`
	OuterWindowS float64 `json:"outer_window_s"`
}

// statusCollector is the embedded collector: the release version its
// current build is served as (null without a build, or for a binary
// without a release version), the previous-minor slot's version (null when
// the slot is empty) and the scripts served per version label over the
// last 24 hours of this process (dataplane.CollectorWindow).
type statusCollector struct {
	Version         *string           `json:"version"`
	PreviousVersion *string           `json:"previous_version"`
	Requests24h     map[string]uint64 `json:"requests_24h"`
}

type statusChecks struct {
	PG                bool  `json:"pg"`
	Valkey            bool  `json:"valkey"`
	ClickHouse        *bool `json:"clickhouse"`
	MigrationsApplied bool  `json:"migrations_applied"`
	FirstRuleSync     bool  `json:"first_rule_sync"`
}

type statusSchema struct {
	PGVersion *uint `json:"pg_version"`
	CHVersion *uint `json:"ch_version"`
	CHTTLDays *int  `json:"ch_ttl_days"`
}

// statusSink is the event sink's queue and drops, and how many times
// ClickHouse hit a memory limit since it started (null when not read).
type statusSink struct {
	QueueDepth                     int               `json:"queue_depth"`
	DroppedTotal                   map[string]uint64 `json:"dropped_total"`
	ClickHouseMemoryLimitErrors    *uint64           `json:"clickhouse_memory_limit_errors"`
	ClickHouseMemoryLimitErrorLast *time.Time        `json:"clickhouse_memory_limit_error_last"`
}

type statusEngine struct {
	Loaded       bool              `json:"loaded"`
	LastReloadAt *time.Time        `json:"last_reload_at"`
	RulesTotal   int               `json:"rules_total"`
	Partitions   []statusPartition `json:"partitions"`
}

type statusPartition struct {
	Key   string `json:"key"`
	Rules int    `json:"rules"`
}

// statusTenant is one tenant's invalid-envelope share of /v1/check over
// the window: counted in this process's memory, so it starts over at every
// restart and does not include other server processes (Window says so).
type statusTenant struct {
	ID string `json:"id"`
	// InvalidEnvelopeShare1h is Invalid / Checks, null without a check.
	InvalidEnvelopeShare1h *float64 `json:"invalid_envelope_share_1h"`
	Checks                 uint64   `json:"checks"`
	Invalid                uint64   `json:"invalid"`
	Window                 string   `json:"window"`
}

func viewShare(s dataplane.TenantShare) statusTenant {
	out := statusTenant{ID: s.TenantID, Checks: s.Total, Invalid: s.Invalid, Window: dataplane.ShareWindow}
	if s.Total > 0 {
		share := math.Round(s.Share()*1e6) / 1e6
		out.InvalidEnvelopeShare1h = &share
	}
	return out
}

// Status is GET /admin/v1/status (?tenant= keeps one tenant's partitions
// and share): the version, the uptime and the server's time, readiness and
// its checks, the schema versions and the ClickHouse TTL, whether replay
// protection fails open, Valkey's memory and evictions, the replay
// settings, the sink's queue and drops and ClickHouse's memory-limit
// errors, the in-memory rule index the verdicts use (not Postgres), the
// embedded collector's versions and the scripts
// served over the last 24 hours, and the per-tenant invalid-envelope share
// of the last hour of this process.
// A dependency that is down is reported, never an error: the route still
// answers 200. It raises no flag of its own: `signalgate doctor` judges
// the numbers (the 5% share, the clock skew, a previous-collector
// request, a memory-limit error, a Valkey eviction).
func (h *Handler) Status(c *gin.Context) {
	if !authorizeDeployment(c) {
		return
	}
	filter, set := c.GetQuery("tenant")
	if set && !tenant.ValidID(filter) {
		validationFailed(c, "tenant is not a tenant id",
			middleware.Detail{Field: "tenant", Issue: middleware.IssueInvalid, Message: "a tenant id matches " + tenant.IDPattern})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), StatusProbeTimeout)
	defer cancel()
	health := h.deps.Health.Health(ctx)

	now := h.now()
	out := statusData{
		Version: h.cfg.Version,
		UptimeS: int64(now.Sub(h.cfg.Started) / time.Second),
		Time:    now.UTC(),
		Ready:   health.Ready,
		Checks: statusChecks{
			PG:                health.Postgres,
			Valkey:            health.Valkey,
			ClickHouse:        health.ClickHouse,
			MigrationsApplied: health.MigrationsApplied,
			FirstRuleSync:     health.FirstRuleSync,
		},
		Schema: statusSchema{
			PGVersion: health.PostgresVersion,
			CHVersion: health.ClickHouseVersion,
			CHTTLDays: health.ClickHouseTTLDays,
		},
		ReplayFailOpen: health.ReplayFailOpen,
		Valkey: statusValkey{
			UsedMemory:  health.ValkeyUsedMemory,
			MaxMemory:   health.ValkeyMaxMemory,
			EvictedKeys: health.ValkeyEvictedKeys,
		},
		Replay: statusReplay{
			MaxAgeS:      h.cfg.ReplayMaxAge.Seconds(),
			ClockSkewS:   h.cfg.ReplayClockSkew.Seconds(),
			OuterWindowS: h.cfg.OuterWindow.Seconds(),
		},
		Collector: h.collectorStatus(),
		Sink:      statusSink{QueueDepth: h.deps.Sink.QueueDepth(), DroppedTotal: map[string]uint64{}},
		Engine:    statusEngine{RulesTotal: 0, Partitions: []statusPartition{}},
		Tenants:   []statusTenant{},
	}
	for _, reason := range sink.DropReasons() {
		out.Sink.DroppedTotal[reason] = obs.M.EventsDropped.Get(reason)
	}
	out.Sink.ClickHouseMemoryLimitErrors = health.ClickHouseMemoryLimitErrors
	out.Sink.ClickHouseMemoryLimitErrorLast = health.ClickHouseMemoryLimitErrorLast
	if at, loaded := h.deps.Engine.LastReload(); loaded {
		at = at.UTC()
		out.Engine.Loaded, out.Engine.LastReloadAt = true, &at
	}
	for _, p := range h.deps.Engine.PartitionCounts() {
		if set && !strings.HasPrefix(p.Key, filter+":") {
			continue
		}
		out.Engine.Partitions = append(out.Engine.Partitions, statusPartition{Key: p.Key, Rules: p.Rules})
		out.Engine.RulesTotal += p.Rules
	}
	if !set {
		out.Engine.RulesTotal = h.deps.Engine.TotalRuleCount()
		for _, s := range h.deps.Shares.All() {
			out.Tenants = append(out.Tenants, viewShare(s))
		}
	} else {
		out.Tenants = append(out.Tenants, viewShare(h.deps.Shares.Of(filter)))
	}
	ok(c, http.StatusOK, out)
}

// collectorStatus reads the embedded builds and the requests of the last
// 24 hours.
func (h *Handler) collectorStatus() statusCollector {
	out := statusCollector{Requests24h: h.deps.CollectorRequests.Last24h()}
	if out.Requests24h == nil {
		out.Requests24h = map[string]uint64{}
	}
	if h.deps.Collector.Built() {
		if v, err := browser.ReleaseVersion(h.cfg.Version); err == nil {
			out.Version = &v
		}
	}
	if prev, ok := h.deps.Collector.Previous(); ok {
		v := prev.Version
		out.PreviousVersion = &v
	}
	return out
}

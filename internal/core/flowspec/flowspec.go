// Package flowspec holds the flow contract shared by the server and the
// worker: the FlowSpec type, its defaults and bounds, its validation, and the
// JSON form stored in `flow_specs.spec`.
//
// The server decodes, defaults and validates a spec on every admin write; the
// worker decodes, defaults and validates the same stored JSON on every
// reconcile. Both go through Decode (which applies Defaults) and Validate
// here, with the same Limits, so they cannot disagree about a spec: a spec the
// server stores is never skipped by the worker unless a deployment setting
// (CH_RETENTION_DAYS) changed in between.
//
// The worker runs one runner per flow and honours every stored field: the
// strategy, schedule, wall-clock budget, field set and rule lifespan of the
// spec are the ones it mines with.
package flowspec

import (
	"errors"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// StrategyKind names the mining strategy of a flow.
//
// Every strategy reads the same core knobs (min_num_el_in_group,
// max_itemset_size, analysis_window, conversion_threshold, included_fields,
// max_num_rules_flow). A strategy may ignore the others: cube ignores
// max_divisions_per_field (no bucketing) and inner_pool_size (ClickHouse does
// the work, no Go-side pool).
type StrategyKind string

const (
	// StrategyEclat is the in-memory ECLAT search with bucketing, subsumption
	// pruning and push-side gating.
	StrategyEclat StrategyKind = "eclat"

	// StrategyCube is a ClickHouse GROUP BY CUBE over included_fields, with
	// no bucketing; the size, itemset and conversion filters are pushed into
	// the SQL HAVING clause.
	StrategyCube StrategyKind = "cube"
)

// Strategies returns every strategy name a flow may use, in a fixed order.
// They are exactly the keys of the worker's strategy registry
// (internal/worker/strategy checks the parity); core never imports the
// worker, so the names are declared here.
func Strategies() []StrategyKind {
	return []StrategyKind{StrategyEclat, StrategyCube}
}

// Valid reports whether k is one of Strategies().
func (k StrategyKind) Valid() bool {
	for _, s := range Strategies() {
		if k == s {
			return true
		}
	}
	return false
}

// FlowSpec describes one mining flow: for one tenant, the clusters of Method
// events that rarely lead to TargetMethod events within AnalysisWindow are
// mined into rules for Method.
//
// The JSON tags name the stored keys, but the stored form is the one Canonical
// writes: its duration fields are Go duration strings ("96h", "20m"), while
// encoding/json would write a time.Duration as integer nanoseconds. Decode and
// Canonical are the only codec for `flow_specs.spec`.
type FlowSpec struct {
	Name         string `json:"name"`
	TenantID     string `json:"tenant_id"`
	Method       string `json:"method"`        // the protected step; immutable after create
	TargetMethod string `json:"target_method"` // the event that shows the step really succeeded

	Strategy        StrategyKind  `json:"strategy"`
	Schedule        time.Duration `json:"schedule"`
	WallClockBudget time.Duration `json:"wall_clock_budget"` // bounds mining only; saving gets PersistWindow
	IncludedFields  []string      `json:"included_fields"`
	RuleLifespan    time.Duration `json:"rule_lifespan"`
	AnalysisWindow  time.Duration `json:"analysis_window"`

	ConversionThreshold  float64 `json:"conversion_threshold"`
	MinNumElInGroup      int     `json:"min_num_el_in_group"`
	MaxItemsetSize       int     `json:"max_itemset_size"`
	MaxDivisionsPerField int     `json:"max_divisions_per_field"` // eclat only; ignored by cube
	InnerPoolSize        int     `json:"inner_pool_size"`         // eclat only; ignored by cube
	MaxNumRulesFlow      int     `json:"max_num_rules_flow"`
	// MaxBlockedFraction is the blast-radius bound: a run whose mined rules
	// would block a larger share of the loaded events stores no rules.
	MaxBlockedFraction float64 `json:"max_blocked_fraction"`

	Action   rule.Action `json:"action"` // action of the mined rules
	Priority int         `json:"priority"`

	// UpdatedAt and EnabledAt are the `flow_specs.updated_at` and
	// `flow_specs.enabled_at` columns of the row the spec was loaded from
	// (zero for specs built in code). They are row metadata, not part of the
	// stored JSON: they are never encoded and never validated. EnabledAt is
	// when the flow was created or last switched from paused to enabled; the
	// worker uses it for the fast first tick.
	UpdatedAt time.Time `json:"-"`
	EnabledAt time.Time `json:"-"`
}

// FlowKey is the identity of a flow: the (tenant_id, name) primary key of
// `flow_specs`. Two tenants may use the same flow name, so never key a flow by
// its name alone.
type FlowKey struct {
	TenantID string
	Name     string
}

// String formats the key as "tenant:name", for log lines and metric labels.
func (k FlowKey) String() string { return k.TenantID + ":" + k.Name }

// Key returns the FlowKey of this spec.
func (s FlowSpec) Key() FlowKey { return FlowKey{TenantID: s.TenantID, Name: s.Name} }

// FlowActions returns the actions a flow may give its mined rules, in a fixed
// order. A flow never mines allow rules.
func FlowActions() []rule.Action {
	return []rule.Action{rule.ActionBlock, rule.ActionDryRunBlock}
}

// ErrFlowNotEnabled is returned (wrapped) by a worker write that may land
// only while its flow's row still exists, is enabled and still has the
// method the run mined for: the rules UPSERT, which reads the flow's action
// and priority from that row under FOR SHARE. The run is then discarded, as
// a run whose runner was stopped is: no rules, no publish, no status.
var ErrFlowNotEnabled = errors.New("the flow is no longer enabled (paused, deleted or re-created with another method)")

// FlowsChangedChannel is the Valkey Pub/Sub channel the server publishes on
// after every flow write (create, replace, patch, delete). The worker
// subscribes and reconciles at once; a lost message only waits for the next
// periodic reconcile.
const FlowsChangedChannel = "flows_changed"

// FormatFlowsChanged returns the flows_changed message for one flow write:
// "tenant:name". The worker reconciles every flow whatever the message says;
// the payload is for logs only.
func FormatFlowsChanged(key FlowKey) string { return key.String() }

// AllFlowsOf is the flows_changed key of a write that touched every flow of
// a tenant (the tenant delete): its message is "tenant:*". "*" is never a
// flow name, so the message cannot be read as one flow's.
func AllFlowsOf(tenantID string) FlowKey { return FlowKey{TenantID: tenantID, Name: "*"} }

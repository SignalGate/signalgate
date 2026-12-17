// Package preview holds the contract of a flow preview shared by the server
// and the worker: the `flow_previews.status` vocabulary, the request the
// worker reads and the JSON shape of `flow_previews.result`.
//
// A preview is one mining pass of a flow, enabled or paused, optionally with
// a partial spec override. The server stores the request (the flow's spec
// with the override applied, validated by internal/core/flowspec) with status
// pending; the worker runs it once under the same MAX_CONCURRENT_MINES slots
// as the scheduled runs and writes the result only while the request is
// still the latest one for its flow (requested_at unchanged). A preview never
// writes rules, never publishes an invalidation and never touches the flow's
// last_run_* columns.
package preview

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
)

// Status is the `flow_previews.status` vocabulary. A request is pending until
// the worker has run it; every other status is final for that request. The
// final statuses are the run statuses a scheduled run of the previewed spec
// would have ended with.
type Status string

const (
	// StatusPending: requested, not run yet (or running).
	StatusPending Status = "pending"
	// StatusOK: the pass mined at least one rule and the blast-radius guard
	// would let a scheduled run write them.
	StatusOK Status = "ok"
	// StatusZeroRules: the pass mined no rule.
	StatusZeroRules Status = "zero_rules"
	// StatusGuardTripped: a scheduled run with this spec would store no rules
	// (Result.Guard says why); the metrics and candidates are still written.
	StatusGuardTripped Status = "guard_tripped"
	// StatusTimeout: wall_clock_budget ran out before any rule was found, or
	// inside the strategy's own ClickHouse I/O. No result.
	StatusTimeout Status = "timeout"
	// StatusError: any other failure of the pass. No result.
	StatusError Status = "error"
	// StatusInvalid: the stored preview spec no longer validates where the
	// worker runs it (for example CH_RETENTION_DAYS was lowered). No result.
	StatusInvalid Status = "invalid"
)

// Statuses returns every status, in a fixed order (the values the
// flow_previews status CHECK constraint allows).
func Statuses() []Status {
	return []Status{
		StatusPending, StatusOK, StatusZeroRules, StatusGuardTripped,
		StatusTimeout, StatusError, StatusInvalid,
	}
}

// String returns the stored value.
func (s Status) String() string { return string(s) }

// Done reports whether s is a final status (anything but pending).
func (s Status) Done() bool { return s != StatusPending }

// HasResult reports whether a request that ended with s carries a Result:
// ok, zero_rules and guard_tripped do, the failures do not.
func (s Status) HasResult() bool {
	switch s {
	case StatusOK, StatusZeroRules, StatusGuardTripped:
		return true
	default:
		return false
	}
}

// MaxCandidates is the number of candidate rules a Result keeps: the
// strongest ones in Rank order.
const MaxCandidates = 50

// Request is a pending preview as the worker reads it from flow_previews:
// the flow, the requested_at supersede token and the canonical spec to run.
type Request struct {
	TenantID    string
	Name        string
	RequestedAt time.Time
	Spec        []byte
}

// Result is the JSON stored in `flow_previews.result`.
type Result struct {
	// Metrics are the pass's RunMetrics, the shape a scheduled run writes to
	// flow_specs.last_run_metrics.
	Metrics runmetrics.RunMetrics `json:"metrics"`
	// BudgetCut is true when wall_clock_budget ran out while ECLAT searched
	// and the candidates are the rules found until then (a scheduled run
	// would count it as outcome partial).
	BudgetCut bool `json:"budget_cut"`
	// Guard is the blast-radius guard's verdict on the metrics, as a
	// scheduled run of the same spec would apply it.
	Guard Guard `json:"guard"`
	// CandidatesTotal is the number of mined rules the store would accept,
	// before the cut to MaxCandidates.
	CandidatesTotal int `json:"candidates_total"`
	// Candidates are the strongest of them, in Rank order, at most
	// MaxCandidates.
	Candidates []Candidate `json:"candidates"`
}

// Guard is the blast-radius guard's verdict on a preview.
type Guard struct {
	// Tripped is true when a scheduled run with this spec would store none of
	// the rules.
	Tripped bool `json:"tripped"`
	// Reasons are the conditions that held (base_conversion,
	// blocked_fraction), in the guard's order; empty when not tripped.
	Reasons []string `json:"reasons"`
	// Message names each condition with the pass's value and the spec's
	// bound; empty when not tripped.
	Message string `json:"message"`
}

// Candidate is one rule the pass mined, in the stored rule form, with the
// size and conversion of the cluster it matches in the loaded events.
type Candidate struct {
	Method string `json:"method"`
	// Predicates are in the stored form of internal/core/rule: an `in` value
	// is a JSON-array string and `missing` has no value.
	Predicates  map[string]rule.Predicate `json:"predicates"`
	Description string                    `json:"description"`
	// Support is the number of loaded events, both methods together, in the
	// rule's cluster (of the sample when RunMetrics.capped is true).
	Support int64 `json:"support"`
	// Conversion is the cluster's target ÷ method events; null when the
	// cluster has no method events.
	Conversion *float64 `json:"conversion"`
}

// Rank orders candidates strongest first, the order in which CUBE keeps its
// clusters: conversion ascending (a null conversion last), then support
// descending, then by predicates (their JSON form) for a deterministic order.
func Rank(c []Candidate) {
	keys := make([]string, len(c))
	for i := range c {
		keys[i] = predicateKey(c[i].Predicates)
	}
	idx := make([]int, len(c))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		x, y := c[idx[a]], c[idx[b]]
		switch {
		case x.Conversion == nil && y.Conversion != nil:
			return false
		case x.Conversion != nil && y.Conversion == nil:
			return true
		case x.Conversion != nil && *x.Conversion != *y.Conversion:
			return *x.Conversion < *y.Conversion
		case x.Support != y.Support:
			return x.Support > y.Support
		default:
			return keys[idx[a]] < keys[idx[b]]
		}
	})
	sorted := make([]Candidate, len(c))
	for i, j := range idx {
		sorted[i] = c[j]
	}
	copy(c, sorted)
}

// Top ranks c and returns its first n entries (all of them when there are
// fewer).
func Top(c []Candidate, n int) []Candidate {
	Rank(c)
	if n >= 0 && len(c) > n {
		return c[:n]
	}
	return c
}

// predicateKey is the JSON form of a predicate set (json.Marshal sorts map
// keys, so equal sets give equal keys).
func predicateKey(p map[string]rule.Predicate) string {
	b, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return string(b)
}

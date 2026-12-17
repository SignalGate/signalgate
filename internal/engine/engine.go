package engine

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
)

// Engine is the top-level rule engine.
// It holds partitioned rule sets behind an atomic pointer for lock-free reads.
type Engine struct {
	partitions atomic.Pointer[map[string]*RuleSet]
	mu         sync.Mutex // protects writes (Reload/ReloadAll), not reads

	LastUpdate atomic.Pointer[time.Time]

	// now is the clock Evaluate checks rule expiry against (a test seam).
	now func() time.Time
}

// NewEngine creates an empty engine.
func NewEngine() *Engine {
	e := &Engine{now: time.Now}
	empty := make(map[string]*RuleSet)
	e.partitions.Store(&empty)
	return e
}

// Evaluate runs the event against the rules for the given tenant and method.
// Returns the resolved action and the list of matched rules. A rule stops
// matching at its expiration_time, without waiting for the next reload.
func (e *Engine) Evaluate(tenantID, method string, event *model.Event) (rule.Action, []MatchedRule) {
	partitions := *e.partitions.Load()

	rs, ok := partitions[rule.PartitionKey(tenantID, method)]
	if !ok {
		return rule.ActionAllow, nil
	}

	matches := rs.MatchAt(event, e.now())
	action := ResolveAction(matches)
	return action, matches
}

// Reload rebuilds the index for a single partition and atomically swaps it in.
func (e *Engine) Reload(partitionKey string, rules []rule.Rule) {
	newRS := BuildRuleSet(rules)

	e.mu.Lock()
	defer e.mu.Unlock()

	current := *e.partitions.Load()
	updated := make(map[string]*RuleSet, len(current)+1)
	for k, v := range current {
		updated[k] = v
	}
	updated[partitionKey] = newRS
	e.partitions.Store(&updated)

	now := time.Now()
	e.LastUpdate.Store(&now)
}

// ReloadAll rebuilds all partitions from grouped rules and atomically swaps.
func (e *Engine) ReloadAll(rulesByPartition map[string][]rule.Rule) {
	updated := make(map[string]*RuleSet, len(rulesByPartition))
	for key, rules := range rulesByPartition {
		updated[key] = BuildRuleSet(rules)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.partitions.Store(&updated)

	now := time.Now()
	e.LastUpdate.Store(&now)
}

// TotalRuleCount returns the total number of valid rules across all
// partitions (rules rejected at load are not counted).
func (e *Engine) TotalRuleCount() int {
	partitions := *e.partitions.Load()
	total := 0
	for _, rs := range partitions {
		total += rs.RuleCount()
	}
	return total
}

// TotalInvalidRuleCount returns the number of rules the loaded partitions
// rejected when they were built.
func (e *Engine) TotalInvalidRuleCount() int {
	partitions := *e.partitions.Load()
	total := 0
	for _, rs := range partitions {
		total += rs.InvalidCount()
	}
	return total
}

// Partitions returns the number of loaded tenant:method partitions (the
// rules_partitions gauge).
func (e *Engine) Partitions() int { return len(*e.partitions.Load()) }

// PartitionCount is the number of valid rules of one loaded partition.
type PartitionCount struct {
	// Key is the partition key "tenant:method" (rule.PartitionKey).
	Key string
	// Rules counts the partition's valid rules (rules rejected at load are
	// not counted).
	Rules int
}

// PartitionCounts returns the valid rule count of every loaded partition,
// ordered by key: what the verdicts actually use, read from the in-memory
// index (the admin status shows it).
func (e *Engine) PartitionCounts() []PartitionCount {
	partitions := *e.partitions.Load()
	out := make([]PartitionCount, 0, len(partitions))
	for key, rs := range partitions {
		out = append(out, PartitionCount{Key: key, Rules: rs.RuleCount()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// LastReload returns when a partition or the whole index was last rebuilt,
// and false before the first load.
func (e *Engine) LastReload() (time.Time, bool) {
	t := e.LastUpdate.Load()
	if t == nil {
		return time.Time{}, false
	}
	return *t, true
}

// IsLoaded returns true if at least one partition has been loaded.
func (e *Engine) IsLoaded() bool {
	partitions := *e.partitions.Load()
	return len(partitions) > 0
}

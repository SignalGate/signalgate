package signalgate

import (
	"sort"
	"strings"
	"sync"
)

// Metrics holds thread-safe labeled counters. A counter is identified by
// its name plus the set of (key, value) label pairs; label ordering is
// irrelevant to identity. Increments are internal to the SDK; callers read via
// Get and Snapshot.
type Metrics struct {
	mu       sync.Mutex
	counters map[string]int64
}

func newMetrics() *Metrics {
	return &Metrics{counters: make(map[string]int64)}
}

// metricKey renders name+labels into a flat, Prometheus-style key with labels
// sorted by key (e.g. `log_dropped_total{reason="queue_full"}`), so a counter's
// identity is name + label set regardless of insertion order.
func metricKey(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(name)
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteString(`="`)
		b.WriteString(labels[k])
		b.WriteString(`"`)
	}
	b.WriteByte('}')
	return b.String()
}

// inc increments the named counter for the given label set by 1. Internal —
// external callers only ever read via Get/Snapshot.
func (m *Metrics) inc(name string, labels map[string]string) {
	key := metricKey(name, labels)
	m.mu.Lock()
	m.counters[key]++
	m.mu.Unlock()
}

// Get returns the value of the named counter for the given label set (nil for an
// unlabeled counter). Label ordering does not affect the result.
func (m *Metrics) Get(name string, labels map[string]string) int64 {
	key := metricKey(name, labels)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counters[key]
}

// Snapshot returns a flat, Prometheus-style view of all counters (labels sorted,
// e.g. `log_dropped_total{reason="queue_full"}`), so callers can diff two
// snapshots for a metrics-delta loop.
func (m *Metrics) Snapshot() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int64, len(m.counters))
	for k, v := range m.counters {
		out[k] = v
	}
	return out
}

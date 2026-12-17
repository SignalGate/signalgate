package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestShutdownPlan_RunsStepsInTheirOrder: whatever order the boot registers
// its closes in, run calls them step by step in the order of the stopStep
// constants (several of one step in registration order), skips the steps
// with nothing registered, reports the steps it ran, and runs once.
func TestShutdownPlan_RunsStepsInTheirOrder(t *testing.T) {
	var reported []string
	prev := shutdownRan
	shutdownRan = func(role string, steps []string) {
		assert.Equal(t, "test", role)
		reported = steps
	}
	t.Cleanup(func() { shutdownRan = prev })

	var calls []string
	record := func(name string) func() { return func() { calls = append(calls, name) } }
	p := newShutdownPlan("test")
	p.add(stopPostgres, record("postgres"))
	p.add(stopValkey, record("valkey a"))
	p.add(stopSink, record("sink"))
	p.add(stopValkey, record("valkey b"))
	p.add(stopListeners, record("listeners"))
	p.add(stopMetrics, record("metrics"))
	p.add(stopKeyUsage, record("key usage"))
	p.add(stopRuleSync, record("rule sync"))

	p.run()
	assert.Equal(t, []string{"listeners", "rule sync", "sink", "key usage", "valkey a", "valkey b", "postgres", "metrics"}, calls)
	assert.Equal(t, []string{"listeners", "rule sync", "event sink", "key usage", "valkey", "postgres", "metrics"}, reported)

	p.run()
	assert.Len(t, calls, 8, "a second run does nothing")
}

// TestShutdownPlan_Names: every step has a name, and the order of the
// constants is the documented shutdown order.
func TestShutdownPlan_Names(t *testing.T) {
	var names []string
	for s := stopStep(0); s < numStopSteps; s++ {
		assert.NotEmpty(t, s.String(), "step %d has no name", s)
		names = append(names, s.String())
	}
	assert.Equal(t, []string{"listeners", "rule sync", "event sink", "check reader", "key usage", "valkey", "clickhouse", "postgres", "metrics"}, names)
}

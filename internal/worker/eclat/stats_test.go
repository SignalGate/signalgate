package eclat

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// TestMiner_StatsPairWithTheirRules: the run reports, for each mined rule,
// the size of its cluster in the loaded rows and the cluster's conversion
// (target ÷ method rows), in the order of the rules, so the preview can show
// each candidate's support. Two farms of different sizes and conversion
// below the threshold, one human cluster above it.
func TestMiner_StatsPairWithTheirRules(t *testing.T) {
	fields := []string{"gpu_renderer"}
	var rows []map[string]string
	var converted []bool
	add := func(value string, method, target int) {
		for i := 0; i < method; i++ {
			rows = append(rows, map[string]string{"gpu_renderer": value})
			converted = append(converted, false)
		}
		for i := 0; i < target; i++ {
			rows = append(rows, map[string]string{"gpu_renderer": value})
			converted = append(converted, true)
		}
	}
	add("farm-a", 40, 0) // conversion 0
	add("farm-b", 20, 2) // conversion 0.1
	add("human", 30, 30) // conversion 1
	spec := baseSpec("stats_pair", fields)
	spec.ConversionThreshold = 0.2
	spec.InnerPoolSize = 4

	res, err := runMinerResult(context.Background(), makeDataset(fields, rows, converted), spec)
	require.NoError(t, err)
	require.Len(t, res.Rules, 2)
	require.Len(t, res.Stats, len(res.Rules), "one stats entry per rule")

	got := map[string]strategy.RuleStats{}
	for i, r := range res.Rules {
		got[r.Predicates["gpu_renderer"].Value] = res.Stats[i]
	}
	require.Contains(t, got, "farm-a")
	require.Contains(t, got, "farm-b")
	assert.Equal(t, int64(40), got["farm-a"].Support)
	require.NotNil(t, got["farm-a"].Conversion)
	assert.Equal(t, 0.0, *got["farm-a"].Conversion)
	assert.Equal(t, int64(22), got["farm-b"].Support)
	require.NotNil(t, got["farm-b"].Conversion)
	assert.InDelta(t, 0.1, *got["farm-b"].Conversion, 1e-12)
}

// TestDedupMinimalWithStats_KeepsThePairs: the minimality pass keeps each
// rule's stats with it, and drops a stats slice of another length.
func TestDedupMinimalWithStats_KeepsThePairs(t *testing.T) {
	ab := map[string]rule.Predicate{
		"a": {Operator: rule.OpEqual, Value: "1"},
		"b": {Operator: rule.OpEqual, Value: "2"},
	}
	rules := []rule.Rule{
		{Predicates: ab},
		{Predicates: map[string]rule.Predicate{"c": {Operator: rule.OpEqual, Value: "3"}}},
		{Predicates: map[string]rule.Predicate{"a": {Operator: rule.OpEqual, Value: "1"}}},
	}
	stats := []strategy.RuleStats{{Support: 1}, {Support: 3}, {Support: 2}}
	kept, keptStats := dedupMinimalWithStats(rules, stats)
	require.Len(t, kept, 2)
	require.Len(t, keptStats, 2)
	for i, r := range kept {
		switch {
		case r.Predicates["c"].Value == "3":
			assert.Equal(t, int64(3), keptStats[i].Support)
		case r.Predicates["a"].Value == "1":
			assert.Len(t, r.Predicates, 1, "the superset {a, b} is dropped")
			assert.Equal(t, int64(2), keptStats[i].Support)
		}
	}

	kept, keptStats = dedupMinimalWithStats(rules, stats[:1])
	assert.Len(t, kept, 2)
	assert.Nil(t, keptStats, "mismatched stats are dropped, never misattributed")
}

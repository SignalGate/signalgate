package eclat

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/runmetrics"
)

// TestMiner_Metrics_BlockedTIDsUnionDedups proves the block prediction
// uses the roaring OR-UNION of emitted rules' TIDs (deduped), NOT a sum of
// per-rule cardinalities. The fixture is built so
// two size-1 rules emit with OVERLAPPING TID sets; blocked_events must equal
// |union|, strictly less than the naive sum.
//
// Fixture (20 rows, all non-converting → conversion 0 for every cluster):
//   - 10 rows: gpu="Bad",      platform="Win"   (these are flagged by BOTH
//     gpu=Bad AND platform=Win)
//   - 10 rows: gpu="Good",     platform="Win"   (flagged by platform=Win only)
//
// gpu=Bad cluster: 10 rows, conv 0 → emits (TIDs = rows 0..9).
// platform=Win cluster: 20 rows, conv 0 → emits (TIDs = rows 0..19).
// The two rules' TID sets OVERLAP on rows 0..9.
//
//	naive sum  = 10 + 20 = 30
//	true union = 20  (rows 0..19)
//
// blocked_events MUST be 20, not 30.
func TestMiner_Metrics_BlockedTIDsUnionDedups(t *testing.T) {
	fields := []string{"gpu", "platform"}
	rows := make([]map[string]string, 0, 20)
	conv := make([]bool, 0, 20)
	for i := 0; i < 10; i++ {
		rows = append(rows, map[string]string{"gpu": "Bad", "platform": "Win"})
		conv = append(conv, false)
	}
	for i := 0; i < 10; i++ {
		rows = append(rows, map[string]string{"gpu": "Good", "platform": "Win"})
		conv = append(conv, false)
	}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("metrics_union", fields)
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.5 // conv 0 < 0.5 → all-zero clusters emit

	res, err := runMinerResult(context.Background(), ds, spec)
	require.NoError(t, err)

	m := res.Metrics
	assert.Equal(t, "eclat", m.Strategy)
	assert.Equal(t, "bitmap", m.PredictionMethod)
	assert.Equal(t, int64(20), m.RowsTotal)

	// The key assertion: blocked_events is the deduped union (20), NOT the
	// sum of the two rules' cardinalities (30).
	assert.Equal(t, int64(20), m.PredictionIfBlock.BlockedEvents,
		"blocked_events must be |union| (20), not the naive sum (30)")
	assert.InDelta(t, 1.0, m.PredictionIfBlock.BlockedFraction, 1e-12,
		"every row is blocked by ≥1 rule → blocked_fraction = 1.0")

	// Marshals cleanly (base/survivor null here — all non-target, numAction1
	// computed over the WHOLE slice; numAction2 = 0 → base = 0/20 = 0.0,
	// defined; survivor_t1 = (20-20) - 0 = 0 → survivor null).
	require.NotNil(t, m.BaseConversion)
	assert.InDelta(t, 0.0, *m.BaseConversion, 1e-12, "no targets → base conversion 0")
	assert.Nil(t, m.PredictionIfBlock.SurvivorConversion,
		"all rows blocked → survivor_t1==0 → survivor null")
	_, jerr := json.Marshal(m)
	require.NoError(t, jerr)
}

// TestMiner_Metrics_SurvivorMathEndToEnd pins the full survivor-conversion
// computation through the real Miner.Run path. A
// single low-converting cluster is flagged; the surviving population's
// conversion must rise above the base.
//
// Fixture (30 rows):
//   - 10 rows: gpu="Bad"  — all non-target (conv 0)        → flagged + blocked
//   - 10 rows: gpu="Good" — all target  (Converted=true)
//   - 10 rows: gpu="Mid"  — 5 target / 5 non-target
//
// Over the whole slice:
//
//	numAction2 = 10 (Good) + 5 (Mid) = 15  → numAction1 = 30 - 15 = 15
//	base = 15/15 = 1.0
//
// gpu=Bad cluster: 10 rows, conv 0 < 0.5 → emits. blocked = 10 (rows 0..9),
//
//	blockedConverters = 0 (Bad rows are all non-target).
//	survivor_t2 = 15 - 0 = 15
//	survivor_t1 = (30-10) - 15 = 5
//	survivor    = 15/5 = 3.0  (≥ base 1.0 ✓)
//	uplift      = 3.0 - 1.0 = 2.0
//
// gpu=Good cluster: conv = +Inf (all target) → NOT emitted (correct).
// gpu=Mid cluster: conv = 5/5 = 1.0, not < 0.5 → NOT emitted.
func TestMiner_Metrics_SurvivorMathEndToEnd(t *testing.T) {
	fields := []string{"gpu"}
	rows := make([]map[string]string, 0, 30)
	conv := make([]bool, 0, 30)
	for i := 0; i < 10; i++ { // Bad — non-target
		rows = append(rows, map[string]string{"gpu": "Bad"})
		conv = append(conv, false)
	}
	for i := 0; i < 10; i++ { // Good — target
		rows = append(rows, map[string]string{"gpu": "Good"})
		conv = append(conv, true)
	}
	for i := 0; i < 5; i++ { // Mid — target
		rows = append(rows, map[string]string{"gpu": "Mid"})
		conv = append(conv, true)
	}
	for i := 0; i < 5; i++ { // Mid — non-target
		rows = append(rows, map[string]string{"gpu": "Mid"})
		conv = append(conv, false)
	}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("metrics_survivor", fields)
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.5

	res, err := runMinerResult(context.Background(), ds, spec)
	require.NoError(t, err)

	// Exactly one rule (gpu=Bad) is flagged.
	require.Len(t, res.Rules, 1)
	require.Len(t, res.Rules[0].Predicates, 1)
	assert.Equal(t, "Bad", res.Rules[0].Predicates["gpu"].Value)

	m := res.Metrics
	assert.Equal(t, int64(30), m.RowsTotal)
	assert.Equal(t, int64(15), m.EventsByMethod["login"], "numAction1 = 15")
	assert.Equal(t, int64(15), m.EventsByMethod["signup_verified"], "numAction2 = 15")

	require.NotNil(t, m.BaseConversion)
	assert.InDelta(t, 1.0, *m.BaseConversion, 1e-12)

	assert.Equal(t, int64(10), m.PredictionIfBlock.BlockedEvents)
	assert.InDelta(t, 10.0/30.0, m.PredictionIfBlock.BlockedFraction, 1e-12)
	require.NotNil(t, m.PredictionIfBlock.SurvivorConversion)
	assert.InDelta(t, 3.0, *m.PredictionIfBlock.SurvivorConversion, 1e-12)
	require.NotNil(t, m.PredictionIfBlock.ConversionUplift)
	assert.InDelta(t, 2.0, *m.PredictionIfBlock.ConversionUplift, 1e-12)
	assert.GreaterOrEqual(t, *m.PredictionIfBlock.SurvivorConversion, *m.BaseConversion)

	_, jerr := json.Marshal(m)
	require.NoError(t, jerr)
}

// TestMiner_Metrics_ZeroRulesIsValidSuccess pins that a run mining ZERO rules
// still returns valid, non-degenerate metrics.
// With ConversionThreshold=0 no cluster is "below" → nothing is flagged, yet
// the metrics carry events_by_method + base_conversion with blocked_events=0
// and uplift=0.
func TestMiner_Metrics_ZeroRulesIsValidSuccess(t *testing.T) {
	fields := []string{"gpu"}
	rows := []map[string]string{
		{"gpu": "A"}, {"gpu": "A"}, {"gpu": "B"}, {"gpu": "B"},
	}
	conv := []bool{true, false, true, false} // each cluster conv = 1/1 = 1.0
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("metrics_zero", fields)
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0 // nothing can be < 0 → zero rules

	res, err := runMinerResult(context.Background(), ds, spec)
	require.NoError(t, err)
	require.Empty(t, res.Rules, "no rules mined with threshold 0")

	m := res.Metrics
	assert.Equal(t, 0, m.RulesMined)
	assert.Equal(t, int64(0), m.PredictionIfBlock.BlockedEvents)
	assert.Equal(t, int64(4), m.RowsTotal)
	assert.Equal(t, int64(2), m.EventsByMethod["login"])           // numAction1
	assert.Equal(t, int64(2), m.EventsByMethod["signup_verified"]) // numAction2
	require.NotNil(t, m.BaseConversion)
	assert.InDelta(t, 1.0, *m.BaseConversion, 1e-12)
	require.NotNil(t, m.PredictionIfBlock.ConversionUplift)
	assert.InDelta(t, 0.0, *m.PredictionIfBlock.ConversionUplift, 1e-12,
		"nothing blocked → uplift 0")

	_, jerr := json.Marshal(m)
	require.NoError(t, jerr)
}

// TestMiner_Metrics_EmptyDatasetValidMetrics pins the empty-dataset early
// return: it must produce a valid zero-ish RunMetrics (NOT a nil-map zero
// value) so the runner can always write result.Metrics.
func TestMiner_Metrics_EmptyDatasetValidMetrics(t *testing.T) {
	ds := makeDataset([]string{"gpu"}, nil, nil) // Size 0
	spec := baseSpec("metrics_empty", []string{"gpu"})

	res, err := runMinerResult(context.Background(), ds, spec)
	require.NoError(t, err)
	require.Empty(t, res.Rules)

	m := res.Metrics
	assert.Equal(t, "eclat", m.Strategy)
	assert.Equal(t, int64(0), m.RowsTotal)
	assert.Nil(t, m.BaseConversion)
	assert.Equal(t, int64(0), m.PredictionIfBlock.BlockedEvents)
	require.NotNil(t, m.EventsByMethod, "events_by_method must be non-nil (valid JSON object)")

	b, jerr := json.Marshal(m)
	require.NoError(t, jerr, "empty-dataset metrics must marshal cleanly")
	var roundtrip runmetrics.RunMetrics
	require.NoError(t, json.Unmarshal(b, &roundtrip))
}

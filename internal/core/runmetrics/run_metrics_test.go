package runmetrics

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// helper: build the eventsByMethod map the strategies pass.
func eventsByMethod(method, target string, c RunCounts) map[string]int64 {
	return map[string]int64{
		method: c.Size - c.NumAction2,
		target: c.NumAction2,
	}
}

// TestComputeRunMetrics_ExactFormula pins the exact survivor-conversion math
// on a hand-computed fixture. Both eclat and cube delegate to this helper, so
// the two strategies cannot report different ratios for the same counts.
//
// Fixture (over a 1000-event slice):
//
//	Size              = 1000
//	numAction2        = 200   (target events)        → numAction1 = 800
//	blocked           = 300   (rows matched by ≥1 rule)
//	blockedConverters = 50    (blocked rows that are targets)
//
// Expected:
//
//	base_conversion     = 200 / 800                       = 0.25
//	survivor_t2         = 200 - 50                         = 150
//	survivor_t1         = (1000 - 300) - 150              = 550
//	survivor_conversion = 150 / 550                        ≈ 0.27272727…
//	conversion_uplift   = 0.27272727… - 0.25              ≈ 0.02272727…
//	blocked_fraction    = 300 / 1000                       = 0.30
func TestComputeRunMetrics_ExactFormula(t *testing.T) {
	c := RunCounts{Size: 1000, NumAction2: 200, Blocked: 300, BlockedConverters: 50}
	now := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)

	m := ComputeRunMetricsFromCounts("eclat", "bitmap", "24h", 7, c,
		eventsByMethod("login", "signup_verified", c), now)

	assert.Equal(t, "eclat", m.Strategy)
	assert.Equal(t, "bitmap", m.PredictionMethod)
	assert.Equal(t, "24h", m.AnalysisWindow)
	assert.Equal(t, int64(1000), m.RowsTotal)
	assert.Equal(t, 7, m.RulesMined)
	assert.Equal(t, now, m.ComputedAt)

	// Events by method.
	assert.Equal(t, int64(800), m.EventsByMethod["login"])           // numAction1
	assert.Equal(t, int64(200), m.EventsByMethod["signup_verified"]) // numAction2

	// Base conversion = 200/800 = 0.25.
	require.NotNil(t, m.BaseConversion)
	assert.InDelta(t, 0.25, *m.BaseConversion, 1e-12)

	// Prediction if the mined rules blocked.
	assert.Equal(t, int64(300), m.PredictionIfBlock.BlockedEvents)
	assert.InDelta(t, 0.30, m.PredictionIfBlock.BlockedFraction, 1e-12)
	require.NotNil(t, m.PredictionIfBlock.SurvivorConversion)
	assert.InDelta(t, 150.0/550.0, *m.PredictionIfBlock.SurvivorConversion, 1e-12)
	require.NotNil(t, m.PredictionIfBlock.ConversionUplift)
	assert.InDelta(t, 150.0/550.0-0.25, *m.PredictionIfBlock.ConversionUplift, 1e-12)
}

// TestComputeRunMetrics_NumAction1Zero_NullBaseConversion pins the
// numAction1==0 edge. An all-target window (every event is a target) has zero
// non-target events; base_conversion is mathematically +Inf, which must
// surface as JSON null (the *float64 is nil), not an Inf that breaks
// json.Marshal.
func TestComputeRunMetrics_NumAction1Zero_NullBaseConversion(t *testing.T) {
	c := RunCounts{Size: 100, NumAction2: 100, Blocked: 0, BlockedConverters: 0}
	m := ComputeRunMetricsFromCounts("eclat", "bitmap", "1h", 0, c,
		eventsByMethod("login", "signup_verified", c), time.Now().UTC())

	assert.Nil(t, m.BaseConversion, "numAction1==0 → base_conversion must be nil (JSON null)")
	// survivor_t1 = (100-0) - (100-0) = 0 → survivor_conversion also null.
	assert.Nil(t, m.PredictionIfBlock.SurvivorConversion)
	// uplift null when either operand null.
	assert.Nil(t, m.PredictionIfBlock.ConversionUplift)

	// CRITICAL: json.Marshal must SUCCEED and emit literal null — no Inf/NaN.
	b, err := json.Marshal(m)
	require.NoError(t, err, "json.Marshal must not error on a numAction1==0 RunMetrics")
	assert.Contains(t, string(b), `"base_conversion":null`)
	assert.Contains(t, string(b), `"survivor_conversion":null`)
	assert.Contains(t, string(b), `"conversion_uplift":null`)
}

// TestComputeRunMetrics_SurvivorT1Zero_NullSurvivor pins the survivor_t1==0
// edge: all surviving (non-blocked) rows are targets, so survivor_t1 is 0 and
// survivor_conversion / conversion_uplift must be null.
//
// Fixture: Size=100, numAction2=60 (→ numAction1=40), blocked=40 with
// blockedConverters=0 (all 40 blocked rows are non-targets). Then:
//
//	survivor_t2 = 60 - 0 = 60
//	survivor_t1 = (100-40) - 60 = 0  → survivor_conversion = null.
func TestComputeRunMetrics_SurvivorT1Zero_NullSurvivor(t *testing.T) {
	c := RunCounts{Size: 100, NumAction2: 60, Blocked: 40, BlockedConverters: 0}
	m := ComputeRunMetricsFromCounts("cube", "ch_replay", "24h", 1, c,
		eventsByMethod("login", "signup_verified", c), time.Now().UTC())

	require.NotNil(t, m.BaseConversion, "base is defined (numAction1=40 > 0)")
	assert.InDelta(t, 60.0/40.0, *m.BaseConversion, 1e-12)
	assert.Nil(t, m.PredictionIfBlock.SurvivorConversion, "survivor_t1==0 → null")
	assert.Nil(t, m.PredictionIfBlock.ConversionUplift, "uplift null when survivor null")

	b, err := json.Marshal(m)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"survivor_conversion":null`)
}

// TestComputeRunMetrics_SurvivorGEBase_InvariantHolds pins the invariant:
// because mined rules flag non-target-heavy (low-converting) clusters,
// removing them raises the ratio, so survivor_conversion ≥ base_conversion
// and conversion_uplift ≥ 0.
//
// Fixture: a low-converting cluster is blocked. Size=1000, numAction2=300
// (→ numAction1=700, base=0.4286). Block 400 rows that are heavily
// non-target: blockedConverters=20 (only 20 of the 400 blocked are targets).
//
//	survivor_t2 = 300 - 20 = 280
//	survivor_t1 = (1000-400) - 280 = 320
//	survivor    = 280/320 = 0.875 ≥ base 0.4286 ✓
func TestComputeRunMetrics_SurvivorGEBase_InvariantHolds(t *testing.T) {
	c := RunCounts{Size: 1000, NumAction2: 300, Blocked: 400, BlockedConverters: 20}
	m := ComputeRunMetricsFromCounts("eclat", "bitmap", "24h", 5, c,
		eventsByMethod("login", "signup_verified", c), time.Now().UTC())

	require.NotNil(t, m.BaseConversion)
	require.NotNil(t, m.PredictionIfBlock.SurvivorConversion)
	require.NotNil(t, m.PredictionIfBlock.ConversionUplift)

	assert.GreaterOrEqual(t, *m.PredictionIfBlock.SurvivorConversion, *m.BaseConversion,
		"blocking low-converting clusters must not lower the surviving conversion")
	assert.GreaterOrEqual(t, *m.PredictionIfBlock.ConversionUplift, 0.0,
		"conversion_uplift must be ≥ 0 when rules flag low-converting clusters")
}

// TestComputeRunMetrics_ZeroRules_ValidMetrics pins that a run mining zero
// rules still yields a valid RunMetrics (a zero_rules run is a success):
// events_by_method populated, base_conversion set, blocked_events=0,
// conversion_uplift=0 (survivor == base when nothing is blocked).
// json.Marshal succeeds.
func TestComputeRunMetrics_ZeroRules_ValidMetrics(t *testing.T) {
	// Non-empty slice, well-defined base, NOTHING blocked.
	c := RunCounts{Size: 500, NumAction2: 100, Blocked: 0, BlockedConverters: 0}
	m := ComputeRunMetricsFromCounts("eclat", "bitmap", "24h", 0, c,
		eventsByMethod("login", "signup_verified", c), time.Now().UTC())

	assert.Equal(t, 0, m.RulesMined)
	assert.Equal(t, int64(0), m.PredictionIfBlock.BlockedEvents)
	assert.Equal(t, 0.0, m.PredictionIfBlock.BlockedFraction)
	require.NotNil(t, m.BaseConversion)
	require.NotNil(t, m.PredictionIfBlock.SurvivorConversion)
	// Nothing blocked ⇒ survivor == base ⇒ uplift == 0.
	assert.InDelta(t, *m.BaseConversion, *m.PredictionIfBlock.SurvivorConversion, 1e-12)
	require.NotNil(t, m.PredictionIfBlock.ConversionUplift)
	assert.InDelta(t, 0.0, *m.PredictionIfBlock.ConversionUplift, 1e-12)
	// events_by_method populated.
	assert.Equal(t, int64(400), m.EventsByMethod["login"])
	assert.Equal(t, int64(100), m.EventsByMethod["signup_verified"])

	_, err := json.Marshal(m)
	require.NoError(t, err)
}

// TestComputeRunMetrics_EmptyDataset pins the Size==0 early-return shape:
// every count is 0, base/survivor null, blocked_fraction 0, and json.Marshal
// succeeds (used by the eclat empty-dataset early return).
func TestComputeRunMetrics_EmptyDataset(t *testing.T) {
	c := RunCounts{Size: 0, NumAction2: 0, Blocked: 0, BlockedConverters: 0}
	m := ComputeRunMetricsFromCounts("eclat", "bitmap", "24h", 0, c,
		eventsByMethod("login", "signup_verified", c), time.Now().UTC())

	assert.Equal(t, int64(0), m.RowsTotal)
	assert.Nil(t, m.BaseConversion)
	assert.Equal(t, 0.0, m.PredictionIfBlock.BlockedFraction)
	_, err := json.Marshal(m)
	require.NoError(t, err)
}

// TestComputeRunMetrics_SampleFactor pins sample_rate and capped: a load of
// the whole window (SampleFactor 0 or 1) reports rate 1 and not capped; a load
// sampled with factor k reports 1/k and capped. The ratios do not depend on
// the factor: the counts are of the sampled events and are not rescaled.
func TestComputeRunMetrics_SampleFactor(t *testing.T) {
	now := time.Date(2026, 6, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		k      int64
		rate   float64
		capped bool
	}{
		{k: 0, rate: 1, capped: false},
		{k: 1, rate: 1, capped: false},
		{k: 2, rate: 0.5, capped: true},
		{k: 4, rate: 0.25, capped: true},
		{k: 1000, rate: 0.001, capped: true},
	} {
		c := RunCounts{Size: 1000, NumAction2: 200, Blocked: 300, BlockedConverters: 50, SampleFactor: tc.k}
		m := ComputeRunMetricsFromCounts("eclat", "bitmap", "24h", 7, c,
			eventsByMethod("login", "signup_verified", c), now)
		assert.InDeltaf(t, tc.rate, m.SampleRate, 1e-12, "k=%d", tc.k)
		assert.Equalf(t, tc.capped, m.Capped, "k=%d", tc.k)
		assert.Equalf(t, int64(1000), m.RowsTotal, "k=%d: counts are not rescaled", tc.k)
		require.NotNil(t, m.BaseConversion)
		assert.InDeltaf(t, 0.25, *m.BaseConversion, 1e-12, "k=%d: ratios do not depend on k", tc.k)
	}
}

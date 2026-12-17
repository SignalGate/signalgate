package runmetrics

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type runMetricsFixture struct {
	Contract   string `json:"contract"`
	Version    int    `json:"version"`
	FrozenKeys struct {
		TopLevel          []string `json:"top_level"`
		PredictionIfBlock []string `json:"prediction_if_block"`
	} `json:"frozen_keys"`
	GoldenCases []struct {
		Name  string `json:"name"`
		Input struct {
			Strategy         string `json:"strategy"`
			PredictionMethod string `json:"prediction_method"`
			AnalysisWindow   string `json:"analysis_window"`
			RulesMined       int    `json:"rules_mined"`
			Counts           struct {
				Size              int64 `json:"size"`
				NumAction2        int64 `json:"num_action2"`
				Blocked           int64 `json:"blocked"`
				BlockedConverters int64 `json:"blocked_converters"`
				SampleFactor      int64 `json:"sample_factor"`
			} `json:"counts"`
			EventsByMethod map[string]int64 `json:"events_by_method"`
			ComputedAt     time.Time        `json:"computed_at"`
		} `json:"input"`
		Expected json.RawMessage `json:"expected"`
	} `json:"golden_cases"`
}

// TestRunMetricsContract_GoldenSerialization: feeding each golden case's
// inputs through the shared metric-math helper and marshalling yields JSON
// byte-identical to the fixture, including the null-vs-0 discipline (ratios
// are JSON null on a zero denominator, counts and blocked_fraction are plain
// zeros).
func TestRunMetricsContract_GoldenSerialization(t *testing.T) {
	var fx runMetricsFixture
	loadFixture(t, "run-metrics.v1.json", &fx)
	require.Equal(t, "run-metrics-jsonb", fx.Contract)
	require.NotEmpty(t, fx.GoldenCases)

	for _, tc := range fx.GoldenCases {
		t.Run(tc.Name, func(t *testing.T) {
			got := ComputeRunMetricsFromCounts(
				tc.Input.Strategy,
				tc.Input.PredictionMethod,
				tc.Input.AnalysisWindow,
				tc.Input.RulesMined,
				RunCounts{
					Size:              tc.Input.Counts.Size,
					NumAction2:        tc.Input.Counts.NumAction2,
					Blocked:           tc.Input.Counts.Blocked,
					BlockedConverters: tc.Input.Counts.BlockedConverters,
					SampleFactor:      tc.Input.Counts.SampleFactor,
				},
				tc.Input.EventsByMethod,
				tc.Input.ComputedAt,
			)
			gotJSON, err := json.Marshal(got)
			require.NoError(t, err, "RunMetrics must ALWAYS marshal (no +Inf/NaN may survive the *float64-nil guard)")

			var want bytes.Buffer
			require.NoError(t, json.Compact(&want, tc.Expected))

			assert.Equal(t, want.String(), string(gotJSON),
				"RunMetrics serialization drifted from the golden (the stored last_run_metrics shape)")
		})
	}
}

// TestRunMetricsContract_FrozenKeySet: the marshalled key set (top-level and
// prediction_if_block) matches the fixture's frozen key lists exactly; a
// renamed or dropped key breaks every reader of last_run_metrics.
func TestRunMetricsContract_FrozenKeySet(t *testing.T) {
	var fx runMetricsFixture
	loadFixture(t, "run-metrics.v1.json", &fx)

	m := ComputeRunMetricsFromCounts("eclat", "bitmap", "24h0m0s", 1,
		RunCounts{Size: 10, NumAction2: 2, Blocked: 3, BlockedConverters: 1},
		map[string]int64{"login": 8}, time.Date(2026, 7, 6, 0, 0, 0, 0, time.UTC))
	b, err := json.Marshal(m)
	require.NoError(t, err)

	var top map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &top))
	assert.ElementsMatch(t, fx.FrozenKeys.TopLevel, keysOf(top),
		"RunMetrics top-level JSON keys drifted from the frozen set")

	var pib map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(top["prediction_if_block"], &pib))
	assert.ElementsMatch(t, fx.FrozenKeys.PredictionIfBlock, keysOf(pib),
		"prediction_if_block JSON keys drifted from the frozen set")
}

func keysOf(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Package runmetrics holds the per-run mining metrics the worker writes to
// `flow_specs.last_run_metrics` and the run-status vocabulary of
// `flow_specs.last_run_status`.
package runmetrics

import "time"

// RunMetrics is the per-run metric payload persisted in the
// flow_specs.last_run_metrics JSONB column.
//
// The JSON keys are pinned by testdata/run-metrics.v1.json: operators and the
// admin API read the object as is, so never rename a key. Conversion is
// numAction2 / numAction1 (target ÷ non-target events), ranging over [0, +∞).
//
// base_conversion / survivor_conversion / conversion_uplift are *float64 so
// a divide-by-zero / undefined value serialises as JSON null (NOT +Inf or
// NaN — Go's encoding/json ERRORS on those, which would silently fail the
// metrics write). The compute helpers (ComputeRunMetricsFromCounts) detect
// the zero-denominator case and leave the pointer nil.
type RunMetrics struct {
	ComputedAt        time.Time        `json:"computed_at"`
	Strategy          string           `json:"strategy"`          // "eclat" | "cube"
	PredictionMethod  string           `json:"prediction_method"` // "bitmap" | "ch_replay"
	AnalysisWindow    string           `json:"analysis_window"`   // Go duration string, e.g. "24h"
	RowsTotal         int64            `json:"rows_total"`
	EventsByMethod    map[string]int64 `json:"events_by_method"` // {method: numAction1, target_method: numAction2}
	BaseConversion    *float64         `json:"base_conversion"`  // nil ⇒ null (numAction1==0 → +Inf)
	RulesMined        int              `json:"rules_mined"`
	PredictionIfBlock BlockPrediction  `json:"prediction_if_block"`

	// SampleRate is the share of the window's users whose events the run
	// mined: 1 for a complete load, 1/k when the load was over the row cap
	// (MAX_DATASET_ROWS) and kept only the users with
	// cityHash64(user_id) % k = 0, both methods alike. The counts above
	// (rows_total, events_by_method, blocked_events) are of the mined, sampled
	// events, not rescaled; the ratios are estimates of the whole window's.
	SampleRate float64 `json:"sample_rate"`
	// Capped is true when the load was over the row cap and was sampled
	// (SampleRate < 1).
	Capped bool `json:"capped"`
}

// BlockPrediction is the "predicted conversion if the mined rules were
// enforced as block" sub-object.
type BlockPrediction struct {
	BlockedEvents      int64    `json:"blocked_events"`
	BlockedFraction    float64  `json:"blocked_fraction"`
	SurvivorConversion *float64 `json:"survivor_conversion"` // nil ⇒ null (survivor_t1==0)
	ConversionUplift   *float64 `json:"conversion_uplift"`   // nil ⇒ null when survivor_conversion null
}

// RunCounts is the strategy-agnostic input to the metric math. Both ECLAT
// (deriving the cardinalities from roaring bitmaps) and Cube (deriving them
// from one follow-up ClickHouse count() query) populate this and call
// ComputeRunMetricsFromCounts, so the formula CANNOT drift between the two
// strategies: this struct and the helper below are the single source of
// truth for every run-level ratio, and the unit-test target for the formula.
//
// All counts are over the same (tenant, window, method IN (action1,action2))
// population the strategy mined:
//
//   - Size:             total events = numAction1 + numAction2.
//   - NumAction2:       target events (method == target_method).
//   - Blocked:          |⋃ TIDs of every emitted rule| — rows matched by ≥1
//     mined rule (ECLAT: roaring union; Cube: countIf(blocked_predicate)).
//   - BlockedConverters: |blocked ∩ converters| — blocked rows that are
//     target events (ECLAT: AndCardinality; Cube: countIf(blocked AND a2)).
//   - SampleFactor:     the k of a load sampled over the row cap (the
//     population is then the users with cityHash64(user_id) % k = 0, and
//     every count above is of that sample); 0 or 1 means the whole window.
type RunCounts struct {
	Size              int64
	NumAction2        int64
	Blocked           int64
	BlockedConverters int64
	SampleFactor      int64
}

// ComputeRunMetricsFromCounts is the shared pure metric-math helper called by
// both eclat and cube. It encodes the formula exactly:
//
//	numAction1          = Size - NumAction2                 (non-target events)
//	base_conversion     = NumAction2 / numAction1           (nil if numAction1 == 0)
//	survivor_t2         = NumAction2 - BlockedConverters    (surviving target events)
//	survivor_t1         = (Size - Blocked) - survivor_t2    (surviving non-target events)
//	survivor_conversion = survivor_t2 / survivor_t1         (nil if survivor_t1 == 0)
//	conversion_uplift   = survivor_conversion - base_conversion (nil if either nil)
//	blocked_fraction    = Blocked / Size                    (0 if Size == 0)
//	sample_rate         = 1 / SampleFactor                  (1 if SampleFactor <= 1)
//	capped              = SampleFactor > 1
//
// The pointer-nil discipline guarantees no +Inf / NaN ever reaches
// json.Marshal (see RunMetrics doc). `strategy` is "eclat"|"cube" and
// `predictionMethod` is "bitmap"|"ch_replay" — the only per-strategy
// difference. `eventsByMethod` carries the per-method breakdown.
func ComputeRunMetricsFromCounts(
	strategy, predictionMethod, analysisWindow string,
	rulesMined int,
	c RunCounts,
	eventsByMethod map[string]int64,
	now time.Time,
) RunMetrics {
	numAction1 := c.Size - c.NumAction2

	base := ratioOrNil(c.NumAction2, numAction1)

	survivorT2 := c.NumAction2 - c.BlockedConverters
	survivorT1 := (c.Size - c.Blocked) - survivorT2
	survivor := ratioOrNil(survivorT2, survivorT1)

	var uplift *float64
	if base != nil && survivor != nil {
		u := *survivor - *base
		uplift = &u
	}

	var blockedFraction float64
	if c.Size > 0 {
		blockedFraction = float64(c.Blocked) / float64(c.Size)
	}

	sampleRate, capped := 1.0, false
	if c.SampleFactor > 1 {
		sampleRate = 1 / float64(c.SampleFactor)
		capped = true
	}

	return RunMetrics{
		ComputedAt:       now,
		Strategy:         strategy,
		PredictionMethod: predictionMethod,
		AnalysisWindow:   analysisWindow,
		RowsTotal:        c.Size,
		EventsByMethod:   eventsByMethod,
		BaseConversion:   base,
		RulesMined:       rulesMined,
		PredictionIfBlock: BlockPrediction{
			BlockedEvents:      c.Blocked,
			BlockedFraction:    blockedFraction,
			SurvivorConversion: survivor,
			ConversionUplift:   uplift,
		},
		SampleRate: sampleRate,
		Capped:     capped,
	}
}

// ratioOrNil returns a pointer to num/den, or nil when den <= 0. The nil
// case is the divide-by-zero guard that keeps +Inf / NaN out of the JSON
// (an all-target window has numAction1 == 0, so base_conversion is null).
// den < 0 is defensive (survivor_t1 and numAction1 are non-negative by
// construction) and also yields nil.
func ratioOrNil(num, den int64) *float64 {
	if den <= 0 {
		return nil
	}
	r := float64(num) / float64(den)
	return &r
}

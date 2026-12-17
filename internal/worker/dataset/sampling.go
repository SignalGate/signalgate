package dataset

import (
	"errors"
	"fmt"
)

// Bounded loads
//
// ECLAT holds its whole window in memory, so one load is capped at
// MAX_DATASET_ROWS rows. The cap is never a bare LIMIT: the load reads the
// flow's method and target-method events in one unordered query, so a LIMIT
// would cut the two unevenly (target events first, as often as not) and push
// every cluster's conversion toward 0, which mines false rules.
//
// Instead the loader counts the window first. Above the cap it keeps the
// events of a deterministic subset of users, on both methods alike:
//
//	AND cityHash64(e.user_id) % k = 0      with k = ceil(count / MAX_DATASET_ROWS)
//
// A user's events are kept or dropped together, so each cluster's conversion
// (target events ÷ method events) in the sample estimates the whole window's,
// and the same users are chosen on every run while k stays the same. Sampled
// counts are about 1/k of the real ones, so the miner divides its group-size
// floor by k for that run (ScaledFloor): a cluster needs the same real
// support as in a complete run. RunMetrics records sample_rate = 1/k and
// capped = true. user_id plays no other part in mining.
//
// Sampling is by user, so it cannot split the events of one user: a window
// where a few user ids hold most of the events may still be over the cap
// after sampling. Such a load fails with ErrDatasetTooLarge once it passes
// rowCeiling, instead of being cut short (which would bias it) or held in
// memory whole.

// ErrDatasetTooLarge is returned by a load that still holds more than the
// row ceiling after sampling (a few user ids hold most of the window's
// events). The run ends with status error; nothing is mined from a partial
// load.
var ErrDatasetTooLarge = errors.New("dataset over the row cap after sampling")

// SampleFactor returns the sampling factor k of a window of count rows under a
// cap of maxRows: 1 (keep every user) when maxRows <= 0 (no cap) or count <=
// maxRows, otherwise ceil(count / maxRows).
func SampleFactor(count uint64, maxRows int) uint64 {
	if maxRows <= 0 || count <= uint64(maxRows) {
		return 1
	}
	m := uint64(maxRows)
	return (count + m - 1) / m
}

// ScaledFloor returns the group-size floor (min_num_el_in_group) of a run
// whose load was sampled with factor k: ceil(floor / k), at least 1. With k
// <= 1 the floor is returned unchanged. The stored bound [10, 1e6] applies to
// the spec value only, not to this per-run floor.
func ScaledFloor(floor int, k uint64) int {
	if k <= 1 {
		return floor
	}
	if floor <= 1 {
		return 1
	}
	scaled := (uint64(floor) + k - 1) / k
	if scaled < 1 {
		return 1
	}
	return int(scaled)
}

// rowCeiling is the most rows a capped load may hold before it fails with
// ErrDatasetTooLarge: the cap plus a quarter. The margin absorbs the spread
// of a hash sample and the rows that arrive between the count and the load;
// beyond it, a few heavy user ids are the cause and sampling cannot help.
// maxRows <= 0 means no cap and no ceiling (0).
func rowCeiling(maxRows int) int {
	if maxRows <= 0 {
		return 0
	}
	return maxRows + maxRows/4
}

// tooLarge is the error of a load that passed its row ceiling.
func tooLarge(ceiling, maxRows int, k, count uint64) error {
	return fmt.Errorf("%w: more than %d rows loaded (cap %d, window %d rows, sample factor %d); a few user ids hold most of the events",
		ErrDatasetTooLarge, ceiling, maxRows, count, k)
}

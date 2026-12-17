package dataset

import (
	"math"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// The derived row cap
//
// MAX_DATASET_ROWS bounds one ECLAT load (sampling.go). Unless it is set, the
// worker derives it from its memory limit:
//
//	MAX_DATASET_ROWS = GOMEMLIMIT / (MAX_CONCURRENT_MINES × BytesPerRow)
//
// The derived cap is sized for RowCapFields included fields, the most a flow
// may list. A flow with fields whose values are nearly unique per row costs
// more per row than BytesPerRow; for such a flow MAX_DATASET_ROWS is set
// lower by hand. A MAX_DATASET_ROWS that is set applies as is to every run.

// RowCapFields is the number of included fields the derived cap is sized
// for: flowspec.MaxIncludedFields, which the high flow of the
// light/medium/high recipe lists.
const RowCapFields = flowspec.MaxIncludedFields

// A row of RowCapFields fields costs RowBaseBytes + RowFieldBytes × fields:
// at least twice the peak live heap per row while a run holds its rows and
// its inverted index, which TestRowFootprint_WithinBytesPerRow in
// internal/worker/eclat measures (about 380 B). The factor 2 is the slack a
// garbage-collected heap needs between collections.
const (
	// RowBaseBytes is the fixed part of a row's cost.
	RowBaseBytes = 96
	// RowFieldBytes is the cost of each included field of a row.
	RowFieldBytes = 42
)

// BytesPerRow is the worker memory one loaded row costs at RowCapFields
// included fields (936 bytes), the divisor of the derived cap.
const BytesPerRow = RowBaseBytes + RowFieldBytes*RowCapFields

// DefaultMemoryLimit is the memory limit the derivation assumes when
// GOMEMLIMIT is not set (the Go runtime then has no limit at all): 1 GiB.
const DefaultMemoryLimit int64 = 1 << 30

// MinDerivedRows is the smallest cap the derivation returns, so that a tiny
// memory limit still leaves a load worth mining.
const MinDerivedRows = 1000

// DeriveMaxRows returns the derived MAX_DATASET_ROWS for a memory limit of
// memLimit bytes (the value debug.SetMemoryLimit(-1) reports, math.MaxInt64
// when GOMEMLIMIT is not set) shared by mines concurrent mines:
// memLimit / (mines × BytesPerRow), at least MinDerivedRows. assumed reports
// that no limit was set and DefaultMemoryLimit was used instead. mines < 1
// counts as 1.
func DeriveMaxRows(memLimit int64, mines int) (rows int, limit int64, assumed bool) {
	if mines < 1 {
		mines = 1
	}
	limit = memLimit
	if limit <= 0 || limit == math.MaxInt64 {
		limit, assumed = DefaultMemoryLimit, true
	}
	n := limit / (int64(mines) * BytesPerRow)
	if n < MinDerivedRows {
		n = MinDerivedRows
	}
	if n > math.MaxInt32 {
		n = math.MaxInt32
	}
	return int(n), limit, assumed
}

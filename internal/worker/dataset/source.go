// Package dataset defines the in-memory shape the ECLAT miner consumes
// and the source interface that produces it.
//
// MVP source: ClickHouse (one query per cycle, fully materialised).
// Future source: a LocalCacheSource reading per-tenant-flow files. Same
// interface, no miner change.
package dataset

import (
	"context"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// Dataset is a column-projected, fully stringified slice for one flow run.
//
// Values is row-major (Values[i][j] = column j of row i). All values are
// stringified at load time so the miner can treat every column as a discrete
// bucket — `int 1920` and `string "1920"` collapse to the same bucket. NULL
// becomes the empty string and an empty array "[]"; both mean the field is
// missing (IsMissing), and the miners keep them in one bucket of its own,
// emitted as the operator `missing`. When `gt`/`lt` operators arrive we add
// a parallel typed projection.
//
// Converted is parallel to the rows: Converted[i] == true means row i is a
// FlowSpec.TargetMethod event (not that its user converted).
//
// SampleFactor is the k of a load that was over the row cap and kept only
// the users with cityHash64(user_id) % k = 0 (sampling.go); 0 or 1 means the
// rows are the whole window. The miner divides its group-size floor by it and
// reports it in RunMetrics.
type Dataset struct {
	Fields       []string
	Values       [][]string
	Converted    []bool
	Size         int
	SampleFactor uint64
}

// ReleaseRows drops the row-level payload (Values, Converted) so the GC can
// reclaim it, keeping Fields and Size intact. Call it once every consumer of
// the raw rows is done — the ECLAT miner does, right after building its
// inverted index + converters bitmap: from that point the search runs
// entirely on bitmaps for minutes, while the O(rows × fields) [][]string
// would otherwise stay pinned for the whole run (the dataset is the
// dominant term of per-run peak RSS, and was held live long after its last
// read, which ran large flows out of memory).
func (d *Dataset) ReleaseRows() {
	d.Values = nil
	d.Converted = nil
}

// DataSource loads a (tenant, flow) slice fully into memory.
//
// Load MUST return a Dataset the caller is allowed to consume destructively
// (see ReleaseRows) — i.e. a fresh value per call, never a shared long-lived
// one. ClickHouseSource builds a new Dataset every query; test stubs must
// copy before returning.
type DataSource interface {
	Load(ctx context.Context, spec flowspec.FlowSpec) (*Dataset, error)
}

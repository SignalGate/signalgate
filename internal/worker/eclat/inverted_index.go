// Package eclat is the pure rule-mining algorithm. No I/O, no DB, no Redis,
// no logging side-effects on the algorithm hot path beyond local counters.
//
// The miner consumes a *dataset.Dataset and a flowspec.FlowSpec; it returns
// []rule.Rule. Anything I/O-shaped lives in the flow runner
// (internal/worker/flow).
package eclat

import (
	"fmt"
	"math"
	"sort"
	"strconv"

	"github.com/RoaringBitmap/roaring"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// missingLabel is the bucket label of the missing values of a field (NULL,
// the empty string and an empty array, dataset.IsMissing). No present value
// is ever the empty string, so the label cannot collide with a raw value.
// The bucket is always its own: it is kept out of numeric detection and
// equi-frequency bucketing, and its item carries the operator `missing`
// (itemFor), so it is emitted as a `missing` predicate, never as an `equal`
// on the empty string and never inside an `in`.
const missingLabel = ""

// itemFor returns the search item for one bucket of field: the operator
// `missing` for the missing bucket, `equal` against the bucket label for
// every other bucket.
func itemFor(field, label string) Item {
	if label == missingLabel {
		return Item{Field: field, Operator: rule.OpMissing}
	}
	return Item{Field: field, Operator: rule.OpEqual, Value: label}
}

// invertedIndex maps field → bucket-label → bitmap of row indices in that
// bucket. Bucket labels are either the raw value (singleton buckets, where
// the bucket holds exactly one distinct value), "__bucket_NNN__" (multi-
// value buckets created by equi-frequency chunking when the field's
// cardinality exceeds MaxDivisionsPerField), or missingLabel (the missing
// bucket).
//
// Per-field reverse-lookup: bucketise() also populates `buckets[field]` so
// that rule emission can expand multi-value bucket labels back into the
// original raw values for `in` predicates.
type invertedIndex struct {
	byField map[string]map[string]*roaring.Bitmap
	buckets map[string]*bucketMap
}

// bucketMap holds the per-field reverse-lookup from bucket label → list
// of raw values that fell into that bucket.
//
// Singleton buckets map to a 1-element list (the bucket label is itself
// the raw value). Multi-value buckets carry the full sorted list, which is
// emitted as an `in` rule (a compact JSON array, rule.FormatInValues) at
// rule-emission time. The missing bucket has no entry: it is emitted as
// `missing` and has no raw values.
type bucketMap struct {
	labelToRawValues map[string][]string
}

// build constructs the per-(field, value) bitmaps from a Dataset. After
// this, callers should run bucketise() on each field they intend to mine
// to install the bucket reverse-lookup.
//
// Every missing value (dataset.IsMissing: the empty string and "[]") goes
// into the one missing bucket of its field, labelled missingLabel.
//
// Cost is O(rows × fields). All bitmaps are owned by the index; callers
// holding a reference must NOT mutate them. Bitmap intersection (And)
// returns a fresh bitmap, so children never alias parent state.
func buildInvertedIndex(ds *dataset.Dataset) *invertedIndex {
	idx := &invertedIndex{
		byField: make(map[string]map[string]*roaring.Bitmap, len(ds.Fields)),
		buckets: make(map[string]*bucketMap, len(ds.Fields)),
	}
	for col, field := range ds.Fields {
		idx.byField[field] = map[string]*roaring.Bitmap{}
		for row := 0; row < ds.Size; row++ {
			v := ds.Values[row][col]
			if dataset.IsMissing(v) {
				v = missingLabel
			}
			bm, ok := idx.byField[field][v]
			if !ok {
				bm = roaring.New()
				idx.byField[field][v] = bm
			}
			bm.Add(uint32(row))
		}
	}
	return idx
}

// cardinality returns the number of distinct buckets seen for `field`.
// Called AFTER bucketise(); during raw construction this returns the
// raw distinct-value count.
func (i *invertedIndex) cardinality(field string) int {
	return len(i.byField[field])
}

// values returns a deterministic slice of (bucket-label, bitmap) pairs
// for `field`, sorted by label. Determinism keeps the test fixtures stable.
func (i *invertedIndex) values(field string) []valueBitmap {
	m := i.byField[field]
	out := make([]valueBitmap, 0, len(m))
	for v, bm := range m {
		out = append(out, valueBitmap{value: v, bitmap: bm})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].value < out[b].value })
	return out
}

type valueBitmap struct {
	value  string
	bitmap *roaring.Bitmap
}

// rawValuesFor returns the raw values that fell into a given bucket
// (label) for a given field. Used at rule-emission time:
//
//   - Singleton buckets → length 1, label is the raw value, emit `equal`.
//   - Multi-value buckets → length ≥ 2, label is "__bucket_NNN__", emit `in`.
//
// Pre-condition: bucketise(field) has been called.
func (i *invertedIndex) rawValuesFor(field, label string) []string {
	bm, ok := i.buckets[field]
	if !ok {
		return []string{label}
	}
	vals, ok := bm.labelToRawValues[label]
	if !ok {
		return []string{label}
	}
	return vals
}

// fieldsSorted returns the names of fields kept for mining, sorted
// alphabetically. Bucketing is applied in-place to every kept field, so
// no field is dropped purely for cardinality reasons — only fields absent
// from the dataset are skipped.
//
// The miner relies on this ordering to give every itemset a single
// canonical generation path.
func (i *invertedIndex) fieldsSorted(included []string, maxDivisions int) []string {
	kept := make([]string, 0, len(included))
	for _, f := range included {
		if _, ok := i.byField[f]; !ok {
			continue
		}
		i.bucketise(f, maxDivisions)
		kept = append(kept, f)
	}
	sort.Strings(kept)
	return kept
}

// bucketise applies equi-frequency range bucketing to a field in place.
//
// The missing bucket (missingLabel) takes no part in it: it is set aside
// first, so it neither counts against maxDivisions nor decides whether the
// field is numeric, and it is added back unchanged as a bucket of its own.
// The steps below run on the present values only.
//
// If the field's distinct present-value count is already at or below
// maxDivisions (or maxDivisions == 0, meaning "no cap"), every value becomes
// its own singleton bucket and emission will use `equal`.
//
// Otherwise: sort the distinct values (numeric if every value parses as
// float64, else lex) and chunk them greedily into maxDivisions contiguous
// buckets, each holding ~ totalRows / maxDivisions rows. The last bucket
// receives whatever is left, so the total never overflows. A single
// dominant value will end up in its own bucket because it pushes the
// running row-count over the per-bucket target on the very first add.
func (i *invertedIndex) bucketise(field string, maxDivisions int) {
	rawValues := i.byField[field]
	missing, hasMissing := rawValues[missingLabel]
	present := rawValues
	if hasMissing {
		present = make(map[string]*roaring.Bitmap, len(rawValues)-1)
		for v, bm := range rawValues {
			if v != missingLabel {
				present[v] = bm
			}
		}
	}

	// Trivial path: no cap or already small enough. byField keeps every
	// bucket as built, the missing one included.
	if maxDivisions <= 0 || len(present) <= maxDivisions {
		bm := make(map[string][]string, len(present))
		for v := range present {
			bm[v] = []string{v}
		}
		i.buckets[field] = &bucketMap{labelToRawValues: bm}
		return
	}

	sorted := sortValues(present)

	totalRows := uint64(0)
	for _, v := range sorted {
		totalRows += present[v].GetCardinality()
	}
	targetPerBucket := totalRows / uint64(maxDivisions)
	if targetPerBucket == 0 {
		targetPerBucket = 1
	}

	newByField := make(map[string]*roaring.Bitmap, maxDivisions)
	bmReverse := make(map[string][]string, maxDivisions)

	bucketIdx := 0
	bucketBitmap := roaring.New()
	bucketValues := make([]string, 0, 8)
	bucketRowCount := uint64(0)

	flush := func() {
		if len(bucketValues) == 0 {
			return
		}
		var label string
		if len(bucketValues) == 1 {
			// Singleton: the bucket IS the raw value, so emission produces `equal`.
			label = bucketValues[0]
		} else {
			label = fmt.Sprintf("__bucket_%03d__", bucketIdx)
		}
		newByField[label] = bucketBitmap
		bmReverse[label] = append([]string(nil), bucketValues...)
		bucketIdx++
		bucketBitmap = roaring.New()
		bucketValues = bucketValues[:0]
		bucketRowCount = 0
	}

	for _, v := range sorted {
		bucketBitmap.Or(present[v])
		bucketValues = append(bucketValues, v)
		bucketRowCount += present[v].GetCardinality()
		// Flush when we've hit the per-bucket target AND there's still
		// room for at least one more bucket. The final bucket gets
		// whatever's left, even if it's larger than the target.
		if bucketRowCount >= targetPerBucket && bucketIdx < maxDivisions-1 {
			flush()
		}
	}
	flush()

	if hasMissing {
		newByField[missingLabel] = missing
	}
	i.byField[field] = newByField
	i.buckets[field] = &bucketMap{labelToRawValues: bmReverse}
}

// sortValues returns the distinct keys of rawValues in numeric order
// when every value parses as float64, otherwise lex order. bucketise passes
// the present values only: a missing value never decides the order.
//
// Numeric detection lets fields like screen_width or hardware_concurrency
// produce semantically meaningful contiguous ranges even though the
// dataset is stringified upstream.
//
// The order is total, so it never depends on map iteration: numerically
// equal spellings ("1" and "1.0") fall back to lex order, and NaN makes a
// field non-numeric (allNumeric). Bucket contents, and with them the `in`
// values and the UPSERT identity, are therefore the same on every run over
// the same data.
func sortValues(rawValues map[string]*roaring.Bitmap) []string {
	out := make([]string, 0, len(rawValues))
	for v := range rawValues {
		out = append(out, v)
	}
	if allNumeric(out) {
		num := make(map[string]float64, len(out))
		for _, v := range out {
			num[v], _ = strconv.ParseFloat(v, 64)
		}
		sort.Slice(out, func(a, b int) bool {
			fa, fb := num[out[a]], num[out[b]]
			if fa != fb {
				return fa < fb
			}
			return out[a] < out[b]
		})
		return out
	}
	sort.Strings(out)
	return out
}

// allNumeric reports whether every string in `vs` parses as a float64 other
// than NaN. Empty strings are treated as non-numeric (defensive: bucketise
// never passes the missing bucket). NaN has no place in a numeric order.
func allNumeric(vs []string) bool {
	if len(vs) == 0 {
		return false
	}
	for _, v := range vs {
		if v == "" {
			return false
		}
		n, err := strconv.ParseFloat(v, 64)
		if err != nil || math.IsNaN(n) {
			return false
		}
	}
	return true
}

// buildConvertersBitmap returns the bitmap of row indices where Converted is true.
func buildConvertersBitmap(ds *dataset.Dataset) *roaring.Bitmap {
	bm := roaring.New()
	for i, c := range ds.Converted {
		if c {
			bm.Add(uint32(i))
		}
	}
	return bm
}

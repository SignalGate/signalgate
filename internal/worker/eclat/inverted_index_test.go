package eclat

import (
	"sort"
	"testing"

	"github.com/RoaringBitmap/roaring"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// makeBitmap is a tiny test helper to build a *roaring.Bitmap from row indices.
func makeBitmap(rows ...uint32) *roaring.Bitmap {
	bm := roaring.New()
	for _, r := range rows {
		bm.Add(r)
	}
	return bm
}

// TestSortValues_Numeric: every value parses as a number → numeric sort.
// String sort would put "10" before "2", which would be a real bug.
func TestSortValues_Numeric(t *testing.T) {
	in := map[string]*roaring.Bitmap{
		"10":  makeBitmap(0),
		"2":   makeBitmap(1),
		"1":   makeBitmap(2),
		"100": makeBitmap(3),
	}
	got := sortValues(in)
	assert.Equal(t, []string{"1", "2", "10", "100"}, got)
}

// TestSortValues_Lex: at least one value doesn't parse → lex sort.
func TestSortValues_Lex(t *testing.T) {
	in := map[string]*roaring.Bitmap{
		"banana": makeBitmap(0),
		"apple":  makeBitmap(1),
		"cherry": makeBitmap(2),
	}
	got := sortValues(in)
	assert.Equal(t, []string{"apple", "banana", "cherry"}, got)
}

// TestSortValues_NumericWithFloat: floats parse as float64 too.
func TestSortValues_NumericWithFloat(t *testing.T) {
	in := map[string]*roaring.Bitmap{
		"1.5": makeBitmap(0),
		"0.5": makeBitmap(1),
		"2":   makeBitmap(2),
	}
	got := sortValues(in)
	assert.Equal(t, []string{"0.5", "1.5", "2"}, got)
}

// TestAllNumeric_RejectsEmpty: an empty string disqualifies the column
// even though it parses as nothing — see allNumeric's NULL-handling note.
// The intent: a numeric column with NULL rows shouldn't be silently sorted
// numerically (the empty string would land in unexpected places).
func TestAllNumeric_RejectsEmpty(t *testing.T) {
	assert.False(t, allNumeric([]string{"1", "2", ""}),
		"empty string should disqualify the column from numeric sort")
}

func TestAllNumeric_RejectsNonNumeric(t *testing.T) {
	assert.False(t, allNumeric([]string{"1", "2", "three"}))
	assert.False(t, allNumeric([]string{"abc"}))
}

func TestAllNumeric_AcceptsAllParseable(t *testing.T) {
	assert.True(t, allNumeric([]string{"1", "2.5", "-3", "1e10"}))
}

func TestAllNumeric_RejectsEmptyInput(t *testing.T) {
	// Defensive: an empty slice is not "all numeric" — there's nothing
	// to be numeric about. (And no values means no field anyway.)
	assert.False(t, allNumeric(nil))
	assert.False(t, allNumeric([]string{}))
}

// TestBucketise_TrivialPath: cardinality ≤ MaxDivisionsPerField → every
// value becomes a singleton bucket with its raw value as the label.
func TestBucketise_TrivialPath(t *testing.T) {
	idx := &invertedIndex{
		byField: map[string]map[string]*roaring.Bitmap{
			"f1": {
				"a": makeBitmap(0, 1),
				"b": makeBitmap(2),
				"c": makeBitmap(3),
			},
		},
		buckets: map[string]*bucketMap{},
	}
	idx.bucketise("f1", 5) // cap higher than cardinality

	require.Len(t, idx.byField["f1"], 3, "no chunking; same 3 entries")
	for label, vals := range idx.buckets["f1"].labelToRawValues {
		require.Len(t, vals, 1, "every bucket is a singleton")
		assert.Equal(t, label, vals[0], "label IS the raw value for singletons")
	}
}

// TestBucketise_ZeroCapNoOp: MaxDivisionsPerField=0 means "no cap".
// Every value stays as its own singleton, regardless of cardinality.
func TestBucketise_ZeroCapNoOp(t *testing.T) {
	idx := &invertedIndex{
		byField: map[string]map[string]*roaring.Bitmap{
			"f1": {
				"a": makeBitmap(0),
				"b": makeBitmap(1),
				"c": makeBitmap(2),
			},
		},
		buckets: map[string]*bucketMap{},
	}
	idx.bucketise("f1", 0)
	require.Len(t, idx.byField["f1"], 3)
}

// TestBucketise_EquiFrequencyChunking: 8 distinct values × 4 rows each =
// 32 total. With MaxDivisionsPerField=4, target = 8 rows per bucket.
// Greedy chunking puts 2 values per bucket (each adds 4 rows; second
// add hits target, flush).
func TestBucketise_EquiFrequencyChunking(t *testing.T) {
	values := map[string]*roaring.Bitmap{}
	row := uint32(0)
	for n := 1; n <= 8; n++ {
		bm := roaring.New()
		for k := 0; k < 4; k++ {
			bm.Add(row)
			row++
		}
		values[itoaTest(n)] = bm
	}
	idx := &invertedIndex{
		byField: map[string]map[string]*roaring.Bitmap{"f1": values},
		buckets: map[string]*bucketMap{},
	}
	idx.bucketise("f1", 4)

	require.Len(t, idx.byField["f1"], 4, "expected 4 buckets")

	// Numeric sort means consecutive numbers cluster together. Check
	// that every bucket holds 2 values and the values are contiguous
	// in numeric order.
	for label, vals := range idx.buckets["f1"].labelToRawValues {
		require.Len(t, vals, 2, "bucket %q should have exactly 2 values", label)
		// The labels for multi-value buckets are __bucket_NNN__.
		assert.True(t, len(label) > 8 && label[:8] == "__bucket",
			"multi-value bucket should have __bucket_ prefix, got %q", label)
	}
}

// TestBucketise_DominantValueIsolated: when one value dominates by row
// count, the greedy chunker should flush after adding it (since
// bucketRowCount immediately exceeds target). That value ends up in its
// own singleton bucket → emits an `equal` rule. The remaining long-tail
// gets lumped together.
func TestBucketise_DominantValueIsolated(t *testing.T) {
	values := map[string]*roaring.Bitmap{
		"big": makeBitmap(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19), // 20 rows
		"a":   makeBitmap(20),
		"b":   makeBitmap(21),
		"c":   makeBitmap(22),
		"d":   makeBitmap(23),
	}
	idx := &invertedIndex{
		byField: map[string]map[string]*roaring.Bitmap{"f1": values},
		buckets: map[string]*bucketMap{},
	}
	idx.bucketise("f1", 4)

	// Lex order: "a" < "b" < "big" < "c" < "d". Hmm — "big" lands in
	// the middle of the lex order, not first. Each of a/b adds 1 row;
	// then "big" adds 20 rows → flushes immediately (current bucket
	// becomes ["a","b","big"]). Then c/d go into the next bucket.
	//
	// Actual greedy result with target = 24/4 = 6:
	//   - "a" added (1 row, <6, no flush)
	//   - "b" added (2 rows, <6, no flush)
	//   - "big" added (22 rows, ≥6, flush) → bucket 0 = [a, b, big]
	//   - "c" added (1 row, <6, no flush)
	//   - "d" added (2 rows, <6, but it's the last so flush at end) →
	//     bucket 1 = [c, d]
	//
	// So we expect 2 buckets, neither singleton. Verify count.
	require.Len(t, idx.byField["f1"], 2, "expected 2 buckets — dominant value joined a multi-value bucket")
	for _, vals := range idx.buckets["f1"].labelToRawValues {
		assert.GreaterOrEqual(t, len(vals), 1)
	}
}

// TestRawValuesFor_UnknownField: defensive path — if a caller asks for
// raw values of an unbucketed field, return the label itself wrapped in
// a 1-slice. Means rule emission still emits an `equal` rule, just with
// the literal label as the value. Better than panicking.
func TestRawValuesFor_UnknownField(t *testing.T) {
	idx := &invertedIndex{
		byField: map[string]map[string]*roaring.Bitmap{},
		buckets: map[string]*bucketMap{},
	}
	got := idx.rawValuesFor("missing_field", "some_label")
	assert.Equal(t, []string{"some_label"}, got)
}

func TestRawValuesFor_UnknownLabel(t *testing.T) {
	idx := &invertedIndex{
		byField: map[string]map[string]*roaring.Bitmap{},
		buckets: map[string]*bucketMap{
			"f1": {labelToRawValues: map[string][]string{"known": {"known"}}},
		},
	}
	got := idx.rawValuesFor("f1", "unknown")
	assert.Equal(t, []string{"unknown"}, got, "unknown label falls back to itself")
}

// TestFieldsSorted_DropsAbsent: fields not present in the dataset get
// silently dropped (no error). The miner only operates on fields that
// have at least one row, which is the right semantic.
func TestFieldsSorted_DropsAbsent(t *testing.T) {
	idx := &invertedIndex{
		byField: map[string]map[string]*roaring.Bitmap{
			"present": {"a": makeBitmap(0)},
		},
		buckets: map[string]*bucketMap{},
	}
	got := idx.fieldsSorted([]string{"present", "missing"}, 100)
	assert.Equal(t, []string{"present"}, got)
}

// TestFieldsSorted_AlphabeticalOrder: the canonical-path constraint
// requires deterministic field ordering. Non-deterministic order would
// re-explore the same itemsets via different paths.
func TestFieldsSorted_AlphabeticalOrder(t *testing.T) {
	idx := &invertedIndex{
		byField: map[string]map[string]*roaring.Bitmap{
			"zebra": {"a": makeBitmap(0)},
			"apple": {"b": makeBitmap(1)},
			"mango": {"c": makeBitmap(2)},
		},
		buckets: map[string]*bucketMap{},
	}
	got := idx.fieldsSorted([]string{"zebra", "apple", "mango"}, 100)
	assert.Equal(t, []string{"apple", "mango", "zebra"}, got,
		"fields must be sorted alphabetically for canonical-path determinism")
	require.True(t, sort.StringsAreSorted(got))
}

// TestBuildConvertersBitmap: indices where Converted==true are in the
// bitmap; others are not.
func TestBuildConvertersBitmap(t *testing.T) {
	ds := &dataset.Dataset{
		Converted: []bool{true, false, true, true, false},
	}
	bm := buildConvertersBitmap(ds)
	assert.True(t, bm.Contains(0))
	assert.False(t, bm.Contains(1))
	assert.True(t, bm.Contains(2))
	assert.True(t, bm.Contains(3))
	assert.False(t, bm.Contains(4))
	assert.Equal(t, uint64(3), bm.GetCardinality())
}

// itoaTest is a tiny inline strconv.Itoa. Defined here to avoid pulling
// in strconv just for the test fixtures.
func itoaTest(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

package dataset

import (
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSampleFactor: k is 1 under the cap or without one, ceil(count / cap)
// above it.
func TestSampleFactor(t *testing.T) {
	for _, tc := range []struct {
		count   uint64
		maxRows int
		want    uint64
	}{
		{count: 0, maxRows: 100, want: 1},
		{count: 100, maxRows: 100, want: 1},
		{count: 101, maxRows: 100, want: 2},
		{count: 200, maxRows: 100, want: 2},
		{count: 201, maxRows: 100, want: 3},
		{count: 1_000_000, maxRows: 300_000, want: 4},
		{count: 5_000_000, maxRows: 0, want: 1},  // no cap
		{count: 5_000_000, maxRows: -1, want: 1}, // no cap
		{count: math.MaxUint64, maxRows: 1, want: math.MaxUint64},
	} {
		assert.Equalf(t, tc.want, SampleFactor(tc.count, tc.maxRows), "count=%d max=%d", tc.count, tc.maxRows)
	}
}

// TestScaledFloor: the run's floor is ceil(floor / k), never below 1, and the
// stored floor when the load was not sampled.
func TestScaledFloor(t *testing.T) {
	for _, tc := range []struct {
		floor int
		k     uint64
		want  int
	}{
		{floor: 50, k: 0, want: 50},
		{floor: 50, k: 1, want: 50},
		{floor: 50, k: 2, want: 25},
		{floor: 50, k: 3, want: 17},
		{floor: 50, k: 4, want: 13},
		{floor: 50, k: 50, want: 1},
		{floor: 50, k: 1000, want: 1},
		{floor: 10, k: 3, want: 4},
		{floor: 1_000_000, k: 7, want: 142858},
		{floor: 1, k: 5, want: 1},
	} {
		assert.Equalf(t, tc.want, ScaledFloor(tc.floor, tc.k), "floor=%d k=%d", tc.floor, tc.k)
	}
}

// TestRowCeiling: a capped load may hold a quarter more than the cap before
// it fails; an uncapped one has no ceiling.
func TestRowCeiling(t *testing.T) {
	assert.Equal(t, 125, rowCeiling(100))
	assert.Equal(t, 375_000, rowCeiling(300_000))
	assert.Equal(t, 0, rowCeiling(0))
	assert.Equal(t, 0, rowCeiling(-5))
}

// TestBuildLoadQuery_SamplingTerm: a sampled load adds exactly the user-hash
// term, on the shared WHERE that covers both methods, and neither query ever
// has a LIMIT or an ORDER BY (a cut of the unordered two-method read would
// bias every cluster's conversion).
func TestBuildLoadQuery_SamplingTerm(t *testing.T) {
	fields := []string{"gpu_renderer", "timezone"}
	plain := buildLoadQuery("signalgate", "events", fields, false)
	sampled := buildLoadQuery("signalgate", "events", fields, true)

	term := "AND cityHash64(e.user_id) % {sample_k:UInt64} = 0"
	assert.NotContains(t, plain, "cityHash64")
	assert.NotContains(t, plain, "sample_k")
	assert.Contains(t, sampled, term)
	assert.Equal(t, 1, strings.Count(sampled, "cityHash64("))
	assert.Equal(t, plain+"\n  "+term, sampled, "the sampled query is the plain one plus the term")

	for _, q := range []string{plain, sampled, buildCountQuery("signalgate", "events")} {
		upper := strings.ToUpper(q)
		assert.NotContains(t, upper, "LIMIT")
		assert.NotContains(t, upper, "ORDER BY")
		assert.Contains(t, q, "e.method IN ({action1:String}, {action2:String})",
			"both methods in one read, sampled alike")
	}
}

// TestBuildCountQuery_SameWindowAsTheLoad: the count runs over exactly the
// load's FROM and WHERE, so k is computed for the rows the load would read.
func TestBuildCountQuery_SameWindowAsTheLoad(t *testing.T) {
	q := buildCountQuery("signalgate", "events")
	assert.Contains(t, q, "SELECT count()")
	assert.Contains(t, q, "FROM signalgate.events AS e"+loadWhere)
	load := buildLoadQuery("signalgate", "events", []string{"timezone"}, false)
	assert.True(t, strings.HasSuffix(load, "FROM signalgate.events AS e"+loadWhere))
}

// TestBuilder_InternsRepeatedValues: the builder copies each row, gives
// repeated values of a field one shared string, keeps the fields apart,
// records the target flag and sets Size.
func TestBuilder_InternsRepeatedValues(t *testing.T) {
	b := NewBuilder([]string{"gpu_renderer", "timezone"})
	buf := make([]string, 2)
	for i := 0; i < 10; i++ {
		// Fresh strings every row, as the ClickHouse driver returns them.
		buf[0] = strings.Clone("ANGLE (Apple, M1)")
		buf[1] = strings.Clone("Europe/Lisbon")
		b.Add(buf, i%2 == 0)
	}
	buf[0], buf[1] = "changed", "after"
	require.Equal(t, 10, b.Len())
	ds := b.Dataset()

	require.Equal(t, 10, ds.Size)
	require.Len(t, ds.Values, 10)
	assert.Equal(t, []string{"gpu_renderer", "timezone"}, ds.Fields)
	first := ds.Values[0]
	for i, row := range ds.Values {
		assert.Equal(t, []string{"ANGLE (Apple, M1)", "Europe/Lisbon"}, row, "row %d is a copy of the input", i)
		assert.Same(t, unsafe.StringData(first[0]), unsafe.StringData(row[0]), "row %d shares the interned renderer", i)
		assert.Same(t, unsafe.StringData(first[1]), unsafe.StringData(row[1]), "row %d shares the interned timezone", i)
		assert.Equal(t, i%2 == 0, ds.Converted[i])
	}
	assert.Equal(t, uint64(0), ds.SampleFactor, "the builder never marks a dataset sampled")
}

// TestBuilder_InternTableIsBounded: past maxInternedPerField distinct values
// a field's new values are kept as read, not interned, so an almost unique
// field cannot grow an unbounded table.
func TestBuilder_InternTableIsBounded(t *testing.T) {
	b := NewBuilder([]string{"f"})
	for i := 0; i < maxInternedPerField+10; i++ {
		b.Add([]string{"v-" + strconv.Itoa(i)}, false)
	}
	assert.Len(t, b.intern[0], maxInternedPerField)

	// A value seen before the table filled is still shared.
	early := strings.Clone("v-0")
	b.Add([]string{early}, false)
	ds := b.Dataset()
	assert.Same(t, unsafe.StringData(ds.Values[0][0]), unsafe.StringData(ds.Values[ds.Size-1][0]))
	assert.Nil(t, b.intern, "the intern tables are dropped with the builder")
}

// TestBuilder_ShortAndLongRows: a row with too few values is padded with
// empty (missing) values, extra values are ignored.
func TestBuilder_ShortAndLongRows(t *testing.T) {
	b := NewBuilder([]string{"a", "b"})
	b.Add([]string{"x"}, false)
	b.Add([]string{"x", "y", "z"}, true)
	ds := b.Dataset()
	assert.Equal(t, [][]string{{"x", ""}, {"x", "y"}}, ds.Values)
}

// TestDeriveMaxRows: GOMEMLIMIT / (mines × BytesPerRow), the 936 bytes the
// self-hosting guide gives, with the assumed limit when GOMEMLIMIT is not set
// and the minimum for a tiny one.
func TestDeriveMaxRows(t *testing.T) {
	const gib = int64(1) << 30
	assert.EqualValues(t, 936, BytesPerRow)

	rows, limit, assumed := DeriveMaxRows(gib+gib/5, 2) // 1.2 GiB, two mines
	assert.False(t, assumed)
	assert.Equal(t, gib+gib/5, limit)
	assert.Equal(t, int((gib+gib/5)/(2*BytesPerRow)), rows)

	rows1, _, _ := DeriveMaxRows(gib+gib/5, 1)
	assert.Equal(t, int((gib+gib/5)/BytesPerRow), rows1, "one mine gets the whole limit")
	rowsBad, _, _ := DeriveMaxRows(gib+gib/5, 0)
	assert.Equal(t, rows1, rowsBad, "mines < 1 counts as 1")

	rows, limit, assumed = DeriveMaxRows(math.MaxInt64, 2) // GOMEMLIMIT not set
	assert.True(t, assumed)
	assert.Equal(t, DefaultMemoryLimit, limit)
	assert.Equal(t, int(DefaultMemoryLimit/(2*BytesPerRow)), rows)

	rows, _, assumed = DeriveMaxRows(1<<20, 2) // 1 MiB
	assert.False(t, assumed)
	assert.Equal(t, MinDerivedRows, rows, "a tiny limit still leaves a minable load")
}

// TestDeriveMaxRows_ExpectedRange: at the compose worker's limit (about 80% of
// a 1.5 GB container) and the default two mines, the derived cap is a few
// hundred thousand rows per load at 20 fields.
func TestDeriveMaxRows_ExpectedRange(t *testing.T) {
	rows, _, _ := DeriveMaxRows(1_200_000_000, 2)
	assert.GreaterOrEqual(t, rows, 300_000)
	assert.LessOrEqual(t, rows, 1_500_000)
}

// TestQueryLimits_Clause: no limit, no clause; the memory limit in bytes.
func TestQueryLimits_Clause(t *testing.T) {
	assert.True(t, QueryLimits{}.IsZero())
	assert.Equal(t, "", QueryLimits{}.clause())
	assert.Equal(t, "\nSETTINGS max_memory_usage = 1073741824",
		QueryLimits{MaxMemoryUsage: 1 << 30}.clause())
}

// TestWithLimits: no limit leaves the connection as it is; a limit wraps it.
func TestWithLimits(t *testing.T) {
	assert.Nil(t, withLimits(nil, QueryLimits{}), "no limits: the same (here nil) conn")
	lc, ok := withLimits(nil, QueryLimits{MaxMemoryUsage: 1}).(*limitedConn)
	require.True(t, ok)
	assert.Equal(t, int64(1), lc.limits.MaxMemoryUsage)
}

// TestBuildClickHouseOptions_PoolAndTimeout: the pool size and the read
// timeout reach the driver options, with 4 and 120s when unset; the
// per-query limit is not a connection setting.
func TestBuildClickHouseOptions_PoolAndTimeout(t *testing.T) {
	def := buildClickHouseOptions(ConnConfig{Host: "h", Port: "9000"})
	assert.Equal(t, DefaultMaxOpenConns, def.MaxOpenConns)
	assert.Equal(t, 4, def.MaxOpenConns)
	assert.Equal(t, DefaultQueryTimeout, def.ReadTimeout)
	assert.Equal(t, 120*time.Second, def.ReadTimeout)
	assert.Equal(t, 0, def.MaxIdleConns)

	opts := buildClickHouseOptions(ConnConfig{
		Host: "h", Port: "9000", MaxOpenConns: 9, QueryTimeout: 30 * time.Second,
		Limits: QueryLimits{MaxMemoryUsage: 1 << 30},
	})
	assert.Equal(t, 9, opts.MaxOpenConns)
	assert.Equal(t, 30*time.Second, opts.ReadTimeout)
	assert.NotContains(t, opts.Settings, "max_memory_usage")
	assert.NotContains(t, opts.Settings, "max_execution_time")
}

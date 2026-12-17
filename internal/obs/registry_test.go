package obs

import (
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testProcess keeps the test metrics out of the two real processes'
// exports.
const testProcess Process = "test"

// testCounter registers a counter of the test process under a fresh name.
func testCounter(t *testing.T, labels ...string) *Counter {
	t.Helper()
	return newCounter(testProcess, testName("total"), "a test counter", labels...)
}

// testSeq makes every test metric's name unique in the process: the
// registry is process-global and refuses a name twice, also under -count.
var testSeq atomic.Uint64

// testName is a fresh metric name ending in suffix.
func testName(suffix string) string {
	return fmt.Sprintf("test_metric_%d_%s", testSeq.Add(1), suffix)
}

// TestCounter_AddGetSnapshot: distinct label tuples are independent series;
// Snapshot keys them by their comma-joined values.
func TestCounter_AddGetSnapshot(t *testing.T) {
	c := testCounter(t, "sink", "reason")
	c.Add(1, "clickhouse", "buffer_full")
	c.Add(2, "clickhouse", "buffer_full")
	c.Inc("clickhouse", "send_error")

	assert.Equal(t, uint64(3), c.Get("clickhouse", "buffer_full"))
	assert.Equal(t, uint64(1), c.Get("clickhouse", "send_error"))
	assert.Equal(t, uint64(0), c.Get("clickhouse", "unknown"), "a series never incremented reads 0")
	assert.Equal(t, map[string]uint64{"clickhouse,buffer_full": 3, "clickhouse,send_error": 1}, c.Snapshot())
}

// TestCounter_Init: Init makes a series exported at 0 before its first
// increment, leaves an existing series' value as it is, is idempotent, and
// takes the counter's fixed number of label values.
func TestCounter_Init(t *testing.T) {
	c := testCounter(t, "reason")
	assert.Empty(t, c.samples(), "a labeled counter without series has no sample line")
	c.Init("buffer_full")
	c.Init("buffer_full")
	assert.Equal(t, []sample{{labels: []labelPair{{"reason", "buffer_full"}}, value: "0"}}, c.samples(),
		"an initialised series is exported at 0, once")
	c.Add(3, "shutdown")
	c.Init("shutdown")
	assert.Equal(t, uint64(3), c.Get("shutdown"), "Init leaves an existing series' value")
	assert.Equal(t, map[string]uint64{"buffer_full": 0, "shutdown": 3}, c.Snapshot())
	assert.Panics(t, func() { c.Init() }, "the wrong number of label values")
	assert.Panics(t, func() { c.Init("a", "b") }, "the wrong number of label values")
}

// TestCounter_Unlabeled: a counter without labels has one series.
func TestCounter_Unlabeled(t *testing.T) {
	c := testCounter(t)
	assert.Equal(t, []sample{{value: "0"}}, c.samples(), "exported at 0 before the first increment")
	c.Inc()
	c.Add(4)
	assert.Equal(t, uint64(5), c.Get())
	assert.Equal(t, map[string]uint64{"": 5}, c.Snapshot())
}

// TestMetric_LabelArityIsFixed: passing the wrong number of label values is
// a programming error that panics, on every method, so a malformed series
// never reaches /metrics.
func TestMetric_LabelArityIsFixed(t *testing.T) {
	c := testCounter(t, "a", "b")
	assert.PanicsWithValue(t, "obs: metric "+c.desc.Name+" takes 2 label values [a b], got 1", func() { c.Inc("x") })
	assert.Panics(t, func() { c.Get("x", "y", "z") })
	assert.Panics(t, func() { c.Add(1) })

	g := newGauge(testProcess, testName("gauge"), "a test gauge", "flow")
	assert.Panics(t, func() { g.Set(1) })
	assert.Panics(t, func() { g.Get() })
	assert.Panics(t, func() { g.Delete("a", "b") })
	assert.Panics(t, func() { g.SetFunc(func() float64 { return 1 }) }, "SetFunc is for unlabeled gauges")

	h := newHistogram(testProcess, testName("seconds"), "a test histogram", []float64{1}, "step")
	assert.Panics(t, func() { h.Observe(1) })
	assert.Panics(t, func() { h.Observe(math.NaN()) }, "even a value it ignores")
	assert.Panics(t, func() { h.Count("a", "b") })
}

// TestRegistry_NameIsUnique: a second registration of a name panics.
func TestRegistry_NameIsUnique(t *testing.T) {
	name := testName("total")
	newCounter(testProcess, name, "a test counter")
	assert.PanicsWithValue(t, "obs: metric "+name+" registered twice", func() {
		newGauge(testProcess, name, "the same name")
	})
}

// TestCounter_Concurrent: concurrent increments of new and existing series
// (the read-locked fast path and the write-locked creation) all land.
func TestCounter_Concurrent(t *testing.T) {
	c := testCounter(t, "k")
	const goroutines, perGoroutine = 16, 500
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				c.Inc("allow")
				c.Inc([]string{"a", "b", "c", "d"}[i%4])
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, uint64(goroutines*perGoroutine), c.Get("allow"))
	total := uint64(0)
	for _, k := range []string{"a", "b", "c", "d"} {
		total += c.Get(k)
	}
	assert.Equal(t, uint64(goroutines*perGoroutine), total)
}

// TestGauge_SetDeleteFunc: a labeled gauge holds the last Set per series
// until Delete; an unlabeled one reads its function while it is attached,
// and a release only detaches its own function.
func TestGauge_SetDeleteFunc(t *testing.T) {
	g := newGauge(testProcess, testName("rows"), "a test gauge", "tenant", "flow")
	g.Set(42, "acme", "login")
	g.Set(7, "acme", "login")
	g.Set(1.5, "globex", "signup")
	assert.Equal(t, 7.0, g.Get("acme", "login"))
	assert.Len(t, g.samples(), 2)
	g.Delete("acme", "login")
	assert.Zero(t, g.Get("acme", "login"))
	assert.Equal(t, []sample{{labels: []labelPair{{"tenant", "globex"}, {"flow", "signup"}}, value: "1.5"}}, g.samples())

	u := newGauge(testProcess, testName("depth"), "a test gauge")
	assert.Equal(t, []sample{{value: "0"}}, u.samples(), "exported at 0 with neither a value nor a function")
	u.Set(3)
	assert.Equal(t, 3.0, u.Get())
	depth := 10
	release := u.SetFunc(func() float64 { return float64(depth) })
	depth = 12
	assert.Equal(t, 12.0, u.Get(), "read at scrape time")
	assert.Equal(t, []sample{{value: "12"}}, u.samples())

	second := u.SetFunc(func() float64 { return 99 })
	release() // the first owner's release must not detach the second's function
	assert.Equal(t, 99.0, u.Get())
	second()
	assert.Equal(t, 3.0, u.Get(), "detached: the set value again")
}

// TestHistogram_Buckets: an observation counts in the first bucket whose
// bound is at least the value (a value on a bound counts in that bucket),
// the export is cumulative with +Inf equal to _count, and NaN is ignored.
func TestHistogram_Buckets(t *testing.T) {
	h := newHistogram(testProcess, testName("seconds"), "a test histogram", []float64{0.1, 1, 10}, "step")
	for _, v := range []float64{0.05, 0.1, 0.5, 1, 3, 100, math.NaN(), math.Inf(1)} {
		h.Observe(v, "mine")
	}
	h.ObserveDuration(2*time.Second, "mine")
	h.Observe(0.2, "write")

	assert.Equal(t, uint64(8), h.Count("mine"), "NaN is not counted")
	assert.Equal(t, math.Inf(1), h.Sum("mine"))
	assert.Equal(t, uint64(1), h.Count("write"))
	assert.InDelta(t, 0.2, h.Sum("write"), 1e-12)
	assert.Zero(t, h.Count("notify"))

	got := map[string]string{}
	for _, s := range h.samples() {
		if s.labels[0].value != "mine" {
			continue
		}
		key := s.suffix
		if len(s.labels) == 2 {
			key += "{le=" + s.labels[1].value + "}"
		}
		got[key] = s.value
	}
	assert.Equal(t, map[string]string{
		"_bucket{le=0.1}":  "2", // 0.05 and 0.1
		"_bucket{le=1}":    "4", // + 0.5 and 1
		"_bucket{le=10}":   "6", // + 3 and 2s
		"_bucket{le=+Inf}": "8", // + 100 and +Inf
		"_sum":             "+Inf",
		"_count":           "8",
	}, got)
	assert.Equal(t, []float64{0.1, 1, 10}, h.Buckets())
	assert.Panics(t, func() {
		newHistogram(testProcess, testName("seconds"), "bad", []float64{1, 1})
	}, "bounds must be strictly increasing")
}

// TestHistogram_Concurrent: concurrent observations keep the count and the
// sum exact (the sum is updated with compare-and-swap).
func TestHistogram_Concurrent(t *testing.T) {
	h := newHistogram(testProcess, testName("seconds"), "a test histogram", []float64{0.5})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				h.Observe(0.25)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, uint64(8000), h.Count())
	assert.Equal(t, 2000.0, h.Sum())
}

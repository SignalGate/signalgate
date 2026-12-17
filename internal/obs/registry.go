package obs

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Process names the role a metric belongs to: each role's ops listener
// exports its own set (the self-hosting guide lists them per process).
type Process string

// The processes with an ops listener.
const (
	ProcessServe  Process = "serve"
	ProcessWorker Process = "worker"
)

// Processes returns every process that has metrics.
func Processes() []Process { return []Process{ProcessServe, ProcessWorker} }

// Kind is a metric's Prometheus type.
type Kind string

// The metric kinds of the registry.
const (
	KindCounter   Kind = "counter"
	KindGauge     Kind = "gauge"
	KindHistogram Kind = "histogram"
)

// Desc describes one registered metric: its exported name, help text, type
// and fixed label names, in the order the call sites pass the values.
type Desc struct {
	Name    string
	Help    string
	Kind    Kind
	Labels  []string
	Process Process
}

// metric is what the encoder needs of a registered metric.
type metric interface {
	describe() Desc
	// samples returns the metric's samples in a stable order.
	samples() []sample
}

// sample is one exposition line: the name suffix (histograms: _bucket,
// _sum, _count), its label pairs and its value.
type sample struct {
	suffix string
	labels []labelPair
	value  string
}

type labelPair struct{ name, value string }

// registry holds every metric of the process, by process. Registration
// happens once, while the package's M is built; a duplicate name panics.
type registry struct {
	mu      sync.Mutex
	byName  map[string]metric
	ordered map[Process][]metric
}

var reg = &registry{byName: map[string]metric{}, ordered: map[Process][]metric{}}

func (r *registry) add(m metric) {
	d := m.describe()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.byName[d.Name]; dup {
		panic("obs: metric " + d.Name + " registered twice")
	}
	r.byName[d.Name] = m
	r.ordered[d.Process] = append(r.ordered[d.Process], m)
}

// metricsOf returns the metrics of p, sorted by name.
func (r *registry) metricsOf(p Process) []metric {
	r.mu.Lock()
	out := append([]metric(nil), r.ordered[p]...)
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].describe().Name < out[j].describe().Name })
	return out
}

// Registered returns the descriptions of every metric p exports, sorted by
// name: the registration test pins it, and it is what /metrics renders.
func Registered(p Process) []Desc {
	ms := reg.metricsOf(p)
	out := make([]Desc, len(ms))
	for i, m := range ms {
		out[i] = m.describe()
	}
	return out
}

// labelSep joins label values into a series' map key. A 0xff byte never
// occurs in valid UTF-8, so two different tuples of valid label values
// never share a key; the encoder writes the values kept per series.
const labelSep = "\xff"

// checkArity panics when a call site passes the wrong number of label
// values: a metric's label set is fixed, and a short or long tuple would
// export a malformed series.
func checkArity(d *Desc, labels []string) {
	if len(labels) != len(d.Labels) {
		panic(fmt.Sprintf("obs: metric %s takes %d label values %v, got %d", d.Name, len(d.Labels), d.Labels, len(labels)))
	}
}

func pairs(names, values []string) []labelPair {
	if len(names) == 0 {
		return nil
	}
	out := make([]labelPair, len(names))
	for i := range names {
		out[i] = labelPair{names[i], values[i]}
	}
	return out
}

// sortedKeys returns the keys of m in byte order: a deterministic series
// order for the exposition.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---------------------------------------------------------------------------
// Counter

// Counter is a monotonically increasing count per label tuple (atomic,
// race-free). A counter without labels always exports one series, at 0
// before its first increment.
type Counter struct {
	desc   Desc
	mu     sync.RWMutex
	series map[string]*counterSeries
}

type counterSeries struct {
	labels []string
	v      atomic.Uint64
}

func newCounter(p Process, name, help string, labels ...string) *Counter {
	c := &Counter{desc: Desc{Name: name, Help: help, Kind: KindCounter, Labels: labels, Process: p},
		series: map[string]*counterSeries{}}
	reg.add(c)
	return c
}

func (c *Counter) describe() Desc { return c.desc }

// Desc returns the counter's description: its name, label names and
// process (the boot sites' tests name the series they pre-register).
func (c *Counter) Desc() Desc {
	d := c.desc
	d.Labels = append([]string(nil), d.Labels...)
	return d
}

func (c *Counter) get(labels []string) *counterSeries {
	checkArity(&c.desc, labels)
	key := strings.Join(labels, labelSep)
	c.mu.RLock()
	s, ok := c.series[key]
	c.mu.RUnlock()
	if ok {
		return s
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok = c.series[key]; !ok {
		s = &counterSeries{labels: append([]string(nil), labels...)}
		c.series[key] = s
	}
	return s
}

// Init creates the series of the label values at 0 when it does not exist
// yet, and leaves an existing series as it is. A labeled counter exports no
// sample line for a series nobody incremented, so a rate() query or an
// alert on it sees no data until the first event; the roles call Init at
// boot for every value of a fixed enum label (a verdict, a reason, a
// trigger and its outcome, a result, an operation), never for a tenant,
// flow or kid. It panics on the wrong number of label values, as Add does.
func (c *Counter) Init(labels ...string) { c.get(labels) }

// Add increments the series of the label values by delta.
func (c *Counter) Add(delta uint64, labels ...string) { c.get(labels).v.Add(delta) }

// Inc increments the series of the label values by one.
func (c *Counter) Inc(labels ...string) { c.Add(1, labels...) }

// Get returns the current value of the series of the label values (0 when
// it was never incremented).
func (c *Counter) Get(labels ...string) uint64 {
	checkArity(&c.desc, labels)
	c.mu.RLock()
	defer c.mu.RUnlock()
	if s, ok := c.series[strings.Join(labels, labelSep)]; ok {
		return s.v.Load()
	}
	return 0
}

// Snapshot returns every series' value keyed by its label values joined
// with commas ("" for a counter without labels).
func (c *Counter) Snapshot() map[string]uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]uint64, len(c.series))
	for _, s := range c.series {
		out[strings.Join(s.labels, ",")] = s.v.Load()
	}
	return out
}

func (c *Counter) samples() []sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.desc.Labels) == 0 && len(c.series) == 0 {
		return []sample{{value: "0"}}
	}
	out := make([]sample, 0, len(c.series))
	for _, k := range sortedKeys(c.series) {
		s := c.series[k]
		out = append(out, sample{labels: pairs(c.desc.Labels, s.labels), value: formatUint(s.v.Load())})
	}
	return out
}

// ---------------------------------------------------------------------------
// Gauge

// Gauge is a value that goes up and down, per label tuple. A gauge without
// labels may instead read its value from a function at scrape time
// (SetFunc), for values another component owns (a queue depth, a rule
// count); without a function or a Set it exports 0.
type Gauge struct {
	desc   Desc
	mu     sync.RWMutex
	series map[string]*gaugeSeries
	fn     func() float64
	fnGen  uint64 // bumped by every SetFunc
}

type gaugeSeries struct {
	labels []string
	bits   atomic.Uint64 // math.Float64bits of the value
}

func newGauge(p Process, name, help string, labels ...string) *Gauge {
	g := &Gauge{desc: Desc{Name: name, Help: help, Kind: KindGauge, Labels: labels, Process: p},
		series: map[string]*gaugeSeries{}}
	reg.add(g)
	return g
}

func (g *Gauge) describe() Desc { return g.desc }

func (g *Gauge) get(labels []string) *gaugeSeries {
	checkArity(&g.desc, labels)
	key := strings.Join(labels, labelSep)
	g.mu.RLock()
	s, ok := g.series[key]
	g.mu.RUnlock()
	if ok {
		return s
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok = g.series[key]; !ok {
		s = &gaugeSeries{labels: append([]string(nil), labels...)}
		g.series[key] = s
	}
	return s
}

// Set sets the series of the label values to v.
func (g *Gauge) Set(v float64, labels ...string) { g.get(labels).bits.Store(math.Float64bits(v)) }

// Delete removes the series of the label values (a flow that is gone), so
// it is no longer exported.
func (g *Gauge) Delete(labels ...string) {
	checkArity(&g.desc, labels)
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.series, strings.Join(labels, labelSep))
}

// SetFunc makes an unlabeled gauge read its value from f at every scrape,
// replacing any earlier function. The returned release detaches f again
// (the gauge then exports its set value, 0 by default) unless a later
// SetFunc has replaced it. The process wiring sets it once the owner
// exists and releases it at shutdown.
func (g *Gauge) SetFunc(f func() float64) (release func()) {
	if len(g.desc.Labels) != 0 {
		panic("obs: SetFunc on labeled gauge " + g.desc.Name)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.fn = f
	g.fnGen++
	gen := g.fnGen
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.fnGen == gen {
			g.fn = nil
		}
	}
}

// Get returns the series' current value: the function's for a gauge with
// SetFunc, else the last Set (0 when never set).
func (g *Gauge) Get(labels ...string) float64 {
	checkArity(&g.desc, labels)
	g.mu.RLock()
	fn := g.fn
	s, ok := g.series[strings.Join(labels, labelSep)]
	g.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	if ok {
		return math.Float64frombits(s.bits.Load())
	}
	return 0
}

func (g *Gauge) samples() []sample {
	if len(g.desc.Labels) == 0 {
		return []sample{{value: formatFloat(g.Get())}}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]sample, 0, len(g.series))
	for _, k := range sortedKeys(g.series) {
		s := g.series[k]
		out = append(out, sample{labels: pairs(g.desc.Labels, s.labels), value: formatFloat(math.Float64frombits(s.bits.Load()))})
	}
	return out
}

// ---------------------------------------------------------------------------
// Histogram

// Histogram counts observations into fixed cumulative buckets per label
// tuple, with their sum and count (Prometheus histogram semantics: a value
// equal to a bound falls in that bucket).
type Histogram struct {
	desc    Desc
	buckets []float64 // strictly increasing upper bounds, +Inf implied
	mu      sync.RWMutex
	series  map[string]*histogramSeries
}

type histogramSeries struct {
	labels  []string
	counts  []atomic.Uint64 // per bucket, not cumulative; the last is +Inf
	count   atomic.Uint64
	sumBits atomic.Uint64
}

func newHistogram(p Process, name, help string, buckets []float64, labels ...string) *Histogram {
	for i := 1; i < len(buckets); i++ {
		if !(buckets[i] > buckets[i-1]) {
			panic("obs: histogram " + name + " buckets are not strictly increasing")
		}
	}
	h := &Histogram{desc: Desc{Name: name, Help: help, Kind: KindHistogram, Labels: labels, Process: p},
		buckets: buckets, series: map[string]*histogramSeries{}}
	reg.add(h)
	return h
}

func (h *Histogram) describe() Desc { return h.desc }

// Buckets returns the upper bounds of the histogram's buckets (+Inf
// excluded).
func (h *Histogram) Buckets() []float64 { return append([]float64(nil), h.buckets...) }

func (h *Histogram) get(labels []string) *histogramSeries {
	checkArity(&h.desc, labels)
	key := strings.Join(labels, labelSep)
	h.mu.RLock()
	s, ok := h.series[key]
	h.mu.RUnlock()
	if ok {
		return s
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok = h.series[key]; !ok {
		s = &histogramSeries{labels: append([]string(nil), labels...), counts: make([]atomic.Uint64, len(h.buckets)+1)}
		h.series[key] = s
	}
	return s
}

// Observe records one value (seconds for the duration histograms) under
// the label values. NaN is ignored.
func (h *Histogram) Observe(v float64, labels ...string) {
	if math.IsNaN(v) {
		checkArity(&h.desc, labels)
		return
	}
	s := h.get(labels)
	i := sort.SearchFloat64s(h.buckets, v) // the first bound >= v; len = +Inf
	s.counts[i].Add(1)
	for {
		old := s.sumBits.Load()
		if s.sumBits.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+v)) {
			break
		}
	}
	s.count.Add(1)
}

// ObserveDuration records d in seconds.
func (h *Histogram) ObserveDuration(d time.Duration, labels ...string) {
	h.Observe(d.Seconds(), labels...)
}

// Count returns how many values the series of the label values recorded.
func (h *Histogram) Count(labels ...string) uint64 {
	checkArity(&h.desc, labels)
	h.mu.RLock()
	defer h.mu.RUnlock()
	if s, ok := h.series[strings.Join(labels, labelSep)]; ok {
		return s.count.Load()
	}
	return 0
}

// Sum returns the sum of the values the series of the label values
// recorded.
func (h *Histogram) Sum(labels ...string) float64 {
	checkArity(&h.desc, labels)
	h.mu.RLock()
	defer h.mu.RUnlock()
	if s, ok := h.series[strings.Join(labels, labelSep)]; ok {
		return math.Float64frombits(s.sumBits.Load())
	}
	return 0
}

func (h *Histogram) samples() []sample {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var series []*histogramSeries
	if len(h.desc.Labels) == 0 && len(h.series) == 0 {
		series = []*histogramSeries{{counts: make([]atomic.Uint64, len(h.buckets)+1)}}
	} else {
		for _, k := range sortedKeys(h.series) {
			series = append(series, h.series[k])
		}
	}
	var out []sample
	for _, s := range series {
		base := pairs(h.desc.Labels, s.labels)
		// _count is written as the total of the buckets read (not the
		// series' own count, which a concurrent Observe may have moved in
		// between), so +Inf always equals _count in one scrape.
		var cum uint64
		for i, bound := range h.buckets {
			cum += s.counts[i].Load()
			out = append(out, sample{suffix: "_bucket", labels: withLE(base, formatFloat(bound)), value: formatUint(cum)})
		}
		cum += s.counts[len(h.buckets)].Load()
		out = append(out,
			sample{suffix: "_bucket", labels: withLE(base, "+Inf"), value: formatUint(cum)},
			sample{suffix: "_sum", labels: base, value: formatFloat(math.Float64frombits(s.sumBits.Load()))},
			sample{suffix: "_count", labels: base, value: formatUint(cum)},
		)
	}
	return out
}

func withLE(base []labelPair, le string) []labelPair {
	out := make([]labelPair, 0, len(base)+1)
	out = append(out, base...)
	return append(out, labelPair{"le", le})
}

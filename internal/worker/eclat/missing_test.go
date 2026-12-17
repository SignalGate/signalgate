package eclat

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/RoaringBitmap/roaring"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	fieldtable "github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// valueGroup is count rows with one value, all target rows or none.
type valueGroup struct {
	value     string
	count     int
	converted bool
}

// oneFieldDataset builds a dataset of one field from value groups.
func oneFieldDataset(field string, groups ...valueGroup) *dataset.Dataset {
	var rows []map[string]string
	var conv []bool
	for _, g := range groups {
		for i := 0; i < g.count; i++ {
			rows = append(rows, map[string]string{field: g.value})
			conv = append(conv, g.converted)
		}
	}
	return makeDataset([]string{field}, rows, conv)
}

// TestBuildInvertedIndex_MissingValuesShareOneBucket: the empty string and
// "[]" (the two ways a missing field reads) land in the one missing bucket;
// every present value keeps its own.
func TestBuildInvertedIndex_MissingValuesShareOneBucket(t *testing.T) {
	ds := oneFieldDataset("f",
		valueGroup{"", 3, false}, valueGroup{"[]", 2, false}, valueGroup{"a", 4, false})
	idx := buildInvertedIndex(ds)

	require.Len(t, idx.byField["f"], 2, "missing and a")
	require.Contains(t, idx.byField["f"], missingLabel)
	assert.Equal(t, uint64(5), idx.byField["f"][missingLabel].GetCardinality())
	assert.Equal(t, uint64(4), idx.byField["f"]["a"].GetCardinality())
	assert.NotContains(t, idx.byField["f"], "[]")
}

// TestItemFor: the missing bucket is a `missing` item with no value; every
// other bucket is an `equal` item on its label.
func TestItemFor(t *testing.T) {
	assert.Equal(t, Item{Field: "f", Operator: rule.OpMissing}, itemFor("f", missingLabel))
	assert.Equal(t, Item{Field: "f", Operator: rule.OpEqual, Value: "x"}, itemFor("f", "x"))
	assert.Equal(t, Item{Field: "f", Operator: rule.OpEqual, Value: "__bucket_000__"}, itemFor("f", "__bucket_000__"))
}

// TestBucketise_NumericWithMissingRows: a numeric field with missing rows is
// still bucketed in numeric order (with the missing values counted, "1000"
// would sort before "20" and the field would be cut lexically), the
// equi-frequency target counts present rows only, and the missing bucket is
// added back as a bucket of its own that does not count against the cap.
func TestBucketise_NumericWithMissingRows(t *testing.T) {
	ds := oneFieldDataset("screen_width",
		valueGroup{"5", 5, false}, valueGroup{"10", 5, false}, valueGroup{"20", 5, false},
		valueGroup{"100", 5, false}, valueGroup{"200", 5, false}, valueGroup{"1000", 5, false},
		valueGroup{"", 7, false}, valueGroup{"[]", 1, false})
	idx := buildInvertedIndex(ds)
	idx.bucketise("screen_width", 2)

	require.Len(t, idx.byField["screen_width"], 3, "two present buckets plus the missing one")
	require.Contains(t, idx.byField["screen_width"], missingLabel)
	assert.Equal(t, uint64(8), idx.byField["screen_width"][missingLabel].GetCardinality())

	var buckets [][]string
	for label, vals := range idx.buckets["screen_width"].labelToRawValues {
		assert.NotEqual(t, missingLabel, label, "the missing bucket has no raw values")
		buckets = append(buckets, vals)
		assert.Equal(t, uint64(15), idx.byField["screen_width"][label].GetCardinality(),
			"the target is 30 present rows / 2")
	}
	assert.ElementsMatch(t, [][]string{{"5", "10", "20"}, {"100", "200", "1000"}}, buckets)
}

// TestBucketise_MissingDoesNotCountAgainstTheCap: four present values and a
// missing bucket under a cap of four stay singletons (the trivial path).
func TestBucketise_MissingDoesNotCountAgainstTheCap(t *testing.T) {
	ds := oneFieldDataset("f",
		valueGroup{"a", 1, false}, valueGroup{"b", 1, false}, valueGroup{"c", 1, false},
		valueGroup{"d", 1, false}, valueGroup{"", 1, false})
	idx := buildInvertedIndex(ds)
	idx.bucketise("f", 4)

	assert.Len(t, idx.byField["f"], 5)
	for _, v := range []string{"a", "b", "c", "d"} {
		assert.Equal(t, []string{v}, idx.rawValuesFor("f", v))
	}
	assert.Contains(t, idx.byField["f"], missingLabel)
}

// TestSortValues_TotalOrder: numerically equal spellings fall back to lex
// order and NaN makes a field non-numeric, so the order never depends on
// map iteration.
func TestSortValues_TotalOrder(t *testing.T) {
	in := map[string]*roaring.Bitmap{
		"1.0": makeBitmap(0), "1": makeBitmap(1), "01": makeBitmap(2),
		"0.5": makeBitmap(3), "2": makeBitmap(4),
	}
	for i := 0; i < 20; i++ {
		assert.Equal(t, []string{"0.5", "01", "1", "1.0", "2"}, sortValues(in))
	}
	assert.False(t, allNumeric([]string{"1", "nan"}), "NaN has no numeric order")
	assert.False(t, allNumeric([]string{"1", "NaN"}))
	assert.True(t, allNumeric([]string{"1", "inf", "-inf"}), "infinities order fine")
}

// TestMiner_EmitsMissingNeverEqualEmpty: a farm that lacks a field (some
// rows read the empty string, some "[]") gives a `missing` rule stored as
// {"operator":"missing"}; no rule carries an `equal` on the empty string or
// an `in` holding one, and the rule blocks a fresh farm member in the
// engine.
func TestMiner_EmitsMissingNeverEqualEmpty(t *testing.T) {
	ds := oneFieldDataset("gpu_renderer",
		valueGroup{"", 6, false}, valueGroup{"[]", 4, false},
		valueGroup{"Mesa", 5, false}, valueGroup{"Mesa", 5, true},
		valueGroup{"WebKit", 5, false}, valueGroup{"WebKit", 5, true})
	spec := baseSpec("emits_missing", []string{"gpu_renderer"})
	spec.MinNumElInGroup = 5
	spec.ConversionThreshold = 0.2
	spec.Action = rule.ActionBlock

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, map[string]rule.Predicate{"gpu_renderer": {Operator: rule.OpMissing}}, rules[0].Predicates)
	b, err := json.Marshal(rules[0].Predicates)
	require.NoError(t, err)
	assert.JSONEq(t, `{"gpu_renderer":{"operator":"missing"}}`, string(b))
	assert.Contains(t, rules[0].Description, "gpu_renderer missing")
	require.NoError(t, rule.ValidateRule(&rules[0], fieldtable.IsPredicateField))

	farm := &model.Event{TenantID: spec.TenantID, Method: spec.Method}
	human := &model.Event{TenantID: spec.TenantID, Method: spec.Method, GPURenderer: "Mesa"}
	assert.Len(t, engine.BuildRuleSet(rules).Match(farm), 1, "a fresh farm member lacks the renderer")
	assert.Empty(t, engine.BuildRuleSet(rules).Match(human))
}

// TestMiner_MissingCombinesWithAValue: the farm shares its vendor with
// converting humans and lacks the renderer like other converting humans;
// only the pair isolates it, and the rule is {vendor equal X, renderer
// missing}, which the engine matches only when both hold.
func TestMiner_MissingCombinesWithAValue(t *testing.T) {
	fields := []string{"gpu_renderer", "gpu_vendor"}
	var rows []map[string]string
	var conv []bool
	add := func(n int, renderer, vendor string, converted bool) {
		for i := 0; i < n; i++ {
			rows = append(rows, map[string]string{"gpu_renderer": renderer, "gpu_vendor": vendor})
			conv = append(conv, converted)
		}
	}
	add(10, "", "Apple", false)     // farm
	add(5, "ANGLE", "Apple", false) // humans with the vendor
	add(5, "ANGLE", "Apple", true)
	add(5, "", "Intel", false) // humans without a renderer
	add(5, "", "Intel", true)
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("missing_pair", fields)
	spec.MinNumElInGroup = 5
	spec.ConversionThreshold = 0.2
	spec.Action = rule.ActionBlock

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	require.Len(t, rules, 1, "%v", rules)
	assert.Equal(t, map[string]rule.Predicate{
		"gpu_renderer": {Operator: rule.OpMissing},
		"gpu_vendor":   {Operator: rule.OpEqual, Value: "Apple"},
	}, rules[0].Predicates)

	rs := engine.BuildRuleSet(rules)
	assert.Len(t, rs.Match(&model.Event{GPUVendor: "apple"}), 1, "vendor matches ignoring case, renderer absent")
	assert.Empty(t, rs.Match(&model.Event{GPUVendor: "Apple", GPURenderer: "ANGLE"}))
	assert.Empty(t, rs.Match(&model.Event{GPUVendor: "Intel"}))
}

// TestMiner_InValueIsCompactJSON: a multi-value bucket becomes an `in`
// whose value is a compact JSON array that keeps commas, quotes,
// backslashes, HTML characters and non-ASCII as they are, parses back to
// the bucket's values in their order, and matches each of them in the
// engine (and none of a comma fragment).
func TestMiner_InValueIsCompactJSON(t *testing.T) {
	farm := []string{
		"ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
		`a "quoted" \ value`,
		"b <tag> & more",
		"c naïve ünïcode",
	}
	groups := make([]valueGroup, 0, 8)
	for _, v := range farm {
		groups = append(groups, valueGroup{v, 5, false})
	}
	for _, v := range []string{"x-human-1", "y-human-2"} {
		groups = append(groups, valueGroup{v, 5, false}, valueGroup{v, 5, true})
	}
	ds := oneFieldDataset("gpu_renderer", groups...)
	spec := baseSpec("in_json", []string{"gpu_renderer"})
	spec.MinNumElInGroup = 5
	spec.MaxDivisionsPerField = 2
	spec.ConversionThreshold = 0.2
	spec.Action = rule.ActionBlock

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	require.Len(t, rules, 1, "%v", rules)
	p := rules[0].Predicates["gpu_renderer"]
	require.Equal(t, rule.OpIn, p.Operator)

	sorted := slices.Clone(farm)
	slices.Sort(sorted)
	assert.Equal(t,
		`["ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)","a \"quoted\" \\ value","b <tag> & more","c naïve ünïcode"]`,
		p.Value)
	values, err := rule.ParseInValues(p.Value)
	require.NoError(t, err)
	assert.Equal(t, sorted, values)
	assert.NotContains(t, p.Value, "\\u00", "HTML characters and non-ASCII are not escaped")
	require.NoError(t, rule.ValidateRule(&rules[0], fieldtable.IsPredicateField))

	rs := engine.BuildRuleSet(rules)
	for _, v := range farm {
		assert.Len(t, rs.Match(&model.Event{GPURenderer: v}), 1, "%q", v)
	}
	for _, fragment := range strings.Split(farm[0], ",") {
		assert.Empty(t, rs.Match(&model.Event{GPURenderer: strings.TrimSpace(fragment)}), "%q", fragment)
	}
	assert.Empty(t, rs.Match(&model.Event{GPURenderer: "x-human-1"}))
}

// TestMiner_PredicatesByteIdenticalAcrossRuns: two runs over the same rows,
// with several pool workers, give byte-identical stored predicates (the
// UPSERT identity), `in` values included.
func TestMiner_PredicatesByteIdenticalAcrossRuns(t *testing.T) {
	fields := []string{"screen_width", "timezone"}
	var rows []map[string]string
	var conv []bool
	for i := 0; i < 200; i++ {
		rows = append(rows, map[string]string{
			"screen_width": fmt.Sprint(300 + i%37),
			"timezone":     fmt.Sprintf("Zone/%02d", i%23),
		})
		conv = append(conv, i%5 == 0)
	}
	ds := makeDataset(fields, rows, conv)
	spec := baseSpec("byte_identical", fields)
	spec.MinNumElInGroup = 3
	spec.MaxDivisionsPerField = 6
	spec.InnerPoolSize = 8
	spec.ConversionThreshold = 0.3

	encode := func() []string {
		rules, err := runMiner(context.Background(), ds, spec)
		require.NoError(t, err)
		require.NotEmpty(t, rules)
		out := make([]string, 0, len(rules))
		for _, rl := range rules {
			b, err := json.Marshal(rl.Predicates)
			require.NoError(t, err)
			out = append(out, string(b))
		}
		slices.Sort(out)
		return out
	}
	first := encode()
	for i := 0; i < 5; i++ {
		assert.Equal(t, first, encode(), "run %d", i+2)
	}
	sawIn := false
	for _, s := range first {
		sawIn = sawIn || strings.Contains(s, `"operator":"in"`)
	}
	assert.True(t, sawIn, "the fixture must produce in predicates: %v", first)
}

// recordingSource is a stubSource that records the spec it was asked to
// load.
type recordingSource struct {
	stubSource
	spec flowspec.FlowSpec
}

func (s *recordingSource) Load(ctx context.Context, spec flowspec.FlowSpec) (*dataset.Dataset, error) {
	s.spec = spec
	return s.stubSource.Load(ctx, spec)
}

// TestMiner_SkipsFieldsThatAreNotMinable: the array fields are never loaded
// nor mined, even when a flow lists them.
func TestMiner_SkipsFieldsThatAreNotMinable(t *testing.T) {
	fields := []string{"languages", "gpu_vendor", "webrtc_local_ips"}
	var rows []map[string]string
	var conv []bool
	for i := 0; i < 10; i++ {
		rows = append(rows, map[string]string{"languages": "['en']", "gpu_vendor": "Apple", "webrtc_local_ips": "[]"})
		conv = append(conv, false)
	}
	src := &recordingSource{stubSource: stubSource{ds: makeDataset(fields, rows, conv)}}
	spec := baseSpec("not_minable", fields)

	res, err := New(src).Run(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, []string{"gpu_vendor"}, src.spec.IncludedFields, "only minable fields are loaded")
	assert.Equal(t, fields, spec.IncludedFields, "the caller's spec is untouched")
	require.Len(t, res.Rules, 1)
	assert.Equal(t, map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "Apple"}}, res.Rules[0].Predicates)
}

// TestMiner_InvalidUTF8BucketDropsTheCandidate: an `in` bucket holding a
// value that is not valid UTF-8 (no server-written event has one) yields no
// rule at all, rather than a rule without that predicate; the attempt is
// counted and the other rules are kept.
func TestMiner_InvalidUTF8BucketDropsTheCandidate(t *testing.T) {
	fields := []string{"gpu_renderer", "gpu_vendor"}
	var rows []map[string]string
	var conv []bool
	add := func(n int, renderer, vendor string, converted bool) {
		for i := 0; i < n; i++ {
			rows = append(rows, map[string]string{"gpu_renderer": renderer, "gpu_vendor": vendor})
			conv = append(conv, converted)
		}
	}
	add(5, "a\xffb", "Farm", false) // farm: one renderer bucket {ab, a\xffb}
	add(5, "ab", "Farm", false)
	add(5, "x", "Human", false) // humans: the other renderer bucket
	add(5, "x", "Human", true)
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("invalid_utf8", fields)
	spec.MinNumElInGroup = 5
	spec.MaxDivisionsPerField = 2
	spec.ConversionThreshold = 0.2

	before := obs.M.CandidatesPruned.Get(spec.TenantID, spec.Name, "invalid_predicate")
	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	require.Len(t, rules, 1, "only the vendor rule: %v", rules)
	assert.Equal(t, map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "Farm"}}, rules[0].Predicates)
	assert.Equal(t, before+1, obs.M.CandidatesPruned.Get(spec.TenantID, spec.Name, "invalid_predicate"))
}

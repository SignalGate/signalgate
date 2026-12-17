package eclat

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// baseSpec returns a FlowSpec configured generously enough that the miner
// runs to natural completion on small fixtures. Tests override individual
// knobs to exercise the gates.
//
// The Name parameter is unique per-test so the global metric counters
// can be inspected without cross-test contamination.
func baseSpec(name string, included []string) flowspec.FlowSpec {
	return flowspec.FlowSpec{
		Name:                 name,
		TenantID:             "acme",
		Method:               "login",
		TargetMethod:         "signup_verified",
		AnalysisWindow:       time.Hour,
		IncludedFields:       included,
		MinNumElInGroup:      1,
		MaxItemsetSize:       4,
		MaxDivisionsPerField: 100,
		MaxNumRulesFlow:      100,
		InnerPoolSize:        2,
		ConversionThreshold:  0.5,
		WallClockBudget:      5 * time.Second,
		Schedule:             time.Hour,
		Action:               rule.ActionDryRunBlock,
		Priority:             50,
		Strategy:             flowspec.StrategyEclat,
		RuleLifespan:         48 * time.Hour,
	}
}

// stubSource implements dataset.DataSource against a pre-built Dataset.
// Lets the algorithm tests stay pure (no ClickHouse) while still using
// the real Miner.Run code path that loads via DataSource.
//
// Load returns a FRESH *Dataset per call (shallow struct copy) — the
// DataSource contract lets the miner consume the returned value
// destructively (ReleaseRows nils Values/Converted after index build), so
// handing out the shared s.ds pointer would let one Run corrupt the next.
// The row backing arrays are safely shared: nothing ever mutates them.
// lastReturned records the most recent copy so tests can assert on what
// the miner did to it (TestMiner_ReleasesRowsAfterIndexBuild).
type stubSource struct {
	ds           *dataset.Dataset
	lastReturned *dataset.Dataset
}

func (s *stubSource) Load(_ context.Context, _ flowspec.FlowSpec) (*dataset.Dataset, error) {
	cp := *s.ds
	s.lastReturned = &cp
	return &cp, nil
}

// runMiner is a tiny test helper: build a Miner from a Dataset and run it,
// unwrapping the RunResult to the rules slice so the existing assertions
// (which expect []rule.Rule) keep compiling. Tests that need the metrics
// use runMinerResult.
func runMiner(ctx context.Context, ds *dataset.Dataset, spec flowspec.FlowSpec) ([]rule.Rule, error) {
	res, err := New(&stubSource{ds: ds}).Run(ctx, spec)
	return res.Rules, err
}

// runMinerResult returns the full RunResult (rules + metrics) so metric
// assertions can inspect result.Metrics.
func runMinerResult(ctx context.Context, ds *dataset.Dataset, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	return New(&stubSource{ds: ds}).Run(ctx, spec)
}

// makeDataset constructs a Dataset from row maps. Field order is fixed
// by the `fields` slice so test expectations stay stable.
func makeDataset(fields []string, rows []map[string]string, converted []bool) *dataset.Dataset {
	values := make([][]string, len(rows))
	for i, r := range rows {
		row := make([]string, len(fields))
		for j, f := range fields {
			row[j] = r[f]
		}
		values[i] = row
	}
	return &dataset.Dataset{
		Fields:    fields,
		Values:    values,
		Converted: converted,
		Size:      len(values),
	}
}

// TestMiner_ReleasesRowsAfterIndexBuild pins the peak-memory fix: Run must
// drop the dataset's row payload (Values, Converted) once the inverted index
// + converters bitmap are built, so the O(rows × fields) slice isn't
// resident for the (potentially minutes-long) search. Asserts on the exact
// *Dataset the stub handed to the miner, and proves the stub's
// copy-per-Load contract keeps the shared fixture reusable.
func TestMiner_ReleasesRowsAfterIndexBuild(t *testing.T) {
	fields := []string{"gpu_renderer"}
	rows := []map[string]string{
		{"gpu_renderer": "Mesa Intel"},
		{"gpu_renderer": "Mesa Intel"},
		{"gpu_renderer": "Apple M1"},
	}
	ds := makeDataset(fields, rows, []bool{false, false, true})

	src := &stubSource{ds: ds}
	res, err := New(src).Run(context.Background(), baseSpec("release_rows", fields))
	require.NoError(t, err)

	// The copy the miner consumed had its rows released…
	require.NotNil(t, src.lastReturned)
	assert.Nil(t, src.lastReturned.Values, "ds.Values must be nil after index build")
	assert.Nil(t, src.lastReturned.Converted, "ds.Converted must be nil after index build")
	// …while Fields/Size survive (metrics read Size after the search).
	assert.Equal(t, 3, src.lastReturned.Size)
	assert.Equal(t, int64(3), res.Metrics.RowsTotal)

	// The shared fixture is untouched (Load copies per call), so a second
	// Run on the same stub still sees the rows.
	require.NotNil(t, ds.Values)
	res2, err := New(src).Run(context.Background(), baseSpec("release_rows_2", fields))
	require.NoError(t, err)
	assert.Equal(t, int64(3), res2.Metrics.RowsTotal)
}

// TestMiner_FlagsLowConvCluster: the miner should single out the
// {gpu_renderer = "Mesa Intel"} group as it has 0% conversion while
// the Apple M1 group has 100%.
func TestMiner_FlagsLowConvCluster(t *testing.T) {
	fields := []string{"gpu_renderer", "user_agent_platform"}

	rows := make([]map[string]string, 0, 20)
	conv := make([]bool, 0, 20)
	for i := 0; i < 10; i++ {
		rows = append(rows, map[string]string{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"})
		conv = append(conv, true)
	}
	for i := 0; i < 10; i++ {
		rows = append(rows, map[string]string{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"})
		conv = append(conv, false)
	}

	ds := makeDataset(fields, rows, conv)
	spec := baseSpec("flags_low_conv", fields)
	spec.MinNumElInGroup = 5
	spec.ConversionThreshold = 0.5

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)

	// Two size-1 rules expected: gpu_renderer=Mesa Intel and
	// user_agent_platform=Win. Subsumption pruning prevents any size-2
	// rule from being emitted (gpu seed emits → its subtree is skipped;
	// ua seed emits independently as a separate seed).
	require.Len(t, rules, 2)

	expected := map[string]string{
		"gpu_renderer":        "Mesa Intel",
		"user_agent_platform": "Win",
	}
	for _, r := range rules {
		require.Len(t, r.Predicates, 1, "rules should be size-1 (subsumption pruning)")
		for f, p := range r.Predicates {
			assert.Equal(t, rule.OpEqual, p.Operator)
			assert.Equal(t, expected[f], p.Value, "field %s value mismatch", f)
			assert.Equal(t, rule.ActionDryRunBlock, r.Action)
			assert.Equal(t, rule.RuleTypeAuto, r.RuleType)
			assert.Equal(t, "acme", r.TenantID)
			assert.Equal(t, "login", r.Method)
			assert.True(t, r.Enabled)
		}
	}
}

// TestMiner_MinNumElInGroupGatesEnqueue: the new push-side semantic. With
// MinNumElInGroup above any seed's cardinality, NO rules are emitted —
// because no seed enters the queue, none gets evaluated, none can emit.
//
// This is the deliberate semantic shift from the prior MVP, where
// below-threshold seeds were still evaluated and could emit rules.
func TestMiner_MinNumElInGroupGatesEnqueue(t *testing.T) {
	fields := []string{"gpu_renderer", "user_agent_platform"}

	rows := []map[string]string{
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
	}
	conv := []bool{false, false, false, true}
	ds := makeDataset(fields, rows, conv)

	// Seed cardinalities: Mesa=3, Win=3, Apple=1, Mac=1.
	// Set MinNumElInGroup above the largest seed → nothing can enqueue.
	spec := baseSpec("gates_enqueue_blocked", fields)
	spec.MinNumElInGroup = 5
	spec.ConversionThreshold = 0.5

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	assert.Empty(t, rules, "no seed should clear the push-side gate, so no rules")

	// And the prune counter for below_min_at_enqueue should have ticked
	// up — at minimum once per seed attempt (4 distinct values across two
	// fields).
	pruned := obs.M.CandidatesPruned.Get(spec.TenantID, spec.Name, "below_min_at_enqueue")
	assert.GreaterOrEqual(t, pruned, uint64(4), "below-min seeds should be counted")
}

// TestMiner_ActionMixSemantic pins the conversion semantic produced by
// the SQL loader. Each Dataset row represents either an Action1 or an
// Action2 event; Converted[i] = true means "row i is a target_action
// (Action2) event". Per-cluster conversion is:
//
//	conv = numAction2 / numAction1
//
// where numAction1 is `count() - countIf(method=action2)` (events that
// are NOT target actions). The bitmap math in pool.process computes
// exactly this — `convCount / (numElInGroup - convCount)`.
//
// Fixture:
//   - Mesa Intel cluster: 10 Action1 events, 0 Action2 events → 0/10 = 0
//   - Apple M1 cluster:    5 Action1 events, 5 Action2 events → 5/5 = 1.0
//
// With ConversionThreshold = 0.3, Mesa emits, Apple does not.
func TestMiner_ActionMixSemantic(t *testing.T) {
	fields := []string{"gpu_renderer"}

	rows := make([]map[string]string, 0, 20)
	conv := make([]bool, 0, 20)

	// Mesa cluster: 10 attempts, 0 successes (bot-like pattern).
	for i := 0; i < 10; i++ {
		rows = append(rows, map[string]string{"gpu_renderer": "Mesa Intel"})
		conv = append(conv, false) // false = Action1 event
	}
	// Apple cluster: 5 attempts + 5 successes (real-user pattern).
	for i := 0; i < 5; i++ {
		rows = append(rows, map[string]string{"gpu_renderer": "Apple M1"})
		conv = append(conv, false) // Action1
	}
	for i := 0; i < 5; i++ {
		rows = append(rows, map[string]string{"gpu_renderer": "Apple M1"})
		conv = append(conv, true) // Action2 (target)
	}

	ds := makeDataset(fields, rows, conv)
	spec := baseSpec("action_mix_semantic", fields)
	spec.MinNumElInGroup = 5
	spec.ConversionThreshold = 0.3

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)

	// Mesa: 0/10 = 0  < 0.3 → emit.
	// Apple: 5/5 = 1.0 > 0.3 → no emit.
	require.Len(t, rules, 1, "expected exactly one rule (Mesa cluster)")
	require.Contains(t, rules[0].Predicates, "gpu_renderer")
	assert.Equal(t, "Mesa Intel", rules[0].Predicates["gpu_renderer"].Value)
}

// TestMiner_ConversionFormulaIsAction2OverAction1 distinguishes the
// new formula `numAction2 / numAction1` from the old `numAction2 /
// (numAction1 + numAction2)`. Both produce the same emit/no-emit
// decision in most fixtures (e.g. all-Action1 → 0 either way). The
// crucial divergence is when numAction2 ≈ numAction1.
//
// Fixture:
//   - Cluster A: 5 Action1 + 5 Action2.
//     Old formula: 5/10 = 0.5
//     New formula: 5/5  = 1.0
//   - Cluster B: 5 Action1 + 0 Action2.
//     Both formulas: 0/5 = 0
//
// With ConversionThreshold = 0.7:
//   - Old: A = 0.5 < 0.7 → would have emitted A
//   - New: A = 1.0 > 0.7 → no emit
//   - Both: B = 0 → emit
//
// So under the new formula, only B emits. If someone reverts the
// formula to the old shape, this test will start emitting two rules
// instead of one.
func TestMiner_ConversionFormulaIsAction2OverAction1(t *testing.T) {
	fields := []string{"f1"}

	rows := make([]map[string]string, 0, 15)
	conv := make([]bool, 0, 15)

	for i := 0; i < 5; i++ {
		rows = append(rows, map[string]string{"f1": "A"})
		conv = append(conv, false) // Action1
	}
	for i := 0; i < 5; i++ {
		rows = append(rows, map[string]string{"f1": "A"})
		conv = append(conv, true) // Action2
	}
	for i := 0; i < 5; i++ {
		rows = append(rows, map[string]string{"f1": "B"})
		conv = append(conv, false) // Action1
	}

	ds := makeDataset(fields, rows, conv)
	spec := baseSpec("conv_formula_distinguish", fields)
	spec.MinNumElInGroup = 5
	spec.ConversionThreshold = 0.7

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)

	require.Len(t, rules, 1,
		"only B emits under new formula; A's 5/5=1.0 is above threshold")
	assert.Equal(t, "B", rules[0].Predicates["f1"].Value)
}

// TestMiner_AllTargetCluster_NeverEmits: a cluster where every event is
// a target_action has numAction1 = 0. The Go formula yields +Inf via
// float division by zero; the SQL formula yields NULL via nullIf.
// Either way, the comparison `conv < threshold` fails and no rule is
// emitted. Pin this with a trivial fixture.
func TestMiner_AllTargetCluster_NeverEmits(t *testing.T) {
	fields := []string{"f1"}

	rows := []map[string]string{
		{"f1": "all_targets"}, {"f1": "all_targets"}, {"f1": "all_targets"},
		{"f1": "all_targets"}, {"f1": "all_targets"}, {"f1": "all_targets"},
	}
	conv := []bool{true, true, true, true, true, true}

	ds := makeDataset(fields, rows, conv)
	spec := baseSpec("all_target_cluster", fields)
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.99 // even with a permissive threshold

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	assert.Empty(t, rules,
		"all-target cluster has numAction1=0 → conv=+Inf → never emits")
}

// TestMiner_MinNumElInGroupAdmitsBigSeed: the same gate, lowered, lets
// the dominant seeds through and produces rules.
func TestMiner_MinNumElInGroupAdmitsBigSeed(t *testing.T) {
	fields := []string{"gpu_renderer", "user_agent_platform"}

	rows := []map[string]string{
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
	}
	conv := []bool{false, false, false, true}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("gates_enqueue_admits", fields)
	spec.MinNumElInGroup = 3 // Mesa & Win seeds = 3, Apple & Mac seeds = 1
	spec.ConversionThreshold = 0.5

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)

	// Mesa & Win seeds clear the gate (cardinality 3 ≥ 3) and have
	// conversion 0; both emit. Apple & Mac don't clear it.
	require.Len(t, rules, 2)
	values := map[string]string{}
	for _, r := range rules {
		for f, p := range r.Predicates {
			values[f] = p.Value
		}
	}
	assert.Equal(t, "Mesa Intel", values["gpu_renderer"])
	assert.Equal(t, "Win", values["user_agent_platform"])
}

// TestMiner_DedupKeepsMinimalItemsets: with subsumption pruning, the
// size-2 candidate is never even enqueued (its parent emitted at size-1).
// dedupMinimal therefore has nothing to remove, but the absence of the
// size-2 rule is what we care about.
func TestMiner_DedupKeepsMinimalItemsets(t *testing.T) {
	fields := []string{"gpu_renderer", "user_agent_platform"}

	rows := []map[string]string{
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
	}
	conv := []bool{false, false, false, false, true, true, true, true}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("dedup_minimal", fields)
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.5

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)

	for _, r := range rules {
		assert.LessOrEqual(t, len(r.Predicates), 1, "no size-2 rule expected: %+v", r.Predicates)
	}
}

// TestMiner_HighCardinalityFieldsAreBucketed: a field whose distinct-value
// count exceeds MaxDivisionsPerField gets equi-frequency bucketed. The
// resulting rules can either be `equal` (singleton bucket) or `in` (multi-
// value bucket). The bucket count never exceeds MaxDivisionsPerField.
func TestMiner_HighCardinalityFieldsAreBucketed(t *testing.T) {
	fields := []string{"user_id", "gpu_renderer"}

	// 20 rows, each with a distinct user_id value. All Mesa Intel, all
	// non-converting. With MaxDivisionsPerField=5, user_id should be
	// bucketed into 5 buckets of 4 user_id values each.
	rows := make([]map[string]string, 0, 20)
	conv := make([]bool, 0, 20)
	for i := 0; i < 20; i++ {
		uid := "u_" + string(rune('A'+i))
		rows = append(rows, map[string]string{"user_id": uid, "gpu_renderer": "Mesa Intel"})
		conv = append(conv, false)
	}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("high_card_bucketed", fields)
	spec.MaxDivisionsPerField = 5
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.5

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)

	// We expect rules involving both fields. Subsumption pruning emits
	// at depth-1 for each seed independently, so we should see at least
	// one user_id rule and one gpu_renderer rule.
	var userIDRule, gpuRule *rule.Rule
	for i, r := range rules {
		if _, ok := r.Predicates["user_id"]; ok {
			userIDRule = &rules[i]
		}
		if _, ok := r.Predicates["gpu_renderer"]; ok && len(r.Predicates) == 1 {
			gpuRule = &rules[i]
		}
	}

	require.NotNil(t, userIDRule, "expected at least one rule mentioning user_id")
	uidPred := userIDRule.Predicates["user_id"]
	assert.Equal(t, rule.OpIn, uidPred.Operator,
		"user_id buckets are multi-value; expected `in` operator, got %s", uidPred.Operator)
	uidValues, err := rule.ParseInValues(uidPred.Value)
	require.NoError(t, err, "an in value is a JSON array of strings: %s", uidPred.Value)
	assert.Len(t, uidValues, 4, "each user_id bucket holds 4 raw values")

	require.NotNil(t, gpuRule, "expected the singleton gpu_renderer rule")
	gpuPred := gpuRule.Predicates["gpu_renderer"]
	assert.Equal(t, rule.OpEqual, gpuPred.Operator)
	assert.Equal(t, "Mesa Intel", gpuPred.Value)
}

// TestMiner_BucketingEquiFrequencyNumeric: 8 numeric values each with 4
// rows, MaxDivisionsPerField=4. Expect 4 buckets of 2 values × 8 rows each.
func TestMiner_BucketingEquiFrequencyNumeric(t *testing.T) {
	fields := []string{"f1"}

	rows := make([]map[string]string, 0, 32)
	conv := make([]bool, 0, 32)
	for n := 1; n <= 8; n++ {
		for k := 0; k < 4; k++ {
			rows = append(rows, map[string]string{"f1": itoa(n)})
			conv = append(conv, false)
		}
	}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("bucket_eq_freq_num", fields)
	spec.MaxDivisionsPerField = 4
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.5

	idx := buildInvertedIndex(ds)
	idx.bucketise("f1", 4)

	require.Len(t, idx.byField["f1"], 4, "expected 4 buckets")
	require.Len(t, idx.buckets["f1"].labelToRawValues, 4)

	// Each bucket should hold 2 raw values, sorted numerically.
	expectedBuckets := [][]string{
		{"1", "2"}, {"3", "4"}, {"5", "6"}, {"7", "8"},
	}
	gotBuckets := make([][]string, 0, 4)
	for _, vals := range idx.buckets["f1"].labelToRawValues {
		gotBuckets = append(gotBuckets, vals)
	}
	// Compare sets — order of bucket iteration isn't guaranteed.
	assert.ElementsMatch(t, expectedBuckets, gotBuckets)

	// Run the full miner and verify the emitted rule uses `in`.
	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	require.NotEmpty(t, rules)
	for _, r := range rules {
		p := r.Predicates["f1"]
		assert.Equal(t, rule.OpIn, p.Operator, "multi-value buckets emit `in`")
		values, err := rule.ParseInValues(p.Value)
		require.NoError(t, err, "an in value is a JSON array of strings: %s", p.Value)
		assert.Contains(t, expectedBuckets, values, "an in value lists its bucket in numeric order")
	}
}

// TestMiner_BucketingEquiFrequencyLex: same shape, opaque string values
// that don't parse as numbers → lex sort.
func TestMiner_BucketingEquiFrequencyLex(t *testing.T) {
	fields := []string{"f1"}

	values := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"}
	rows := make([]map[string]string, 0, 32)
	conv := make([]bool, 0, 32)
	for _, v := range values {
		for k := 0; k < 4; k++ {
			rows = append(rows, map[string]string{"f1": v})
			conv = append(conv, false)
		}
	}
	ds := makeDataset(fields, rows, conv)

	idx := buildInvertedIndex(ds)
	idx.bucketise("f1", 4)
	require.Len(t, idx.byField["f1"], 4)

	expectedBuckets := [][]string{
		{"alpha", "bravo"},
		{"charlie", "delta"},
		{"echo", "foxtrot"},
		{"golf", "hotel"},
	}
	gotBuckets := make([][]string, 0, 4)
	for _, vals := range idx.buckets["f1"].labelToRawValues {
		gotBuckets = append(gotBuckets, vals)
	}
	assert.ElementsMatch(t, expectedBuckets, gotBuckets)
}

// TestMiner_BucketingNoCapNoOp: MaxDivisionsPerField=0 → every distinct
// value is its own singleton bucket; no chunking.
func TestMiner_BucketingNoCapNoOp(t *testing.T) {
	fields := []string{"f1"}

	rows := []map[string]string{
		{"f1": "a"}, {"f1": "a"}, {"f1": "b"}, {"f1": "c"},
	}
	conv := []bool{false, false, false, true}
	ds := makeDataset(fields, rows, conv)

	idx := buildInvertedIndex(ds)
	idx.bucketise("f1", 0)

	require.Len(t, idx.byField["f1"], 3, "no bucketing → 3 singletons")
	for label, vals := range idx.buckets["f1"].labelToRawValues {
		require.Len(t, vals, 1)
		assert.Equal(t, label, vals[0], "singleton label IS the raw value")
	}
}

// TestMiner_BucketingTrivial: cardinality ≤ MaxDivisionsPerField → no
// chunking needed; every value remains a singleton bucket.
func TestMiner_BucketingTrivial(t *testing.T) {
	fields := []string{"f1"}

	rows := []map[string]string{{"f1": "a"}, {"f1": "b"}, {"f1": "c"}}
	conv := []bool{false, false, false}
	ds := makeDataset(fields, rows, conv)

	idx := buildInvertedIndex(ds)
	idx.bucketise("f1", 5)

	require.Len(t, idx.byField["f1"], 3)
	for label, vals := range idx.buckets["f1"].labelToRawValues {
		require.Len(t, vals, 1)
		assert.Equal(t, label, vals[0])
	}
}

// TestMiner_BucketingSkewedDistribution: one dominant value (90% of rows)
// + 9 long-tail values. The dominant value gets its own bucket because it
// blows past the per-bucket target on the first add.
func TestMiner_BucketingSkewedDistribution(t *testing.T) {
	fields := []string{"f1"}

	rows := make([]map[string]string, 0, 99)
	conv := make([]bool, 0, 99)
	// "1" is the dominant value with 90 rows. 99 / 4 = 24 → target 24/bucket.
	for k := 0; k < 90; k++ {
		rows = append(rows, map[string]string{"f1": "1"})
		conv = append(conv, false)
	}
	for n := 2; n <= 10; n++ { // values "2".."10" = 9 long-tail values
		rows = append(rows, map[string]string{"f1": itoa(n)})
		conv = append(conv, false)
	}
	ds := makeDataset(fields, rows, conv)

	idx := buildInvertedIndex(ds)
	idx.bucketise("f1", 4)

	// Dominant value "1" should be its own singleton; remaining 9 values
	// should be lumped together in subsequent bucket(s). With targetPerBucket=24,
	// the 9 values total 9 rows < 24 so they all collapse into the final
	// bucket.
	require.Len(t, idx.byField["f1"], 2, "expected 2 buckets: singleton + lumped")
	assert.Contains(t, idx.buckets["f1"].labelToRawValues, "1")
	assert.Equal(t, []string{"1"}, idx.buckets["f1"].labelToRawValues["1"])

	// Find the multi-value bucket and verify it contains "2".."10".
	var lumped []string
	for label, vals := range idx.buckets["f1"].labelToRawValues {
		if label != "1" {
			lumped = vals
			break
		}
	}
	assert.ElementsMatch(t, []string{"2", "3", "4", "5", "6", "7", "8", "9", "10"}, lumped)
}

// TestMiner_SubsumptionPruning: when a parent emits a rule, its subtree
// is pruned. Verify by setting up data where without subsumption, both
// size-1 and size-2 rules would emit; with subsumption, only size-1.
func TestMiner_SubsumptionPruning(t *testing.T) {
	fields := []string{"gpu_renderer", "user_agent_platform"}

	// Mesa Intel rows are all Win → both size-1 and size-2 would emit
	// without pruning. The size-2 must NOT emit with subsumption.
	rows := []map[string]string{
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Mesa Intel", "user_agent_platform": "Win"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
		{"gpu_renderer": "Apple M1", "user_agent_platform": "Mac"},
	}
	conv := []bool{false, false, false, true, true, true}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("subsumption", fields)
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.5

	before := obs.M.CandidatesPruned.Get(spec.TenantID, spec.Name, "subsumed_by_parent")
	rules, err := runMiner(context.Background(), ds, spec)
	after := obs.M.CandidatesPruned.Get(spec.TenantID, spec.Name, "subsumed_by_parent")

	require.NoError(t, err)
	for _, r := range rules {
		assert.LessOrEqual(t, len(r.Predicates), 1,
			"size-2 rule slipped through subsumption pruning: %+v", r.Predicates)
	}
	assert.Greater(t, after-before, uint64(0),
		"subsumed_by_parent counter should have incremented")
}

// TestMiner_RespectsMaxNumRulesFlow: the per-flow rule cap stops the
// search even when many candidates qualify.
func TestMiner_RespectsMaxNumRulesFlow(t *testing.T) {
	fields := []string{"f1"}

	rows := make([]map[string]string, 0, 50)
	conv := make([]bool, 0, 50)
	for i := 0; i < 50; i++ {
		val := "v_" + string(rune('A'+i))
		rows = append(rows, map[string]string{"f1": val})
		conv = append(conv, false)
	}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("max_rules_cap", fields)
	spec.MaxNumRulesFlow = 10
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.5

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(rules), 10)
}

// TestMiner_PushSideChildFiltering: a child whose intersection cardinality
// is below MinNumElInGroup is rejected at enqueue, never evaluated.
func TestMiner_PushSideChildFiltering(t *testing.T) {
	fields := []string{"a", "b"}

	// Field a has 10 rows of "x" (5 conv) + 5 rows of "y" (0 conv).
	// Field b has 8 rows of "p" + 7 rows of "q" distributed such that:
	//   - {a=x, b=p} = 4 rows (below threshold 5 → rejected at enqueue)
	//   - {a=x, b=q} = 6 rows (above threshold)
	//   - {a=y, b=p} = 4 rows (below)
	//   - {a=y, b=q} = 1 row  (below)
	rows := []map[string]string{}
	add := func(a, b string, conv bool, n int) {
		for k := 0; k < n; k++ {
			rows = append(rows, map[string]string{"a": a, "b": b})
		}
	}
	add("x", "p", true, 4)  // 4 rows {a=x, b=p}
	add("x", "q", true, 6)  // 6 rows {a=x, b=q}
	add("y", "p", false, 4) // 4 rows {a=y, b=p}
	add("y", "q", false, 1) // 1 row  {a=y, b=q}

	conv := make([]bool, len(rows))
	for i := 0; i < 10; i++ {
		conv[i] = true // x rows convert
	}
	// y rows (indices 10..14) stay false

	ds := makeDataset(fields, rows, conv)
	spec := baseSpec("push_side_child", fields)
	spec.MinNumElInGroup = 5 // a=x (10) + a=y (5) + b=p (8) + b=q (7) all qualify
	spec.ConversionThreshold = 0.1
	spec.MaxItemsetSize = 4

	before := obs.M.CandidatesPruned.Get(spec.TenantID, spec.Name, "below_min_at_enqueue")
	_, err := runMiner(context.Background(), ds, spec)
	after := obs.M.CandidatesPruned.Get(spec.TenantID, spec.Name, "below_min_at_enqueue")

	require.NoError(t, err)
	// At least one child intersection is below 5 (e.g. {a=y, b=q} = 1 row,
	// {a=x, b=p} = 4 rows). Counter must have ticked.
	assert.Greater(t, after-before, uint64(0),
		"some child should have been rejected at enqueue for being too small")
}

// TestMiner_EmptyDataset: zero rows → zero rules, no error.
func TestMiner_EmptyDataset(t *testing.T) {
	ds := &dataset.Dataset{Fields: []string{"f1"}, Size: 0}
	spec := baseSpec("empty", []string{"f1"})

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	assert.Empty(t, rules)
}

// TestMiner_AllConvert: a uniformly-converting dataset emits no rules.
func TestMiner_AllConvert(t *testing.T) {
	fields := []string{"f1"}
	rows := []map[string]string{
		{"f1": "a"}, {"f1": "a"}, {"f1": "b"}, {"f1": "b"},
	}
	conv := []bool{true, true, true, true}
	ds := makeDataset(fields, rows, conv)

	spec := baseSpec("all_convert", fields)
	spec.MinNumElInGroup = 1
	spec.ConversionThreshold = 0.5

	rules, err := runMiner(context.Background(), ds, spec)
	require.NoError(t, err)
	assert.Empty(t, rules)
}

// TestMiner_ContextCancel: a cancelled context terminates cleanly.
func TestMiner_ContextCancel(t *testing.T) {
	fields := []string{"f1"}
	rows := []map[string]string{
		{"f1": "a"}, {"f1": "b"}, {"f1": "c"},
	}
	conv := []bool{false, false, false}
	ds := makeDataset(fields, rows, conv)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	spec := baseSpec("ctx_cancel", fields)
	rules, err := runMiner(ctx, ds, spec)
	require.NoError(t, err)
	_ = rules
}

// TestMiner_PopulatesExpirationTime: every emitted rule must carry an
// ExpirationTime ≈ now + RuleLifespan. The PG UPSERT path keys the
// row's lifespan off this value (GREATEST(old, new)). A zero / nil
// ExpirationTime would let rules accumulate forever — the regression
// this test guards against.
func TestMiner_PopulatesExpirationTime(t *testing.T) {
	fields := []string{"gpu_renderer"}
	rows := make([]map[string]string, 0, 20)
	conv := make([]bool, 0, 20)
	for i := 0; i < 10; i++ {
		rows = append(rows, map[string]string{"gpu_renderer": "Mesa Intel"})
		conv = append(conv, false)
	}
	for i := 0; i < 10; i++ {
		rows = append(rows, map[string]string{"gpu_renderer": "Apple M1"})
		conv = append(conv, true)
	}

	spec := baseSpec("populates_expiration", fields)
	spec.MinNumElInGroup = 5
	spec.ConversionThreshold = 0.5
	spec.RuleLifespan = 24 * time.Hour

	before := time.Now()
	rules, err := runMiner(context.Background(), makeDataset(fields, rows, conv), spec)
	after := time.Now()
	require.NoError(t, err)
	require.NotEmpty(t, rules)

	for _, r := range rules {
		require.NotNil(t, r.ExpirationTime, "ExpirationTime must be populated")
		// The miner captures `now` once per Run before the seed loop,
		// so every rule's ExpirationTime falls inside [before+lifespan, after+lifespan].
		assert.False(t, r.ExpirationTime.Before(before.Add(spec.RuleLifespan)),
			"expiration must be ≥ before+lifespan")
		assert.False(t, r.ExpirationTime.After(after.Add(spec.RuleLifespan)),
			"expiration must be ≤ after+lifespan")

		// SourceFlow ties the row back to spec — required for the cascade
		// soft-delete (UPDATE rules SET deleted_at=now() WHERE tenant_id=$1
		// AND source_flow=$2) and for the unique
		// index (rule_type, tenant_id, method, predicates, source_flow).
		assert.Equal(t, spec.Name, r.SourceFlow,
			"SourceFlow must equal spec.Name for cascade-delete and unique-index identity")
	}
}

// TestDedupMinimal_DropSupersets: even though subsumption pruning makes
// dedupMinimal a near-no-op in normal operation, it remains a defensive
// backstop. Direct unit test on the helper.
func TestDedupMinimal_DropSupersets(t *testing.T) {
	rules := []rule.Rule{
		{
			Predicates: map[string]rule.Predicate{
				"a": {Operator: rule.OpEqual, Value: "1"},
				"b": {Operator: rule.OpEqual, Value: "2"},
			},
		},
		{
			Predicates: map[string]rule.Predicate{
				"a": {Operator: rule.OpEqual, Value: "1"},
			},
		},
	}
	out := dedupMinimal(rules)
	require.Len(t, out, 1)
	assert.Len(t, out[0].Predicates, 1)
}

// TestDedupMinimal_KeepsDisjoint: rules that share no subset relationship
// are all kept.
func TestDedupMinimal_KeepsDisjoint(t *testing.T) {
	rules := []rule.Rule{
		{Predicates: map[string]rule.Predicate{"a": {Operator: rule.OpEqual, Value: "1"}}},
		{Predicates: map[string]rule.Predicate{"a": {Operator: rule.OpEqual, Value: "2"}}},
		{Predicates: map[string]rule.Predicate{"b": {Operator: rule.OpEqual, Value: "3"}}},
	}
	out := dedupMinimal(rules)
	assert.Len(t, out, 3)
}

// itoa is a tiny stdlib wrapper to keep the fixtures concise.
func itoa(n int) string {
	return strconvItoa(n)
}

// indirected so the test file's allNumeric path uses real strconv.
func strconvItoa(n int) string {
	// inlined to avoid importing strconv in the test file body — tests
	// are heavy enough already.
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

package eclat

// ECLAT cross-branch set-superset prune: the emit-time guard and the subtree
// stop.
//
// Background: subsumption pruning in pool.process only prunes a candidate's
// CANONICAL subtree (supersets appending lex-LATER items). A set-superset that
// interleaves a lex-EARLIER field is reached via a sibling branch and, without
// a guard, ALSO emits — because any superset of a fraud cluster is
// fraud-heavy (below threshold). dedupMinimal would cull these at the end, so
// the PG output would still be correct, but during the search they waste
// compute and, worse, burn max_num_rules_flow cap slots so the search can stop
// before reaching distinct fraud clusters.
//
// The behaviour pinned here (both in pool.go): (1) an emit-time guard rejects
// a candidate whose itemset is a set-superset of an already-emitted rule's
// itemset (not appended, cap budget NOT consumed, pool NOT stopped,
// blockedTIDs unchanged); (2) a superset-of-emitted candidate does not
// generate children (subtree stop). dedupMinimal is RETAINED as the
// reverse-order backstop.
//
// These tests are white-box (package eclat) reusing the miner_test.go seams
// (baseSpec, makeDataset, runMiner, buildInvertedIndex, buildConvertersBitmap,
// newPool, dedupMinimal). Per-test-unique flow names keep the global obs.M
// counters isolated. Order-sensitive tests run InnerPoolSize=1 for determinism.
//
// The subtree stop has no exact CandidatesProcessed-delta test on purpose: in
// the smallest fixture that exercises a superset-of-emitted candidate with
// gate-passing children, the processed count is a whole-tree quantity (dozens
// of candidates) that shifts on any fixture tweak, so an exact-count
// assertion would be flaky. It is checked by reading process /
// generateChildren instead (the superset path must return before
// generateChildren).

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/RoaringBitmap/roaring"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// --- local helpers ---

// predSignature is a stable, order-independent string form of a rule's
// predicate set: "field<op><value>" atoms sorted and ";"-joined. Used to
// compare emitted rule sets against hand-derived golden sets.
func predSignature(preds map[string]rule.Predicate) string {
	atoms := make([]string, 0, len(preds))
	for f, p := range preds {
		atoms = append(atoms, f+string(p.Operator)+p.Value)
	}
	sort.Strings(atoms)
	out := ""
	for i, a := range atoms {
		if i > 0 {
			out += ";"
		}
		out += a
	}
	return out
}

// hasPredicate reports whether a rule set contains at least one rule carrying
// the exact (field, equal, value) predicate.
func hasPredicate(rules []rule.Rule, field, value string) bool {
	for _, r := range rules {
		if p, ok := r.Predicates[field]; ok && p.Operator == rule.OpEqual && p.Value == value {
			return true
		}
	}
	return false
}

// drivePoolPreDedup mirrors Miner.Run's seed-loop + pool drive but STOPS
// before dedupMinimal, returning the pool so a test can read the raw pre-dedup
// p.rules. Single-worker fixtures pass InnerPoolSize=1 for deterministic emit
// ordering.
func drivePoolPreDedup(ctx context.Context, ds *dataset.Dataset, spec flowspec.FlowSpec) *pool {
	idx := buildInvertedIndex(ds)
	converters := buildConvertersBitmap(ds)
	fields := idx.fieldsSorted(spec.IncludedFields, spec.MaxDivisionsPerField)
	p := newPool(spec, idx, converters, fields, time.Now())
	for _, f := range fields {
		for _, vb := range idx.values(f) {
			seed := &Candidate{
				Items: []Item{{Field: f, Operator: rule.OpEqual, Value: vb.value}},
				TIDs:  vb.bitmap,
			}
			p.push(seed)
		}
	}
	p.run(ctx)
	return p
}

// Emit guard (pool seam, white-box).
//
// Construct a pool directly, emit a subset K, then attempt to emit a
// set-superset R (K ⊆ R, so R.TIDs ⊂ K.TIDs), then a DISJOINT distinct
// candidate D under a small cap. The four sub-assertions:
//
//	(a) the superset R is NOT appended → after the R attempt len(p.rules)==1.
//	(b) the reject does NOT consume cap budget → with MaxNumRulesFlow=2 the
//	    later DISTINCT candidate D still emits, and the two rules are exactly
//	    {K, D} (NOT {K, R}).
//	(c) the reject does NOT stop the pool → p.stopped is false after R.
//	(d) blockedTIDs is unchanged by the reject → cardinality equals |K.TIDs|
//	    both immediately before and after the R attempt.
//
// Without the guard, R is appended (len==2 after R), which burns the last cap
// slot → D is cap-rejected and the two rules are {K, R} not {K, D}.
// Sub-assertions (a) and (b) catch that; (c) and (d) hold either way and pin
// the "reject != cap-stop" and "blockedTIDs untouched" constraints, so a guard
// can't satisfy (a)/(b) by wrongly stopping the pool or mutating the union.
//
// NOTE: these assertions read only pool STATE (p.rules, p.stopped,
// p.blockedTIDs), never emit's return value.
func TestSupersetPrune_EmitGuard_RejectsSuperset(t *testing.T) {
	// Index over fa,fb,fc so rawValuesFor maps singleton labels back to raw
	// values at emission (predicates come out as equal/<raw>).
	fields := []string{"fa", "fb", "fc"}
	rows := []map[string]string{
		{"fa": "1", "fb": "1", "fc": "1"},
		{"fa": "1", "fb": "2", "fc": "1"},
	}
	dsReal := makeDataset(fields, rows, []bool{false, false})
	idx := buildInvertedIndex(dsReal)
	flds := idx.fieldsSorted(fields, 100)
	converters := buildConvertersBitmap(dsReal)

	spec := baseSpec("superset_emit_guard", fields)
	spec.MaxNumRulesFlow = 2 // small cap: proves reject doesn't consume a slot
	p := newPool(spec, idx, converters, flds, time.Now())

	mk := func(items []Item, tids ...uint32) *Candidate {
		bm := roaring.New()
		for _, x := range tids {
			bm.Add(x)
		}
		return &Candidate{Items: items, TIDs: bm}
	}
	// Items MUST be sorted ascending by (Field,Operator,Value) — the Candidate
	// invariant. fa<fb<fc so these are already ordered.
	K := mk([]Item{
		{Field: "fa", Operator: rule.OpEqual, Value: "1"},
		{Field: "fc", Operator: rule.OpEqual, Value: "1"},
	}, 0, 1, 2, 3)
	R := mk([]Item{ // itemset ⊇ K → set-superset; TIDs {0,1} ⊂ K.TIDs
		{Field: "fa", Operator: rule.OpEqual, Value: "1"},
		{Field: "fb", Operator: rule.OpEqual, Value: "1"},
		{Field: "fc", Operator: rule.OpEqual, Value: "1"},
	}, 0, 1)
	D := mk([]Item{ // disjoint, NOT a superset of K → must still emit
		{Field: "fb", Operator: rule.OpEqual, Value: "2"},
	}, 10, 11)

	// emit K (the subset).
	p.emit(K)
	require.Len(t, p.rules, 1, "sanity: subset K emitted")
	blockedBeforeR := p.blockedTIDs.GetCardinality()
	require.Equal(t, uint64(4), blockedBeforeR, "sanity: blockedTIDs == |K.TIDs| after K")

	// Attempt to emit the set-superset R.
	p.emit(R)

	// (a) superset NOT appended.
	assert.Len(t, p.rules, 1,
		"the guard must reject the superset R so len stays 1 (without it R is appended and len becomes 2)")

	// (c) reject did NOT stop the pool (single-threaded test → direct read is race-free).
	assert.False(t, p.stopped,
		"a superset reject must NOT stop the pool (reject != cap-stop)")

	// (d) blockedTIDs unchanged by the reject.
	assert.Equal(t, blockedBeforeR, p.blockedTIDs.GetCardinality(),
		"blockedTIDs cardinality must be untouched by the superset reject")

	// (b) cap budget NOT consumed by the reject → the DISTINCT candidate D
	// still emits even though the cap is 2. The two rules must be exactly
	// {K, D}, NOT {K, R}.
	p.emit(D)
	require.Len(t, p.rules, 2,
		"the reject must not consume a cap slot, so D emits → {K,D} (otherwise R takes the slot and the rules stay {K,R})")
	got := map[string]bool{}
	for _, r := range p.rules {
		got[predSignature(r.Predicates)] = true
	}
	assert.True(t, got["faequal1;fcequal1"], "K must be present")
	assert.True(t, got["fbequal2"],
		"D (fb=2) must be present; it goes missing when R burns the cap slot")
	assert.False(t, got["faequal1;fbequal1;fcequal1"],
		"the superset R must never appear in the emitted rules")
}

// Pre-dedup minimality (deterministic single-worker mine).
//
// Engineered a<b<c cross-branch fixture (fields fa<fb<fc). The ONLY fraud
// cluster is {fa=x, fc=z} (all non-target). Its rows all carry fb=y, so the
// interleaved set-superset {fa=x, fb=y, fc=z} equals that cluster exactly and
// is likewise pure fraud. Single-worker LIFO order pops the subset's branch
// and emits {fa=x, fc=z} BEFORE the fb-branch reaches the interleaved
// superset. Every other seed / pair is mixed (above threshold) so nothing else
// emits.
//
// Golden (hand-traced, confirmed by observing the pre-dedup emit trace):
//   - WITHOUT the emit guard the PRE-dedup set is 2 rules, in emit order:
//     [0] {fa=x, fc=z}         (the minimal cluster, emitted first)
//     [1] {fa=x, fb=y, fc=z}   (the interleaved superset, emitted second)
//   - dedupMinimal collapses those 2 → 1: {fa=x, fc=z}.
//
// The emit guard rejects the superset at emit time, so the PRE-dedup set
// already contains NO superset-of-another → len(p.rules) ==
// len(dedupMinimal(copy)) == golden count 1, and the single rule is {fa=x, fc=z}.
// Without the guard len(p.rules)==2 while dedupMinimal(copy)==1, and the
// pre-dedup count assertion fails.
func TestSupersetPrune_PreDedupMinimality(t *testing.T) {
	fields := []string{"fa", "fb", "fc"}
	var rows []map[string]string
	var conv []bool
	add := func(fa, fb, fc string, target bool, n int) {
		for k := 0; k < n; k++ {
			rows = append(rows, map[string]string{"fa": fa, "fb": fb, "fc": fc})
			conv = append(conv, target)
		}
	}
	// The ONLY fraud subset: {fa=x, fc=z} — all non-target, all fb=y (so the
	// interleaved superset {fa=x,fb=y,fc=z} == this cluster exactly).
	add("x", "y", "z", false, 6)
	// {fc=z} seed ABOVE threshold (mixed) so it does NOT emit at size-1:
	// target rows fc=z with fa=o.
	add("o", "n", "z", true, 8)
	// {fb=y, fc=z} pair ABOVE threshold: target rows fb=y, fc=z, fa=o.
	add("o", "y", "z", true, 6)
	// {fa=x} seed and {fa=x,fb=y} pair ABOVE threshold: target rows fa=x,fb=y,fc=w.
	add("x", "y", "w", true, 10)
	// fb=n, fc=w seeds ABOVE threshold.
	add("o", "n", "w", true, 6)

	dsReal := makeDataset(fields, rows, conv)
	spec := baseSpec("superset_prededup_min", fields)
	spec.MinNumElInGroup = 1
	spec.InnerPoolSize = 1 // deterministic emit order
	spec.ConversionThreshold = 0.5
	spec.MaxNumRulesFlow = 100

	// Drive the pool to read the PRE-dedup rule set.
	p := drivePoolPreDedup(context.Background(), dsReal, spec)

	// dedupMinimal returns a new slice and leaves its input as it is; the
	// copy keeps p.rules intact whatever it does.
	predup := make([]rule.Rule, len(p.rules))
	copy(predup, p.rules)
	deduped := dedupMinimal(predup)

	// Golden count: exactly 1 minimal rule; dedupMinimal must have nothing to
	// remove because the emit-guard already blocked the superset at emit time.
	assert.Len(t, deduped, 1, "the deduped set is a single minimal cluster {fa=x, fc=z}")
	assert.Len(t, p.rules, 1,
		"the emit guard rejects the interleaved superset {fa=x,fb=y,fc=z}, so "+
			"pre-dedup == deduped == 1 (without it pre-dedup has len 2)")
	assert.Equal(t, len(deduped), len(p.rules),
		"dedupMinimal must remove nothing on this fixture (the guard keeps it minimal)")

	// Pin the exact golden predicate set of the single surviving rule.
	require.Len(t, deduped, 1)
	assert.Equal(t, "faequalx;fcequalz", predSignature(deduped[0].Predicates),
		"the one minimal rule must be exactly {fa=x, fc=z}")
}

// Cap recovery: the main reason for the guard.
//
// Two DISJOINT fraud clusters + a noise field, single-worker, small cap.
// Field alpha order fa_c2 < fb_noise < fc_c1. Seeds pop LIFO, so fc_c1 seeds
// pop first, then fb_noise (the flood source), then fa_c2 (cluster-2) LAST.
//
// Traversal WITHOUT the emit guard (confirmed by tracing the emit order):
//  1. {fc_c1=bad} (cluster-1) emits.                          — cap slot 1
//  2. {fb_noise=n4, fc_c1=bad} (superset of cluster-1) emits. — cap slot 2
//  3. {fb_noise=n3, fc_c1=bad} (superset of cluster-1) emits. — cap slot 3
//  4. cap (MaxNumRulesFlow=3) hit → pool stops → the fa_c2 seeds never pop →
//     cluster-2's rule {fa_c2=bad2} is NEVER emitted.
//
// So the final (post-dedup) rules cover ONLY cluster-1 — two redundant
// supersets of cluster-1 starved the cap before cluster-2 was reached.
//
// With the guard: the two flood supersets are rejected (cap NOT consumed) →
// the search continues, the fa_c2 seed pops, and cluster-2 {fa_c2=bad2} emits.
//
// Assertion: the final rule set contains cluster-1's signature (fc_c1=bad) AND
// cluster-2's signature (fa_c2=bad2). Without the guard fa_c2=bad2 is absent
// (cap-starved).
func TestSupersetPrune_CapRecovery_ReachesSecondCluster(t *testing.T) {
	fields := []string{"fa_c2", "fb_noise", "fc_c1"}
	var rows []map[string]string
	var conv []bool
	add := func(a, b, c string, target bool, n int) {
		for k := 0; k < n; k++ {
			rows = append(rows, map[string]string{"fa_c2": a, "fb_noise": b, "fc_c1": c})
			conv = append(conv, target)
		}
	}

	// CLUSTER-1: {fc_c1=bad} pure non-target, spread over noise n1..n4 so the
	// flood produces {fb_noise=nX, fc_c1=bad} supersets of cluster-1.
	add("keep", "n1", "bad", false, 2)
	add("keep", "n2", "bad", false, 2)
	add("keep", "n3", "bad", false, 2)
	add("keep", "n4", "bad", false, 2)
	// Lift each fb_noise=nX seed ABOVE threshold (mixed) so it EXTENDS into a
	// flood child rather than emitting at size-1: target rows fc_c1=ok.
	add("keep", "n1", "ok", true, 4)
	add("keep", "n2", "ok", true, 4)
	add("keep", "n3", "ok", true, 4)
	add("keep", "n4", "ok", true, 4)

	// CLUSTER-2: {fa_c2=bad2} pure non-target, DISJOINT (own noise nz, own fc gz).
	add("bad2", "nz", "gz", false, 5)
	// Lift the nz + gz seeds ABOVE threshold WITHOUT polluting cluster-2: use a
	// third fa value with target rows at nz/gz.
	add("other", "nz", "gz", true, 8)

	dsReal := makeDataset(fields, rows, conv)
	spec := baseSpec("superset_cap_recovery", fields)
	spec.MinNumElInGroup = 1
	spec.InnerPoolSize = 1 // deterministic flood ordering
	spec.ConversionThreshold = 0.5
	spec.MaxNumRulesFlow = 3 // small cap that the flood would starve without the guard

	rules, err := runMiner(context.Background(), dsReal, spec)
	require.NoError(t, err)

	assert.True(t, hasPredicate(rules, "fc_c1", "bad"),
		"cluster-1 {fc_c1=bad} must be present (it emits first)")
	assert.True(t, hasPredicate(rules, "fa_c2", "bad2"),
		"cluster-2 {fa_c2=bad2} must be present: the redundant supersets of "+
			"cluster-1 are rejected without consuming cap, so they cannot starve "+
			"MaxNumRulesFlow before cluster-2 is reached")
}

package eclat

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/RoaringBitmap/roaring"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// Miner is the in-memory ECLAT mining strategy. It implements
// strategy.Strategy: takes ownership of data access (loads the slice via
// the injected DataSource) and returns []rule.Rule.
//
// One Miner can serve many concurrent Runner.tick calls (different flows)
// — there is no shared mutable state.
type Miner struct {
	source dataset.DataSource
}

// New constructs a Miner backed by the given DataSource. Today the only
// production source is ClickHouse, but the interface is the seam for a
// future LocalCacheSource.
func New(source dataset.DataSource) *Miner {
	return &Miner{source: source}
}

// Run loads the flow's slice via the DataSource, runs ECLAT search, and
// returns the deduplicated rule set plus the per-run metrics describing it
// (strategy.RunResult). The empty-dataset path returns no rules without
// erroring — a flow whose window happens to be empty just produces nothing
// this cycle — but STILL returns a valid (zero-ish) RunMetrics, because the
// runner always writes result.Metrics for every run.
//
// The block prediction is exact and near-free here: the pool ORs every
// emitted candidate's TID bitmap into p.blockedTIDs; we read that union plus
// `converters` and `ds.Size` to fill the survivor-conversion metric without
// re-scanning a single event. prediction_method is "bitmap".
func (m *Miner) Run(ctx context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	log := obs.FlowLogger(spec.Name, spec.TenantID)
	runStart := time.Now()

	// Fields the field table marks not minable (the array fields) are never
	// loaded. spec is this run's copy, so narrowing its field list changes
	// nothing stored.
	minable, skipped := dataset.MinableFields(spec.IncludedFields)
	if len(skipped) > 0 {
		log.Warn("eclat.miner: skipping included fields that are not minable",
			slog.Any("fields", skipped))
		spec.IncludedFields = minable
	}

	ds, err := m.source.Load(ctx, spec)
	if err != nil {
		return strategy.RunResult{}, fmt.Errorf("eclat: load dataset: %w", err)
	}
	if ds == nil || ds.Size == 0 {
		log.Debug("eclat.miner: empty dataset, skipping search")
		// Valid zero-ish metrics: Size==0 ⇒ numAction1==numAction2==0,
		// base_conversion null, no blocked events. The runner writes these.
		var k uint64
		if ds != nil {
			k = ds.SampleFactor
		}
		return strategy.RunResult{
			Metrics: computeRunMetrics(spec, 0, roaring.New(), roaring.New(), 0, k),
		}, nil
	}

	// A load over the row cap kept about 1/k of the window's users, so its
	// cluster sizes are about 1/k of the real ones: this run's group-size
	// floor is ceil(min_num_el_in_group / k), so a cluster needs the same
	// real support as in a complete run. spec is this run's copy; the stored
	// value is unchanged.
	sampleFactor := ds.SampleFactor
	if sampleFactor > 1 {
		floor := dataset.ScaledFloor(spec.MinNumElInGroup, sampleFactor)
		log.Info("eclat.miner: load sampled over the row cap, group-size floor scaled",
			slog.Uint64("sample_factor", sampleFactor),
			slog.Int("rows", ds.Size),
			slog.Int("min_num_el_in_group", spec.MinNumElInGroup),
			slog.Int("run_floor", floor),
		)
		spec.MinNumElInGroup = floor
	}

	convertedRows := 0
	for _, c := range ds.Converted {
		if c {
			convertedRows++
		}
	}
	log.Debug("eclat.miner: dataset loaded",
		slog.Int("rows", ds.Size),
		slog.Int("fields", len(ds.Fields)),
		slog.Int("converted_rows", convertedRows),
	)

	idxStart := time.Now()
	idx := buildInvertedIndex(ds)
	converters := buildConvertersBitmap(ds)
	// The raw rows are dead weight from here on — the search runs
	// entirely on the inverted index + bitmaps, and computeRunMetrics needs
	// only ds.Size. Release them now (index build takes milliseconds, the
	// search takes minutes) so the O(rows × fields) [][]string isn't
	// resident for the whole run. Roughly halves per-run peak RSS and, more
	// importantly, removes the dataset from the window where N concurrent
	// flow searches overlap.
	ds.ReleaseRows()
	fields := idx.fieldsSorted(spec.IncludedFields, spec.MaxDivisionsPerField)
	if len(fields) == 0 {
		log.Debug("eclat.miner: no fields after sorting/filtering, skipping search")
		// No mining happened, but the dataset is non-empty: report rows and
		// base conversion over the full slice with zero blocked events
		// (empty bitmap).
		return strategy.RunResult{
			Metrics: computeRunMetrics(spec, ds.Size, converters, roaring.New(), 0, sampleFactor),
		}, nil
	}
	totalBuckets := 0
	for _, f := range fields {
		totalBuckets += len(idx.values(f))
	}
	log.Debug("eclat.miner: inverted index built",
		slog.Int("fields", len(fields)),
		slog.Int("total_buckets", totalBuckets),
		slog.Int64("duration_ms", time.Since(idxStart).Milliseconds()),
	)

	// Single timestamp captured before the search starts so every rule
	// emitted in this cycle shares the same `expiration_time`. The PG
	// UPSERT applies GREATEST(old, new), so a slightly earlier timestamp
	// here is harmless either way.
	now := time.Now()
	p := newPool(spec, idx, converters, fields, now)

	// Seed: every (field, bucket-label) combination becomes a size-1
	// candidate (the missing bucket as a `missing` item, see itemFor). The
	// push-side gate inside push() rejects seeds whose bitmap cardinality is
	// below MinNumElInGroup; those never enter the stack and are never
	// evaluated.
	seedStart := time.Now()
	var seedsPushed, seedsRejectedTooSmall, seedsRejectedPoolStopped int
SEED:
	for _, f := range fields {
		for _, vb := range idx.values(f) {
			seed := &Candidate{
				Items: []Item{itemFor(f, vb.value)},
				TIDs:  vb.bitmap,
			}
			res := p.push(seed)
			switch res {
			case pushAccepted:
				seedsPushed++
			case pushRejectedTooSmall:
				seedsRejectedTooSmall++
			case pushRejectedPoolStopped:
				// max_num_rules_flow can't be hit during seeding (no rules
				// emitted yet) but external cancellation could close the
				// pool — bail to be safe.
				seedsRejectedPoolStopped++
				break SEED
			}
		}
	}
	log.Debug("eclat.miner: seeds enqueued",
		slog.Int("seeds_pushed", seedsPushed),
		slog.Int("rejected_below_min", seedsRejectedTooSmall),
		slog.Int("rejected_pool_stopped", seedsRejectedPoolStopped),
		slog.Int64("duration_ms", time.Since(seedStart).Milliseconds()),
	)

	poolStart := time.Now()
	p.run(ctx)
	log.Debug("eclat.miner: pool drained",
		slog.Int("rules_pre_dedup", len(p.rules)),
		slog.Int64("duration_ms", time.Since(poolStart).Milliseconds()),
	)

	rules, stats := dedupMinimalWithStats(p.rules, p.stats)
	// p.blockedTIDs is the OR-union of every emitted candidate's TIDs,
	// accumulated in emit() on the appended path. Subsumption pruning means
	// it equals the union over the deduped rule set — use it directly.
	metrics := computeRunMetrics(spec, ds.Size, converters, p.blockedTIDs, len(rules), sampleFactor)
	log.Info("eclat.miner: run complete",
		slog.Int("rules", len(rules)),
		slog.Int("rules_pre_dedup", len(p.rules)),
		slog.Int64("blocked_events", int64(p.blockedTIDs.GetCardinality())),
		slog.Int64("total_duration_ms", time.Since(runStart).Milliseconds()),
	)
	return strategy.RunResult{Rules: rules, Metrics: metrics, Stats: stats}, nil
}

// computeRunMetrics derives the per-run RunMetrics from the in-RAM dataset
// cardinalities. It is a thin ECLAT-specific wrapper that extracts the four
// counts from the roaring bitmaps and delegates the exact formula to
// runmetrics.ComputeRunMetricsFromCounts — the SAME helper cube uses, so the two
// strategies cannot drift. prediction_method is "bitmap" (the union is exact
// and free; no ClickHouse replay needed).
//
//   - size:       total events in the slice (numAction1 + numAction2).
//   - converters: the target-row bitmap — Converted[i]==true ⇒ row i is a
//     target_method event (see dataset.ClickHouseSource.Load). numAction2 =
//     its cardinality.
//   - blocked:    OR-union of every emitted rule's TIDs (empty on the
//     no-rules / early-return paths).
//   - rulesMined: len(deduped rules).
//   - sampleFactor: the load's Dataset.SampleFactor (sample_rate, capped).
func computeRunMetrics(spec flowspec.FlowSpec, size int, converters, blocked *roaring.Bitmap, rulesMined int, sampleFactor uint64) runmetrics.RunMetrics {
	numAction2 := int64(converters.GetCardinality())
	counts := runmetrics.RunCounts{
		Size:              int64(size),
		NumAction2:        numAction2,
		Blocked:           int64(blocked.GetCardinality()),
		BlockedConverters: int64(blocked.AndCardinality(converters)),
		SampleFactor:      int64(sampleFactor),
	}
	eventsByMethod := map[string]int64{
		spec.Method:       counts.Size - numAction2, // numAction1
		spec.TargetMethod: numAction2,
	}
	return runmetrics.ComputeRunMetricsFromCounts(
		string(flowspec.StrategyEclat),
		"bitmap",
		spec.AnalysisWindow.String(),
		rulesMined,
		counts,
		eventsByMethod,
		time.Now().UTC(),
	)
}

// candidateToRule converts an internal candidate into the persisted Rule
// shape, expanding bucket labels back to raw values:
//
//   - Missing bucket     → Predicate{Operator: missing} (no value)
//   - Singleton bucket   → Predicate{Operator: equal, Value: rawValue}
//   - Multi-value bucket → Predicate{Operator: in,    Value: `["v1",…,"vN"]`}
//
// An `in` value is rule.FormatInValues of the bucket's raw values: a compact
// JSON array (HTML characters unescaped) in the bucket's order, which
// sortValues makes deterministic, with exact duplicates dropped. A value
// containing a comma therefore stays one value, and the same bucket always
// gives byte-identical predicates (the UPSERT identity). The error is
// FormatInValues' (a raw value that is not valid UTF-8); the caller drops
// the candidate.
//
// `idx` is needed to consult the per-field bucket reverse-lookup. The
// description is human-readable: "field=raw" for singletons, "field in
// [N values: lo..hi]" for multi-value to keep it audit-friendly without
// dumping the full list inline, "field missing" for the missing bucket.
func candidateToRule(c *Candidate, idx *invertedIndex, spec flowspec.FlowSpec, now time.Time) (rule.Rule, error) {
	preds := make(map[string]rule.Predicate, len(c.Items))
	descParts := make([]string, 0, len(c.Items))
	for _, it := range c.Items {
		if it.Operator == rule.OpMissing {
			preds[it.Field] = rule.Predicate{Operator: rule.OpMissing}
			descParts = append(descParts, it.Field+" missing")
			continue
		}
		raws := idx.rawValuesFor(it.Field, it.Value)
		if len(raws) == 1 {
			preds[it.Field] = rule.Predicate{
				Operator: rule.OpEqual,
				Value:    raws[0],
			}
			descParts = append(descParts, it.Field+"="+raws[0])
			continue
		}
		value, err := rule.FormatInValues(raws)
		if err != nil {
			return rule.Rule{}, fmt.Errorf("in predicate on %s: %w", it.Field, err)
		}
		preds[it.Field] = rule.Predicate{
			Operator: rule.OpIn,
			Value:    value,
		}
		descParts = append(descParts,
			fmt.Sprintf("%s in [%d values: %s..%s]", it.Field, len(raws), raws[0], raws[len(raws)-1]),
		)
	}
	return rule.Rule{
		RuleType:    rule.RuleTypeAuto,
		Description: "auto:" + spec.Name + " " + strings.Join(descParts, ", "),
		TenantID:    spec.TenantID,
		Method:      spec.Method,
		Predicates:  preds,
		Action:      spec.Action,
		Priority:    spec.Priority,
		Enabled:     true,
		CreatedAt:   time.Time{}, // PG-managed; first INSERT sets it via DEFAULT now(),
		// subsequent UPSERTs leave it untouched (rule's first-seen timestamp).
		ExpirationTime: ptrTime(now.Add(spec.RuleLifespan)),
		// SourceFlow ties the row back to its emitting FlowSpec. The
		// store layer's UPSERT keys on (rule_type, tenant_id, method,
		// predicates, source_flow); cascade on flow removal is a
		// soft-delete:
		//   `UPDATE rules SET deleted_at = now(), updated_at = now()
		//     WHERE rule_type='auto' AND tenant_id=$1 AND source_flow=$2
		//       AND deleted_at IS NULL`.
		// The tenant_id filter is non-optional —
		// two tenants may share a flow name, so scoping by source_flow
		// alone would cross-wipe. Re-emission of an identical predicate
		// set after soft-delete resurrects the row in place via the
		// UPSERT's `DO UPDATE SET deleted_at = NULL` clause (preserves
		// row id + created_at history).
		SourceFlow: spec.Name,
	}, nil
}

// ptrTime returns a pointer to t. Helper because Go has no built-in for
// taking the address of a value expression.
func ptrTime(t time.Time) *time.Time { return &t }

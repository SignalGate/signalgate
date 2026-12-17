// Package cube is the GROUP-BY-CUBE mining strategy. It pushes the entire
// itemset enumeration into ClickHouse via a single SQL query and reads
// back already-aggregated (group, num_elements, conversion) rows.
//
// Trade-off vs ECLAT (in eclat package):
//
//   - Cube enumerates raw values (no bucketing). High-cardinality fields
//     produce huge result sets — `MaxDivisionsPerField` is silently ignored.
//     Operators should be careful which `included_fields` they put in a
//     Cube flow.
//   - Missing values (NULL, the empty string, an empty array) are grouped
//     on like any value but emitted as the operator `missing` (rowToRule),
//     and the block count tests them with dataset.MissingExpr.
//   - All filters (min_num_el_in_group, max_itemset_size, conversion_threshold)
//     are pushed into SQL HAVING. The Go side just reads + builds Rules.
//   - PARTIAL subsumption pruning. CUBE returns every grouping set
//     independently, but buildSQL adds a "rolled-up fields must vary" HAVING
//     constraint (uniqUpTo(1)(...) > 1 per rolled-up field) that drops
//     pseudo-general rules — grouping sets that roll up a field which is
//     actually constant across the matched rows — while a set that also
//     groups on that field can still be emitted, i.e. below
//     max_itemset_size. A set at max_itemset_size is kept either way, so a
//     cluster is never lost because its fields are constant beyond the
//     size bound. This removes the most misleading nested rules
//     server-side. It does NOT fully dedupe genuinely-general vs
//     genuinely-specific overlap; that would need eclat's dedupMinimal
//     applied to Cube output (deferred). Every emitted rule still
//     corresponds to its own CUBE row.
package cube

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// buildSQL constructs the GROUP BY CUBE query and the parameter slice for
// the given FlowSpec. Returned SQL is parameterised — column names are
// string-interpolated (CH doesn't allow them as bind parameters), values
// are bound via clickhouse.Named.
//
// Caller MUST run dataset.ValidateColumnNames(spec.IncludedFields) before
// passing to buildSQL — buildSQL trusts the field list. The cube.Cube.Run
// wrapper does this check.
//
// Output column layout (for the row scanner in cube.go):
//
//	N strings   — coalesced toString of each included field
//	N uint64s   — grouping(field) flag, 1 if the field is rolled up.
//	              ClickHouse's grouping() always returns UInt64; the
//	              Go scan target must match the wire type exactly because
//	              clickhouse-go/v2 won't auto-narrow on Scan. (The previous
//	              []uint8 allocation silently broke all CUBE mining
//	              against real CH — unit tests missed it because they call
//	              rowToRule directly, bypassing the driver.)
//	uint64      — num_elements
//	float64     — conversion
//
// HAVING clauses pushed into ClickHouse:
//   - num_elements >= min_num_el_in_group
//   - conversion < conversion_threshold
//   - itemset_size BETWEEN 1 AND max_itemset_size
//     (where itemset_size = N - sum(grouping(field_i)))
//   - itemset_size = max_itemset_size, or per field:
//     (g_<f> = 0 OR uniqUpTo(1)(<f-expr>) > 1) — "rolled-up fields must
//     vary", i.e. below max_itemset_size every field NOT grouped on in this
//     set must span ≥2 distinct values among the matched rows. Drops
//     pseudo-general rules. See the inline comment at the uniqConstraints
//     build site.
//
// ORDER BY conversion ASC, num_elements DESC + LIMIT max_num_rules_flow
// keeps the strongest fraud signals when the cap is hit.
func buildSQL(database, table string, spec flowspec.FlowSpec) (string, []any) {
	n := len(spec.IncludedFields)

	// SELECT clauses. dataset.ColumnExpr (ifNull(toString(...), '')) folds
	// NULL columns into "", the same expression as the ECLAT loader's.
	selectExprs := make([]string, 0, 2*n+2)
	groupExprs := make([]string, 0, n)
	for _, f := range spec.IncludedFields {
		expr := dataset.ColumnExpr(f)
		selectExprs = append(selectExprs, expr)
		groupExprs = append(groupExprs, expr)
	}
	for _, f := range spec.IncludedFields {
		// grouping(<expr>) returns 1 if the column is rolled up in this
		// grouping set, 0 if it's part of the active grouping. Must match
		// the GROUP BY expression exactly.
		selectExprs = append(selectExprs,
			fmt.Sprintf("grouping(%s) AS g_%s", dataset.ColumnExpr(f), f))
	}
	selectExprs = append(selectExprs, "count() AS num_elements")
	// Conversion = numAction2 / numAction1 (target events ÷ non-target events).
	// nullIf returns NULL when numAction1 = 0 (an all-Action2 cluster). NULL
	// fails the HAVING `conversion < threshold` comparison, so such clusters
	// are correctly excluded from emission — matches the +Inf semantic on the
	// Go side (`pool.process`: `convCount / (numElInGroup - convCount)`).
	// No CTE, no JOIN, no per-event user linking — the metric is independent
	// of per-event causality (the same definition as the ECLAT loader; see
	// dataset.ClickHouseSource.Load).
	selectExprs = append(selectExprs,
		"countIf(e.method = {action2:String}) / nullIf(countIf(e.method = {action1:String}), 0) AS conversion")

	// HAVING: itemset size = N - sum of grouping flags.
	groupingSumParts := make([]string, n)
	for i, f := range spec.IncludedFields {
		groupingSumParts[i] = "g_" + f
	}
	groupingSum := strings.Join(groupingSumParts, " + ")
	itemsetSizeExpr := fmt.Sprintf("(%d - (%s))", n, groupingSum)

	// "Rolled-up fields must vary" — prune pseudo-general rules. For each
	// field, if it's rolled up in this grouping set (g_<f> = 1), require the
	// matched rows to span ≥2 distinct values of it. A grouping set that
	// rolls up a field which is actually CONSTANT across the matched rows is
	// a pseudo-general rule — it claims to be "any <field>" but only ever
	// matched one value, and a more specific grouping set (one that groups on
	// <field>) describes the same rows honestly. Dropping these server-side
	// is cheaper than a Go-side dedup pass.
	//
	//   (g_<f> = 0 OR uniqUpTo(1)(<expr>) > 1)
	//     - g_<f> = 0  → field is active (grouped on); within its group it's
	//       constant by definition, so the constraint is vacuous → passes.
	//     - g_<f> = 1  → field is rolled up; uniqUpTo(1)(...) is 1 (exactly
	//       one distinct value) or 2 (≥2). `> 1` ⟺ "≥2 distinct values".
	//
	// uniqUpTo(1) short-circuits after the 2nd distinct value, so it's far
	// cheaper than a full uniq() and adds negligible cost to the existing
	// GROUP BY CUBE aggregation. The <expr> is ifNull(toString(e.<f>), '') —
	// identical to the grouping / GROUP BY expression — so "distinct" means
	// "distinct grouping-key value" and NULL is folded into '' consistently.
	//
	// The more specific set is only there to describe the rows while it fits
	// max_itemset_size. A set that already groups on max_itemset_size fields
	// has no emittable set beyond it, so it skips the constraint: otherwise a
	// cluster whose fields are constant beyond the bound (with
	// max_itemset_size 1, a one-field cluster whose other fields are
	// constant; with 8 fields and max_itemset_size 7, a farm replaying one
	// fingerprint) would get no rule at all, where ECLAT, which has no such
	// constraint, emits one. Below the bound a dropped set is never a lost
	// cluster: adding a constant rolled-up field keeps the same rows (the
	// same num_elements and conversion), and repeating that ends at a set
	// whose rolled-up fields all vary, or at a set of max_itemset_size
	// fields, and either is emitted.
	//
	//   (itemset_size = {max_size} OR (<every field's constraint>))
	//
	// NOTE: this prunes pseudo-general rules but does NOT fully eliminate
	// nesting — a genuinely-general rule and a genuinely-specific one can
	// both still pass (e.g. a field is bad across many values AND especially
	// bad in one). Full minimality would need eclat's dedupMinimal applied to
	// Cube output; deferred. A cluster held constant beyond the bound can
	// come out as several max_itemset_size sets over the same rows.
	uniqConstraints := make([]string, n)
	for i, f := range spec.IncludedFields {
		uniqConstraints[i] = fmt.Sprintf(
			"(g_%s = 0 OR uniqUpTo(1)(%s) > 1)", f, dataset.ColumnExpr(f))
	}
	uniqHaving := fmt.Sprintf("(%s = {max_size:UInt32}\n        OR (%s))",
		itemsetSizeExpr, strings.Join(uniqConstraints, "\n            AND "))

	tableRef := fmt.Sprintf("%s.%s", database, table)

	query := fmt.Sprintf(`
SELECT
    %s
FROM %s AS e
WHERE e.tenant_id = {tenant:String}
  AND e.method IN ({action1:String}, {action2:String})
  AND e.timestamp >= {window_start:DateTime64(3, 'UTC')}
GROUP BY CUBE(%s)
HAVING num_elements >= {min_num:UInt64}
   AND conversion < {threshold:Float64}
   AND %s BETWEEN 1 AND {max_size:UInt32}
   AND %s
ORDER BY conversion ASC, num_elements DESC
LIMIT {max_rules:UInt32}`,
		strings.Join(selectExprs, ",\n    "),
		tableRef,
		strings.Join(groupExprs, ", "),
		itemsetSizeExpr,
		uniqHaving,
	)

	// Some ClickHouse servers reject the literal `toDateTime('…')` expression
	// that clickhouse-go renders by default for a `time.Time` bound to a
	// {window_start:DateTime64(3, 'UTC')} slot — error code 457. Pre-format as
	// the canonical `YYYY-MM-DD HH:MM:SS.mmm` string in UTC; the slot's type
	// parses it directly, and as UTC (the timestamp column's own zone)
	// whatever the server's or the session's time zone. Mirrors the same fix
	// in internal/worker/dataset/clickhouse.go.
	windowStart := time.Now().UTC().Add(-spec.AnalysisWindow).Format("2006-01-02 15:04:05.000")

	args := []any{
		clickhouse.Named("tenant", spec.TenantID),
		clickhouse.Named("action1", spec.Method),
		clickhouse.Named("action2", spec.TargetMethod),
		clickhouse.Named("window_start", windowStart),
		clickhouse.Named("min_num", uint64(spec.MinNumElInGroup)),
		clickhouse.Named("threshold", spec.ConversionThreshold),
		clickhouse.Named("max_size", uint32(spec.MaxItemsetSize)),
		clickhouse.Named("max_rules", uint32(spec.MaxNumRulesFlow)),
	}

	return query, args
}

// buildBlockCountSQL constructs the ONE exact follow-up count() query that
// computes the per-run metrics over the SAME (tenant, window,
// method IN(a1,a2)) slice the CUBE mined. It returns four scalars:
//
//	rows_total = count()                                          (rows_total)
//	num_action2 = countIf(method = action2)                       (base conversion numerator)
//	blocked    = countIf(<blocked_predicate>)                     (block prediction |blocked|)
//	blocked_t2 = countIf(<blocked_predicate> AND method = action2)(block prediction |blocked∩conv|)
//
// where <blocked_predicate> is the OR of each emitted rule's predicate
// conjunction, an `equal` as a bound comparison and a `missing` as
// dataset.MissingExpr:
//
//	( (ifNull(toString(e.f1), '') = {p0_f1:String}) AND (ifNull(toString(e.f2), '') IN ('', '[]')) )
//	OR ( (ifNull(toString(e.f3), '') = {p1_f3:String}) )
//	OR ...
//
// Conventions copied verbatim from buildSQL (column-name safety,
// parameterisation, window_start formatting):
//
//   - Column names (the LHS field) are STRING-INTERPOLATED (CH can't bind
//     them) but ONLY after passing dataset.ValidateColumnNames — the rule
//     predicate keys are a subset of spec.IncludedFields (cube emits only
//     equal predicates whose keys came from the CUBE GROUP BY), but we
//     re-validate them defensively here so a corrupted rule set can never
//     inject SQL.
//   - The match VALUE (RHS) is a clickhouse.Named bound parameter — NEVER
//     interpolated.
//   - The LHS uses dataset.ColumnExpr to fold NULL into the empty string
//     exactly like the mining query (buildSQL). A `missing` predicate is
//     dataset.MissingExpr (NULL, the empty string or "[]"), the same values
//     the engine treats as absent; no `equal` on the empty string is ever
//     rendered.
//   - window_start is the SAME pre-formatted YYYY-MM-DD HH:MM:SS.mmm UTC
//     string (some servers reject the toDateTime() wrapper — pinned by
//     TestBuildSQL_WindowStartIsFormattedString).
//
// If len(rules)==0 the OR predicate is omitted: blocked / blocked_t2
// degenerate to countIf(false)=0 (we emit the literal 0 so the column
// layout stays fixed at four scalars). rows_total / num_action2 are still
// counted, giving valid rows_total and base conversion with an empty block
// prediction.
//
// Cube emits ONLY equal and missing predicates (rowToRule), so each
// conjunction is a pure AND of those two — no OpIn handling is needed on
// this path (ECLAT, which can emit OpIn, uses the bitmap union instead and
// never reaches this query). Any other operator, or a field name that fails
// dataset.ValidateColumnNames, is an error: leaving the predicate out would
// widen its rule and overstate the blocked count.
func buildBlockCountSQL(database, table string, spec flowspec.FlowSpec, rules []rule.Rule) (string, []any, error) {
	args := []any{
		clickhouse.Named("tenant", spec.TenantID),
		clickhouse.Named("action1", spec.Method),
		clickhouse.Named("action2", spec.TargetMethod),
	}

	// blockedExpr is "0" when there are no rules (or none with predicates),
	// otherwise the OR-of-conjunctions. Bound params are appended in lock-
	// step (p<ruleIdx>_<field>).
	blockedExpr := "0"
	orParts := make([]string, 0, len(rules))
	for ri, rl := range rules {
		// Deterministic field order per conjunction so the generated SQL is
		// stable (testable) regardless of map iteration order.
		fieldNames := make([]string, 0, len(rl.Predicates))
		for f := range rl.Predicates {
			fieldNames = append(fieldNames, f)
		}
		sort.Strings(fieldNames)

		andParts := make([]string, 0, len(fieldNames))
		for _, f := range fieldNames {
			// Defensive re-validation: predicate keys should be a subset of
			// IncludedFields (already validated by Cube.Run), but never trust
			// an interpolated column name without checking.
			if err := dataset.ValidateColumnNames([]string{f}); err != nil {
				return "", nil, fmt.Errorf("rule %d: %w", ri, err)
			}
			p := rl.Predicates[f]
			switch p.Operator {
			case rule.OpEqual:
				paramName := fmt.Sprintf("p%d_%s", ri, f)
				andParts = append(andParts,
					fmt.Sprintf("(%s = {%s:String})", dataset.ColumnExpr(f), paramName))
				args = append(args, clickhouse.Named(paramName, p.Value))
			case rule.OpMissing:
				andParts = append(andParts, "("+dataset.MissingExpr(f)+")")
			default:
				return "", nil, fmt.Errorf("rule %d: operator %q on %s has no block-count form", ri, p.Operator, f)
			}
		}
		if len(andParts) == 0 {
			continue // predicate-less rule (defensive) contributes nothing
		}
		orParts = append(orParts, "("+strings.Join(andParts, " AND ")+")")
	}
	if len(orParts) > 0 {
		blockedExpr = strings.Join(orParts, "\n     OR ")
	}

	windowStart := time.Now().UTC().Add(-spec.AnalysisWindow).Format("2006-01-02 15:04:05.000")
	args = append(args, clickhouse.Named("window_start", windowStart))

	tableRef := fmt.Sprintf("%s.%s", database, table)
	query := fmt.Sprintf(`
SELECT
    count()                                                      AS rows_total,
    countIf(e.method = {action2:String})                        AS num_action2,
    countIf(%s)                                                  AS blocked,
    countIf((%s) AND e.method = {action2:String})               AS blocked_t2
FROM %s AS e
WHERE e.tenant_id = {tenant:String}
  AND e.method IN ({action1:String}, {action2:String})
  AND e.timestamp >= {window_start:DateTime64(3, 'UTC')}`,
		blockedExpr,
		blockedExpr,
		tableRef,
	)

	return query, args, nil
}

// rowToRule converts one CUBE result row to a rule.Rule.
//
// Inputs:
//   - fields:    the IncludedFields slice (positional with vals/groupings)
//   - vals:      stringified column values from the SELECT
//   - groupings: 0/1 flags from grouping(field_i); 1 means "this field is
//     rolled up and should NOT appear as a predicate"
//   - spec:      flow spec — provides Action, Priority, TenantID, Method, Name
//
// Every emitted predicate is `equal` or `missing` because Cube doesn't
// bucket — every non-rolled-up cell is a single raw value. A cell that means
// the field is missing (dataset.IsMissing: the empty string or "[]") becomes
// Predicate{Operator: missing} with no value, never an `equal` on the empty
// string. (Multi-value `in` predicates would require either pre-bucketing —
// which this strategy explicitly doesn't do — or a different aggregation
// strategy.)
func rowToRule(fields []string, vals []string, groupings []uint64, spec flowspec.FlowSpec, now time.Time) rule.Rule {
	preds := make(map[string]rule.Predicate, len(fields))
	descParts := make([]string, 0, len(fields))
	for i, f := range fields {
		if groupings[i] == 1 {
			continue // rolled up — not part of this group's itemset
		}
		if dataset.IsMissing(vals[i]) {
			preds[f] = rule.Predicate{Operator: rule.OpMissing}
			descParts = append(descParts, f+" missing")
			continue
		}
		preds[f] = rule.Predicate{
			Operator: rule.OpEqual,
			Value:    vals[i],
		}
		descParts = append(descParts, f+"="+vals[i])
	}
	exp := now.Add(spec.RuleLifespan)
	return rule.Rule{
		RuleType:       rule.RuleTypeAuto,
		Description:    "auto:" + spec.Name + "(cube) " + strings.Join(descParts, ", "),
		TenantID:       spec.TenantID,
		Method:         spec.Method,
		Predicates:     preds,
		Action:         spec.Action,
		Priority:       spec.Priority,
		Enabled:        true,
		ExpirationTime: &exp,
		// See the rule.Rule.SourceFlow doc. Carries the flow's name so the
		// cascade on flow removal is one statement.
		SourceFlow: spec.Name,
	}
}

// dedupPredicates keeps the first rule of every predicate set and drops the
// later ones, returning the kept rules and the number dropped. The empty
// string and "[]" are two CUBE groups but one `missing` predicate, so a field
// holding both yields two rows with the same predicates; the UPSERT identity
// includes the predicates, and one statement cannot write a row twice. The
// rows arrive strongest first (ORDER BY conversion, num_elements), so the
// strongest copy is kept; the block count covers both groups either way.
func dedupPredicates(rules []rule.Rule) ([]rule.Rule, int) {
	keep := dedupPredicateIndices(rules)
	return pick(rules, keep), len(rules) - len(keep)
}

// dedupPredicateIndices returns the indices of the rules dedupPredicates
// keeps, in order: the first rule of every predicate set.
func dedupPredicateIndices(rules []rule.Rule) []int {
	seen := make(map[string]struct{}, len(rules))
	keep := make([]int, 0, len(rules))
	for i, rl := range rules {
		// json.Marshal of a map sorts its keys, so equal sets give equal keys.
		key, err := json.Marshal(rl.Predicates)
		if err != nil {
			keep = append(keep, i) // cannot happen for string members
			continue
		}
		if _, dup := seen[string(key)]; dup {
			continue
		}
		seen[string(key)] = struct{}{}
		keep = append(keep, i)
	}
	return keep
}

// pick returns the elements of s at the indices keep, in that order. It
// keeps a rule and its stats paired through dedupPredicateIndices.
func pick[T any](s []T, keep []int) []T {
	out := make([]T, len(keep))
	for i, j := range keep {
		out[i] = s[j]
	}
	return out
}

// Compile-time check that buildSQL respects ValidateColumnNames' contract.
// (Called only as documentation; not exported.)
var _ = dataset.ValidateColumnNames

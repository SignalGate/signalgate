package cube

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

func baseSpec(included []string) flowspec.FlowSpec {
	return flowspec.FlowSpec{
		Name:                "cube_test",
		TenantID:            "acme",
		Method:              "login",
		TargetMethod:        "signup_verified",
		AnalysisWindow:      168 * time.Hour,
		IncludedFields:      included,
		MinNumElInGroup:     50,
		MaxItemsetSize:      4,
		MaxNumRulesFlow:     200,
		ConversionThreshold: 0.05,
		WallClockBudget:     5 * time.Minute,
		Schedule:            time.Hour,
		Action:              rule.ActionDryRunBlock,
		Priority:            50,
		Strategy:            flowspec.StrategyCube,
		RuleLifespan:        48 * time.Hour,
	}
}

// TestBuildSQL_Structure verifies that the generated SQL contains the
// load-bearing pieces in roughly the right order. Coarse but useful — it
// catches accidental drops of GROUP BY / HAVING clauses, and pins the
// action-mix conversion semantic (no CTE, no JOIN).
func TestBuildSQL_Structure(t *testing.T) {
	spec := baseSpec([]string{"gpu_renderer", "user_agent_platform", "timezone"})
	sql, args := buildSQL("signalgate", "events", spec)

	// Per-field SELECT — both the value and the grouping flag
	for _, f := range spec.IncludedFields {
		assert.Contains(t, sql, "ifNull(toString(e."+f+"), '')")
		assert.Contains(t, sql, "grouping(ifNull(toString(e."+f+"), '')) AS g_"+f)
	}

	// Aggregates: conversion = numAction2 / numAction1 (with nullIf guard
	// against div-by-zero when an all-target-action cluster appears).
	assert.Contains(t, sql, "count() AS num_elements")
	assert.Contains(t, sql, "countIf(e.method = {action2:String})")
	assert.Contains(t, sql, "nullIf(countIf(e.method = {action1:String}), 0)",
		"denominator must be numAction1 with NULL guard for all-target clusters")
	assert.Contains(t, sql, "AS conversion")
	// Reject the previous formula explicitly so a regression to
	// numAction2 / count() (sum-in-denominator) is loud.
	assert.NotContains(t, sql, "countIf(e.method = {action2:String}) / count()",
		"old action-mix denominator (sum) must not reappear")

	// WHERE: load BOTH Action1 and Action2 rows. No JOIN, no CTE.
	assert.Contains(t, sql, "method IN ({action1:String}, {action2:String})")
	assert.Contains(t, sql, "timestamp >= {window_start:DateTime64(3, 'UTC')}")

	// Action-mix invariants — these MUST stay false:
	assert.NotContains(t, sql, "WITH converters AS",
		"no converters CTE under action-mix semantic")
	assert.NotContains(t, sql, "LEFT JOIN",
		"no JOIN — action-mix doesn't link Action1 to Action2 per event")
	assert.NotContains(t, sql, "c.user_id",
		"no user_id linkage — action-mix is row-class based")

	// GROUP BY CUBE
	assert.Contains(t, sql, "GROUP BY CUBE(")

	// HAVING — all pushed-down filters
	assert.Contains(t, sql, "num_elements >= {min_num:UInt64}")
	assert.Contains(t, sql, "conversion < {threshold:Float64}")
	assert.Contains(t, sql, "BETWEEN 1 AND {max_size:UInt32}")

	// HAVING — "rolled-up fields must vary" constraint, one per field.
	// Drops pseudo-general rules (a rolled-up field that's actually constant).
	for _, f := range spec.IncludedFields {
		assert.Contains(t, sql,
			"(g_"+f+" = 0 OR uniqUpTo(1)(ifNull(toString(e."+f+"), '')) > 1)",
			"each field needs a rolled-up-must-vary HAVING predicate")
	}

	// ORDER BY and LIMIT for the rule cap
	assert.Contains(t, sql, "ORDER BY conversion ASC, num_elements DESC")
	assert.Contains(t, sql, "LIMIT {max_rules:UInt32}")

	// SETTINGS join_use_nulls is not needed without a JOIN.
	assert.NotContains(t, sql, "SETTINGS join_use_nulls",
		"no SETTINGS clause — there's no JOIN that would need it")

	// Args must include all named parameters used in the SQL.
	require.Len(t, args, 8)
}

// TestBuildSQL_ItemsetSizeFormula: the BETWEEN clause must compute itemset
// size as (N - sum(g_field)). Easy to break with off-by-one.
func TestBuildSQL_ItemsetSizeFormula(t *testing.T) {
	spec := baseSpec([]string{"a", "b", "c"})
	sql, _ := buildSQL("signalgate", "events", spec)
	// (3 - (g_a + g_b + g_c)) BETWEEN 1 AND {max_size...}
	assert.Contains(t, sql, "(3 - (g_a + g_b + g_c)) BETWEEN 1 AND")
}

// TestBuildSQL_RolledUpMustVary pins the exact per-field "rolled-up fields
// must vary" HAVING predicate that prunes pseudo-general rules. For a
// rolled-up field (g_<f> = 1) the matched rows must span ≥2 distinct values;
// for an active field (g_<f> = 0) the constraint is vacuous.
//
// The constraint is HAVING-only — it adds NO bind parameter and NO SELECT
// column, so the scanner column layout (2N+2) and the args length (8) are
// unchanged. Both invariants are asserted here so a regression that smuggles
// the uniq aggregate into SELECT (breaking the scanner) fails loudly.
func TestBuildSQL_RolledUpMustVary(t *testing.T) {
	spec := baseSpec([]string{"timezone", "gpu_renderer"})
	sql, args := buildSQL("signalgate", "events", spec)

	assert.Contains(t, sql,
		"(g_timezone = 0 OR uniqUpTo(1)(ifNull(toString(e.timezone), '')) > 1)")
	assert.Contains(t, sql,
		"(g_gpu_renderer = 0 OR uniqUpTo(1)(ifNull(toString(e.gpu_renderer), '')) > 1)")

	// Uses the cheap short-circuiting aggregate, not a full uniq().
	assert.Contains(t, sql, "uniqUpTo(1)(")
	assert.NotContains(t, sql, "uniqExact(")

	// No new bind params (constraint is literals + column exprs only).
	require.Len(t, args, 8)

	// The uniq aggregate is HAVING-only; it must NOT appear in the SELECT
	// projection (which would add a column the cube.go scanner doesn't read).
	// The SELECT list ends at "AS conversion"; everything after the first
	// "GROUP BY" is post-projection.
	selectPart := sql[:strings.Index(sql, "GROUP BY CUBE(")]
	assert.NotContains(t, selectPart, "uniqUpTo",
		"uniqUpTo must live in HAVING, not SELECT — scanner reads 2N+2 columns")
}

// TestBuildSQL_RolledUpMustVaryBelowMaxItemsetSize pins where the
// constraint applies: a set of max_itemset_size fields skips it, since no
// emittable set groups on the constant field beyond it, and every other set
// needs every rolled-up field to vary. The comparison reuses the max_size
// parameter, so the args stay at 8.
func TestBuildSQL_RolledUpMustVaryBelowMaxItemsetSize(t *testing.T) {
	spec := baseSpec([]string{"timezone", "gpu_renderer"})
	sql, args := buildSQL("signalgate", "events", spec)
	flat := strings.Join(strings.Fields(sql), " ")

	assert.Contains(t, flat,
		"AND (2 - (g_timezone + g_gpu_renderer)) BETWEEN 1 AND {max_size:UInt32} "+
			"AND ((2 - (g_timezone + g_gpu_renderer)) = {max_size:UInt32} "+
			"OR ((g_timezone = 0 OR uniqUpTo(1)(ifNull(toString(e.timezone), '')) > 1) "+
			"AND (g_gpu_renderer = 0 OR uniqUpTo(1)(ifNull(toString(e.gpu_renderer), '')) > 1))) "+
			"ORDER BY")
	require.Len(t, args, 8)
}

// TestBuildSQL_DatabaseAndTable: the table reference appears in the
// main FROM clause. (Previously also in a converters CTE; the CTE was
// removed when we switched to the action-mix semantic — both Action1
// and Action2 rows now come from one query against the same table.)
func TestBuildSQL_DatabaseAndTable(t *testing.T) {
	spec := baseSpec([]string{"f1"})
	sql, _ := buildSQL("custom_db", "custom_table", spec)
	assert.Equal(t, 1, strings.Count(sql, "custom_db.custom_table"))
}

// TestBuildSQL_WindowStartIsFormattedString: regression for a DateTime64
// parsing bug. The driver was serialising time.Time as the literal
// expression `toDateTime('…')` (33 bytes) when bound to a
// {window_start:DateTime64(3, 'UTC')} slot. Some ClickHouse servers reject it with
// code 457, while others tolerate the wrapper, so the bug depends on the
// server. Fix: pre-format as `YYYY-MM-DD HH:MM:SS.mmm` UTC and bind the
// string. This test pins the contract: the bound value MUST be a string in
// that exact shape and MUST NOT contain "toDateTime".
func TestBuildSQL_WindowStartIsFormattedString(t *testing.T) {
	spec := baseSpec([]string{"gpu_renderer"})
	_, args := buildSQL("signalgate", "events", spec)

	var found bool
	for _, a := range args {
		nv, ok := a.(driver.NamedValue)
		if !ok || nv.Name != "window_start" {
			continue
		}
		found = true

		s, ok := nv.Value.(string)
		require.True(t, ok, "window_start must be bound as string, not %T", nv.Value)

		shape := regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}$`)
		assert.Regexp(t, shape, s,
			"window_start must be YYYY-MM-DD HH:MM:SS.mmm")
		assert.NotContains(t, s, "toDateTime",
			"window_start must NOT contain toDateTime() wrapper (some servers reject it)")
	}
	require.True(t, found, "window_start named parameter must be present")
}

// TestBuildSQL_OneField: the smallest non-empty case still produces valid
// shape (one grouping flag, GROUP BY CUBE with one expression).
func TestBuildSQL_OneField(t *testing.T) {
	spec := baseSpec([]string{"only_field"})
	sql, args := buildSQL("signalgate", "events", spec)
	assert.Contains(t, sql, "GROUP BY CUBE(ifNull(toString(e.only_field), ''))")
	assert.Contains(t, sql, "(1 - (g_only_field)) BETWEEN 1 AND")
	require.Len(t, args, 8)
}

// TestRowToRule_FullItemset: no field rolled up → every field becomes an
// `equal` predicate.
func TestRowToRule_FullItemset(t *testing.T) {
	fields := []string{"gpu_renderer", "user_agent_platform"}
	vals := []string{"Apple M1", "Mac"}
	groupings := []uint64{0, 0}
	spec := baseSpec(fields)
	now := time.Now()

	rl := rowToRule(fields, vals, groupings, spec, now)

	require.Len(t, rl.Predicates, 2)
	assert.Equal(t, rule.OpEqual, rl.Predicates["gpu_renderer"].Operator)
	assert.Equal(t, "Apple M1", rl.Predicates["gpu_renderer"].Value)
	assert.Equal(t, rule.OpEqual, rl.Predicates["user_agent_platform"].Operator)
	assert.Equal(t, "Mac", rl.Predicates["user_agent_platform"].Value)
	assert.Equal(t, rule.RuleTypeAuto, rl.RuleType)
	assert.Equal(t, rule.ActionDryRunBlock, rl.Action)
	assert.Equal(t, "acme", rl.TenantID)
	assert.True(t, rl.Enabled)
	assert.Contains(t, rl.Description, "(cube)")

	// Lifespan: ExpirationTime must be exactly now + RuleLifespan.
	require.NotNil(t, rl.ExpirationTime)
	assert.Equal(t, now.Add(spec.RuleLifespan), *rl.ExpirationTime)

	// SourceFlow: the emitted rule must carry the spec's name so the
	// store layer's UPSERT and cascade-delete keys correctly.
	assert.Equal(t, spec.Name, rl.SourceFlow,
		"SourceFlow must equal spec.Name for cascade-delete to work")
}

// TestRowToRule_PartialRollup: one field rolled up → only the other
// becomes a predicate. This is the common CUBE row shape.
func TestRowToRule_PartialRollup(t *testing.T) {
	fields := []string{"gpu_renderer", "user_agent_platform", "timezone"}
	vals := []string{"Mesa Intel", "Win", ""} // timezone rolled up — value irrelevant
	groupings := []uint64{0, 0, 1}
	spec := baseSpec(fields)

	rl := rowToRule(fields, vals, groupings, spec, time.Now())

	require.Len(t, rl.Predicates, 2, "rolled-up fields should not produce predicates")
	assert.Contains(t, rl.Predicates, "gpu_renderer")
	assert.Contains(t, rl.Predicates, "user_agent_platform")
	assert.NotContains(t, rl.Predicates, "timezone")
}

// TestRowToRule_AllRolledUp: every field rolled up → empty predicate set.
// HAVING (... BETWEEN 1 AND ...) should prevent CH from returning this row,
// but rowToRule itself doesn't error — it just produces a predicate-less rule.
// (The runner's dedupMinimal would drop such a rule if it ever arrived.)
func TestRowToRule_AllRolledUp(t *testing.T) {
	fields := []string{"a", "b"}
	rl := rowToRule(fields, []string{"", ""}, []uint64{1, 1}, baseSpec(fields), time.Now())
	assert.Len(t, rl.Predicates, 0)
}

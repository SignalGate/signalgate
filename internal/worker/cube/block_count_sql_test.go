package cube

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// ruleWithPreds builds a rule.Rule with the given equal predicates (the
// shape cube emits). Used to drive buildBlockCountSQL fixtures.
func ruleWithPreds(preds map[string]string) rule.Rule {
	m := make(map[string]rule.Predicate, len(preds))
	for f, v := range preds {
		m[f] = rule.Predicate{Operator: rule.OpEqual, Value: v}
	}
	return rule.Rule{Predicates: m}
}

// namedValue extracts the clickhouse.Named bound param value by name from the
// args slice. Returns (value, true) if present.
func namedValue(args []any, name string) (any, bool) {
	for _, a := range args {
		if nv, ok := a.(driver.NamedValue); ok && nv.Name == name {
			return nv.Value, true
		}
	}
	return nil, false
}

// TestBuildBlockCountSQL_Structure pins the follow-up count-query shape:
//   - the four count/countIf scalars;
//   - the OR-of-conjunctions blocked predicate;
//   - field LHS uses ifNull(toString(e.<f>), ”);
//   - match VALUES are bound params (clickhouse.Named), NEVER interpolated;
//   - same (tenant, action1, action2, window_start) slice as buildSQL;
//   - window_start is the formatted UTC string (no toDateTime wrapper).
func TestBuildBlockCountSQL_Structure(t *testing.T) {
	spec := baseSpec([]string{"gpu_renderer", "timezone"})
	rules := []rule.Rule{
		ruleWithPreds(map[string]string{"gpu_renderer": "Mesa Intel", "timezone": "UTC"}),
		ruleWithPreds(map[string]string{"timezone": "PST"}),
	}
	sql, args, err := buildBlockCountSQL("signalgate", "events", spec, rules)
	require.NoError(t, err)

	// The four count/countIf scalars.
	assert.Contains(t, sql, "count()", "rows_total")
	assert.Contains(t, sql, "AS rows_total")
	assert.Contains(t, sql, "countIf(e.method = {action2:String})")
	assert.Contains(t, sql, "AS num_action2")
	assert.Contains(t, sql, "AS blocked")
	assert.Contains(t, sql, "AS blocked_t2")
	// blocked_t2 = blocked-predicate AND target.
	assert.Contains(t, sql, "AND e.method = {action2:String}")

	// Same slice WHERE clause as the mining query.
	assert.Contains(t, sql, "e.tenant_id = {tenant:String}")
	assert.Contains(t, sql, "e.method IN ({action1:String}, {action2:String})")
	assert.Contains(t, sql, "e.timestamp >= {window_start:DateTime64(3, 'UTC')}")
	assert.Equal(t, 1, strings.Count(sql, "signalgate.events"))

	// OR-of-conjunctions: rule 0 is a 2-field AND, rule 1 is a 1-field
	// conjunction, joined by OR. Field order within a conjunction is sorted.
	assert.Contains(t, sql,
		"(ifNull(toString(e.gpu_renderer), '') = {p0_gpu_renderer:String}) AND (ifNull(toString(e.timezone), '') = {p0_timezone:String})")
	assert.Contains(t, sql, "(ifNull(toString(e.timezone), '') = {p1_timezone:String})")
	assert.Contains(t, sql, " OR ", "rules joined by OR")

	// Match values are BOUND params, never interpolated into the SQL string.
	assert.NotContains(t, sql, "Mesa Intel", "rule values must be bound, not interpolated")
	assert.NotContains(t, sql, "'PST'")
	v, ok := namedValue(args, "p0_gpu_renderer")
	require.True(t, ok, "p0_gpu_renderer bound param must exist")
	assert.Equal(t, "Mesa Intel", v)
	v, ok = namedValue(args, "p0_timezone")
	require.True(t, ok)
	assert.Equal(t, "UTC", v)
	v, ok = namedValue(args, "p1_timezone")
	require.True(t, ok)
	assert.Equal(t, "PST", v)

	// tenant / action1 / action2 named params present.
	tv, ok := namedValue(args, "tenant")
	require.True(t, ok)
	assert.Equal(t, "acme", tv)
	_, ok = namedValue(args, "action1")
	require.True(t, ok)
	_, ok = namedValue(args, "action2")
	require.True(t, ok)
}

// TestBuildBlockCountSQL_WindowStartIsFormattedString mirrors the mining
// query's rule (some servers reject toDateTime() wrappers): window_start must
// be bound as a YYYY-MM-DD HH:MM:SS.mmm UTC string, NOT a toDateTime literal.
func TestBuildBlockCountSQL_WindowStartIsFormattedString(t *testing.T) {
	spec := baseSpec([]string{"gpu_renderer"})
	rules := []rule.Rule{ruleWithPreds(map[string]string{"gpu_renderer": "X"})}
	_, args, err := buildBlockCountSQL("signalgate", "events", spec, rules)
	require.NoError(t, err)

	v, ok := namedValue(args, "window_start")
	require.True(t, ok, "window_start named param must be present")
	s, ok := v.(string)
	require.True(t, ok, "window_start must be a string, not %T", v)
	shape := regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}$`)
	assert.Regexp(t, shape, s, "window_start must be YYYY-MM-DD HH:MM:SS.mmm")
	assert.NotContains(t, s, "toDateTime")
}

// TestBuildBlockCountSQL_EmptyRules pins the len(rules)==0 path: NO OR
// predicate, blocked literal 0, but rows_total / num_action2 still
// counted. No p<idx>_ bound params are emitted.
func TestBuildBlockCountSQL_EmptyRules(t *testing.T) {
	spec := baseSpec([]string{"gpu_renderer"})
	sql, args, err := buildBlockCountSQL("signalgate", "events", spec, nil)
	require.NoError(t, err)

	// blocked / blocked_t2 degenerate to literal 0.
	assert.Contains(t, sql, "countIf(0)", "no-rules path counts countIf(0) = 0")
	assert.Contains(t, sql, "AS blocked")
	assert.Contains(t, sql, "AS blocked_t2")
	// rows_total / num_action2 still present.
	assert.Contains(t, sql, "count()")
	assert.Contains(t, sql, "countIf(e.method = {action2:String})")
	// No OR-of-conjunctions predicate at all.
	assert.NotContains(t, sql, "ifNull(toString(e.gpu_renderer)")

	// No predicate bound params (only tenant/action1/action2/window_start).
	for _, a := range args {
		if nv, ok := a.(driver.NamedValue); ok {
			assert.NotContains(t, nv.Name, "p0_", "no rule-predicate params on the empty path")
		}
	}
	// The four slice params are still present.
	for _, name := range []string{"tenant", "action1", "action2", "window_start"} {
		_, ok := namedValue(args, name)
		assert.True(t, ok, "slice param %q must be present even with no rules", name)
	}
}

// TestBuildBlockCountSQL_HighRuleCountOverflowsDefaultMaxQuerySize is the
// regression guard for the `code: 62 ... Max query size exceeded` abort of a
// flow that mines many rules. It reconstructs such a high-rule-count flow —
// max_num_rules_flow (default 200) rules, each an AND of ~20 field
// equalities — and proves:
//
//   - the generated query is still well-formed (four scalars, blockedExpr
//     embedded TWICE, every match value BOUND, never interpolated);
//   - its text length exceeds ClickHouse's 256 KiB default max_query_size,
//     which is precisely why the query aborted server-side before the fix.
//
// The fix does NOT shrink this query (chunking would double-count, capping
// rules would under-count `blocked`); it raises the ClickHouse parser limits
// on the worker's read connection (internal/worker/dataset:
// buildClickHouseOptions).
// This test documents the TEXT overflow (code: 62) so nobody "optimises" the
// connection setting away without re-introducing the abort.
//
// NOTE: executing this same query against a real server revealed a SECOND
// wall — max_ast_elements (code: 168) — that a text-length check cannot see;
// that's why buildClickHouseOptions raises max_ast_elements too, and why the
// end-to-end check needs a live server, not this unit test. See
// TestBuildClickHouseOptions_ParserLimits for the setting assertion.
func TestBuildBlockCountSQL_HighRuleCountOverflowsDefaultMaxQuerySize(t *testing.T) {
	const (
		numRules       = 200 // == default max_num_rules_flow
		predsPerRule   = 20  // ~ real flow's field predicate count
		sentinelValue  = "SENTINEL_MUST_BE_BOUND_NOT_INTERPOLATED"
		defaultMaxSize = 256 * 1024 // ClickHouse default max_query_size (bytes)
	)

	// 20 realistic-length, valid-identifier field names. Length matters: the
	// per-predicate SQL cost scales with the field name, and these mirror the
	// real flow's fingerprint columns closely enough to reproduce the overflow.
	fields := make([]string, predsPerRule)
	for i := range fields {
		fields[i] = fmt.Sprintf("included_field_%02d", i)
	}

	rules := make([]rule.Rule, numRules)
	for ri := range rules {
		preds := make(map[string]string, predsPerRule)
		for _, f := range fields {
			// Distinct per (rule, field) so the bound param map is realistic;
			// the VALUE never appears in SQL (it's a {p<ri>_<f>:String} param).
			preds[f] = fmt.Sprintf("%s_r%d_%s", sentinelValue, ri, f)
		}
		rules[ri] = ruleWithPreds(preds)
	}

	spec := baseSpec(fields)
	sql, args, err := buildBlockCountSQL("signalgate", "events", spec, rules)
	require.NoError(t, err)

	// Well-formed: the four scalar columns survive at scale.
	assert.Contains(t, sql, "count()", "rows_total")
	assert.Contains(t, sql, "AS rows_total")
	assert.Contains(t, sql, "AS num_action2")
	assert.Contains(t, sql, "AS blocked")
	assert.Contains(t, sql, "AS blocked_t2")
	assert.Equal(t, 1, strings.Count(sql, "signalgate.events"))

	// blockedExpr is embedded TWICE (once for `blocked`, once for `blocked_t2`)
	// — that doubling is half of why the text overflows. Any single rule's
	// param therefore appears exactly twice in the SQL.
	assert.Equal(t, 2, strings.Count(sql, "{p0_included_field_00:String}"),
		"blockedExpr must be embedded twice (blocked + blocked_t2)")
	assert.Equal(t, 2, strings.Count(sql, fmt.Sprintf("{p%d_included_field_19:String}", numRules-1)),
		"the last rule's last predicate must also appear in both embeds")

	// Every match VALUE is a bound param — the sentinel must NEVER be
	// interpolated into the SQL text, even at 200×20 predicates.
	assert.NotContains(t, sql, sentinelValue,
		"rule values must be bound params, never interpolated (SQL-injection safety at scale)")

	// Bound param accounting: tenant + action1 + action2 + window_start = 4
	// slice params, plus one per (rule, field) predicate.
	assert.Len(t, args, 4+numRules*predsPerRule)

	// THE OVERFLOW: the generated query text exceeds ClickHouse's 256 KiB
	// default max_query_size. This is the exact condition that produced
	// `code: 62 ... Max query size exceeded` and aborted the metrics query. The
	// connection-level max_query_size raise (32 MiB) is what lets this parse.
	t.Logf("high-rule-count block-count query length = %d bytes (default max_query_size = %d)",
		len(sql), defaultMaxSize)
	assert.Greater(t, len(sql), defaultMaxSize,
		"a 200-rule/20-field block-count query must exceed the 256 KiB default that triggered code: 62")
}

// TestBuildBlockCountSQL_SingleRuleNoOr pins that a single rule produces a
// conjunction with NO surrounding OR (one disjunct).
func TestBuildBlockCountSQL_SingleRuleNoOr(t *testing.T) {
	spec := baseSpec([]string{"gpu_renderer", "timezone"})
	rules := []rule.Rule{
		ruleWithPreds(map[string]string{"gpu_renderer": "Mesa", "timezone": "UTC"}),
	}
	sql, _, err := buildBlockCountSQL("signalgate", "events", spec, rules)
	require.NoError(t, err)

	// The single conjunction appears; no inter-rule OR.
	assert.Contains(t, sql,
		"(ifNull(toString(e.gpu_renderer), '') = {p0_gpu_renderer:String}) AND (ifNull(toString(e.timezone), '') = {p0_timezone:String})")
	// "\n     OR " is the inter-rule joiner; with one rule it must not appear.
	assert.NotContains(t, sql, "\n     OR ", "single rule has no inter-rule OR joiner")
}

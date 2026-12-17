package cube

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	fieldtable "github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// TestRowToRule_MissingCellsBecomeMissing: a grouped cell that reads as the
// empty string (NULL or an empty String) or "[]" (an empty array) becomes a
// `missing` predicate with no value, stored as {"operator":"missing"};
// never an `equal` on the empty string.
func TestRowToRule_MissingCellsBecomeMissing(t *testing.T) {
	fields := []string{"gpu_max_texture_size", "gpu_renderer", "gpu_vendor", "timezone"}
	vals := []string{"", "[]", "Google Inc. (Apple)", ""}
	groupings := []uint64{0, 0, 0, 1} // timezone rolled up
	rl := rowToRule(fields, vals, groupings, baseSpec(fields), time.Now())

	assert.Equal(t, map[string]rule.Predicate{
		"gpu_max_texture_size": {Operator: rule.OpMissing},
		"gpu_renderer":         {Operator: rule.OpMissing},
		"gpu_vendor":           {Operator: rule.OpEqual, Value: "Google Inc. (Apple)"},
	}, rl.Predicates)
	b, err := json.Marshal(rl.Predicates)
	require.NoError(t, err)
	assert.JSONEq(t, `{"gpu_max_texture_size":{"operator":"missing"},"gpu_renderer":{"operator":"missing"},`+
		`"gpu_vendor":{"operator":"equal","value":"Google Inc. (Apple)"}}`, string(b))
	assert.Contains(t, rl.Description, "gpu_renderer missing")
	require.NoError(t, rule.ValidateRule(&rl, fieldtable.IsPredicateField),
		"the rule passes the engine's load check (no equal on the empty string)")
}

// TestBuildBlockCountSQL_RendersMissing: a `missing` predicate is the
// missing test on the same expression as the mining query, with no bound
// parameter; an `equal` stays a bound comparison; no comparison with the
// empty string is rendered.
func TestBuildBlockCountSQL_RendersMissing(t *testing.T) {
	spec := baseSpec([]string{"gpu_renderer", "gpu_vendor"})
	rules := []rule.Rule{{Predicates: map[string]rule.Predicate{
		"gpu_renderer": {Operator: rule.OpMissing},
		"gpu_vendor":   {Operator: rule.OpEqual, Value: "Google Inc. (Apple)"},
	}}}
	sql, args, err := buildBlockCountSQL("signalgate", "events", spec, rules)
	require.NoError(t, err)

	assert.Contains(t, sql,
		"((ifNull(toString(e.gpu_renderer), '') IN ('', '[]')) AND (ifNull(toString(e.gpu_vendor), '') = {p0_gpu_vendor:String}))")
	assert.NotContains(t, sql, "= ''")
	_, ok := namedValue(args, "p0_gpu_renderer")
	assert.False(t, ok, "a missing predicate binds no value")
	v, ok := namedValue(args, "p0_gpu_vendor")
	require.True(t, ok)
	assert.Equal(t, "Google Inc. (Apple)", v)
	assert.Equal(t, 2, strings.Count(sql, "IN ('', '[]')"), "the blocked predicate appears in blocked and blocked_t2")
}

// TestBuildBlockCountSQL_RefusesWhatItCannotRender: an operator the block
// count has no form for, or a field name that is not a plain identifier, is
// an error; leaving the predicate out would widen its rule and overstate
// the blocked count.
func TestBuildBlockCountSQL_RefusesWhatItCannotRender(t *testing.T) {
	spec := baseSpec([]string{"gpu_renderer"})
	for _, op := range []rule.Operator{rule.OpIn, rule.OpPrefix, rule.OpRegex, rule.OpMask, rule.OpGT, rule.OpLT, "foo"} {
		rules := []rule.Rule{{Predicates: map[string]rule.Predicate{
			"gpu_vendor":   {Operator: rule.OpEqual, Value: "x"},
			"gpu_renderer": {Operator: op, Value: `["a"]`},
		}}}
		_, _, err := buildBlockCountSQL("signalgate", "events", spec, rules)
		assert.Error(t, err, "operator %s", op)
	}
	rules := []rule.Rule{{Predicates: map[string]rule.Predicate{
		"gpu_vendor; DROP TABLE x": {Operator: rule.OpEqual, Value: "x"},
	}}}
	_, _, err := buildBlockCountSQL("signalgate", "events", spec, rules)
	assert.Error(t, err)
}

// TestDedupPredicates_KeepsTheFirstOfEachSet: the empty string and "[]" are
// two CUBE groups but one `missing` predicate; the later copy is dropped (the
// rows arrive strongest first) and distinct sets are kept in order.
func TestDedupPredicates_KeepsTheFirstOfEachSet(t *testing.T) {
	fields := []string{"gpu_renderer", "gpu_vendor"}
	spec := baseSpec(fields)
	now := time.Now()
	rows := []struct {
		vals []string
		desc string
	}{
		{[]string{"", "Apple"}, "first"},
		{[]string{"Mesa", "Apple"}, "other"},
		{[]string{"[]", "Apple"}, "repeat"},
	}
	var rules []rule.Rule
	for _, r := range rows {
		rl := rowToRule(fields, r.vals, []uint64{0, 0}, spec, now)
		rl.Description = r.desc
		rules = append(rules, rl)
	}

	kept, dropped := dedupPredicates(rules)
	assert.Equal(t, 1, dropped)
	require.Len(t, kept, 2)
	assert.Equal(t, "first", kept[0].Description)
	assert.Equal(t, "other", kept[1].Description)
}

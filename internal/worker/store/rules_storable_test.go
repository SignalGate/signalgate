package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
)

// randHex returns n random hex characters. Postgres compresses large values
// with an LZ scheme that finds nothing to shorten in them, so a value built
// from them keeps its full size.
func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, (n+1)/2)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)[:n]
}

func randHexValues(t *testing.T, count, n int) []string {
	t.Helper()
	out := make([]string, count)
	for i := range out {
		out[i] = randHex(t, n)
	}
	return out
}

func mustInValue(t *testing.T, values ...string) string {
	t.Helper()
	v, err := rule.FormatInValues(values)
	require.NoError(t, err)
	return v
}

func equalPred(v string) rule.Predicate { return rule.Predicate{Operator: rule.OpEqual, Value: v} }

// storedRows returns predicates (as text) and description of every live
// auto rule of the tenant, per source flow; a source flow with two rows
// fails the test.
func storedRows(t *testing.T, pool *pgxpool.Pool, tenant string) map[string][2]string {
	t.Helper()
	rows, err := pool.Query(t.Context(), `
SELECT source_flow, predicates::text, description FROM rules
 WHERE rule_type = 'auto' AND tenant_id = $1 AND deleted_at IS NULL`, tenant)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string][2]string{}
	for rows.Next() {
		var flow, preds, desc string
		require.NoError(t, rows.Scan(&flow, &preds, &desc))
		_, dup := out[flow]
		require.False(t, dup, "source flow %s has two rows", flow)
		out[flow] = [2]string{preds, desc}
	}
	require.NoError(t, rows.Err())
	return out
}

// TestUpsertAutoRules_DropsRulesPostgresCannotStore puts every value class
// Postgres refuses into one batch next to valid rules. Each class failed the
// whole INSERT … ON CONFLICT before the write-time check knew about it, so
// one client-chosen value (a NUL or invalid UTF-8 in a GPU renderer) made
// every run of the flow write nothing. Now each such rule is dropped whole
// and counted as unstorable, and the valid rules are written. Long values
// (a renderer of a few kilobytes, a large `in` bucket of random hashes) are
// written: the identity index holds the predicates' digest, so their size
// no longer matters. A NUL inside an `in` element is storable (the value is
// JSON text, the NUL is the escape \u0000 there), and a description is free
// text that is cleaned rather than a reason to drop the rule.
func TestUpsertAutoRules_DropsRulesPostgresCannotStore(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	const tenant = "unstorable-tenant"
	spec := flowFor(t, pool, tenant, "unstorable-flow", "signup")
	exp := time.Now().Add(time.Hour)
	mk := func(flow, desc string, preds map[string]rule.Predicate) rule.Rule {
		return rule.Rule{Description: desc, Predicates: preds, Action: rule.ActionBlock,
			Priority: 50, ExpirationTime: &exp, SourceFlow: flow}
	}

	nulIn := mustInValue(t, "Farm\x00GPU", "Other GPU")
	rules := []rule.Rule{
		mk("valid", "auto:unstorable-flow gpu_vendor=Apple",
			map[string]rule.Predicate{"gpu_vendor": equalPred("Apple")}),
		mk("nul_equal", "auto:unstorable-flow gpu_renderer=Farm\x00GPU",
			map[string]rule.Predicate{"gpu_renderer": equalPred("Farm\x00GPU")}),
		mk("nul_field", "auto:unstorable-flow nul field",
			map[string]rule.Predicate{"gpu_\x00renderer": equalPred("x")}),
		mk("invalid_utf8_equal", "auto:unstorable-flow gpu_renderer=Farm\xffGPU",
			map[string]rule.Predicate{"gpu_renderer": equalPred("Farm\xffGPU")}),
		mk("long_equal", "auto:unstorable-flow gpu_renderer=<3000 characters>",
			map[string]rule.Predicate{"gpu_renderer": equalPred(randHex(t, 3000))}),
		mk("large_in", "auto:unstorable-flow canvas_fingerprint_hash in [150 values]",
			map[string]rule.Predicate{"canvas_fingerprint_hash": {Operator: rule.OpIn,
				Value: mustInValue(t, randHexValues(t, 150, 16)...)}}),
		mk("nul_inside_in", "auto:unstorable-flow gpu_renderer in [2 values: Farm\x00GPU..Other GPU]",
			map[string]rule.Predicate{"gpu_renderer": {Operator: rule.OpIn, Value: nulIn},
				"gpu_vendor": equalPred("Farm Vendor")}),
		mk("bad_description", "auto:unstorable-flow gpu_vendor=A\x00B\xffC",
			map[string]rule.Predicate{"gpu_vendor": equalPred("Intel")}),
	}
	wantWritten := map[string]bool{"valid": true, "long_equal": true, "large_in": true,
		"nul_inside_in": true, "bad_description": true}
	for _, rl := range rules {
		require.NoError(t, rule.ValidateRule(&rl, nil), "%s passes the shared validation", rl.SourceFlow)
	}
	// A NUL in a field name is no field of the field table, so the
	// write-time check drops that rule as unknown_field before the storable
	// check, which refuses it on its own as well.
	require.Equal(t, "nul_field", rules[2].SourceFlow)
	assert.Equal(t, rule.ReasonUnknownField, rule.ReasonOf(rule.ValidateRule(&rules[2], fields.IsPredicateField)))
	assert.Error(t, storable(&rules[2]), "a NUL in a field name is unstorable")

	before := obs.M.RulesRejected.Get(tenant, spec.Name, "unstorable")
	beforeUnknown := obs.M.RulesRejected.Get(tenant, spec.Name, string(rule.ReasonUnknownField))
	require.NoError(t, r.UpsertAutoRules(t.Context(), spec, rules), "unstorable rules must not fail the batch")
	assert.Equal(t, before+uint64(len(rules)-len(wantWritten)-1),
		obs.M.RulesRejected.Get(tenant, spec.Name, "unstorable"))
	assert.Equal(t, beforeUnknown+1, obs.M.RulesRejected.Get(tenant, spec.Name, string(rule.ReasonUnknownField)),
		"the NUL field name is dropped by the field check")

	stored := storedRows(t, pool, tenant)
	for _, rl := range rules {
		_, got := stored[rl.SourceFlow]
		assert.Equal(t, wantWritten[rl.SourceFlow], got, "%s written", rl.SourceFlow)
	}
	assert.Len(t, stored, len(wantWritten))

	// The `in` value with a NUL element is stored byte for byte and still
	// parses to the mined raw value.
	var inStored map[string]rule.Predicate
	require.NoError(t, json.Unmarshal([]byte(stored["nul_inside_in"][0]), &inStored))
	assert.Equal(t, nulIn, inStored["gpu_renderer"].Value)
	vals, err := rule.ParseInValues(inStored["gpu_renderer"].Value)
	require.NoError(t, err)
	assert.Equal(t, []string{"Farm\x00GPU", "Other GPU"}, vals)

	// Descriptions are storable text: NUL and invalid UTF-8 became U+FFFD.
	assert.Equal(t, "auto:unstorable-flow gpu_renderer in [2 values: Farm\uFFFDGPU..Other GPU]", stored["nul_inside_in"][1])
	assert.Equal(t, "auto:unstorable-flow gpu_vendor=A\uFFFDB\uFFFDC", stored["bad_description"][1])
	assert.Equal(t, "auto:unstorable-flow gpu_vendor=Apple", stored["valid"][1])
	assert.Contains(t, rules[6].Description, "\x00", "the caller's rules are not changed")
	assert.Contains(t, rules[7].Description, "\x00", "the caller's rules are not changed")
}

// longShapes are predicate shapes whose size used to be bounded by the
// B-tree entry limit (2704 bytes) of an identity index over the predicates
// themselves: one long value, one `in` over a bucket, CUBE's maximum of 8
// fields, and 50 short predicates (the max_itemset_size bound). Everything
// but the one long value is fixed, so two calls with long values that
// differ in one byte give predicate sets that differ in that byte only.
func longShapes() []struct {
	name  string
	preds func(long string) map[string]rule.Predicate
} {
	filler := func(i int) string { return fmt.Sprintf("%016x", uint64(i)*0x9e3779b97f4a7c15) }
	return []struct {
		name  string
		preds func(long string) map[string]rule.Predicate
	}{
		{"one_equal", func(long string) map[string]rule.Predicate {
			return map[string]rule.Predicate{"gpu_renderer": equalPred(long)}
		}},
		{"one_in", func(long string) map[string]rule.Predicate {
			var vals []string
			for i := range 40 {
				vals = append(vals, filler(i))
			}
			v, err := rule.FormatInValues(append(vals, long))
			if err != nil {
				panic(err)
			}
			return map[string]rule.Predicate{"canvas_fingerprint_hash": {Operator: rule.OpIn, Value: v}}
		}},
		{"eight_fields", func(long string) map[string]rule.Predicate {
			p := map[string]rule.Predicate{}
			for i := range 7 {
				p[fmt.Sprintf("field_%d", i)] = equalPred(filler(i) + filler(i+100))
			}
			p["field_7"] = equalPred(long)
			return p
		}},
		{"fifty_small", func(long string) map[string]rule.Predicate {
			p := map[string]rule.Predicate{}
			for i := range 49 {
				if i%2 == 0 {
					p[fmt.Sprintf("f%02d", i)] = rule.Predicate{Operator: rule.OpMissing}
				} else {
					p[fmt.Sprintf("f%02d", i)] = equalPred(filler(i)[:2])
				}
			}
			p["f49"] = equalPred(long)
			return p
		}},
	}
}

// liveAutoRows returns id and expiration_time of every live auto rule of
// the tenant, per source flow and predicates text.
func liveAutoRows(t *testing.T, pool *pgxpool.Pool, tenant string) map[[2]string]struct {
	id  string
	exp time.Time
} {
	t.Helper()
	rows, err := pool.Query(t.Context(), `
SELECT source_flow, predicates::text, id::text, expiration_time FROM rules
 WHERE rule_type = 'auto' AND tenant_id = $1 AND deleted_at IS NULL`, tenant)
	require.NoError(t, err)
	defer rows.Close()
	out := map[[2]string]struct {
		id  string
		exp time.Time
	}{}
	for rows.Next() {
		var flow, preds, id string
		var exp time.Time
		require.NoError(t, rows.Scan(&flow, &preds, &id, &exp))
		key := [2]string{flow, preds}
		_, dup := out[key]
		require.False(t, dup, "two live rows for one identity: %s", flow)
		out[key] = struct {
			id  string
			exp time.Time
		}{id, exp}
	}
	require.NoError(t, rows.Err())
	return out
}

// TestUpsertAutoRules_LongPredicatesAreOneIdentity: with the identity keyed
// on the predicates' digest there is no size bound. For every shape, a rule
// far beyond the old 2704-byte entry limit (and one with a 1 MiB value) is
// written next to a rule that differs only in the last byte of its long
// value, both are kept apart, and mining the same batch again updates the
// same rows in place (same ids, the later expiry) instead of inserting or
// failing. Tenant, method and source flow have the lengths the admin API
// allows.
func TestUpsertAutoRules_LongPredicatesAreOneIdentity(t *testing.T) {
	pool := setupPG(t)
	r := NewRules(pool)
	// The shapes with 8 and 50 fields need more short field names than the
	// field table has, so this test lets the write-time check accept any
	// field name.
	r.knownField = func(string) bool { return true }
	tenant := "long-" + strings.Repeat("t", 59)
	method := strings.Repeat("m", 128)
	spec := flowFor(t, pool, tenant, "long-flow", method)
	exp := time.Now().Add(time.Hour)

	var batch []rule.Rule
	add := func(flow string, preds map[string]rule.Predicate, at time.Time) {
		batch = append(batch, rule.Rule{Description: "auto:long " + flow, Predicates: preds,
			Action: rule.ActionBlock, Priority: 50, ExpirationTime: &at, SourceFlow: flow})
	}
	for _, sh := range longShapes() {
		for _, n := range []int{4000, 1 << 20} {
			flow := fmt.Sprintf("%s-%d-", sh.name, n)
			flow += strings.Repeat("s", 64-len(flow))
			long := randHex(t, n)
			// randHex has no 'x', so the second value differs in its last
			// byte only.
			add(flow, sh.preds(long), exp)
			add(flow, sh.preds(long[:n-1]+"x"), exp)
		}
	}
	require.NoError(t, r.UpsertAutoRules(t.Context(), spec, batch), "long predicates must not fail the batch")
	first := liveAutoRows(t, pool, tenant)
	require.Len(t, first, len(batch), "every rule is its own row")

	later := exp.Add(time.Hour)
	for i := range batch {
		batch[i].ExpirationTime = &later
	}
	require.NoError(t, r.UpsertAutoRules(t.Context(), spec, batch), "mining the same rules again")
	second := liveAutoRows(t, pool, tenant)
	require.Len(t, second, len(batch), "re-mining inserts nothing")
	for key, row := range first {
		again, ok := second[key]
		if assert.True(t, ok, "%s still stored", key[0]) {
			assert.Equal(t, row.id, again.id, "%s: updated in place", key[0])
			assert.WithinDuration(t, later, again.exp, time.Millisecond, "%s: the later expiry", key[0])
		}
	}
}

// TestLogText_CutsOnARuneBoundary: a long mined description is cut for the
// log line without splitting a character, and NUL never reaches the log.
func TestLogText_CutsOnARuneBoundary(t *testing.T) {
	short := "auto:f gpu_vendor=A\x00B"
	assert.Equal(t, "auto:f gpu_vendor=A\uFFFDB", logText(short))
	long := strings.Repeat("a", maxLogTextBytes-1) + "\u00e9\u00e9"
	got := logText(long)
	assert.True(t, utf8.ValidString(got))
	assert.Equal(t, strings.Repeat("a", maxLogTextBytes-1)+"…", got)
	assert.Equal(t, strings.Repeat("b", maxLogTextBytes), logText(strings.Repeat("b", maxLogTextBytes)))
}

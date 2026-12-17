package preview

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
)

func f64(v float64) *float64 { return &v }

func eq(field, value string) map[string]rule.Predicate {
	return map[string]rule.Predicate{field: {Operator: rule.OpEqual, Value: value}}
}

// TestStatuses_Vocabulary pins the seven flow_previews status values: pending,
// and the six final ones; only ok, zero_rules and guard_tripped carry a
// result.
func TestStatuses_Vocabulary(t *testing.T) {
	want := map[Status]bool{
		"pending":       false,
		"ok":            true,
		"zero_rules":    true,
		"guard_tripped": true,
		"timeout":       false,
		"error":         false,
		"invalid":       false,
	}
	got := map[Status]bool{}
	for _, s := range Statuses() {
		got[s] = s.HasResult()
		assert.Equal(t, string(s), s.String())
		assert.Equal(t, s != StatusPending, s.Done(), s)
	}
	assert.Equal(t, want, got)
	assert.Len(t, Statuses(), len(want), "no status twice")
}

// TestStatuses_FinalOnesAreRunStatuses: every final preview status is a run
// status, so a preview reports what a scheduled run of the same spec would
// have ended with.
func TestStatuses_FinalOnesAreRunStatuses(t *testing.T) {
	run := map[string]bool{}
	for _, s := range runmetrics.Statuses() {
		run[s.String()] = true
	}
	for _, s := range Statuses() {
		if s.Done() {
			assert.True(t, run[s.String()], "%s is a run status", s)
		}
	}
}

// TestRank_StrongestFirst: conversion ascending (null last), then support
// descending, then the predicates' JSON form; the order does not depend on
// the input order.
func TestRank_StrongestFirst(t *testing.T) {
	in := []Candidate{
		{Predicates: eq("a", "null"), Support: 900, Conversion: nil},
		{Predicates: eq("b", "high"), Support: 500, Conversion: f64(0.004)},
		{Predicates: eq("c", "zero-small"), Support: 60, Conversion: f64(0)},
		{Predicates: eq("d", "zero-big"), Support: 400, Conversion: f64(0)},
		{Predicates: eq("f", "tie"), Support: 400, Conversion: f64(0)},
		{Predicates: eq("e", "tie"), Support: 400, Conversion: f64(0)},
	}
	want := []string{"d", "e", "f", "c", "b", "a"}
	for shift := range in {
		c := append(append([]Candidate(nil), in[shift:]...), in[:shift]...)
		Rank(c)
		var got []string
		for _, x := range c {
			for f := range x.Predicates {
				got = append(got, f)
			}
		}
		assert.Equal(t, want, got, "rotation %d", shift)
	}
}

// TestTop_KeepsTheStrongest: Top ranks and cuts to n.
func TestTop_KeepsTheStrongest(t *testing.T) {
	var c []Candidate
	for i := 0; i < 2*MaxCandidates; i++ {
		c = append(c, Candidate{Predicates: eq("f", fmt.Sprint(i)), Support: int64(i), Conversion: f64(0)})
	}
	top := Top(c, MaxCandidates)
	require.Len(t, top, MaxCandidates)
	assert.Equal(t, int64(2*MaxCandidates-1), top[0].Support)
	assert.Equal(t, int64(MaxCandidates), top[MaxCandidates-1].Support)
	assert.Len(t, Top(c[:3], MaxCandidates), 3)
	assert.Empty(t, Top(nil, MaxCandidates))
}

// TestResult_JSONShape pins the keys of flow_previews.result: the run's
// RunMetrics under metrics, the guard's verdict, the candidate count and the
// candidates in the stored rule form (missing without a value), each with
// its support and conversion.
func TestResult_JSONShape(t *testing.T) {
	r := Result{
		Metrics:         runmetrics.RunMetrics{Strategy: "eclat", EventsByMethod: map[string]int64{}},
		BudgetCut:       true,
		Guard:           Guard{Tripped: true, Reasons: []string{"blocked_fraction"}, Message: "m"},
		CandidatesTotal: 2,
		Candidates: []Candidate{{
			Method:      "signup",
			Predicates:  map[string]rule.Predicate{"timezone": {Operator: rule.OpMissing}},
			Description: "auto:f timezone missing",
			Support:     120,
			Conversion:  f64(0),
		}},
	}
	b, err := json.Marshal(r)
	require.NoError(t, err)
	var top map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &top))
	keys := func(m map[string]json.RawMessage) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		return out
	}
	assert.ElementsMatch(t, []string{"metrics", "budget_cut", "guard", "candidates_total", "candidates"}, keys(top))

	var metrics map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(top["metrics"], &metrics))
	assert.Contains(t, keys(metrics), "prediction_if_block")
	assert.Contains(t, keys(metrics), "sample_rate")

	var guard map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(top["guard"], &guard))
	assert.ElementsMatch(t, []string{"tripped", "reasons", "message"}, keys(guard))

	var cands []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(top["candidates"], &cands))
	require.Len(t, cands, 1)
	assert.ElementsMatch(t, []string{"method", "predicates", "description", "support", "conversion"}, keys(cands[0]))
	assert.JSONEq(t, `{"timezone":{"operator":"missing"}}`, string(cands[0]["predicates"]))

	// A null conversion stays null (no NaN or Inf in the JSON).
	b, err = json.Marshal(Candidate{Predicates: eq("a", "1")})
	require.NoError(t, err)
	assert.Contains(t, string(b), `"conversion":null`)
}

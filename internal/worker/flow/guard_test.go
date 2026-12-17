package flow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// The blast-radius guard (ARCHITECTURE 3.18, 4.20): after mining and before
// any write, a run whose base conversion is below the flow's threshold, or
// whose mined rules would block more than max_blocked_fraction of the loaded
// events, stores none of its rules and ends guard_tripped with the reason
// and its metrics. A trip on blocked_fraction alone extends the expiry of
// the flow's live rules the run mined again and publishes when one changed;
// any other trip writes and publishes nothing.

func f64(v float64) *float64 { return &v }

// guardSpec is a flow spec with the guard's two bounds set explicitly.
func guardSpec(name string, threshold, maxBlocked float64) flowspec.FlowSpec {
	s := validFlowSpec(name, flowspec.StrategyEclat)
	s.ConversionThreshold = threshold
	s.MaxBlockedFraction = maxBlocked
	return s
}

// guardMetrics are run metrics with the two ratios the guard reads.
func guardMetrics(base *float64, blockedFraction float64) runmetrics.RunMetrics {
	return runmetrics.RunMetrics{
		Strategy:          "eclat",
		RowsTotal:         1000,
		BaseConversion:    base,
		RulesMined:        2,
		PredictionIfBlock: runmetrics.BlockPrediction{BlockedEvents: int64(blockedFraction * 1000), BlockedFraction: blockedFraction},
	}
}

func TestCheckGuard(t *testing.T) {
	cases := []struct {
		name       string
		threshold  float64
		maxBlocked float64
		base       *float64
		blocked    float64
		want       []GuardReason
	}{
		{"both inside", 0.005, 0.2, f64(0.05), 0.1, nil},
		{"base below the threshold", 0.005, 0.2, f64(0.001), 0.1, []GuardReason{GuardBaseConversion}},
		{"base zero: a misspelled target", 0.005, 0.2, f64(0), 0, []GuardReason{GuardBaseConversion}},
		{"base equal to the threshold passes", 0.005, 0.2, f64(0.005), 0.1, nil},
		{"null base (no method events) never trips", 0.005, 0.2, nil, 0, nil},
		{"threshold 0 never trips on the base", 0, 0.2, f64(0), 0.1, nil},
		{"blocked above the bound", 0.005, 0.2, f64(0.05), 0.21, []GuardReason{GuardBlockedFraction}},
		{"blocked equal to the bound passes", 0.005, 0.2, f64(0.05), 0.2, nil},
		{"bound 1 never trips on the fraction", 0.005, 1, f64(0.05), 1, nil},
		{"both trip, base first", 0.005, 0.2, f64(0), 0.9, []GuardReason{GuardBaseConversion, GuardBlockedFraction}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := CheckGuard(guardSpec("g", c.threshold, c.maxBlocked), guardMetrics(c.base, c.blocked))
			if c.want == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, c.want, got.Reasons)
			assert.Equal(t, c.want[0], got.Reason())
			for _, r := range c.want {
				switch r {
				case GuardBaseConversion:
					assert.Contains(t, got.Error(), fmt.Sprintf("conversion_threshold %g", c.threshold))
					// The hint names the causes the flows guide's blast-radius section gives: an
					// envelope-less target is stored and does not lower
					// base_conversion, so the hint does not ask for one; a step
					// that converts this low by nature needs a lower threshold.
					assert.Contains(t, got.Error(), "/v1/log stores no event with a reused, expired or future-dated envelope;")
					assert.Contains(t, got.Error(), "if the step converts this low by nature, set conversion_threshold below its conversion)")
				case GuardBlockedFraction:
					assert.Contains(t, got.Error(), fmt.Sprintf("max_blocked_fraction %g", c.maxBlocked))
				}
			}
		})
	}
	assert.Equal(t, []GuardReason{GuardBaseConversion, GuardBlockedFraction}, GuardReasons())
}

// TestRunner_GuardTripped_StoresNoRule: both guard conditions, through a
// whole tick: no UPSERT, status guard_tripped with the reason as last_error
// and the run's metrics written, counted once in GuardTripped{tenant, flow,
// reason} and in FlowRuns{guard_tripped}. The base_conversion trip extends
// and publishes nothing; the blocked_fraction trip extends the rules it
// mined again and publishes that change.
func TestRunner_GuardTripped_StoresNoRule(t *testing.T) {
	cases := []struct {
		name    string
		metrics runmetrics.RunMetrics
		reason  GuardReason
		errText string
		extends bool
	}{
		{"base_conversion", guardMetrics(f64(0.001), 0.05), GuardBaseConversion, "base_conversion 0.001 is below conversion_threshold 0.005", false},
		{"blocked_fraction", guardMetrics(f64(0.05), 0.45), GuardBlockedFraction, "would block 0.45 of the loaded events (450 of 1000), above max_blocked_fraction 0.2", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name := "guard-" + c.name
			strat := &fakeStrategy{
				rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}, {TenantID: "acme", Method: "login", RuleType: "auto"}},
				metrics: c.metrics,
			}
			rw, nf, sw := &fakeRules{Extended: 2}, &fakeNotifier{}, &fakeStatusWriter{}
			r := NewRunner(guardSpec(name, 0.005, 0.2), strat, rw, nf, sw)

			trippedBefore := obs.M.GuardTripped.Get("acme", name, string(c.reason))
			runsBefore := obs.M.FlowRuns.Get("acme", name, "guard_tripped")
			r.tick(context.Background(), discardLogger())

			assert.Empty(t, rw.Calls(), "a tripped run writes none of its rules")
			if c.extends {
				require.Len(t, rw.Extends(), 1, "a blocked_fraction trip extends the rules it mined again")
				assert.Equal(t, strat.rules, rw.Extends()[0].rules)
				assert.Equal(t, []string{"acme:login"}, nf.Messages(), "and publishes the change")
			} else {
				assert.Empty(t, rw.Extends(), "a base_conversion trip extends nothing")
				assert.Empty(t, nf.Messages(), "a base_conversion trip publishes nothing")
			}
			calls := sw.Calls()
			require.Len(t, calls, 1)
			assert.Equal(t, "guard_tripped", calls[0].status)
			assert.Contains(t, calls[0].errMsg, c.errText, "last_error names the condition")
			require.NotNil(t, calls[0].metricsJSON, "guard_tripped writes the metrics")
			var m runmetrics.RunMetrics
			require.NoError(t, json.Unmarshal(calls[0].metricsJSON, &m))
			assert.Equal(t, c.metrics.PredictionIfBlock.BlockedFraction, m.PredictionIfBlock.BlockedFraction)
			assert.Equal(t, 2, m.RulesMined, "the metrics report what was mined")

			assert.Equal(t, trippedBefore+1, obs.M.GuardTripped.Get("acme", name, string(c.reason)))
			assert.Equal(t, runsBefore+1, obs.M.FlowRuns.Get("acme", name, "guard_tripped"))
		})
	}
}

// TestRunner_GuardTripped_EvenWithZeroRules: a run that mined no rules but
// whose base conversion is below the threshold (the usual sign of a
// misspelled target_method) ends guard_tripped, not zero_rules, so the
// problem shows before anyone switches the flow to block.
func TestRunner_GuardTripped_EvenWithZeroRules(t *testing.T) {
	m := guardMetrics(f64(0), 0)
	m.RulesMined = 0
	strat := &fakeStrategy{metrics: m}
	rw, sw := &fakeRules{}, &fakeStatusWriter{}
	r := NewRunner(guardSpec("guard-zero", 0.005, 0.2), strat, rw, &fakeNotifier{}, sw)
	r.tick(context.Background(), discardLogger())

	assert.Empty(t, rw.Calls())
	calls := sw.Calls()
	require.Len(t, calls, 1)
	assert.Equal(t, "guard_tripped", calls[0].status)
}

// TestRunner_GuardPasses_SavesAsBefore: inside both bounds the run saves,
// publishes and ends ok, and the guard counter does not move.
func TestRunner_GuardPasses_SavesAsBefore(t *testing.T) {
	strat := &fakeStrategy{
		rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}},
		metrics: guardMetrics(f64(0.005), 0.2),
	}
	rw, nf, sw := &fakeRules{}, &fakeNotifier{}, &fakeStatusWriter{}
	r := NewRunner(guardSpec("guard-pass", 0.005, 0.2), strat, rw, nf, sw)
	before := obs.M.GuardTripped.Snapshot()
	r.tick(context.Background(), discardLogger())

	assert.Len(t, rw.Calls(), 1)
	assert.Equal(t, []string{"acme:login"}, nf.Messages())
	calls := sw.Calls()
	require.Len(t, calls, 1)
	assert.Equal(t, "ok", calls[0].status)
	assert.Empty(t, calls[0].errMsg)
	assert.Equal(t, before["acme,guard-pass,base_conversion"], obs.M.GuardTripped.Get("acme", "guard-pass", "base_conversion"))
	assert.Equal(t, before["acme,guard-pass,blocked_fraction"], obs.M.GuardTripped.Get("acme", "guard-pass", "blocked_fraction"))
}

// TestRunner_GuardTripped_BudgetCutRun: a run its budget cut short that
// found rules is subject to the guard too: those rules are not saved.
func TestRunner_GuardTripped_BudgetCutRun(t *testing.T) {
	spec := guardSpec("guard-cut", 0.005, 0.2)
	spec.WallClockBudget = 20 * time.Millisecond
	strat := &cutTrippingStrategy{metrics: guardMetrics(f64(0.05), 0.9)}
	rw, nf, sw := &fakeRules{}, &fakeNotifier{}, &fakeStatusWriter{}
	r := NewRunner(spec, strat, rw, nf, sw)
	r.tick(context.Background(), discardLogger())

	assert.Empty(t, rw.Calls())
	assert.Empty(t, nf.Messages())
	calls := sw.Calls()
	require.Len(t, calls, 1)
	assert.Equal(t, "guard_tripped", calls[0].status)
}

// cutTrippingStrategy returns rules and the given metrics once its budget
// context is done, as a cut ECLAT run does.
type cutTrippingStrategy struct{ metrics runmetrics.RunMetrics }

func (s *cutTrippingStrategy) Run(ctx context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
	<-ctx.Done()
	return strategy.RunResult{
		Rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}},
		Metrics: s.metrics,
	}, nil
}

// TestRunner_DiscardComesBeforeTheGuard: a run whose runner stopped while
// it mined is discarded (no status), even when its metrics would trip the
// guard.
func TestRunner_DiscardComesBeforeTheGuard(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	strat := &cancellingStrategy{cancel: cancel, metrics: guardMetrics(f64(0), 0.9)}
	rw, sw := &fakeRules{}, &fakeStatusWriter{}
	r := NewRunner(guardSpec("guard-discard", 0.005, 0.2), strat, rw, &fakeNotifier{}, sw)
	before := obs.M.FlowRuns.Get("acme", "guard-discard", "discarded")
	r.tick(ctx, discardLogger())

	assert.Empty(t, rw.Calls())
	assert.Empty(t, sw.Calls(), "a discarded run writes no status, guard or not")
	assert.Equal(t, before+1, obs.M.FlowRuns.Get("acme", "guard-discard", "discarded"))
}

// cancellingStrategy cancels the runner context while it mines, then
// returns its metrics.
type cancellingStrategy struct {
	cancel  context.CancelFunc
	metrics runmetrics.RunMetrics
}

func (s *cancellingStrategy) Run(context.Context, flowspec.FlowSpec) (strategy.RunResult, error) {
	s.cancel()
	return strategy.RunResult{Rules: []rule.Rule{{}}, Metrics: s.metrics}, nil
}

// TestRunner_FlowNotEnabledAtWrite_Discards: when the store finds the flow
// paused, deleted or re-created with another method at write time
// (flowspec.ErrFlowNotEnabled, nothing written), the run is discarded: no
// publish and no status write, counted as discarded, as a run whose runner
// was stopped.
func TestRunner_FlowNotEnabledAtWrite_Discards(t *testing.T) {
	strat := &fakeStrategy{
		rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}},
		metrics: guardMetrics(f64(0.05), 0.1),
	}
	rw := &fakeRules{Err: fmt.Errorf("upsert auto rules: flow acme:x: %w", flowspec.ErrFlowNotEnabled)}
	nf, sw := &fakeNotifier{}, &fakeStatusWriter{}
	r := NewRunner(guardSpec("paused-at-write", 0.005, 0.2), strat, rw, nf, sw)
	before := obs.M.FlowRuns.Get("acme", "paused-at-write", "discarded")
	r.tick(context.Background(), discardLogger())

	assert.Len(t, rw.Calls(), 1, "the write was attempted")
	assert.Empty(t, nf.Messages(), "nothing was written, so nothing is published")
	assert.Empty(t, sw.Calls(), "a discarded run writes no status")
	assert.Equal(t, before+1, obs.M.FlowRuns.Get("acme", "paused-at-write", "discarded"))

	c := r.runCycle(context.Background(), context.Background(), discardLogger(), r.Spec(), nil)
	assert.True(t, c.discarded)
	assert.True(t, errors.Is(c.err, flowspec.ErrFlowNotEnabled))
}

// TestRunner_GuardTripped_BlockedFractionExtends: a run the guard stopped on
// blocked_fraction alone hands the rules it mined to ExtendAutoRules with
// its spec, publishes its tenant:method once because rows changed, and
// still ends guard_tripped with the guard's last_error and metrics: the
// extension is not a save. It is counted in GuardExtensions{ok}.
func TestRunner_GuardTripped_BlockedFractionExtends(t *testing.T) {
	const name = "guard-extends"
	mined := []rule.Rule{
		{TenantID: "acme", Method: "login", RuleType: "auto", SourceFlow: name, Description: "a"},
		{TenantID: "acme", Method: "login", RuleType: "auto", SourceFlow: name, Description: "b"},
	}
	strat := &fakeStrategy{rules: mined, metrics: guardMetrics(f64(0.05), 0.6)}
	rw, nf, sw := &fakeRules{Extended: 2}, &fakeNotifier{}, &fakeStatusWriter{}
	r := NewRunner(guardSpec(name, 0.005, 0.2), strat, rw, nf, sw)

	okBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultOK)
	errBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultError)
	runsBefore := obs.M.FlowRuns.Get("acme", name, "guard_tripped")
	r.tick(context.Background(), discardLogger())

	assert.Empty(t, rw.Calls(), "no rule of the run is stored")
	ext := rw.Extends()
	require.Len(t, ext, 1, "one extension")
	assert.Equal(t, mined, ext[0].rules, "the run's rules are the identities to extend")
	assert.Equal(t, name, ext[0].spec.Name)
	assert.Equal(t, 48*time.Hour, ext[0].spec.RuleLifespan, "the run's spec, with its rule_lifespan")
	assert.Equal(t, []string{"acme:login"}, nf.Messages(), "one invalidation for the changed rows")

	calls := sw.Calls()
	require.Len(t, calls, 1)
	assert.Equal(t, "guard_tripped", calls[0].status, "the status stays guard_tripped")
	assert.Contains(t, calls[0].errMsg, "above max_blocked_fraction 0.2", "last_error is the guard's")
	assert.NotNil(t, calls[0].metricsJSON)

	assert.Equal(t, okBefore+1, obs.M.GuardExtensions.Get("acme", name, obs.ResultOK))
	assert.Equal(t, errBefore, obs.M.GuardExtensions.Get("acme", name, obs.ResultError))
	assert.Equal(t, runsBefore+1, obs.M.FlowRuns.Get("acme", name, "guard_tripped"))
}

// TestRunner_GuardTripped_ExtensionChangedNothing: an extension that changed
// no row (none was mined again, or none could move) publishes nothing; the
// run is still guard_tripped and the write counts as ok.
func TestRunner_GuardTripped_ExtensionChangedNothing(t *testing.T) {
	const name = "guard-extends-none"
	strat := &fakeStrategy{
		rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}},
		metrics: guardMetrics(f64(0.05), 0.6),
	}
	rw, nf, sw := &fakeRules{Extended: 0}, &fakeNotifier{}, &fakeStatusWriter{}
	r := NewRunner(guardSpec(name, 0.005, 0.2), strat, rw, nf, sw)
	okBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultOK)
	r.tick(context.Background(), discardLogger())

	assert.Len(t, rw.Extends(), 1)
	assert.Empty(t, nf.Messages(), "nothing changed, so nothing is published")
	calls := sw.Calls()
	require.Len(t, calls, 1)
	assert.Equal(t, "guard_tripped", calls[0].status)
	assert.Equal(t, okBefore+1, obs.M.GuardExtensions.Get("acme", name, obs.ResultOK))
}

// TestRunner_GuardTripped_OtherReasonsExtendNothing: a trip on
// base_conversion, alone or together with blocked_fraction, extends
// nothing and publishes nothing: a base conversion below the threshold
// usually means a misspelled or unstored target, and the earlier rules may
// be as wrong as this run's.
func TestRunner_GuardTripped_OtherReasonsExtendNothing(t *testing.T) {
	cases := []struct {
		name    string
		metrics runmetrics.RunMetrics
		reasons []GuardReason
	}{
		{"base_conversion", guardMetrics(f64(0.001), 0.05), []GuardReason{GuardBaseConversion}},
		{"both", guardMetrics(f64(0.001), 0.6), []GuardReason{GuardBaseConversion, GuardBlockedFraction}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name := "guard-no-extend-" + c.name
			require.Equal(t, c.reasons, CheckGuard(guardSpec(name, 0.005, 0.2), c.metrics).Reasons)
			strat := &fakeStrategy{
				rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}},
				metrics: c.metrics,
			}
			rw, nf, sw := &fakeRules{Extended: 1}, &fakeNotifier{}, &fakeStatusWriter{}
			r := NewRunner(guardSpec(name, 0.005, 0.2), strat, rw, nf, sw)
			okBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultOK)
			r.tick(context.Background(), discardLogger())

			assert.Empty(t, rw.Calls())
			assert.Empty(t, rw.Extends(), "no extension")
			assert.Empty(t, nf.Messages(), "nothing published")
			calls := sw.Calls()
			require.Len(t, calls, 1)
			assert.Equal(t, "guard_tripped", calls[0].status)
			assert.Equal(t, okBefore, obs.M.GuardExtensions.Get("acme", name, obs.ResultOK))
		})
	}
}

// TestRunner_GuardTripped_ExtensionFails: a failed extension is logged at
// ERROR and counted in GuardExtensions{error}; nothing is published, and the
// run still ends guard_tripped with the guard's last_error, so the next run
// tries again.
func TestRunner_GuardTripped_ExtensionFails(t *testing.T) {
	const name = "guard-extend-fails"
	strat := &fakeStrategy{
		rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}},
		metrics: guardMetrics(f64(0.05), 0.6),
	}
	rw := &fakeRules{Extended: 1, ExtendErr: errors.New("extend auto rules: connection refused")}
	nf, sw := &fakeNotifier{}, &fakeStatusWriter{}
	r := NewRunner(guardSpec(name, 0.005, 0.2), strat, rw, nf, sw)
	errBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultError)
	okBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultOK)

	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r.tick(context.Background(), log)

	assert.Len(t, rw.Extends(), 1, "the extension was attempted")
	assert.Empty(t, nf.Messages(), "a failed extension publishes nothing")
	calls := sw.Calls()
	require.Len(t, calls, 1)
	assert.Equal(t, "guard_tripped", calls[0].status, "the status stays guard_tripped")
	assert.Contains(t, calls[0].errMsg, "above max_blocked_fraction 0.2", "last_error is the guard's, not the write's")
	assert.Equal(t, errBefore+1, obs.M.GuardExtensions.Get("acme", name, obs.ResultError))
	assert.Equal(t, okBefore, obs.M.GuardExtensions.Get("acme", name, obs.ResultOK))

	var logged bool
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		if rec["level"] == "ERROR" && strings.Contains(rec["msg"].(string), "extending the rules it mined again failed") {
			logged = true
			assert.Contains(t, rec["err"], "connection refused")
		}
	}
	assert.True(t, logged, "the failure is logged at ERROR: %s", buf.String())
}

// TestRunner_GuardTripped_ExtensionRefusedStaysTripped: when the store
// finds the flow paused or deleted (flowspec.ErrFlowNotEnabled, nothing
// changed), or the runner stops during the write, nothing is extended or
// published, but the run is not discarded: it still ends guard_tripped with
// the guard's last_error and metrics, and the trip is counted, as before the
// extension existed. It is logged at INFO, not counted as a failed
// extension, and not counted as discarded.
func TestRunner_GuardTripped_ExtensionRefusedStaysTripped(t *testing.T) {
	cases := []struct {
		name string
		// rules builds the writer; cancel is the runner context's.
		rules func(cancel context.CancelFunc) extendRecorder
	}{
		{"flow paused", func(context.CancelFunc) extendRecorder {
			return &fakeRules{ExtendErr: fmt.Errorf("extend auto rules: flow acme:x: %w", flowspec.ErrFlowNotEnabled)}
		}},
		{"runner stopped during the write", func(cancel context.CancelFunc) extendRecorder {
			return &cancelOnExtend{cancel: cancel}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name := "guard-extend-refused-" + strings.ReplaceAll(c.name, " ", "-")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			strat := &fakeStrategy{
				rules:   []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}},
				metrics: guardMetrics(f64(0.05), 0.6),
			}
			rw := c.rules(cancel)
			nf, sw := &fakeNotifier{}, &fakeStatusWriter{}
			r := NewRunner(guardSpec(name, 0.005, 0.2), strat, rw, nf, sw)
			discardedBefore := obs.M.FlowRuns.Get("acme", name, "discarded")
			runsBefore := obs.M.FlowRuns.Get("acme", name, "guard_tripped")
			trippedBefore := obs.M.GuardTripped.Get("acme", name, string(GuardBlockedFraction))
			errBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultError)
			okBefore := obs.M.GuardExtensions.Get("acme", name, obs.ResultOK)

			var buf bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			r.tick(ctx, log)

			assert.Len(t, rw.Extends(), 1, "the extension was attempted")
			assert.Empty(t, nf.Messages(), "nothing was extended, so nothing is published")
			calls := sw.Calls()
			require.Len(t, calls, 1, "the run is not discarded: its status is written")
			assert.Equal(t, "guard_tripped", calls[0].status, "the status stays guard_tripped")
			assert.Contains(t, calls[0].errMsg, "above max_blocked_fraction 0.2", "last_error is the guard's")
			assert.NotNil(t, calls[0].metricsJSON, "the run's metrics are written")

			assert.Equal(t, runsBefore+1, obs.M.FlowRuns.Get("acme", name, "guard_tripped"))
			assert.Equal(t, trippedBefore+1, obs.M.GuardTripped.Get("acme", name, string(GuardBlockedFraction)), "the trip is counted")
			assert.Equal(t, discardedBefore, obs.M.FlowRuns.Get("acme", name, "discarded"), "not counted as discarded")
			assert.Equal(t, errBefore, obs.M.GuardExtensions.Get("acme", name, obs.ResultError), "not a failed extension")
			assert.Equal(t, okBefore, obs.M.GuardExtensions.Get("acme", name, obs.ResultOK))

			var info bool
			for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
				var rec map[string]any
				require.NoError(t, json.Unmarshal([]byte(line), &rec))
				assert.NotEqual(t, "ERROR", rec["level"], "nothing failed: %s", line)
				if rec["level"] == "INFO" && strings.Contains(rec["msg"].(string), "extended nothing") {
					info = true
				}
			}
			assert.True(t, info, "the refused extension is logged at INFO: %s", buf.String())
		})
	}
}

// extendRecorder is a RulesWriter that records its ExtendAutoRules calls.
type extendRecorder interface {
	RulesWriter
	Extends() []upsertCall
}

// cancelOnExtend cancels the runner context inside ExtendAutoRules and
// fails with the context's error, as the store does when its transaction's
// context ends.
type cancelOnExtend struct {
	fakeRules
	cancel context.CancelFunc
}

func (c *cancelOnExtend) ExtendAutoRules(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) (int64, error) {
	_, _ = c.fakeRules.ExtendAutoRules(ctx, spec, rules)
	c.cancel()
	<-ctx.Done()
	return 0, fmt.Errorf("extend auto rules: %w", ctx.Err())
}

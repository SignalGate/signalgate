package flow

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// ftNow is a fixed clock for the pure selector tests (not on a period
// boundary, so the phase-aligned delays are non-trivial).
var ftNow = time.Date(2026, 9, 28, 12, 0, 7, 123456789, time.UTC)

// ftSpec is a stored flow spec with the given schedule and enabled_at.
func ftSpec(tenant, name string, schedule time.Duration, enabledAt time.Time) flowspec.FlowSpec {
	s := validFlowSpec(name, flowspec.StrategyEclat)
	s.TenantID = tenant
	s.Schedule = schedule
	s.EnabledAt = enabledAt
	return s
}

// TestPhaseOffset_Deterministic: the offset of a flow is a pure function of
// (tenant, name, period), in [0, period), and spreads across flows.
func TestPhaseOffset_Deterministic(t *testing.T) {
	const period = time.Hour

	a := PhaseOffset("acme", "checkout", period)
	assert.Equal(t, a, PhaseOffset("acme", "checkout", period), "no randomness in the first-tick path")
	assert.GreaterOrEqual(t, a, time.Duration(0))
	assert.Less(t, a, period)
	assert.Zero(t, PhaseOffset("acme", "checkout", 0), "period ≤ 0 → 0")

	assert.NotEqual(t, PhaseOffset("a", "bc", period), PhaseOffset("ab", "c", period),
		"the separator keeps (tenant, name) unambiguous")

	seen := map[time.Duration]bool{}
	for i := 0; i < 50; i++ {
		off := PhaseOffset("acme", fmt.Sprintf("flow-%d", i), period)
		require.GreaterOrEqual(t, off, time.Duration(0))
		require.Less(t, off, period)
		seen[off] = true
	}
	assert.Greater(t, len(seen), 40, "offsets must spread across flows, not collapse to a constant")
}

// TestFirstTickDelayFor_PhaseAligned: the delay lands the first scheduled
// tick on the flow's wall-clock phase instant, at most one period away, for
// every schedule the flow-spec bounds allow.
func TestFirstTickDelayFor_PhaseAligned(t *testing.T) {
	for _, schedule := range []time.Duration{time.Minute, 2 * time.Minute, 20 * time.Minute, time.Hour, 24 * time.Hour} {
		t.Run(schedule.String(), func(t *testing.T) {
			spec := ftSpec("ft-tenant", "f1", schedule, time.Time{})
			got := firstTickDelayFor(spec, schedule, ftNow)
			assert.GreaterOrEqual(t, got, time.Duration(0))
			assert.Less(t, got, schedule)
			landed := time.Duration(ftNow.Add(got).UnixNano() % int64(schedule))
			assert.Equal(t, PhaseOffset(spec.TenantID, spec.Name, schedule), landed)
			assert.Equal(t, got, firstTickDelayFor(spec, schedule, ftNow), "deterministic")
		})
	}
}

// TestRecentlyEnabled: a flow created or enabled less than two minutes ago
// takes the fast first tick; an older one, or a spec without enabled_at,
// does not. A small clock skew ahead of the worker still counts as recent.
func TestRecentlyEnabled(t *testing.T) {
	assert.Equal(t, 2*time.Minute, FastFirstTickWindow)
	cases := []struct {
		name      string
		enabledAt time.Time
		want      bool
	}{
		{"just now", ftNow, true},
		{"10s ago", ftNow.Add(-10 * time.Second), true},
		{"just inside the window", ftNow.Add(-FastFirstTickWindow + time.Millisecond), true},
		{"at the window", ftNow.Add(-FastFirstTickWindow), false},
		{"an hour ago", ftNow.Add(-time.Hour), false},
		{"ahead of the worker clock", ftNow.Add(30 * time.Second), true},
		{"zero (built in code)", time.Time{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, recentlyEnabled(ftSpec("t", "f", time.Hour, tc.enabledAt), ftNow))
		})
	}
}

// TestFirstTick_SpawnWiring: in production (no injected delay) a flow
// enabled a moment ago gets the fast first tick, every runner's scheduled
// delay is the phase-aligned delay of its own (tenant, flow) and schedule,
// and a steady flow mines only at its phase instant.
func TestFirstTick_SpawnWiring(t *testing.T) {
	const tenant = "ft-wiring"
	now := time.Now()
	fresh := ftSpec(tenant, "fresh", time.Hour, now.Add(-5*time.Second))
	steady := ftSpec(tenant, "steady", 24*time.Hour, now.Add(-time.Hour))
	steady.Strategy = flowspec.StrategyCube // its own strategy, to tell the two runs apart
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{fresh, steady}}
	freshStrat, steadyStrat := &fakeStrategy{}, &fakeStrategy{}
	reg := strategy.Registry{flowspec.StrategyEclat: freshStrat, flowspec.StrategyCube: steadyStrat}
	o := NewOrchestrator(loader, reg, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	require.Nil(t, o.runnerFirstTickDelay, "production path: no injected delay")
	o.now = func() time.Time { return now }

	o.reconcile(context.Background())
	defer o.cancelAll()

	handles := runnerHandles(o)
	require.Len(t, handles, 2)
	assert.True(t, handles[fresh.Key()].runner.fastFirstTick, "enabled 5s ago: fast first tick")
	assert.False(t, handles[steady.Key()].runner.fastFirstTick, "enabled an hour ago: phase-aligned only")

	for _, fl := range []flowspec.FlowSpec{fresh, steady} {
		h := handles[fl.Key()]
		d := h.runner.firstTickDelay(fl.Schedule)
		assert.Equal(t, phaseAlignedFirstTickDelay(now, fl.Schedule, PhaseOffset(tenant, fl.Name, fl.Schedule)), d,
			"%s: the phase-aligned delay of its own flow and schedule", fl.Name)
	}

	require.Eventually(t, func() bool { return len(freshStrat.Calls()) >= 1 }, 2*time.Second, 5*time.Millisecond,
		"the fresh flow mines at once, without waiting for its phase instant")
	time.Sleep(50 * time.Millisecond)
	assert.Empty(t, steadyStrat.Calls(), "the steady flow waits for its phase instant (up to a day away)")
}

// TestRunner_FastFirstTickThenPhase: a runner with the fast first tick mines
// once at once, then waits for its phase-aligned delay before the scheduled
// series starts.
func TestRunner_FastFirstTickThenPhase(t *testing.T) {
	strat := &fakeStrategy{}
	r := NewRunner(validFlowSpec("fast", flowspec.StrategyEclat), strat, &fakeRules{}, &fakeNotifier{}, &fakeStatusWriter{})
	r.fastFirstTick = true
	r.firstTickDelay = func(time.Duration) time.Duration { return 150 * time.Millisecond }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = r.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	require.Eventually(t, func() bool { return len(strat.Calls()) == 1 }, time.Second, 2*time.Millisecond,
		"the fast tick fires at once")
	time.Sleep(60 * time.Millisecond)
	assert.Len(t, strat.Calls(), 1, "the next tick waits for the phase instant")
	require.Eventually(t, func() bool { return len(strat.Calls()) == 2 }, time.Second, 5*time.Millisecond,
		"the phase-aligned tick follows")
}

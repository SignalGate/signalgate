package flow

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// recordingStrategy timestamps every Run() call so the test can inspect the
// real inter-tick spacing produced by Runner.Run's ticker.
type recordingStrategy struct {
	mu    sync.Mutex
	ticks []time.Time
}

func (r *recordingStrategy) Run(_ context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
	r.mu.Lock()
	r.ticks = append(r.ticks, time.Now())
	r.mu.Unlock()
	return strategy.RunResult{Rules: nil, Metrics: runmetrics.RunMetrics{}}, nil
}

func (r *recordingStrategy) snapshot() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.ticks...)
}

// TestRunner_PhaseAlignmentPersistsAcrossTicks (regression test) pins that the
// deterministic phase offset phase-aligns the WHOLE ticker series, not just
// the first tick.
//
// Two runners with the same schedule for different (tenant, flow) — exactly
// what reconcile() spawns back-to-back for every flow after a restart — are
// given DIFFERENT deterministic first-tick offsets (10ms vs 100ms, delta
// D≈90ms), as the orchestrator would inject via PhaseOffset(tenant, flow,
// period). Their
// tick INSTANTS must stay ~D apart at tick #2 AND #3, not just #1.
//
// The failure it guards against: if Runner.Run built time.NewTicker(schedule)
// at entry, BEFORE awaiting the phase-aligned first-tick delay, every tick
// after #1 would be anchored to Run's entry time (≈ all runners' shared spawn
// instant) and the offset gap would collapse to ~0: the thundering herd the
// phase offset exists to eliminate, for the life of the process. The ticker
// is therefore built at the phase instant, so the gap persists.
func TestRunner_PhaseAlignmentPersistsAcrossTicks(t *testing.T) {
	const schedule = 150 * time.Millisecond
	const offsetDelta = 90 * time.Millisecond // 100ms − 10ms

	specA := flowspec.FlowSpec{TenantID: "acme", Name: "a", Schedule: schedule, WallClockBudget: schedule}
	specB := flowspec.FlowSpec{TenantID: "acme", Name: "b", Schedule: schedule, WallClockBudget: schedule}

	stratA := &recordingStrategy{}
	stratB := &recordingStrategy{}

	rA := NewRunner(specA, stratA, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{})
	rB := NewRunner(specB, stratB, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{})

	// Two deterministic phase offsets within one period (small vs large).
	rA.firstTickDelay = func(_ time.Duration) time.Duration { return 10 * time.Millisecond }
	rB.firstTickDelay = func(_ time.Duration) time.Duration { return 100 * time.Millisecond }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	start := time.Now()
	go func() { _ = rA.Run(ctx) }()
	go func() { _ = rB.Run(ctx) }()

	// Let ≥3 ticks elapse for both (~3×150ms + first-tick delays), then stop.
	time.Sleep(3*schedule + 200*time.Millisecond)
	cancel()
	time.Sleep(20 * time.Millisecond) // let goroutines observe ctx.Done()

	ticksA := stratA.snapshot()
	ticksB := stratB.snapshot()
	require.GreaterOrEqualf(t, len(ticksA), 3, "runner A must fire ≥3 ticks, got %d", len(ticksA))
	require.GreaterOrEqualf(t, len(ticksB), 3, "runner B must fire ≥3 ticks, got %d", len(ticksB))

	gap := func(i int) time.Duration { return ticksB[i].Sub(start) - ticksA[i].Sub(start) }
	g1, g2, g3 := gap(0), gap(1), gap(2)
	t.Logf("phase gaps — tick#1=%v tick#2=%v tick#3=%v (injected offset delta=%v)", g1, g2, g3, offsetDelta)

	// The ~90ms offset gap must PERSIST across the ticker series. 60ms is a
	// generous floor: the correct behaviour holds it at ~90ms, while a ticker
	// anchored at Run entry collapses it to ~0 by tick #2.
	require.GreaterOrEqualf(t, g2, 60*time.Millisecond,
		"phase alignment lost at tick #2: gap=%v, want ~%v (≥60ms) — the ticker series must stay "+
			"phase-aligned to the first-tick offset, not re-anchor to Run's entry time", g2, offsetDelta)
	require.GreaterOrEqualf(t, g3, 60*time.Millisecond,
		"phase alignment lost at tick #3: gap=%v, want ~%v (≥60ms)", g3, offsetDelta)
}

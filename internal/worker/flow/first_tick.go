package flow

import (
	"hash/fnv"
	"time"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// FastFirstTickWindow is how recently a flow must have been created or
// enabled (flow_specs.enabled_at) for its runner to mine at once when it is
// spawned, instead of waiting for its phase instant. A worker restart within
// the window takes the fast path again, which costs one extra run.
const FastFirstTickWindow = 2 * time.Minute

// recentlyEnabled reports whether spec's flow was created or enabled less than
// FastFirstTickWindow before now. A zero EnabledAt (a spec built in code) is
// never recent. An EnabledAt slightly ahead of the worker's clock (Postgres
// and the worker disagree a little) counts as recent.
func recentlyEnabled(spec flowspec.FlowSpec, now time.Time) bool {
	if spec.EnabledAt.IsZero() {
		return false
	}
	return now.Sub(spec.EnabledAt) < FastFirstTickWindow
}

// PhaseOffset is the deterministic first-tick offset of a flow's runner. It
// returns hash(tenant_id, flow_name) mod period, in [0, period), so:
//
//   - the same flow always yields the same offset, across process restarts
//     and replicas, and its whole ticker series phase-aligns to the wall
//     clock;
//   - distinct flows spread across the period, which avoids the thundering
//     herd every runner would otherwise cause on (re)start.
//
// The hash function is an implementation detail; only determinism, range and
// spread are pinned by the tests. period ≤ 0 → 0.
func PhaseOffset(tenantID, flowName string, period time.Duration) time.Duration {
	if period <= 0 {
		return 0
	}
	h := fnv.New64a()
	// A NUL separator keeps the concatenation unambiguous (so ("a","bc") and
	// ("ab","c") don't collide).
	_, _ = h.Write([]byte(tenantID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(flowName))
	return time.Duration(h.Sum64() % uint64(period))
}

// phaseAlignedFirstTickDelay converts a per-runner PhaseOffset into the delay
// before the first scheduled tick, so the whole ticker series is aligned to
// the wall clock: the tick fires at the next instant t where
// t ≡ offset (mod period). After that, time.NewTicker(period) keeps the series
// phase-aligned. Deterministic given (now, period, offset). period ≤ 0 → 0.
func phaseAlignedFirstTickDelay(now time.Time, period, offset time.Duration) time.Duration {
	if period <= 0 {
		return 0
	}
	elapsed := time.Duration(now.UnixNano() % int64(period))
	d := offset - elapsed
	if d < 0 {
		d += period
	}
	return d
}

// firstTickDelayFor returns how long a runner waits before its first
// scheduled tick: the phase-aligned delay
// phaseAlignedFirstTickDelay(now, period, PhaseOffset(tenant, flow, period)).
// The tick lands on the flow's wall-clock phase instant, at most one period
// later. It is pure: every input is an argument, including the clock.
//
// The delay is derived when the runner asks for it, and never stored in the
// FlowSpec: reconcile compares specs with reflect.DeepEqual, so a
// clock-derived field would hot-swap every runner on every reconcile.
func firstTickDelayFor(spec flowspec.FlowSpec, period time.Duration, now time.Time) time.Duration {
	return phaseAlignedFirstTickDelay(now, period, PhaseOffset(spec.TenantID, spec.Name, period))
}

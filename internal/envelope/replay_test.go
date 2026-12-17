package envelope

// The replay windows and the derived nonce TTL, driven by an injected clock
// and an in-memory nonce store that expires keys on the same clock. The
// guard moved here from the interim envelope without its inner/outer drift
// check: sgo1 has no outer timestamp, and the request's own timestamp is
// never compared with ts.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// testReplayConfig is the server's default windows (REPLAY_MAX_AGE 5m,
// REPLAY_CLOCK_SKEW 30s; internal/config pins the defaults of the variables).
var testReplayConfig = ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second}

// newTestReplayGuard is NewReplayGuard with testReplayConfig.
func newTestReplayGuard(t *testing.T, client *redis.Client) *ReplayGuard {
	t.Helper()
	g, err := NewReplayGuard(client, testReplayConfig)
	if err != nil {
		t.Fatalf("NewReplayGuard: %v", err)
	}
	return g
}

// fakeClock is a settable clock.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) set(t time.Time)         { c.t = t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// claimCall records one claim.
type claimCall struct {
	key   string
	value int64
	ttl   time.Duration
}

// fakeNonces is a nonce store on the fake clock: a key lives from its claim
// until claim time + ttl (expired at that instant already, which is stricter
// than Valkey, where a key is gone only after it). ttlOverride, when set,
// replaces the TTL the guard passes, to show what a shorter TTL would allow.
type fakeNonces struct {
	clock       *fakeClock
	expiry      map[string]time.Time
	calls       []claimCall
	ttlOverride time.Duration
}

func newFakeNonces(clock *fakeClock) *fakeNonces {
	return &fakeNonces{clock: clock, expiry: map[string]time.Time{}}
}

func (f *fakeNonces) claim(_ context.Context, key string, value int64, ttl time.Duration) (bool, error) {
	f.calls = append(f.calls, claimCall{key: key, value: value, ttl: ttl})
	if f.ttlOverride > 0 {
		ttl = f.ttlOverride
	}
	now := f.clock.now()
	if exp, ok := f.expiry[key]; ok && now.Before(exp) {
		return false, nil
	}
	f.expiry[key] = now.Add(ttl)
	return true, nil
}

// guardOnClock builds a guard on the fake clock and store.
func guardOnClock(t *testing.T, cfg ReplayConfig, clock *fakeClock, store *fakeNonces) *ReplayGuard {
	t.Helper()
	g, err := newReplayGuard(store, cfg, clock.now)
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	return g
}

// TestReplayConfig_NonceTTL: the nonce TTL is max age + clock skew + 1s,
// 5m31s with the defaults, and follows both windows.
func TestReplayConfig_NonceTTL(t *testing.T) {
	cases := []struct {
		cfg  ReplayConfig
		want time.Duration
	}{
		{testReplayConfig, 5*time.Minute + 31*time.Second},
		{ReplayConfig{MaxAge: 2 * time.Minute, ClockSkew: 10 * time.Second}, 2*time.Minute + 11*time.Second},
		{ReplayConfig{MaxAge: time.Hour, ClockSkew: 5 * time.Minute}, time.Hour + 5*time.Minute + time.Second},
		{ReplayConfig{MaxAge: time.Millisecond, ClockSkew: time.Millisecond}, time.Second + 2*time.Millisecond},
	}
	for _, tc := range cases {
		if got := tc.cfg.NonceTTL(); got != tc.want {
			t.Errorf("%+v: NonceTTL() = %s, want %s", tc.cfg, got, tc.want)
		}
	}
	if got := testReplayConfig.NonceTTL(); got != 331*time.Second {
		t.Errorf("default NonceTTL() = %s, want 5m31s", got)
	}
}

// TestReplayConfig_Validate: zero or negative windows are refused, and so
// are windows whose nonce TTL would overflow; NewReplayGuard refuses what
// Validate refuses.
func TestReplayConfig_Validate(t *testing.T) {
	bad := map[string]ReplayConfig{
		"zero max age":       {MaxAge: 0, ClockSkew: 30 * time.Second},
		"negative max age":   {MaxAge: -time.Second, ClockSkew: 30 * time.Second},
		"zero clock skew":    {MaxAge: 5 * time.Minute, ClockSkew: 0},
		"negative skew":      {MaxAge: 5 * time.Minute, ClockSkew: -time.Nanosecond},
		"both zero":          {},
		"ttl would overflow": {MaxAge: math.MaxInt64 - time.Second, ClockSkew: time.Second},
	}
	for name, cfg := range bad {
		t.Run(name, func(t *testing.T) {
			if err := cfg.Validate(); err == nil {
				t.Errorf("Validate(%+v) = nil, want an error", cfg)
			}
			g, err := NewReplayGuard(nil, cfg)
			if err == nil || g != nil {
				t.Errorf("NewReplayGuard(%+v) = (%v, %v), want (nil, error)", cfg, g, err)
			}
		})
	}
	largest := ReplayConfig{MaxAge: math.MaxInt64 - 2*time.Second, ClockSkew: time.Second}
	for _, cfg := range []ReplayConfig{testReplayConfig, {MaxAge: time.Nanosecond, ClockSkew: time.Nanosecond}, largest} {
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", cfg, err)
		}
		if cfg.NonceTTL() <= 0 {
			t.Errorf("%+v: NonceTTL() = %s, want > 0", cfg, cfg.NonceTTL())
		}
	}
	g := newTestReplayGuard(t, nil)
	if g.Config() != testReplayConfig {
		t.Errorf("Config() = %+v, want %+v", g.Config(), testReplayConfig)
	}
}

// TestReplayGuard_ClaimsNonceForTheDerivedTTL: the guard claims
// nonce:{tenant}:{nonce} with the time of the check as the value and the
// derived TTL, for every configuration.
func TestReplayGuard_ClaimsNonceForTheDerivedTTL(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, cfg := range []ReplayConfig{testReplayConfig, {MaxAge: 2 * time.Minute, ClockSkew: 10 * time.Second}} {
		clock := &fakeClock{t: t0}
		store := newFakeNonces(clock)
		g := guardOnClock(t, cfg, clock, store)
		ts := t0.UnixMilli()
		if err := g.Check(context.Background(), "acme", ts, "aZ19bCde3fGhTtl1"); err != nil {
			t.Fatalf("%+v: fresh envelope refused: %v", cfg, err)
		}
		want := claimCall{key: "nonce:acme:aZ19bCde3fGhTtl1", value: ts, ttl: cfg.MaxAge + cfg.ClockSkew + time.Second}
		if len(store.calls) != 1 || store.calls[0] != want {
			t.Errorf("%+v: claims = %+v, want [%+v]", cfg, store.calls, want)
		}
	}
}

// replayOutcome replays the same envelope at t and returns the error (nil
// means the replay was accepted).
func replayOutcome(g *ReplayGuard, clock *fakeClock, t time.Time, innerTs int64, nonce string) error {
	clock.set(t)
	return g.Check(context.Background(), "acme", innerTs, nonce)
}

// TestReplayGuard_NonceHeldWhileEnvelopeAgeValid is the replay-gap test: an
// envelope used once at t0 can never be used again, at any instant, while
// its inner ts is still age-valid. The worst case is an inner ts at the far
// edge of the allowed clock skew (t0 + skew), which stays age-valid until
// t0 + skew + max age; the nonce must be held until then, and once the
// envelope is too old the age check refuses it. Checked every 250 ms and at
// every millisecond around the end of the age-valid span, for the default
// and a configured pair of windows, with the inner ts at the skew edge and
// at t0.
func TestReplayGuard_NonceHeldWhileEnvelopeAgeValid(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, cfg := range []ReplayConfig{testReplayConfig, {MaxAge: 2 * time.Minute, ClockSkew: 10 * time.Second}} {
		for _, skewed := range []bool{true, false} {
			name := fmt.Sprintf("max_age=%s skew=%s inner_at_skew_edge=%v", cfg.MaxAge, cfg.ClockSkew, skewed)
			t.Run(name, func(t *testing.T) {
				clock := &fakeClock{t: t0}
				store := newFakeNonces(clock)
				g := guardOnClock(t, cfg, clock, store)
				inner := t0
				if skewed {
					inner = t0.Add(cfg.ClockSkew)
				}
				innerTs := inner.UnixMilli()
				const nonce = "aZ19bCde3fGhEdge"
				if err := g.Check(context.Background(), "acme", innerTs, nonce); err != nil {
					t.Fatalf("first use refused: %v", err)
				}
				// The last instant (ms precision) at which the envelope is
				// still age-valid.
				lastValid := inner.Add(cfg.MaxAge)

				var instants []time.Time
				for at := t0; !at.After(lastValid.Add(5 * time.Second)); at = at.Add(250 * time.Millisecond) {
					instants = append(instants, at)
				}
				for d := -1500 * time.Millisecond; d <= 1500*time.Millisecond; d += time.Millisecond {
					instants = append(instants, lastValid.Add(d))
				}
				for _, at := range instants {
					err := replayOutcome(g, clock, at, innerTs, nonce)
					switch {
					case err == nil:
						t.Fatalf("the envelope was accepted again at t0+%s (age-valid until t0+%s)", at.Sub(t0), lastValid.Sub(t0))
					case !at.After(lastValid) && !errors.Is(err, ErrNonceReused):
						t.Fatalf("at t0+%s (age-valid): err = %v, want ErrNonceReused", at.Sub(t0), err)
					case at.Sub(lastValid) >= time.Millisecond && !errors.Is(err, ErrTimestampExpired):
						t.Fatalf("at t0+%s (too old): err = %v, want ErrTimestampExpired", at.Sub(t0), err)
					}
				}
				// The exact instant the old TTL (max age alone) ended: refused
				// as a reused nonce, not accepted.
				if err := replayOutcome(g, clock, t0.Add(cfg.MaxAge), innerTs, nonce); !errors.Is(err, ErrNonceReused) {
					t.Errorf("at t0+max age: err = %v, want ErrNonceReused", err)
				}
			})
		}
	}
}

// TestReplayGuard_MaxAgeTTLLeavesTheGap shows that the test above detects
// the gap: with the nonce kept for the max age alone, an envelope stamped at
// the far edge of the skew is accepted a second time after the max age.
func TestReplayGuard_MaxAgeTTLLeavesTheGap(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: t0}
	store := newFakeNonces(clock)
	store.ttlOverride = testReplayConfig.MaxAge
	g := guardOnClock(t, testReplayConfig, clock, store)
	innerTs := t0.Add(testReplayConfig.ClockSkew).UnixMilli()
	const nonce = "aZ19bCde3fGhGap1"
	if err := g.Check(context.Background(), "acme", innerTs, nonce); err != nil {
		t.Fatalf("first use refused: %v", err)
	}
	if err := replayOutcome(g, clock, t0.Add(testReplayConfig.MaxAge+15*time.Second), innerTs, nonce); err != nil {
		t.Fatalf("with a max-age TTL the replay at t0+5m15s should get through (that is the gap), got %v", err)
	}
}

// TestReplayGuard_WindowsFollowConfig: the age and skew checks use the
// configured windows, at millisecond precision, on the injected clock.
func TestReplayGuard_WindowsFollowConfig(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, cfg := range []ReplayConfig{testReplayConfig, {MaxAge: 2 * time.Minute, ClockSkew: 10 * time.Second}} {
		clock := &fakeClock{t: now}
		store := newFakeNonces(clock)
		g := guardOnClock(t, cfg, clock, store)
		cases := []struct {
			inner time.Time
			want  error
		}{
			{now, nil},
			{now.Add(-cfg.MaxAge), nil},
			{now.Add(-cfg.MaxAge - time.Millisecond), ErrTimestampExpired},
			{now.Add(cfg.ClockSkew), nil},
			{now.Add(cfg.ClockSkew + time.Millisecond), ErrTimestampFuture},
		}
		for i, tc := range cases {
			ts := tc.inner.UnixMilli()
			err := g.Check(context.Background(), "acme", ts, fmt.Sprintf("aZ19bCde3fGhWin%d", i))
			if !errors.Is(err, tc.want) {
				t.Errorf("%+v: inner ts now+(%s): err = %v, want %v", cfg, tc.inner.Sub(now), err, tc.want)
			}
		}
		// The clock moves on: an envelope fresh a moment ago expires.
		ts := now.UnixMilli()
		clock.advance(cfg.MaxAge + time.Millisecond)
		if err := g.Check(context.Background(), "acme", ts, "aZ19bCde3fGhLate"); !errors.Is(err, ErrTimestampExpired) {
			t.Errorf("%+v: after the clock moved past the max age: err = %v, want ErrTimestampExpired", cfg, err)
		}
	}
}

// TestReplayGuard_SkewEdgeEnvelopeIsAReuseLater is the case of the
// architecture's replay text: an inner ts 30s ahead is accepted at t0 and
// is a reused nonce, not an accepted replay, at t0 + 5m10s, when it is
// still age-valid.
func TestReplayGuard_SkewEdgeEnvelopeIsAReuseLater(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: t0}
	g := guardOnClock(t, testReplayConfig, clock, newFakeNonces(clock))
	ts := t0.Add(30 * time.Second).UnixMilli()
	if err := g.Check(context.Background(), "acme", ts, "aZ19bCde3fGhSkew"); err != nil {
		t.Fatalf("at t0: %v", err)
	}
	clock.set(t0.Add(5*time.Minute + 10*time.Second))
	if err := g.Check(context.Background(), "acme", ts, "aZ19bCde3fGhSkew"); !errors.Is(err, ErrNonceReused) {
		t.Fatalf("at t0+5m10s: err = %v, want ErrNonceReused", err)
	}
}

// TestReplayGuard_NoncesAreTenantScoped: two tenants may use the same nonce;
// one tenant may not use it twice.
func TestReplayGuard_NoncesAreTenantScoped(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: t0}
	g := guardOnClock(t, testReplayConfig, clock, newFakeNonces(clock))
	ts := t0.UnixMilli()
	for _, tenant := range []string{"acme", "globex"} {
		if err := g.Check(context.Background(), tenant, ts, "aZ19bCde3fGhSame"); err != nil {
			t.Fatalf("%s: %v", tenant, err)
		}
	}
	if err := g.Check(context.Background(), "acme", ts, "aZ19bCde3fGhSame"); !errors.Is(err, ErrNonceReused) {
		t.Fatalf("acme again: err = %v, want ErrNonceReused", err)
	}
}

// TestReplayGuard_RejectionsCarryTheirCodes: the guard's errors are
// envelope errors with the REPLAY_* raw codes, answered as REQUEST_REJECTED.
func TestReplayGuard_RejectionsCarryTheirCodes(t *testing.T) {
	for err, code := range map[error]string{
		ErrTimestampExpired: CodeReplayExpired,
		ErrTimestampFuture:  CodeReplayFuture,
		ErrNonceReused:      CodeReplayNonceReused,
	} {
		if CodeOf(err) != code || PublicCode(code) != PublicRequestRejected || !IsReplay(code) {
			t.Errorf("%v: code %q, public %q", err, CodeOf(err), PublicCode(code))
		}
	}
}

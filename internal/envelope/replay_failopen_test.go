package envelope

// The replay guard's fail-open path is by design (availability over strict
// replay rejection); these tests pin that it is visible through
// replay_fail_open_total.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/obs"

	"github.com/redis/go-redis/v9"
)

// TestReplayGuard_NilRedis_FailsOpenAndCounts: no Redis client → nonce check
// skipped, request allowed, counter incremented.
func TestReplayGuard_NilRedis_FailsOpenAndCounts(t *testing.T) {
	g := newTestReplayGuard(t, nil)
	before := obs.M.ReplayFailOpen.Get()

	now := time.Now().UnixMilli()
	if err := g.Check(context.Background(), "acme", now, "nonce-nil-redis"); err != nil {
		t.Fatalf("fail-open must allow the request, got: %v", err)
	}

	if got := obs.M.ReplayFailOpen.Get() - before; got != 1 {
		t.Errorf("replay_fail_open_total grew by %d, want 1", got)
	}
}

// TestReplayGuard_RedisError_FailsOpenAndCounts: an unreachable Redis errors
// the SetNX → request allowed, counter incremented.
func TestReplayGuard_RedisError_FailsOpenAndCounts(t *testing.T) {
	// 127.0.0.1:1 refuses connections immediately; retries disabled so the
	// test stays fast and increments exactly once.
	client := redis.NewClient(&redis.Options{
		Addr:        "127.0.0.1:1",
		DialTimeout: 100 * time.Millisecond,
		ReadTimeout: 100 * time.Millisecond,
		MaxRetries:  -1,
	})
	t.Cleanup(func() { _ = client.Close() })

	g := newTestReplayGuard(t, client)
	before := obs.M.ReplayFailOpen.Get()

	now := time.Now().UnixMilli()
	if err := g.Check(context.Background(), "acme", now, "nonce-redis-down"); err != nil {
		t.Fatalf("fail-open must allow the request when Redis errors, got: %v", err)
	}

	if got := obs.M.ReplayFailOpen.Get() - before; got != 1 {
		t.Errorf("replay_fail_open_total grew by %d, want 1", got)
	}
}

// TestReplayGuard_TimestampRejections_DoNotCountFailOpen: a hard rejection
// (expired inner ts) is NOT a fail-open — the counter must not move.
func TestReplayGuard_TimestampRejections_DoNotCountFailOpen(t *testing.T) {
	g := newTestReplayGuard(t, nil)
	before := obs.M.ReplayFailOpen.Get()

	staleTs := time.Now().Add(-2 * testReplayConfig.MaxAge).UnixMilli()
	if err := g.Check(context.Background(), "acme", staleTs, "nonce-stale"); err == nil {
		t.Fatal("expired inner timestamp must be rejected")
	}

	if got := obs.M.ReplayFailOpen.Get() - before; got != 0 {
		t.Errorf("replay_fail_open_total grew by %d on a hard rejection, want 0", got)
	}
}

// erroringNonces fails every claim while down is set.
type erroringNonces struct {
	fakeNonces
	down bool
}

func (e *erroringNonces) claim(ctx context.Context, key string, value int64, ttl time.Duration) (bool, error) {
	if e.down {
		return false, context.DeadlineExceeded
	}
	return e.fakeNonces.claim(ctx, key, value, ttl)
}

// TestReplayGuard_FailingOpen: a guard without a client is always failing
// open; with a store it fails open from the first claim that errors until a
// claim reaches the store again (a reused nonce counts as reaching it), and
// a timestamp refusal changes nothing.
func TestReplayGuard_FailingOpen(t *testing.T) {
	if g := newTestReplayGuard(t, nil); !g.FailingOpen() {
		t.Error("a guard without a Valkey client is not failing open")
	}

	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	store := &erroringNonces{fakeNonces: *newFakeNonces(clock)}
	g, err := newReplayGuard(store, testReplayConfig, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ts := clock.t.UnixMilli()
	if g.FailingOpen() {
		t.Fatal("a guard with a store is failing open before any check")
	}
	store.down = true
	if err := g.Check(ctx, "acme", ts, "nonce-down-0001"); err != nil || !g.FailingOpen() {
		t.Fatalf("Check with the store down = %v, FailingOpen %v; want nil and true", err, g.FailingOpen())
	}
	if err := g.Check(ctx, "acme", ts-time.Hour.Milliseconds(), "nonce-stale-001"); err == nil || !g.FailingOpen() {
		t.Fatalf("a stale ts = %v, FailingOpen %v; want a refusal that leaves the state", err, g.FailingOpen())
	}
	store.down = false
	if err := g.Check(ctx, "acme", ts, "nonce-up-000001"); err != nil || g.FailingOpen() {
		t.Fatalf("Check with the store back = %v, FailingOpen %v; want nil and false", err, g.FailingOpen())
	}
	store.down = true
	_ = g.Check(ctx, "acme", ts, "nonce-down-0002")
	store.down = false
	if err := g.Check(ctx, "acme", ts, "nonce-up-000001"); !errors.Is(err, ErrNonceReused) || g.FailingOpen() {
		t.Fatalf("a reused nonce with the store back = %v, FailingOpen %v; want ErrNonceReused and false", err, g.FailingOpen())
	}
}

// TestReplayGuard_ValkeyAnswered: a ping the guard's client answered (the
// server's readiness probe) clears the fail-open state a failed claim left,
// with no claim in between; the next failed claim sets it again; a guard
// without a client keeps failing open.
func TestReplayGuard_ValkeyAnswered(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	store := &erroringNonces{fakeNonces: *newFakeNonces(clock), down: true}
	g, err := newReplayGuard(store, testReplayConfig, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	ts := clock.t.UnixMilli()
	_ = g.Check(context.Background(), "acme", ts, "nonce-down-0001")
	if !g.FailingOpen() {
		t.Fatal("a failed claim did not fail open")
	}
	g.ValkeyAnswered()
	if g.FailingOpen() {
		t.Error("ValkeyAnswered left the guard failing open")
	}
	_ = g.Check(context.Background(), "acme", ts, "nonce-down-0002")
	if !g.FailingOpen() {
		t.Error("a failed claim after ValkeyAnswered did not fail open")
	}
	nilGuard := newTestReplayGuard(t, nil)
	nilGuard.ValkeyAnswered()
	if !nilGuard.FailingOpen() {
		t.Error("a guard without a client stopped failing open")
	}
}

// ctxNonces is a nonce store that records the context of each claim; with
// hung set, a claim waits for its context to end (a Valkey that does not
// answer).
type ctxNonces struct {
	fakeNonces
	hung bool
	// Of the last claim: its context's error when the claim began, its
	// deadline and the value under ctxKey.
	err         error
	deadline    time.Time
	hasDeadline bool
	value       any
}

type ctxKey struct{}

func (c *ctxNonces) claim(ctx context.Context, key string, value int64, ttl time.Duration) (bool, error) {
	c.err = ctx.Err()
	c.deadline, c.hasDeadline = ctx.Deadline()
	c.value = ctx.Value(ctxKey{})
	if c.hung {
		<-ctx.Done()
		return false, ctx.Err()
	}
	return c.fakeNonces.claim(ctx, key, value, ttl)
}

// TestReplayGuard_ClaimOutlivesTheCaller: a caller whose context is
// cancelled, or past its deadline, before the claim (a client that hung up)
// still claims the nonce: the claim gets a live context with the caller's
// values and a deadline of its own, NonceClaimTimeout away. Nothing fails
// open, and the same nonce is a replay the next time.
func TestReplayGuard_ClaimOutlivesTheCaller(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "caller"))
	cancel()
	expired, cancel2 := context.WithDeadline(context.WithValue(context.Background(), ctxKey{}, "caller"), time.Now().Add(-time.Second))
	defer cancel2()
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{"cancelled", cancelled},
		{"past its deadline", expired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
			store := &ctxNonces{fakeNonces: *newFakeNonces(clock)}
			g, err := newReplayGuard(store, testReplayConfig, clock.now)
			if err != nil {
				t.Fatal(err)
			}
			failOpen := obs.M.ReplayFailOpen.Get()
			ts := clock.t.UnixMilli()

			start := time.Now()
			if err := g.Check(tc.ctx, "acme", ts, "nonce-caller-gone"); err != nil {
				t.Fatalf("Check = %v, want nil (claimed)", err)
			}
			if store.err != nil {
				t.Errorf("the claim's context was already done (%v): the caller's cancellation reached it", store.err)
			}
			if !store.hasDeadline || store.deadline.Before(start) || store.deadline.After(start.Add(NonceClaimTimeout+time.Second)) {
				t.Errorf("the claim's deadline = (%v, %v), want about %s after the check began", store.deadline, store.hasDeadline, NonceClaimTimeout)
			}
			if store.value != "caller" {
				t.Errorf("the claim's context lost the caller's values (got %v)", store.value)
			}
			if len(store.calls) != 1 {
				t.Fatalf("%d claims, want 1", len(store.calls))
			}
			if g.FailingOpen() {
				t.Error("FailingOpen after a claim that reached the store")
			}
			if err := g.Check(tc.ctx, "acme", ts, "nonce-caller-gone"); !errors.Is(err, ErrNonceReused) {
				t.Errorf("the same nonce again = %v, want ErrNonceReused", err)
			}
			if d := obs.M.ReplayFailOpen.Get() - failOpen; d != 0 {
				t.Errorf("replay_fail_open_total grew by %d, want 0", d)
			}
		})
	}
}

// TestReplayGuard_HungClaimFailsOpenAtItsTimeout: a claim the store never
// answers ends at the guard's own claim timeout, even for a caller without
// a deadline, and fails open: the envelope is accepted, counted, and the
// guard reports FailingOpen.
func TestReplayGuard_HungClaimFailsOpenAtItsTimeout(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	store := &ctxNonces{fakeNonces: *newFakeNonces(clock), hung: true}
	g, err := newReplayGuard(store, testReplayConfig, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	g.claimTimeout = 50 * time.Millisecond
	failOpen := obs.M.ReplayFailOpen.Get()

	start := time.Now()
	if err := g.Check(context.Background(), "acme", clock.t.UnixMilli(), "nonce-hung-claim"); err != nil {
		t.Fatalf("Check = %v, want nil (fail open)", err)
	}
	if took := time.Since(start); took < g.claimTimeout || took > g.claimTimeout+2*time.Second {
		t.Errorf("a hung claim took %s, want about the claim timeout %s", took, g.claimTimeout)
	}
	if d := obs.M.ReplayFailOpen.Get() - failOpen; d != 1 {
		t.Errorf("replay_fail_open_total grew by %d, want 1", d)
	}
	if !g.FailingOpen() {
		t.Error("not FailingOpen after a claim that timed out")
	}
}

// TestNewReplayGuard_ClaimTimeout: the guard bounds a claim by
// NonceClaimTimeout, one second.
func TestNewReplayGuard_ClaimTimeout(t *testing.T) {
	if NonceClaimTimeout != time.Second {
		t.Errorf("NonceClaimTimeout = %s, want 1s", NonceClaimTimeout)
	}
	if g := newTestReplayGuard(t, nil); g.claimTimeout != NonceClaimTimeout {
		t.Errorf("claim timeout = %s, want NonceClaimTimeout", g.claimTimeout)
	}
}

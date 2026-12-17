package envelope

import (
	"context"
	"fmt"
	"math"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/SignalGate/signalgate/internal/obs"
)

// nonceTTLMargin is added to the age-valid span of an envelope to give the
// nonce TTL; it absorbs the millisecond rounding of the age check.
const nonceTTLMargin = time.Second

// NonceClaimTimeout bounds one nonce claim in Valkey (the pool wait, the
// dial and the SET together, when the client honours context deadlines as
// serve's does). A claim that takes longer is a Valkey failure: the check
// fails open and is counted.
const NonceClaimTimeout = time.Second

// ReplayConfig holds the replay guard's windows (REPLAY_MAX_AGE and
// REPLAY_CLOCK_SKEW). The nonce TTL is not a setting of its own: it is
// derived from both (NonceTTL).
type ReplayConfig struct {
	// MaxAge is how old an inner ts may be.
	MaxAge time.Duration
	// ClockSkew is how far in the future an inner ts may be.
	ClockSkew time.Duration
}

// Validate refuses a zero or negative window and windows whose nonce TTL
// does not fit a time.Duration.
func (c ReplayConfig) Validate() error {
	if c.MaxAge <= 0 {
		return fmt.Errorf("replay max age must be > 0 (got %s)", c.MaxAge)
	}
	if c.ClockSkew <= 0 {
		return fmt.Errorf("replay clock skew must be > 0 (got %s)", c.ClockSkew)
	}
	if c.MaxAge > math.MaxInt64-c.ClockSkew-nonceTTLMargin {
		return fmt.Errorf("replay max age %s plus clock skew %s is too large", c.MaxAge, c.ClockSkew)
	}
	return nil
}

// NonceTTL is the lifetime of a claimed nonce: MaxAge + ClockSkew + 1s
// (5m31s with the defaults). An envelope whose inner ts sits at the far edge
// of the allowed skew stays age-valid for MaxAge + ClockSkew after its first
// use, so a shorter TTL would let the same envelope through once more near
// the end of that span.
func (c ReplayConfig) NonceTTL() time.Duration {
	return c.MaxAge + c.ClockSkew + nonceTTLMargin
}

// nonceStore claims nonces: claim sets key to value with ttl unless the key
// exists, and reports whether it set it.
type nonceStore interface {
	claim(ctx context.Context, key string, value int64, ttl time.Duration) (bool, error)
}

// valkeyNonces is the nonce store in Valkey: SET key value EX/PX ttl NX.
type valkeyNonces struct {
	client *redis.Client
}

func (v valkeyNonces) claim(ctx context.Context, key string, value int64, ttl time.Duration) (bool, error) {
	return v.client.SetNX(ctx, key, value, ttl).Result()
}

// ReplayGuard makes an envelope single-use and short-lived: its inner ts
// must be at most MaxAge old and at most ClockSkew ahead of the server's
// clock, and its nonce is claimed once per tenant as the Valkey key
// nonce:{tenant}:{nonce}, kept for ReplayConfig.NonceTTL. The request's own
// timestamp is never compared with ts.
type ReplayGuard struct {
	cfg    ReplayConfig
	nonces nonceStore       // nil: the nonce check fails open
	now    func() time.Time // the clock; a seam for tests
	// claimTimeout bounds one claim (NonceClaimTimeout; a seam for tests).
	claimTimeout time.Duration

	// failedOpen is set when a nonce check fails open and cleared when a
	// claim reaches Valkey again, or when the server's readiness probe
	// pings Valkey successfully (ValkeyAnswered; FailingOpen).
	failedOpen atomic.Bool
}

// NewReplayGuard creates a replay guard with the given windows, backed by
// Valkey (through the go-redis client). A nil client disables the nonce check
// (fail open, counted); the timestamp checks still run. It returns an error
// when cfg fails Validate.
func NewReplayGuard(redisClient *redis.Client, cfg ReplayConfig) (*ReplayGuard, error) {
	var nonces nonceStore
	if redisClient != nil {
		nonces = valkeyNonces{client: redisClient}
	}
	return newReplayGuard(nonces, cfg, time.Now)
}

// newReplayGuard is NewReplayGuard with the nonce store and the clock given.
func newReplayGuard(nonces nonceStore, cfg ReplayConfig, now func() time.Time) (*ReplayGuard, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &ReplayGuard{cfg: cfg, nonces: nonces, now: now, claimTimeout: NonceClaimTimeout}, nil
}

// Config returns the guard's windows.
func (g *ReplayGuard) Config() ReplayConfig { return g.cfg }

// FailingOpen reports whether the nonce check is failing open: the guard has
// no Valkey client, or its last nonce check met a Valkey error or timed out
// (until a later check reaches Valkey again, or ValkeyAnswered). A caller
// that gave up never sets it: claims do not run on the caller's context.
// The server's readiness answers "degraded" while it holds; it says nothing
// about checks not yet made, so readiness also probes Valkey itself.
func (g *ReplayGuard) FailingOpen() bool {
	return g.nonces == nil || g.failedOpen.Load()
}

// ValkeyAnswered records that the guard's own Valkey client answered a ping
// (the server's readiness probe): it clears the fail-open state a failed
// claim left, so /readyz is ready again once Valkey recovers, also when no
// envelope arrives to make a claim. A guard without a client keeps failing
// open. The next claim that fails sets the state again.
func (g *ReplayGuard) ValkeyAnswered() {
	g.failedOpen.Store(false)
}

// Check accepts an envelope's inner ts (Unix ms) and nonce for a tenant, or
// returns ErrTimestampExpired, ErrTimestampFuture or ErrNonceReused. The
// timestamp checks come first and need no Valkey call. A Valkey error, a
// claim slower than NonceClaimTimeout, or a guard without a client fails
// open: the envelope is accepted and replay_fail_open_total counts it.
//
// The claim runs on ctx's values without its cancellation or deadline,
// bounded by NonceClaimTimeout alone. A caller that gives up (a client that
// hangs up after sending its body, which cancels the request context) must
// neither leave the nonce unclaimed, so that its retry of the same envelope
// is a replay and not a second stored event, nor be counted as a Valkey
// failure.
func (g *ReplayGuard) Check(ctx context.Context, tenantID string, ts int64, nonce string) error {
	nowMs := g.now().UnixMilli()

	age := nowMs - ts
	if age > g.cfg.MaxAge.Milliseconds() {
		return ErrTimestampExpired
	}
	if age < -g.cfg.ClockSkew.Milliseconds() {
		return ErrTimestampFuture
	}

	if g.nonces == nil {
		// No Valkey client: fail open (as on a Valkey error), counted.
		obs.M.ReplayFailOpen.Add(1)
		return nil
	}
	key := fmt.Sprintf("nonce:%s:%s", tenantID, nonce)
	claimCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.claimTimeout)
	defer cancel()
	set, err := g.nonces.claim(claimCtx, key, nowMs, g.cfg.NonceTTL())
	if err != nil {
		// Valkey error or timeout (the caller's own cancellation cannot
		// reach claimCtx): accept (availability over strict replay
		// rejection), counted as replay_fail_open_total.
		g.failedOpen.Store(true)
		obs.M.ReplayFailOpen.Add(1)
		return nil
	}
	g.failedOpen.Store(false)
	if !set {
		// The key exists: the nonce was used before.
		return ErrNonceReused
	}
	return nil
}

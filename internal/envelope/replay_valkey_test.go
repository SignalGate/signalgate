package envelope

// The replay guard's Valkey path against a real Valkey: the nonce claim is
// SET nonce:{tenant}:{nonce} <now ms> PX <NonceTTL> NX, a second claim of the
// same tenant and nonce is ErrNonceReused, another tenant's claim of the same
// nonce passes, a caller whose context is cancelled still claims, and an
// envelope opened twice through the Opener is refused the second time.
// Where Docker is not reachable (testinfra.ProbeDocker) the tests skip; CI's
// skip budget fails a run in which they skip, so they stay part of the green
// build. `go test -short` skips them.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/testinfra"
)

// startValkey boots a throwaway Valkey for one test and returns a client.
// It skips the test under -short and where Docker is not reachable.
func startValkey(t *testing.T) *redis.Client {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	v, err := testinfra.StartValkey(t.Context())
	if err != nil {
		t.Fatalf("%v (Docker is required; use -short to skip this test)", err)
	}
	t.Cleanup(func() { _ = v.Terminate(context.Background()) })
	client := redis.NewClient(&redis.Options{Addr: v.Addr})
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// freshNonce is a nonce no earlier run has claimed (NoncePattern).
func freshNonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// TestReplayGuard_Valkey_ClaimsOnceWithTheDerivedTTL: the first claim sets
// the key with the claim time and a PTTL of NonceTTL (5m31s with the
// defaults), the second claim of the same tenant and nonce is refused
// without failing open, and the same nonce under another tenant passes.
func TestReplayGuard_Valkey_ClaimsOnceWithTheDerivedTTL(t *testing.T) {
	client := startValkey(t)
	ctx := t.Context()
	g, err := NewReplayGuard(client, testReplayConfig)
	if err != nil {
		t.Fatal(err)
	}
	failOpen := obs.M.ReplayFailOpen.Get()

	nonce := freshNonce(t)
	before := time.Now().UnixMilli()
	if err := g.Check(ctx, "acme", time.Now().UnixMilli(), nonce); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	after := time.Now().UnixMilli()

	key := "nonce:acme:" + nonce
	pttl, err := client.PTTL(ctx, key).Result()
	if err != nil {
		t.Fatalf("PTTL %s: %v", key, err)
	}
	want := testReplayConfig.NonceTTL()
	if want != 5*time.Minute+31*time.Second {
		t.Fatalf("NonceTTL = %s, want 5m31s with the default windows", want)
	}
	if pttl > want || pttl < want-time.Second {
		t.Errorf("PTTL of %s = %s, want within 1s below %s", key, pttl, want)
	}
	stored, err := client.Get(ctx, key).Int64()
	if err != nil {
		t.Fatalf("GET %s: %v", key, err)
	}
	if stored < before || stored > after {
		t.Errorf("the key holds %d, want the claim time in [%d, %d] (Unix ms)", stored, before, after)
	}

	if err := g.Check(ctx, "acme", time.Now().UnixMilli(), nonce); !errors.Is(err, ErrNonceReused) {
		t.Errorf("second claim of the same tenant and nonce = %v, want ErrNonceReused", err)
	}
	if err := g.Check(ctx, "other-tenant", time.Now().UnixMilli(), nonce); err != nil {
		t.Errorf("the same nonce under another tenant = %v, want accepted", err)
	}
	if _, err := client.Get(ctx, "nonce:other-tenant:"+nonce).Result(); err != nil {
		t.Errorf("another tenant's claim left no key: %v", err)
	}
	if got := obs.M.ReplayFailOpen.Get() - failOpen; got != 0 {
		t.Errorf("replay_fail_open_total grew by %d against a healthy Valkey, want 0", got)
	}
}

// TestReplayGuard_Valkey_CancelledCallerStillClaims: a check whose context
// is cancelled before the claim (a client that hung up) claims the nonce in
// Valkey all the same, with the derived TTL, without failing open; the
// next use of the nonce is a replay.
func TestReplayGuard_Valkey_CancelledCallerStillClaims(t *testing.T) {
	client := startValkey(t)
	g, err := NewReplayGuard(client, testReplayConfig)
	if err != nil {
		t.Fatal(err)
	}
	failOpen := obs.M.ReplayFailOpen.Get()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	nonce := freshNonce(t)
	if err := g.Check(ctx, "acme", time.Now().UnixMilli(), nonce); err != nil {
		t.Fatalf("Check with a cancelled context = %v, want nil (claimed)", err)
	}
	key := "nonce:acme:" + nonce
	want := testReplayConfig.NonceTTL()
	if pttl, err := client.PTTL(t.Context(), key).Result(); err != nil || pttl > want || pttl < want-time.Second {
		t.Errorf("PTTL %s = (%s, %v), want within 1s below %s (the nonce is claimed)", key, pttl, err, want)
	}
	if g.FailingOpen() {
		t.Error("FailingOpen after a cancelled caller, with Valkey healthy")
	}
	if got := obs.M.ReplayFailOpen.Get() - failOpen; got != 0 {
		t.Errorf("replay_fail_open_total grew by %d, want 0", got)
	}
	if err := g.Check(t.Context(), "acme", time.Now().UnixMilli(), nonce); !errors.Is(err, ErrNonceReused) {
		t.Errorf("the same nonce again = %v, want ErrNonceReused", err)
	}
}

// TestOpener_Valkey_SecondOpenIsAReplay: an envelope sealed for the tenant
// opens once through an Opener whose guard claims in Valkey, and the second
// open of the same envelope is REPLAY_NONCE_REUSED.
func TestOpener_Valkey_SecondOpenIsAReplay(t *testing.T) {
	client := startValkey(t)
	ring, err := NewRing(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewReplayGuard(client, testReplayConfig)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := collectorconfig.FromPublicKey(&testKey(t).PublicKey, vectorCID)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSealerFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	nonce := freshNonce(t)
	env, err := s.Seal(map[string]any{"screen_width": 1920}, SealOptions{Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	o := NewOpener(ring, g)
	tenant := Tenant{ID: "acme", CollectorID: vectorCID}
	op, err := o.Open(t.Context(), env, tenant)
	if err != nil || op.Inner.Nonce != nonce || op.Inner.Fields["screen_width"] != int64(1920) {
		t.Fatalf("first open = (%+v, %v)", op, err)
	}
	if _, err := o.Open(t.Context(), env, tenant); CodeOf(err) != CodeReplayNonceReused {
		t.Errorf("second open = %v, want %s", err, CodeReplayNonceReused)
	}
	if n, err := client.Exists(t.Context(), "nonce:acme:"+nonce).Result(); err != nil || n != 1 {
		t.Errorf("EXISTS nonce:acme:<nonce> = (%d, %v), want 1", n, err)
	}
}

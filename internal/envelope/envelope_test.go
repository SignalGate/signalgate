package envelope

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/obs"
)

// countingNonces is a nonce store that counts claims (every claim is
// accepted).
type countingNonces struct {
	mu    sync.Mutex
	calls int
}

func (c *countingNonces) claim(context.Context, string, int64, time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return true, nil
}

// testRig is an opener over the test-only key plus a sealer for the vector
// tenant, on a fixed clock.
type testRig struct {
	opener *Opener
	sealer *Sealer
	clock  *fakeClock
	nonces *countingNonces
	tenant Tenant
}

func newRig(t *testing.T, keys ...Keyring) *testRig {
	t.Helper()
	var ring Keyring
	if len(keys) > 0 {
		ring = keys[0]
	} else {
		r, err := NewRing(testKey(t))
		if err != nil {
			t.Fatal(err)
		}
		ring = r
	}
	clock := &fakeClock{t: time.UnixMilli(vectorNow)}
	nonces := &countingNonces{}
	g, err := newReplayGuard(nonces, testReplayConfig, clock.now)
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
	s.now = clock.now
	o := NewOpener(ring, g)
	o.now = clock.now
	return &testRig{opener: o, sealer: s, clock: clock, nonces: nonces, tenant: Tenant{ID: "acme", CollectorID: vectorCID}}
}

func (r *testRig) open(t *testing.T, env string) (*Opened, error) {
	t.Helper()
	return r.opener.Open(context.Background(), env, r.tenant)
}

func (r *testRig) seal(t *testing.T, fp any, opts SealOptions) string {
	t.Helper()
	env, err := r.sealer.Seal(fp, opts)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return env
}

// TestOpen_SealRoundTrip: what the sealer seals, with either body
// encoding, opens to the same fields, ts and nonce under the config's kid.
func TestOpen_SealRoundTrip(t *testing.T) {
	r := newRig(t)
	for _, raw := range []bool{false, true} {
		env := r.seal(t, sampleFields, SealOptions{Raw: raw})
		if !strings.HasPrefix(env, Tag) {
			t.Fatalf("envelope %.10q… does not start with the tag", env)
		}
		op, err := r.open(t, env)
		if err != nil {
			t.Fatalf("raw=%v: Open: %v", raw, err)
		}
		if op.Gzip == raw {
			t.Errorf("raw=%v: opened with Gzip=%v", raw, op.Gzip)
		}
		if op.KID.String() != TestOnlyKID || op.CID != vectorCID || op.TS != vectorNow || !NoncePattern.MatchString(op.Nonce) || len(op.Nonce) != NonceLength {
			t.Errorf("raw=%v: opened kid %s cid %s ts %d nonce %q", raw, op.KID, op.CID, op.TS, op.Nonce)
		}
		got, _ := json.Marshal(op.Fields)
		want, _ := json.Marshal(sampleFields)
		if !bytes.Equal(got, want) {
			t.Errorf("raw=%v: fields\n got %s\nwant %s", raw, got, want)
		}
		if op.Dropped != nil {
			t.Errorf("raw=%v: dropped %v", raw, op.Dropped)
		}
	}
}

// TestOpen_SizeBounds: the envelope string bound (48 KiB) and the blob
// floor (292 bytes) are checked before the kid lookup; the inner bound (32
// KiB) holds for raw and inflated bodies, at the byte.
func TestOpen_SizeBounds(t *testing.T) {
	r := newRig(t)
	// A string of exactly the bound passes the length check (its zero kid
	// is then unknown); one byte more is too large.
	atBound := Tag + strings.Repeat("A", MaxEnvelopeLength-len(Tag))
	if _, err := r.open(t, atBound); CodeOf(err) != CodeKeyUnknown {
		t.Errorf("%d-byte envelope: %v, want %s", len(atBound), err, CodeKeyUnknown)
	}
	if _, err := r.open(t, atBound+"A"); CodeOf(err) != CodeTooLarge {
		t.Errorf("%d-byte envelope: %v, want %s", len(atBound)+1, err, CodeTooLarge)
	}
	for n, want := range map[int]string{0: CodeTooShort, 1: CodeTooShort, MinBlobLength - 1: CodeTooShort, MinBlobLength: CodeKeyUnknown} {
		env := Tag + base64.RawURLEncoding.EncodeToString(make([]byte, n))
		if _, err := r.open(t, env); CodeOf(err) != want {
			t.Errorf("%d-byte blob: %v, want %s", n, err, want)
		}
	}

	// Inner JSON padded with trailing whitespace (valid JSON) to the bound.
	padded := func(n int) []byte {
		inner, err := MarshalInner(vectorCID, vectorNow, "aZ19bCde3fGhBnd1", json.RawMessage(`{"screen_width":1920}`))
		if err != nil {
			t.Fatal(err)
		}
		return append(inner, bytes.Repeat([]byte(" "), n-len(inner))...)
	}
	for _, raw := range []bool{true, false} {
		for n, want := range map[int]string{MaxInnerLength: "", MaxInnerLength + 1: CodeInnerTooLarge} {
			env, err := r.sealer.sealInner(padded(n), raw)
			if n > MaxInnerLength {
				if err == nil {
					t.Errorf("the sealer sealed a %d-byte inner", n)
				}
				// Seal it past the sealer's own bound to check the opener.
				body := padded(n)
				if !raw {
					body = gzipOf(t, body)
				}
				blob := buildBlob(t, blobSpec{kid: r.sealer.config.KID, aad: aad(r.sealer.config.KID), wrapTo: r.sealer.pub}, body, detRand("bound"))
				env, err = Tag+base64.RawURLEncoding.EncodeToString(blob), nil
			}
			if err != nil {
				t.Fatalf("raw=%v n=%d: seal: %v", raw, n, err)
			}
			if len(env) > MaxEnvelopeLength {
				t.Fatalf("raw=%v n=%d: the envelope is %d bytes", raw, n, len(env))
			}
			_, err = r.open(t, env)
			if want == "" && err != nil || want != "" && CodeOf(err) != want {
				t.Errorf("raw=%v, %d-byte inner: %v, want %q", raw, n, err, want)
			}
		}
	}
}

// TestOpen_NoValkeyCallBeforeTheReplayGuard: no failure of the steps
// before the replay guard, and no timestamp rejection, claims a nonce;
// only an envelope that passed every other check does.
func TestOpen_NoValkeyCallBeforeTheReplayGuard(t *testing.T) {
	f, _ := readVectors(t)
	for _, v := range f.Invalid {
		r := newRig(t)
		if _, err := r.open(t, v.Envelope); err == nil {
			t.Fatalf("%s: opened", v.Name)
		}
		if r.nonces.calls != 0 {
			t.Errorf("%s (%s): %d nonce claims, want 0", v.Name, v.Code, r.nonces.calls)
		}
	}
	r := newRig(t)
	if _, err := r.open(t, f.Valid[0].Envelope); err != nil {
		t.Fatal(err)
	}
	if r.nonces.calls != 1 {
		t.Errorf("a valid envelope made %d claims, want 1", r.nonces.calls)
	}
}

// TestOpen_Counters: a refusal counts envelopes_rejected_total under its
// reason; a key that decrypted an envelope counts envelopes_opened_total
// under its kid even when a later step refuses it, and an unwrap or GCM
// failure does not; dropped fp members count under their reasons.
func TestOpen_Counters(t *testing.T) {
	f, _ := readVectors(t)
	for _, v := range f.Invalid {
		r := newRig(t)
		reason := Reason(v.Code)
		before := obs.M.EnvelopesRejected.Get(reason)
		openedBefore := obs.M.EnvelopesOpened.Get(TestOnlyKID)
		r.open(t, v.Envelope)
		if got := obs.M.EnvelopesRejected.Get(reason) - before; got != 1 {
			t.Errorf("%s: envelopes_rejected_total{%s} grew by %d, want 1", v.Name, reason, got)
		}
		decrypted := !map[string]bool{
			CodeMissing: true, CodeFormatUnsupported: true, CodeTooLarge: true, CodeBase64Invalid: true,
			CodeTooShort: true, CodeKeyUnknown: true, CodeUnwrapFailed: true, CodeDecryptFailed: true,
		}[v.Code]
		want := uint64(0)
		if decrypted {
			want = 1
		}
		if got := obs.M.EnvelopesOpened.Get(TestOnlyKID) - openedBefore; got != want {
			t.Errorf("%s: envelopes_opened_total{%s} grew by %d, want %d", v.Name, TestOnlyKID, got, want)
		}
		if decrypted != (len(r.opener.Usage()) == 1) {
			t.Errorf("%s: usage %+v", v.Name, r.opener.Usage())
		}
	}
	r := newRig(t)
	unknown, serverSet := obs.M.EnvelopeFieldsDropped.Get(DropUnknown), obs.M.EnvelopeFieldsDropped.Get(DropServerSet)
	rejected := obs.M.EnvelopesRejected.Snapshot()
	op, err := r.open(t, f.Valid[3].Envelope) // the dropped-names vector
	if err != nil {
		t.Fatal(err)
	}
	if obs.M.EnvelopeFieldsDropped.Get(DropUnknown)-unknown != uint64(op.Dropped[DropUnknown]) ||
		obs.M.EnvelopeFieldsDropped.Get(DropServerSet)-serverSet != uint64(op.Dropped[DropServerSet]) || op.Dropped[DropServerSet] != 3 {
		t.Errorf("envelope_fields_dropped_total does not follow the drops %v", op.Dropped)
	}
	for k, v := range obs.M.EnvelopesRejected.Snapshot() {
		if v != rejected[k] {
			t.Errorf("an opened envelope moved envelopes_rejected_total{%s}", k)
		}
	}
}

// TestOpen_Usage: the opener records, per kid, how many envelopes the key
// decrypted and when it last did, on its clock.
func TestOpen_Usage(t *testing.T) {
	r := newRig(t)
	if len(r.opener.Usage()) != 0 {
		t.Fatal("a new opener has usage")
	}
	r.open(t, r.seal(t, nil, SealOptions{}))
	r.clock.advance(time.Minute)
	r.open(t, r.seal(t, nil, SealOptions{}))
	u := r.opener.Usage()
	if len(u) != 1 || u[0].KID.String() != TestOnlyKID || u[0].Opened != 2 || !u[0].LastOpened.Equal(time.UnixMilli(vectorNow).Add(time.Minute)) {
		t.Errorf("usage %+v", u)
	}
}

// TestOpen_EveryKeyOfTheRingOpens: an envelope sealed for any key of the
// ring opens, so a page with an older config keeps working until its key is
// retired; the kid in the header picks the key.
func TestOpen_EveryKeyOfTheRingOpens(t *testing.T) {
	extra := extraKeys(t)
	ring, err := NewRing(testKey(t), extra[0])
	if err != nil {
		t.Fatal(err)
	}
	if ring.Newest().Private != extra[0] {
		t.Fatal("the last key of NewRing is not the newest")
	}
	r := newRig(t, ring)
	for _, priv := range []*rsa.PrivateKey{testKey(t), extra[0]} {
		k, _ := newKey(priv)
		cfg, err := k.CollectorConfig(vectorCID)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := NewSealerFor(cfg)
		env, err := s.Seal(nil, SealOptions{TS: vectorNow})
		if err != nil {
			t.Fatal(err)
		}
		op, err := r.open(t, env)
		if err != nil || op.KID != k.KID {
			t.Errorf("key %s: Open = (%v, %v)", k.KID, op, err)
		}
	}
	// A key outside the ring is unknown.
	k, _ := newKey(extra[1])
	cfg, _ := k.CollectorConfig(vectorCID)
	s, _ := NewSealerFor(cfg)
	env, _ := s.Seal(nil, SealOptions{TS: vectorNow})
	if _, err := r.open(t, env); !errors.Is(err, ErrKeyUnknown) {
		t.Errorf("a key outside the ring: %v, want %s", err, CodeKeyUnknown)
	}
}

// TestOpen_ErrorsNameNoContent: no refusal's text carries the envelope, the
// sealed cid or nonce, or a field value.
func TestOpen_ErrorsNameNoContent(t *testing.T) {
	f, _ := readVectors(t)
	for _, v := range f.Invalid {
		_, err := newRig(t).open(t, v.Envelope)
		msg := err.Error()
		for _, secret := range []string{vectorCID, vectorOtherCID, "Example", "1920"} {
			if strings.Contains(msg, secret) {
				t.Errorf("%s: error %q names %q", v.Name, msg, secret)
			}
		}
		if len(v.Envelope) > 16 && strings.Contains(msg, v.Envelope[5:21]) {
			t.Errorf("%s: error %q holds envelope text", v.Name, msg)
		}
	}
}

// TestNewOpener_NeedsBothPorts: ports are never nil.
func TestNewOpener_NeedsBothPorts(t *testing.T) {
	ring, _ := NewRing(testKey(t))
	g := newTestReplayGuard(t, nil)
	for name, f := range map[string]func(){
		"no keyring": func() { NewOpener(nil, g) },
		"no guard":   func() { NewOpener(ring, nil) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: NewOpener did not panic", name)
				}
			}()
			f()
		}()
	}
}

// TestOpen_ConcurrentOpens: the opener is safe for concurrent use (run
// under -race).
func TestOpen_ConcurrentOpens(t *testing.T) {
	r := newRig(t)
	envs := make([]string, 16)
	for i := range envs {
		envs[i] = r.seal(t, sampleFields, SealOptions{Raw: i%2 == 0})
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(envs))
	for _, env := range envs {
		wg.Add(1)
		go func(env string) {
			defer wg.Done()
			_, err := r.opener.Open(context.Background(), env, r.tenant)
			errs <- err
		}(env)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if u := r.opener.Usage(); len(u) != 1 || u[0].Opened != uint64(len(envs)) {
		t.Errorf("usage %+v", u)
	}
}

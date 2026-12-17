package envelope

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
)

// openRaw decrypts an envelope with priv without the opener and returns
// the body (still gzip-compressed when it was).
func openRaw(t *testing.T, priv *rsa.PrivateKey, env string) []byte {
	t.Helper()
	blob, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(env, Tag))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.DecryptOAEP(sha256.New(), nil, priv, blob[20:276], nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	body, err := gcm.Open(nil, blob[8:20], blob[276:], append([]byte("sgo1"), blob[:8]...))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// TestNewSealer: a sealer needs a valid collector config string.
func TestNewSealer(t *testing.T) {
	cfg, err := collectorconfig.FromPublicKey(&testKey(t).PublicKey, vectorCID)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSealer(cfg.String())
	if err != nil || s.Config().KID != cfg.KID || s.Config().CollectorID != vectorCID {
		t.Fatalf("NewSealer = (%v, %v)", s, err)
	}
	for _, bad := range []string{"", "sgc1_", cfg.String() + "x", strings.Replace(cfg.String(), "sgc1_", "sgc2_", 1)} {
		if _, err := NewSealer(bad); !errors.Is(err, collectorconfig.ErrMalformed) {
			t.Errorf("NewSealer(%.12q…) = %v, want ErrMalformed", bad, err)
		}
	}
	if _, err := NewSealerFor(collectorconfig.Config{}); err == nil {
		t.Error("NewSealerFor accepted an empty config")
	}
}

// TestSeal_Body: the body is gzip unless Raw, and holds the inner JSON
// {cid, ts, nonce, fp} in that order, compact, with the config's cid; the
// header carries the config's kid.
func TestSeal_Body(t *testing.T) {
	r := newRig(t)
	for _, raw := range []bool{false, true} {
		env := r.seal(t, json.RawMessage(` { "screen_width" : 1920 } `), SealOptions{Raw: raw, TS: 42, Nonce: "aZ19bCde3fGhBody"})
		body := openRaw(t, testKey(t), env)
		if bytes.HasPrefix(body, gzipMagic) == raw {
			t.Errorf("raw=%v: the body starts with % x", raw, body[:2])
		}
		if !raw {
			out, _, err := readBody(body)
			if err != nil {
				t.Fatal(err)
			}
			body = out
		}
		want := `{"cid":"` + vectorCID + `","ts":42,"nonce":"aZ19bCde3fGhBody","fp":{"screen_width":1920}}`
		if string(body) != want {
			t.Errorf("raw=%v: inner\n got %s\nwant %s", raw, body, want)
		}
		blob, _ := base64.RawURLEncoding.DecodeString(env[len(Tag):])
		if kid := r.sealer.Config().KID; !bytes.Equal(blob[:8], kid[:]) {
			t.Errorf("header kid % x, want the config's", blob[:8])
		}
	}
}

// TestSeal_Options: the defaults (now, a fresh nonce, the empty fp) and the
// refusals (a bad nonce, a negative ts, an fp that is not a JSON object, an
// inner over the bound).
func TestSeal_Options(t *testing.T) {
	r := newRig(t)
	op, err := r.open(t, r.seal(t, nil, SealOptions{}))
	if err != nil || op.TS != vectorNow || len(op.Nonce) != NonceLength || len(op.Fields) != 0 {
		t.Fatalf("defaults: (%+v, %v)", op, err)
	}
	r.clock.advance(time.Second)
	op, err = r.open(t, r.seal(t, map[string]any{"cookie_enabled": true}, SealOptions{}))
	if err != nil || op.TS != vectorNow+1000 || op.Fields["cookie_enabled"] != true {
		t.Fatalf("a map fp: (%+v, %v)", op, err)
	}
	for name, c := range map[string]struct {
		fp   any
		opts SealOptions
	}{
		"nonce too short":     {nil, SealOptions{Nonce: "short"}},
		"nonce with a dot":    {nil, SealOptions{Nonce: "aZ19bCde3fGh.bad"}},
		"negative ts":         {nil, SealOptions{TS: -1}},
		"fp an array":         {[]int{1}, SealOptions{}},
		"fp a raw string":     {json.RawMessage(`"x"`), SealOptions{}},
		"fp invalid JSON":     {[]byte(`{"a":`), SealOptions{}},
		"fp a channel":        {make(chan int), SealOptions{}},
		"inner over 32 KiB":   {map[string]string{"gpu_vendor": strings.Repeat("v", MaxInnerLength)}, SealOptions{}},
		"fp null raw message": {json.RawMessage(`null`), SealOptions{}},
	} {
		if _, err := r.sealer.Seal(c.fp, c.opts); err == nil {
			t.Errorf("%s: Seal succeeded", name)
		}
	}
}

// TestSeal_FreshEachTime: two seals of the same input share nothing but
// the kid (fresh AES key, IV and nonce).
func TestSeal_FreshEachTime(t *testing.T) {
	r := newRig(t)
	a := r.seal(t, nil, SealOptions{TS: vectorNow})
	b := r.seal(t, nil, SealOptions{TS: vectorNow})
	ba, _ := base64.RawURLEncoding.DecodeString(a[len(Tag):])
	bb, _ := base64.RawURLEncoding.DecodeString(b[len(Tag):])
	if !bytes.Equal(ba[:8], bb[:8]) || bytes.Equal(ba[8:20], bb[8:20]) || bytes.Equal(ba[20:276], bb[20:276]) {
		t.Error("two seals share an IV or a wrapped key, or differ in kid")
	}
	oa, errA := newRig(t).open(t, a)
	ob, errB := newRig(t).open(t, b)
	if errA != nil || errB != nil {
		t.Fatalf("open: %v, %v", errA, errB)
	}
	if oa.Nonce == ob.Nonce {
		t.Error("two seals drew the same nonce")
	}
}

// byteReader replays fixed bytes, then fails, so the nonce sampler's
// rejection of biased bytes can be checked exactly.
type byteReader struct{ b []byte }

func (r *byteReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, errors.New("out of bytes")
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// TestDrawNonce_RejectionSamplingIsUnbiased: the nonce sampler drops bytes
// >= 248 (256 is not a multiple of 62) and maps the rest with b % 62, so
// every symbol is equally likely.
func TestDrawNonce_RejectionSamplingIsUnbiased(t *testing.T) {
	if nonceAcceptBelow != 248 || len(nonceAlphabet) != 62 {
		t.Fatalf("alphabet %d symbols, accept below %d; want 62 and 248", len(nonceAlphabet), nonceAcceptBelow)
	}
	hits := make(map[byte]int)
	for b := 0; b < nonceAcceptBelow; b++ {
		hits[nonceAlphabet[b%62]]++
	}
	for _, c := range []byte(nonceAlphabet) {
		if hits[c] != 4 {
			t.Fatalf("symbol %q reachable from %d byte values, want 4", c, hits[c])
		}
	}
	accepted := []byte{0, 61, 62, 247, 25, 26, 51, 52, 186, 123, 1, 2, 3, 4, 5, 6}
	var src []byte
	for i, b := range accepted {
		src = append(src, byte(248+i%8), b)
	}
	got, err := drawNonce(&byteReader{b: src})
	if err != nil {
		t.Fatalf("drawNonce: %v", err)
	}
	var want strings.Builder
	for _, b := range accepted {
		want.WriteByte(nonceAlphabet[int(b)%62])
	}
	if got != want.String() || !NoncePattern.MatchString(got) {
		t.Fatalf("nonce = %q, want %q", got, want.String())
	}
	if _, err := drawNonce(&byteReader{b: []byte{255, 255, 1}}); err == nil {
		t.Fatal("drawNonce must fail when the random source fails")
	}
}

// TestSeal_RandomSourceFailure: a failing random source is an error, never
// an envelope.
func TestSeal_RandomSourceFailure(t *testing.T) {
	r := newRig(t)
	r.sealer.rand = &byteReader{}
	if env, err := r.sealer.Seal(nil, SealOptions{Nonce: "aZ19bCde3fGhRand"}); err == nil {
		t.Fatalf("Seal = %.12q…, want an error", env)
	}
	if env, err := r.sealer.Seal(nil, SealOptions{}); err == nil {
		t.Fatalf("Seal = %.12q…, want an error", env)
	}
}

// TestMarshalInner: the member order and compact form the collector writes.
func TestMarshalInner(t *testing.T) {
	b, err := MarshalInner(vectorCID, 7, "aZ19bCde3fGhOrd1", json.RawMessage(`{ "a" : "<b>" }`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"cid":"` + vectorCID + `","ts":7,"nonce":"aZ19bCde3fGhOrd1","fp":{"a":"<b>"}}`; string(b) != want {
		t.Errorf("MarshalInner = %s, want %s", b, want)
	}
}

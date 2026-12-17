package collectorconfig

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// vectorKey is the RSA-2048 public key of the vector file, so these tests
// need no key generation.
func vectorKey(t *testing.T) ([]byte, *rsa.PublicKey) {
	t.Helper()
	f, _ := readVectors(t)
	der, err := base64.RawURLEncoding.Strict().DecodeString(f.Keys.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, pub.(*rsa.PublicKey)
}

func TestKIDOf(t *testing.T) {
	der, _ := vectorKey(t)
	sum := sha256.Sum256(der)
	k := KIDOf(der)
	if !bytes.Equal(k[:], sum[:8]) {
		t.Fatalf("KIDOf = %x, want the first 8 bytes of SHA-256 %x", k, sum[:8])
	}
	if s := k.String(); s != hex.EncodeToString(sum[:8]) || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(s) {
		t.Errorf("String = %q, want 16 lower-case hex characters", s)
	}
	back, err := ParseKID(k.String())
	if err != nil || back != k {
		t.Errorf("ParseKID(String) = (%s, %v), want %s", back, err, k)
	}
}

func TestParseKID_Refusals(t *testing.T) {
	for _, s := range []string{"", "0123456789abcde", "0123456789abcdef0", "0123456789ABCDEF", "0123456789abcdeg", " 123456789abcdef", "0x23456789abcdef"} {
		if _, err := ParseKID(s); !errors.Is(err, ErrMalformed) {
			t.Errorf("ParseKID(%q) = %v, want ErrMalformed", s, err)
		}
	}
}

// TestEncode_Layout: the config is the prefix and unpadded base64url of a
// compact JSON object whose members are v, kid, spki and cid in this order,
// with v the number 1 (the JSON text is written out independently).
func TestEncode_Layout(t *testing.T) {
	der, _ := vectorKey(t)
	cid := cidFrom(0x10)
	c, err := New(der, cid)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if s != c.String() {
		t.Errorf("Encode and String differ")
	}
	body, ok := strings.CutPrefix(s, "sgc1_")
	if !ok || strings.ContainsAny(body, "=+/") {
		t.Fatalf("config %q is not sgc1_ + unpadded base64url", s)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	want := `{"v":1,"kid":"` + hex.EncodeToString(sum[:8]) + `","spki":"` + base64.RawURLEncoding.EncodeToString(der) + `","cid":"` + cid + `"}`
	if string(raw) != want {
		t.Errorf("JSON = %s\nwant   %s", raw, want)
	}
	var members map[string]any
	if err := json.Unmarshal(raw, &members); err != nil || len(members) != 4 {
		t.Errorf("JSON has members %v (%v), want exactly v, kid, spki, cid", members, err)
	}
	if v, ok := members["v"].(float64); !ok || v != 1 {
		t.Errorf("v = %#v, want the number 1", members["v"])
	}
}

func TestFromPublicKey_RoundTrip(t *testing.T) {
	der, pub := vectorKey(t)
	cid := cidFrom(0x20)
	c, err := FromPublicKey(pub, cid)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.SPKI, der) || c.KID != KIDOf(der) || c.CollectorID != cid {
		t.Errorf("FromPublicKey = %+v, want the vector key's SPKI, its kid and the cid", c)
	}
	got, err := Decode(c.String())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.SPKI, der) || got.KID != c.KID || got.CollectorID != cid {
		t.Errorf("Decode(String) = %+v, want %+v", got, c)
	}
	key, err := got.PublicKey()
	if err != nil || !key.Equal(pub) {
		t.Errorf("PublicKey = (%v, %v), want the vector key", key, err)
	}
	if _, err := FromPublicKey(nil, cid); !errors.Is(err, ErrMalformed) {
		t.Errorf("FromPublicKey(nil) = %v, want ErrMalformed", err)
	}
}

// TestNew_CopiesTheKey: the config does not alias the caller's buffer.
func TestNew_CopiesTheKey(t *testing.T) {
	der, _ := vectorKey(t)
	buf := bytes.Clone(der)
	c, err := New(buf, cidFrom(0))
	if err != nil {
		t.Fatal(err)
	}
	buf[len(buf)-1] ^= 0xff
	if err := c.Validate(); err != nil {
		t.Errorf("the config changed with the caller's buffer: %v", err)
	}
}

func TestValidate_Refusals(t *testing.T) {
	der, _ := vectorKey(t)
	good, err := New(der, cidFrom(0))
	if err != nil {
		t.Fatal(err)
	}
	wrongKID := good
	wrongKID.KID[0] ^= 1
	badCID := good
	badCID.CollectorID = "not-a-collector-id"
	noKey := good
	noKey.SPKI = nil
	for name, tc := range map[string]struct {
		c    Config
		also error
	}{
		"zero config":     {Config{}, nil},
		"no key":          {noKey, nil},
		"kid of another":  {wrongKID, ErrKIDMismatch},
		"bad collectorid": {badCID, nil},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.c.Validate()
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("Validate = %v, want ErrMalformed", err)
			}
			if tc.also != nil && !errors.Is(err, tc.also) {
				t.Errorf("Validate = %v, want it to wrap %v", err, tc.also)
			}
			if _, err := tc.c.Encode(); err == nil {
				t.Error("Encode accepted an invalid config")
			}
		})
	}
	if _, err := New(der, "short"); err == nil {
		t.Error("New accepted a bad collector_id")
	}
	if !tenant.ValidCollectorID(cidFrom(0)) {
		t.Fatal("the test collector id is not valid")
	}
}

// TestFromPublicKey_RefusesUnusableExponents: an RSA-2048 key whose public
// exponent is below 3, even or above 2^31-1 cannot seal an envelope, so New,
// FromPublicKey and Validate refuse it; the usual 65537 and other odd
// exponents up to 2^31-1 pass.
func TestFromPublicKey_RefusesUnusableExponents(t *testing.T) {
	_, pub := vectorKey(t)
	refused := []int{0, 1, 2, 4, 65536, 65538}
	if strconv.IntSize == 64 {
		big := int(int64(MaxRSAExponent) + 2) // odd, just above the bound
		refused = append(refused, big, big+1<<20)
	}
	for _, e := range refused {
		k := &rsa.PublicKey{N: pub.N, E: e}
		if _, err := FromPublicKey(k, cidFrom(0)); !errors.Is(err, ErrMalformed) {
			t.Errorf("FromPublicKey(e=%d) = %v, want ErrMalformed", e, err)
		}
		if der, err := x509.MarshalPKIXPublicKey(k); err == nil {
			if _, err := New(der, cidFrom(0)); !errors.Is(err, ErrMalformed) || (e > 0 && !strings.Contains(err.Error(), "exponent")) {
				t.Errorf("New(e=%d) = %v, want the exponent refusal", e, err)
			}
		}
	}
	for _, e := range []int{3, 65537, MaxRSAExponent} {
		if _, err := FromPublicKey(&rsa.PublicKey{N: pub.N, E: e}, cidFrom(0)); err != nil {
			t.Errorf("FromPublicKey(e=%d) = %v, want accepted", e, err)
		}
	}
}

// TestDecode_ErrorsNameNoValue: an error never echoes the config, so a log
// line with it stays short.
func TestDecode_ErrorsNameNoValue(t *testing.T) {
	f, _ := readVectors(t)
	for _, v := range f.Invalid {
		_, err := Decode(v.Config)
		if err == nil {
			t.Errorf("%s: Decode accepted an invalid config", v.Name)
			continue
		}
		if body := strings.TrimPrefix(v.Config, Prefix); len(body) >= 16 && strings.Contains(err.Error(), body[:16]) {
			t.Errorf("%s: the error echoes the config: %v", v.Name, err)
		}
	}
}

// FuzzDecode: Decode never panics, and whatever it accepts is valid and
// re-encodes to exactly the input.
func FuzzDecode(f *testing.F) {
	vf, err := loadVectorsForFuzz()
	if err != nil {
		f.Fatal(err)
	}
	for _, v := range vf.Valid {
		f.Add(v.Config)
	}
	for _, v := range vf.Invalid {
		f.Add(v.Config)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, err := Decode(s)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("error %v does not wrap ErrMalformed", err)
			}
			return
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("Decode accepted a config Validate refuses: %v", err)
		}
		if c.String() != s {
			t.Fatalf("Decode accepted a non-canonical config")
		}
	})
}

func loadVectorsForFuzz() (vectorFile, error) {
	var f vectorFile
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(raw, &f)
}

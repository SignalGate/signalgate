// Package collectorconfig encodes, decodes and checks the collector config
// of a tenant: the public "sgc1_…" string a page passes to createCollector,
// which names the RSA key that seals the page's envelopes and the tenant's
// collector_id. It is pure (no I/O). The admin plane and bootstrap encode
// it; signalgate seal and the browser collector decode it.
//
// The format is "sgc1_" followed by the unpadded base64url encoding of the
// compact JSON object
//
//	{"v":1,"kid":"<16 lower-case hex>","spki":"<unpadded base64url of the SPKI DER>","cid":"<22-character collector_id>"}
//
// with exactly these members in this order. spki is an RSA-2048 public key
// in SubjectPublicKeyInfo DER form, kid is the first 8 bytes of its SHA-256
// (the id the keyring files are named by) and cid is the tenant's
// collector_id (internal/core/tenant). The config is public by design, like
// a publishable key: it carries no secret and has no checksum. Decode
// accepts only the canonical form Encode writes, so every config has one
// spelling, and checks that kid matches spki.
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
	"fmt"
	"strings"

	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// Prefix starts every collector config.
const Prefix = "sgc1_"

// Version is the value of the "v" member.
const Version = 1

// RSABits is the modulus size of the key a config names: the sgo1 envelope
// carries a 256-byte RSA-OAEP-wrapped key.
const RSABits = 2048

// MaxRSAExponent is the largest public exponent a config's key may have
// (Go's crypto/rsa refuses a larger one); the exponent must also be odd and
// at least 3.
const MaxRSAExponent = 1<<31 - 1

// MaxLength bounds the config string before it is decoded. A config with an
// RSA-2048 key is about 630 characters.
const MaxLength = 2048

// KIDBytes is the length of a key id.
const KIDBytes = 8

// KID is a key id: the first 8 bytes of SHA-256 over the public key's SPKI
// DER. It is written as 16 lower-case hex characters, in the config and in
// the keyring's file names (<kid hex>.pem).
type KID [KIDBytes]byte

// KIDOf returns the key id of a public key given as SPKI DER.
func KIDOf(spkiDER []byte) KID {
	sum := sha256.Sum256(spkiDER)
	var k KID
	copy(k[:], sum[:KIDBytes])
	return k
}

// String returns the 16 lower-case hex characters of k.
func (k KID) String() string {
	return hex.EncodeToString(k[:])
}

// ParseKID reads a key id written as exactly 16 lower-case hex characters.
func ParseKID(s string) (KID, error) {
	var k KID
	if len(s) != 2*KIDBytes || strings.ToLower(s) != s {
		return k, fmt.Errorf("%w: a kid is %d lower-case hex characters", ErrMalformed, 2*KIDBytes)
	}
	if _, err := hex.Decode(k[:], []byte(s)); err != nil {
		return k, fmt.Errorf("%w: a kid is %d lower-case hex characters", ErrMalformed, 2*KIDBytes)
	}
	return k, nil
}

// Config is a decoded collector config.
type Config struct {
	// KID is the key id of SPKI.
	KID KID
	// SPKI is the RSA-2048 public key in SubjectPublicKeyInfo DER form.
	SPKI []byte
	// CollectorID is the tenant's collector_id.
	CollectorID string
}

// Errors. Every error of Decode and Validate wraps ErrMalformed; the kid
// check and the version check also wrap their own error.
var (
	// ErrMalformed: the string or the config is not a valid collector config.
	ErrMalformed = errors.New("malformed collector config")
	// ErrUnsupportedVersion: the "v" member is a number other than Version.
	ErrUnsupportedVersion = errors.New("unsupported collector config version")
	// ErrKIDMismatch: kid is not the key id of spki.
	ErrKIDMismatch = errors.New("collector config kid does not match its key")
)

// New returns the config of a public key (SPKI DER) and a collector_id,
// with the key id computed from the key. It refuses a key that is not
// RSA-2048 and a collector_id that is not one.
func New(spkiDER []byte, collectorID string) (Config, error) {
	c := Config{KID: KIDOf(spkiDER), SPKI: bytes.Clone(spkiDER), CollectorID: collectorID}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// FromPublicKey is New for an *rsa.PublicKey.
func FromPublicKey(pub *rsa.PublicKey, collectorID string) (Config, error) {
	if pub == nil {
		return Config{}, fmt.Errorf("%w: no public key", ErrMalformed)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return New(der, collectorID)
}

// Validate checks c: SPKI is an RSA-2048 public key, KID is its key id and
// CollectorID is a valid collector_id.
func (c Config) Validate() error {
	if _, err := parseRSA(c.SPKI); err != nil {
		return err
	}
	if KIDOf(c.SPKI) != c.KID {
		return fmt.Errorf("%w (%w): kid %s, the key's id is %s", ErrKIDMismatch, ErrMalformed, c.KID, KIDOf(c.SPKI))
	}
	if !tenant.ValidCollectorID(c.CollectorID) {
		return fmt.Errorf("%w: cid must be a %d-character collector_id", ErrMalformed, tenant.CollectorIDLength)
	}
	return nil
}

// PublicKey returns the RSA public key of c.
func (c Config) PublicKey() (*rsa.PublicKey, error) {
	return parseRSA(c.SPKI)
}

// parseRSA parses SPKI DER as an RSA-2048 public key.
func parseRSA(der []byte) (*rsa.PublicKey, error) {
	if len(der) == 0 {
		return nil, fmt.Errorf("%w: spki is empty", ErrMalformed)
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: spki is not a SubjectPublicKeyInfo: %v", ErrMalformed, err)
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: spki is a %T, not an RSA key", ErrMalformed, key)
	}
	if bits := pub.N.BitLen(); bits != RSABits {
		return nil, fmt.Errorf("%w: spki is an RSA-%d key, want RSA-%d", ErrMalformed, bits, RSABits)
	}
	// An exponent below 3, an even one or one above 2^31-1 cannot seal:
	// RSA-OAEP with it fails (Go's EncryptOAEP refuses all three, WebCrypto's
	// importKey the first two), and no keyring can hold its private key, so
	// such a config is refused here rather than at the first seal.
	if pub.E < 3 || pub.E%2 == 0 || pub.E > MaxRSAExponent {
		return nil, fmt.Errorf("%w: spki has an unusable RSA public exponent (it must be odd, at least 3 and at most 2^31-1)", ErrMalformed)
	}
	// MarshalPKIXPublicKey of the parsed key must give the input back, so
	// trailing bytes or a non-canonical encoding cannot change the kid of
	// one key.
	again, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || !bytes.Equal(again, der) {
		return nil, fmt.Errorf("%w: spki is not the canonical DER of its key", ErrMalformed)
	}
	return pub, nil
}

// isBase64URL reports whether s holds only characters of the base64url
// alphabet (no padding, no whitespace).
func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// versionMember returns the literal of the member named exactly "v" of the
// JSON object raw when that member is a number (the last one, if it
// repeats); ok is false when raw is not an object or has no numeric v, and
// the strict decode then reports the problem.
func versionMember(raw []byte) (string, bool) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return "", false
	}
	v := strings.TrimSpace(string(members["v"]))
	if v == "" || !(v[0] == '-' || v[0] >= '0' && v[0] <= '9') {
		return "", false
	}
	return v, true
}

// wire is the JSON form; the field order is the member order.
type wire struct {
	V    json.Number `json:"v"`
	KID  string      `json:"kid"`
	SPKI string      `json:"spki"`
	CID  string      `json:"cid"`
}

// Encode returns the config string of c, after checking c with Validate.
func (c Config) Encode() (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	return c.encode(), nil
}

// String is Encode without the check, for a Config that came from New,
// FromPublicKey or Decode.
func (c Config) String() string {
	return c.encode()
}

func (c Config) encode() string {
	b, err := json.Marshal(wire{
		V:    json.Number(fmt.Sprint(Version)),
		KID:  c.KID.String(),
		SPKI: base64.RawURLEncoding.EncodeToString(c.SPKI),
		CID:  c.CollectorID,
	})
	if err != nil {
		// A struct of strings always marshals.
		panic("collectorconfig: " + err.Error())
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Decode reads a config string. It refuses anything that is not exactly
// what Encode writes for a valid config: the prefix, unpadded base64url
// with no stray bits, compact JSON with the four members in order and no
// other, v = 1, a kid of 16 lower-case hex characters that is the key id of
// spki, an RSA-2048 spki in canonical DER, and a valid cid.
func Decode(s string) (Config, error) {
	body, ok := strings.CutPrefix(s, Prefix)
	if !ok {
		return Config{}, fmt.Errorf("%w: it must start with %s", ErrMalformed, Prefix)
	}
	if len(s) > MaxLength {
		return Config{}, fmt.Errorf("%w: longer than %d characters", ErrMalformed, MaxLength)
	}
	// Every character must be of the base64url alphabet before decoding:
	// Go's decoder skips CR and LF (and a browser's atob any ASCII
	// whitespace), so a line break or a space in the body would otherwise
	// decode.
	if !isBase64URL(body) {
		return Config{}, fmt.Errorf("%w: the part after %s is not unpadded base64url", ErrMalformed, Prefix)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil {
		return Config{}, fmt.Errorf("%w: the part after %s is not unpadded base64url", ErrMalformed, Prefix)
	}
	// The version first, whatever the other members: a config of another
	// version may add or drop members, and its error must say "upgrade",
	// not "malformed".
	if v, ok := versionMember(raw); ok && v != fmt.Sprint(Version) {
		return Config{}, fmt.Errorf("%w (%w): v is %s, this build reads %d", ErrUnsupportedVersion, ErrMalformed, v, Version)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	var w struct {
		V    *json.Number `json:"v"`
		KID  *string      `json:"kid"`
		SPKI *string      `json:"spki"`
		CID  *string      `json:"cid"`
	}
	if err := dec.Decode(&w); err != nil {
		return Config{}, fmt.Errorf("%w: not the JSON object {v, kid, spki, cid}: %v", ErrMalformed, err)
	}
	if dec.More() {
		return Config{}, fmt.Errorf("%w: data after the JSON object", ErrMalformed)
	}
	switch {
	case w.V == nil:
		return Config{}, fmt.Errorf("%w: v is missing", ErrMalformed)
	case w.KID == nil:
		return Config{}, fmt.Errorf("%w: kid is missing", ErrMalformed)
	case w.SPKI == nil:
		return Config{}, fmt.Errorf("%w: spki is missing", ErrMalformed)
	case w.CID == nil:
		return Config{}, fmt.Errorf("%w: cid is missing", ErrMalformed)
	}
	if v := w.V.String(); v != fmt.Sprint(Version) {
		return Config{}, fmt.Errorf("%w (%w): v is %s, this build reads %d", ErrUnsupportedVersion, ErrMalformed, v, Version)
	}
	kid, err := ParseKID(*w.KID)
	if err != nil {
		return Config{}, err
	}
	spki, err := base64.RawURLEncoding.Strict().DecodeString(*w.SPKI)
	if err != nil {
		return Config{}, fmt.Errorf("%w: spki is not unpadded base64url", ErrMalformed)
	}
	c := Config{KID: kid, SPKI: spki, CollectorID: *w.CID}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	// Member order, whitespace, escapes, duplicates and number spellings:
	// only the canonical bytes are accepted.
	if c.encode() != s {
		return Config{}, fmt.Errorf("%w: not in canonical form (compact JSON with v, kid, spki, cid in this order)", ErrMalformed)
	}
	return c, nil
}

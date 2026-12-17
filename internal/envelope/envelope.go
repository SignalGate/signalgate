// Package envelope opens and seals sgo1 envelopes, the encrypted
// fingerprints the browser collector produces and an integrator's backend
// forwards unparsed; it holds the RSA keyring and the replay guard.
//
// An envelope is the string "sgo1." followed by the unpadded base64url of
//
//	kid (8) ‖ IV (12) ‖ RSA-OAEP-SHA256 of a fresh AES-256 key (256) ‖ AES-256-GCM ciphertext (n) ‖ tag (16)
//
// where kid is the first 8 bytes of SHA-256 over the RSA-2048 public key's
// SPKI DER (the key a collector config names), the GCM additional data is
// the ASCII bytes "sgo1" followed by the kid, and the plaintext is the
// inner JSON {"cid", "ts", "nonce", "fp"}, gzip-compressed (told apart by
// the 1f 8b magic) or raw UTF-8.
//
// Open runs the server order: the tag, the size bounds and base64url, the
// kid lookup, the RSA unwrap and GCM open, the bounded inflate, the strict
// inner decode with the field-table allowlist, the cid against the
// tenant's collector_id, then the replay guard. No step before the replay
// guard talks to Valkey, and every failure is an *Error with a raw code
// (CodeOf) that PublicCode maps to what the data plane answers.
//
// The envelope keeps fingerprint values out of an integrator's logs and
// makes a captured envelope single-use, short-lived and bound to one
// tenant. It does not prove that a real browser produced it: anyone with a
// page's public collector config can seal valid envelopes (Sealer does).
package envelope

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/obs"
)

// Format constants.
const (
	// Tag starts every envelope string.
	Tag = "sgo1."
	// MaxEnvelopeLength bounds the envelope string (48 KiB), checked
	// before decoding.
	MaxEnvelopeLength = 48 << 10
	// KIDLength, IVLength, WrappedKeyLength and TagLength are the sizes
	// of the blob's parts.
	KIDLength        = collectorconfig.KIDBytes
	IVLength         = 12
	WrappedKeyLength = KeyBits / 8
	TagLength        = 16
	// HeaderLength is the offset of the ciphertext (276).
	HeaderLength = KIDLength + IVLength + WrappedKeyLength
	// MinBlobLength is the smallest blob (292: an empty ciphertext), checked
	// before the kid lookup and any RSA work.
	MinBlobLength = HeaderLength + TagLength
	// MaxInnerLength bounds the inner JSON (32 KiB), inflated or raw.
	MaxInnerLength = 32 << 10
	// aesKeyLength is the AES-256 key the RSA layer carries.
	aesKeyLength = 32
)

// aadPrefix starts the GCM additional data; the kid follows it.
const aadPrefix = "sgo1"

// aad is the GCM additional data of a kid: "sgo1" ‖ kid.
func aad(kid KID) []byte {
	out := make([]byte, 0, len(aadPrefix)+KIDLength)
	out = append(out, aadPrefix...)
	return append(out, kid[:]...)
}

// Tenant is what Open checks an envelope against: the tenant of the
// request's API key.
type Tenant struct {
	// ID namespaces the nonce.
	ID string
	// CollectorID must equal the envelope's cid.
	CollectorID string
}

// Opened is an envelope that passed every check.
type Opened struct {
	// KID is the key that opened it.
	KID KID
	// Gzip reports whether the body was gzip-compressed (else raw JSON).
	Gzip bool
	Inner
}

// KeyUsage is how often a key opened envelopes since the process started.
type KeyUsage struct {
	KID KID
	// Opened counts the envelopes the key decrypted.
	Opened uint64
	// LastOpened is when it last did.
	LastOpened time.Time
}

type usage struct {
	opened atomic.Uint64
	last   atomic.Int64 // unix nanoseconds
}

// Opener opens envelopes with a keyring and checks them with a replay
// guard. It is safe for concurrent use.
type Opener struct {
	keys  Keyring
	guard *ReplayGuard
	now   func() time.Time
	usage sync.Map // KID -> *usage
}

// NewOpener returns an opener; both ports are required.
func NewOpener(keys Keyring, guard *ReplayGuard) *Opener {
	if keys == nil || guard == nil {
		panic("envelope: NewOpener needs a keyring and a replay guard")
	}
	return &Opener{keys: keys, guard: guard, now: time.Now}
}

// Open opens an envelope for a tenant: every step of the server order,
// the replay guard last. On failure it returns an *Error and counts
// envelopes_rejected_total{reason}; a key that decrypted the envelope is
// counted in envelopes_opened_total{kid} whatever the later steps decide,
// and dropped fp members in envelope_fields_dropped_total{reason}.
func (o *Opener) Open(ctx context.Context, envelope string, t Tenant) (*Opened, error) {
	op, err := o.open(envelope, t.CollectorID)
	if err == nil {
		err = o.guard.Check(ctx, t.ID, op.TS, op.Nonce)
	}
	if err != nil {
		obs.M.EnvelopesRejected.Inc(Reason(CodeOf(err)))
		return nil, err
	}
	return op, nil
}

// open runs every step but the replay guard.
func (o *Opener) open(s, collectorID string) (*Opened, error) {
	// 1. The tag: anything else is a foreign shape.
	if s == "" {
		return nil, ErrMissing
	}
	if !strings.HasPrefix(s, Tag) {
		return nil, fail(CodeFormatUnsupported, "the envelope does not start with "+Tag)
	}
	// 2. Size bounds and base64url, before any key lookup or RSA work.
	if len(s) > MaxEnvelopeLength {
		return nil, fail(CodeTooLarge, fmt.Sprintf("the envelope is longer than %d bytes", MaxEnvelopeLength))
	}
	blob, err := decodeBase64URL(s[len(Tag):])
	if err != nil {
		return nil, err
	}
	if len(blob) < MinBlobLength {
		return nil, fail(CodeTooShort, fmt.Sprintf("the blob is %d bytes, at least %d are needed", len(blob), MinBlobLength))
	}
	// 3. The kid names the key.
	var kid KID
	copy(kid[:], blob[:KIDLength])
	priv, ok := o.keys.PrivateKey(kid)
	if !ok {
		return nil, fail(CodeKeyUnknown, "no keyring key has kid "+kid.String())
	}
	// 4. RSA-OAEP unwrap, then AES-256-GCM with the AAD.
	iv := blob[KIDLength : KIDLength+IVLength]
	wrapped := blob[KIDLength+IVLength : HeaderLength]
	aesKey, err := rsa.DecryptOAEP(sha256.New(), nil, priv, wrapped, nil)
	if err != nil || len(aesKey) != aesKeyLength {
		return nil, fail(CodeUnwrapFailed, "RSA-OAEP did not yield an AES-256 key")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fail(CodeUnwrapFailed, "RSA-OAEP did not yield an AES-256 key")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fail(CodeDecryptFailed, err.Error())
	}
	plain, err := gcm.Open(nil, iv, blob[HeaderLength:], aad(kid))
	if err != nil {
		return nil, fail(CodeDecryptFailed, "AES-GCM authentication failed")
	}
	o.recordOpened(kid)
	// 5. gzip by magic, else raw; both bounded.
	body, gz, err := readBody(plain)
	if err != nil {
		return nil, err
	}
	// 6. Strict inner decode with the field-table allowlist.
	in, err := decodeInner(body)
	if err != nil {
		return nil, err
	}
	for reason, n := range in.Dropped {
		obs.M.EnvelopeFieldsDropped.Add(uint64(n), reason)
	}
	// 7. The envelope must have been sealed for this tenant.
	if in.CID != collectorID {
		return nil, fail(CodeTenantMismatch, "the envelope's cid is not the tenant's collector_id")
	}
	return &Opened{KID: kid, Gzip: gz, Inner: *in}, nil
}

// decodeBase64URL decodes strict unpadded base64url; any other character
// (padding, the standard alphabet, a line break, which Go's decoder would
// skip) is refused.
func decodeBase64URL(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, fail(CodeBase64Invalid, "the part after the tag is not unpadded base64url")
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fail(CodeBase64Invalid, "the part after the tag is not unpadded base64url")
	}
	return b, nil
}

// gzipMagic starts a gzip stream.
var gzipMagic = []byte{0x1f, 0x8b}

// readBody returns the inner JSON of a plaintext: inflated when it starts
// with the gzip magic (a failed inflate is never retried as raw), else the
// plaintext itself; at most MaxInnerLength bytes either way.
func readBody(plain []byte) ([]byte, bool, error) {
	if !bytes.HasPrefix(plain, gzipMagic) {
		if len(plain) > MaxInnerLength {
			return nil, false, fail(CodeInnerTooLarge, fmt.Sprintf("the inner JSON is longer than %d bytes", MaxInnerLength))
		}
		return plain, false, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, true, fail(CodeInflateFailed, "the gzip body does not inflate")
	}
	// Reading to EOF verifies the gzip checksum; one byte past the cap
	// tells an oversized body apart without inflating the rest.
	out, err := io.ReadAll(io.LimitReader(zr, MaxInnerLength+1))
	if len(out) > MaxInnerLength {
		return nil, true, fail(CodeInnerTooLarge, fmt.Sprintf("the inflated inner JSON is longer than %d bytes", MaxInnerLength))
	}
	if err != nil {
		return nil, true, fail(CodeInflateFailed, "the gzip body does not inflate")
	}
	return out, true, nil
}

func (o *Opener) recordOpened(kid KID) {
	obs.M.EnvelopesOpened.Inc(kid.String())
	v, _ := o.usage.LoadOrStore(kid, &usage{})
	u := v.(*usage)
	u.opened.Add(1)
	u.last.Store(o.now().UnixNano())
}

// Usage returns, for every key that opened an envelope since the opener
// was made, how often and when last (for the admin key list and the
// retire guard), ordered by kid.
func (o *Opener) Usage() []KeyUsage {
	var out []KeyUsage
	o.usage.Range(func(k, v any) bool {
		u := v.(*usage)
		out = append(out, KeyUsage{KID: k.(KID), Opened: u.opened.Load(), LastOpened: time.Unix(0, u.last.Load()).UTC()})
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].KID.String() < out[j].KID.String() })
	return out
}

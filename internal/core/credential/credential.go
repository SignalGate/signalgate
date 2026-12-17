// Package credential generates and checks the two secret credentials of a
// deployment: the admin token (prefix sga_) and the API key (prefix sgk_).
// It is the only place that knows their format, so the server, the CLI and
// secret-scanning patterns agree on it. It is pure: no I/O beyond the random
// source it is given.
//
// Both kinds are the prefix followed by the unpadded base64url encoding of
// 36 bytes: 32 random bytes and their CRC32-IEEE checksum (4 bytes,
// big-endian). That is exactly 48 characters after the prefix, 52 in all,
// and every value matches Pattern. The checksum lets a reader refuse a
// truncated or mistyped value without a database lookup and keeps the false
// positives of a secret scanner low; it is not a security property (anyone
// can compute it), so a value that passes Check still has to be looked up
// or compared.
//
// Check also refuses the documented example values (Example) and
// placeholder values (32 random bytes that are all the same byte), so a
// value copied from the documentation is never accepted. Errors never
// contain the checked value.
package credential

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
)

// Kind is the kind of a credential.
type Kind int

const (
	// AdminToken is the deployment's admin bearer (sga_).
	AdminToken Kind = iota + 1
	// APIKey is a tenant's data-plane key (sgk_).
	APIKey
)

// Kinds returns both kinds in a fixed order: AdminToken, APIKey.
func Kinds() []Kind {
	return []Kind{AdminToken, APIKey}
}

// The prefixes of the two kinds.
const (
	AdminTokenPrefix = "sga_"
	APIKeyPrefix     = "sgk_"
)

// Prefix returns the prefix of k ("sga_" or "sgk_"), or "" for an unknown
// kind.
func (k Kind) Prefix() string {
	switch k {
	case AdminToken:
		return AdminTokenPrefix
	case APIKey:
		return APIKeyPrefix
	}
	return ""
}

// String names k for messages: "admin token" or "API key".
func (k Kind) String() string {
	switch k {
	case AdminToken:
		return "admin token"
	case APIKey:
		return "API key"
	}
	return fmt.Sprintf("credential kind %d", int(k))
}

// Valid reports whether k is AdminToken or APIKey.
func (k Kind) Valid() bool {
	return k == AdminToken || k == APIKey
}

// Pattern returns the anchored regular expression of one kind, for example
// `^sgk_[A-Za-z0-9_-]{48}$`. A value matching it may still fail its
// checksum.
func (k Kind) Pattern() string {
	return "^" + k.Prefix() + "[A-Za-z0-9_-]{48}$"
}

// Format constants.
const (
	// RandomBytes is the number of random bytes in a credential.
	RandomBytes = 32
	// ChecksumBytes is the length of the CRC32-IEEE checksum that follows
	// them.
	ChecksumBytes = 4
	// BodyLength is the number of base64url characters after the prefix.
	BodyLength = 48
	// Length is the length of a whole credential, prefix included.
	Length = 4 + BodyLength
	// DisplayPrefixLength is the length of the display prefix of an API key
	// (the prefix and 8 characters), the only part ever stored or shown
	// after creation.
	DisplayPrefixLength = 12
)

// Pattern is the shape both kinds share. Secret scanners match it and then
// verify the checksum.
const Pattern = `^sg[ak]_[A-Za-z0-9_-]{48}$`

// The reasons Check refuses a value. Each error Check returns wraps exactly
// one of them.
var (
	// ErrFormat: the value does not have the shape of the kind (prefix,
	// length, alphabet).
	ErrFormat = errors.New("malformed credential")
	// ErrWrongKind: the value is a well-formed credential of the other kind
	// (an admin token where an API key is expected, or the reverse).
	ErrWrongKind = errors.New("credential of the wrong kind")
	// ErrChecksum: the shape is right but the checksum does not match, so
	// the value was truncated, mistyped or made up.
	ErrChecksum = errors.New("credential checksum mismatch")
	// ErrExample: a documented example or a placeholder value.
	ErrExample = errors.New("example or placeholder credential")
)

// New returns a fresh credential of kind k from crypto/rand.
func New(k Kind) (string, error) {
	return NewFrom(k, rand.Reader)
}

// NewFrom returns a credential of kind k made of the next RandomBytes bytes
// of r. It fails when r does, and when those bytes make a value Check
// refuses (a placeholder of identical bytes, which only a broken random
// source returns, or an example), so it never returns a value Check
// refuses.
func NewFrom(k Kind, r io.Reader) (string, error) {
	if !k.Valid() {
		return "", fmt.Errorf("generate credential: unknown kind %d", int(k))
	}
	var random [RandomBytes]byte
	if _, err := io.ReadFull(r, random[:]); err != nil {
		return "", fmt.Errorf("generate %s: %w", k, err)
	}
	s := encode(k, random)
	if err := Check(k, s); err != nil {
		return "", fmt.Errorf("generate %s: %w", k, err)
	}
	return s, nil
}

// encode is the credential of kind k with the given random bytes.
func encode(k Kind, random [RandomBytes]byte) string {
	var raw [RandomBytes + ChecksumBytes]byte
	copy(raw[:], random[:])
	binary.BigEndian.PutUint32(raw[RandomBytes:], crc32.ChecksumIEEE(random[:]))
	return k.Prefix() + base64.RawURLEncoding.EncodeToString(raw[:])
}

// placeholder reports whether the random bytes are all the same byte (for
// example all zero), the shape of a hand-made placeholder.
func placeholder(random [RandomBytes]byte) bool {
	return bytes.Count(random[:], random[:1]) == RandomBytes
}

// Check reports why s is not a credential of kind k, or nil when it is one:
// the prefix of k, exactly BodyLength base64url characters, a matching
// checksum, and neither a documented example nor a placeholder. The error
// wraps ErrFormat, ErrWrongKind, ErrChecksum or ErrExample and never
// contains s.
func Check(k Kind, s string) error {
	if !k.Valid() {
		return fmt.Errorf("%w: unknown kind %d", ErrFormat, int(k))
	}
	body, ok := strings.CutPrefix(s, k.Prefix())
	if !ok {
		if other := otherKind(k); strings.HasPrefix(s, other.Prefix()) && Check(other, s) == nil {
			return fmt.Errorf("%w: expected an %s (%s…), got an %s", ErrWrongKind, k, k.Prefix(), other)
		}
		return fmt.Errorf("%w: expected an %s starting with %s", ErrFormat, k, k.Prefix())
	}
	if len(body) != BodyLength {
		return fmt.Errorf("%w: an %s has %d characters after %s, got %d", ErrFormat, k, BodyLength, k.Prefix(), len(body))
	}
	if !base64URL(body) {
		return fmt.Errorf("%w: an %s uses only A-Z, a-z, 0-9, - and _ after %s", ErrFormat, k, k.Prefix())
	}
	// 48 characters are exactly 36 bytes: no padding and no trailing bits,
	// so every string of the alphabet decodes and has one spelling.
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil || len(raw) != RandomBytes+ChecksumBytes {
		return fmt.Errorf("%w: an %s body must be unpadded base64url", ErrFormat, k)
	}
	if crc32.ChecksumIEEE(raw[:RandomBytes]) != binary.BigEndian.Uint32(raw[RandomBytes:]) {
		return fmt.Errorf("%w: the %s is truncated, mistyped or not one this software issued", ErrChecksum, k)
	}
	var random [RandomBytes]byte
	copy(random[:], raw)
	if placeholder(random) {
		return fmt.Errorf("%w: a placeholder %s", ErrExample, k)
	}
	// The checksum covers the random bytes only, so the other kind's example
	// body under this prefix is refused as well.
	for _, ex := range examples {
		if body == ex[len(k.Prefix()):] {
			return fmt.Errorf("%w: the documented example %s; generate one with `signalgate token new`", ErrExample, k)
		}
	}
	return nil
}

// Valid reports whether Check(k, s) is nil.
func Valid(k Kind, s string) bool {
	return Check(k, s) == nil
}

// KindOf returns the kind s claims by its prefix. It does not check the
// rest; use Check for that.
func KindOf(s string) (Kind, bool) {
	for _, k := range Kinds() {
		if strings.HasPrefix(s, k.Prefix()) {
			return k, true
		}
	}
	return 0, false
}

func otherKind(k Kind) Kind {
	if k == AdminToken {
		return APIKey
	}
	return AdminToken
}

func base64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// Equal compares two credentials in constant time: it compares their
// SHA-256 digests, so neither the content nor the length of the expected
// value leaks through timing.
func Equal(a, b string) bool {
	da, db := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(da[:], db[:]) == 1
}

// Hash returns the stored form of an API key: the lower-case hex SHA-256 of
// the whole value. Only this hash and the DisplayPrefix are stored; the
// data plane looks a bearer up by it.
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// DisplayPrefix returns the first DisplayPrefixLength characters of s (all
// of s when it is shorter): the part of an API key that is stored next to
// its hash and shown in listings.
func DisplayPrefix(s string) string {
	if len(s) < DisplayPrefixLength {
		return s
	}
	return s[:DisplayPrefixLength]
}

// exampleText is the readable start of each documented example: 42
// base64url characters that encode the first 31.5 random bytes; the
// remaining 4 bits are zero and the checksum follows.
var exampleText = map[Kind]string{
	AdminToken: "EXAMPLE-admin-token-not-a-secret-EXAMPLE--",
	APIKey:     "EXAMPLE-api-key-not-a-secret-EXAMPLE------",
}

// examples holds the documented example of each kind.
var examples = func() map[Kind]string {
	m := make(map[Kind]string, len(exampleText))
	for k, text := range exampleText {
		// The 43rd character "A" contributes four zero bits to the 32nd
		// byte and two zero padding bits.
		raw, err := base64.RawURLEncoding.Strict().DecodeString(text + "A")
		if err != nil || len(raw) != RandomBytes {
			panic("credential: bad example text for " + k.String())
		}
		var random [RandomBytes]byte
		copy(random[:], raw)
		m[k] = encode(k, random)
	}
	return m
}()

// Example returns the documented example of kind k: a value with a valid
// checksum whose body starts with "EXAMPLE-", for documentation and tests,
// or "" for an unknown kind. Check refuses it, so a value copied from the
// documentation never works. Documentation shows no other full-length
// value (TestDocs_ShowOnlyExampleCredentials).
func Example(k Kind) string {
	return examples[k]
}

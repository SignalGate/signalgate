// Package tenant holds the identifier formats of a tenant: its id, its
// public collector_id and its invalid_envelope_action. It is pure (no I/O);
// the tenants table and its store live in migrations/postgres and
// internal/storage.
//
// A tenant is a namespace for API keys, flows, rules and events. Its id
// comes from the admin path, or from the API key on the data plane; its
// collector_id is sealed inside every envelope of its pages, which is how
// the server tells one tenant's pages from another's. Neither is ever
// handed out twice: a deleted tenant keeps its row (deleted_at set), so the
// table's primary key and unique constraint keep both reserved.
package tenant

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// IDPattern is the format of a tenant id. It has no colon, so the
// invalidation message "tenant:method" splits at the first colon, and no
// character a URL path segment would have to escape.
const IDPattern = `^[a-zA-Z0-9_-]{1,64}$`

// MaxIDLength is the longest tenant id, in bytes (every allowed character is
// ASCII).
const MaxIDLength = 64

var idRegexp = regexp.MustCompile(IDPattern)

// ValidID reports whether id matches IDPattern.
func ValidID(id string) bool {
	return idRegexp.MatchString(id)
}

// MaxNameLength is the longest tenant name, in characters.
const MaxNameLength = 256

// ValidateName refuses a tenant name Postgres cannot store as given or that
// is too long to display: at most MaxNameLength characters of valid UTF-8,
// without a NUL or another control character. An empty name is valid (the
// store then uses the id).
func ValidateName(name string) error {
	if !utf8.ValidString(name) {
		return fmt.Errorf("name must be valid UTF-8")
	}
	if n := utf8.RuneCountInString(name); n > MaxNameLength {
		return fmt.Errorf("name must be at most %d characters (got %d)", MaxNameLength, n)
	}
	if strings.IndexFunc(name, isControl) >= 0 {
		return fmt.Errorf("name must not contain control characters")
	}
	return nil
}

func isControl(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r < 0xa0)
}

// Collector id format: CollectorIDBytes random bytes in unpadded base64url,
// CollectorIDLength characters. It is public (the "cid" member of the
// tenant's sgc1_ collector config) and unique.
const (
	CollectorIDBytes  = 16
	CollectorIDLength = 22
)

// CollectorIDPattern is the shape of a collector id: 22 base64url
// characters, the last of which carries only 2 bits of the 16 bytes, so it
// is one of A, Q, g and w (the other 4 bits are zero in the canonical
// encoding). The tenants table has the same CHECK.
const CollectorIDPattern = `^[A-Za-z0-9_-]{21}[AQgw]$`

// NewCollectorID returns a fresh collector id from crypto/rand.
func NewCollectorID() (string, error) {
	return NewCollectorIDFrom(rand.Reader)
}

// NewCollectorIDFrom returns a collector id made of the next
// CollectorIDBytes bytes of r.
func NewCollectorIDFrom(r io.Reader) (string, error) {
	b := make([]byte, CollectorIDBytes)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("generate collector_id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ValidCollectorID reports whether s is the canonical unpadded base64url
// encoding of exactly CollectorIDBytes bytes, the form NewCollectorID
// returns. A value with padding, standard-alphabet characters or non-zero
// trailing bits is refused, so every collector id has one spelling.
func ValidCollectorID(s string) bool {
	if len(s) != CollectorIDLength {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == CollectorIDBytes
}

// DefaultInvalidEnvelopeAction is the verdict a check gets when its envelope
// is missing or bad, until the operator switches the tenant to block: a
// shadow verdict, so real users whose browsers cannot seal an envelope are
// not blocked before the share of such checks is known.
const DefaultInvalidEnvelopeAction = rule.ActionDryRunBlock

// InvalidEnvelopeActions returns the values of invalid_envelope_action, in a
// fixed order: dry_run_block, block. allow is not one of them, so a bad
// envelope never passes as a clean check.
func InvalidEnvelopeActions() []rule.Action {
	return []rule.Action{rule.ActionDryRunBlock, rule.ActionBlock}
}

// ValidInvalidEnvelopeAction reports whether a is one of
// InvalidEnvelopeActions.
func ValidInvalidEnvelopeAction(a rule.Action) bool {
	for _, v := range InvalidEnvelopeActions() {
		if a == v {
			return true
		}
	}
	return false
}

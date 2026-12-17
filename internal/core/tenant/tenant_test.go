package tenant

import (
	"bytes"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

func TestValidID(t *testing.T) {
	for _, id := range []string{"default", "a", "acme", "Acme_01", "team-a", "A-Z_a-z_0-9", strings.Repeat("x", 64)} {
		assert.True(t, ValidID(id), "%q must be valid", id)
	}
	for _, id := range []string{
		"", strings.Repeat("x", 65), "acme:login", "a b", "a/b", "a.b", "*", "%", "acme\n",
		"ä", "acme ", " acme", "a\x00b",
	} {
		assert.False(t, ValidID(id), "%q must be refused", id)
	}
	assert.Equal(t, MaxIDLength, len(strings.Repeat("x", 64)))
}

func TestValidateName(t *testing.T) {
	for _, name := range []string{"", "Acme Inc.", "Bücher & Co", strings.Repeat("ä", MaxNameLength)} {
		assert.NoError(t, ValidateName(name), "%q", name)
	}
	for _, name := range []string{
		strings.Repeat("a", MaxNameLength+1), "a\x00b", "line\nbreak", "tab\there", "del\x7f", "c1\u0085",
		string([]byte{0xff, 0xfe}),
	} {
		assert.Error(t, ValidateName(name), "%q", name)
	}
}

// TestNewCollectorID: 16 random bytes as 22 base64url characters, valid by
// ValidCollectorID and by the shape the tenants table checks, and different
// on every call.
func TestNewCollectorID(t *testing.T) {
	shape := regexp.MustCompile(CollectorIDPattern)
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		id, err := NewCollectorID()
		require.NoError(t, err)
		assert.Len(t, id, CollectorIDLength)
		assert.True(t, ValidCollectorID(id), id)
		assert.Regexp(t, shape, id)
		raw, err := base64.RawURLEncoding.DecodeString(id)
		require.NoError(t, err)
		assert.Len(t, raw, CollectorIDBytes)
		assert.False(t, seen[id], "collector ids repeat: %s", id)
		seen[id] = true
	}
}

func TestNewCollectorIDFrom(t *testing.T) {
	id, err := NewCollectorIDFrom(bytes.NewReader(make([]byte, CollectorIDBytes)))
	require.NoError(t, err)
	assert.Equal(t, "AAAAAAAAAAAAAAAAAAAAAA", id)

	id, err = NewCollectorIDFrom(bytes.NewReader(bytes.Repeat([]byte{0xff}, CollectorIDBytes)))
	require.NoError(t, err)
	assert.Equal(t, "_____________________w", id)

	_, err = NewCollectorIDFrom(bytes.NewReader(make([]byte, CollectorIDBytes-1)))
	assert.Error(t, err, "a short read is an error, not a shorter id")
	_, err = NewCollectorIDFrom(failingReader{})
	assert.Error(t, err)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// TestValidCollectorID: only the canonical encoding of 16 bytes passes, and
// it agrees with CollectorIDPattern on every value tried.
func TestValidCollectorID(t *testing.T) {
	shape := regexp.MustCompile(CollectorIDPattern)
	good := []string{"AAAAAAAAAAAAAAAAAAAAAA", "_____________________w", "abcdefghijklmnopqrstuQ", "0123456789-_ABCDEFGHIg"}
	bad := []string{
		"",
		"AAAAAAAAAAAAAAAAAAAAA",    // 21: 15.75 bytes
		"AAAAAAAAAAAAAAAAAAAAAAA",  // 23
		"AAAAAAAAAAAAAAAAAAAAAA==", // padded
		"AAAAAAAAAAAAAAAAAAAAAB",   // non-zero trailing bits
		"_____________________x",   // non-zero trailing bits
		"AAAAAAAAAAAAAAAAAAAA+A",   // standard alphabet
		"AAAAAAAAAAAAAAAAAAAA/A",
		"AAAAAAAAAAAAAAAAAAAA A",
		"AAAAAAAAAAAAAAAAAAAAA\n",
	}
	for _, s := range good {
		assert.True(t, ValidCollectorID(s), "%q", s)
		assert.Regexp(t, shape, s)
	}
	for _, s := range bad {
		assert.False(t, ValidCollectorID(s), "%q", s)
		assert.NotRegexp(t, shape, s, "%q: the table CHECK must refuse what the Go check refuses", s)
	}
}

func TestInvalidEnvelopeActions(t *testing.T) {
	assert.Equal(t, []rule.Action{rule.ActionDryRunBlock, rule.ActionBlock}, InvalidEnvelopeActions())
	assert.Equal(t, rule.ActionDryRunBlock, DefaultInvalidEnvelopeAction)
	assert.True(t, ValidInvalidEnvelopeAction(DefaultInvalidEnvelopeAction))
	assert.True(t, ValidInvalidEnvelopeAction(rule.ActionBlock))
	for _, a := range []rule.Action{rule.ActionAllow, "", "BLOCK", "score"} {
		assert.False(t, ValidInvalidEnvelopeAction(a), "%q", a)
	}
}

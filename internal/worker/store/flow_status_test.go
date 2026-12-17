package store

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTruncateErrMsg_MultiByteSafetyContract is the load-bearing regression
// test for the silent-failure bug: a non-ASCII error message (e.g. from
// ClickHouse) truncated by a plain byte-slice cap can land mid-rune, producing
// invalid UTF-8 that Postgres TEXT rejects.  The UPDATE then fails and
// last_error is left NULL exactly when there IS a real error.
//
// "字" (U+5B57) is a 3-byte UTF-8 rune.  170 repetitions = 510 bytes but
// only 170 runes, so it exceeds the 500-byte limit while staying within the
// 500-rune cap.
func TestTruncateErrMsg_MultiByteSafetyContract(t *testing.T) {
	const maxLen = 500

	// Build an errMsg that is > maxLen bytes but exactly 170 runes.
	// 170 × "字" = 510 bytes, 170 runes.
	msg170 := strings.Repeat("字", 170)
	require.Equal(t, 510, len(msg170), "precondition: 170×'字' is 510 bytes")
	require.Equal(t, 170, utf8.RuneCountInString(msg170), "precondition: 170 runes")

	result := truncateErrMsg(msg170, maxLen)

	assert.True(t, utf8.ValidString(result),
		"truncated string must be valid UTF-8 (Postgres TEXT requires this)")
	// 170 runes < 500 cap → string is returned unchanged.
	assert.Equal(t, msg170, result, "string under rune cap must pass through unchanged")
}

// TestTruncateErrMsg_LongMultiByteIsTruncatedAndValid builds a message that
// exceeds maxErrLen in both bytes AND runes (600 × "字") and verifies the
// output is exactly 500 runes, all valid UTF-8.
func TestTruncateErrMsg_LongMultiByteIsTruncatedAndValid(t *testing.T) {
	const maxLen = 500

	msg600 := strings.Repeat("字", 600)
	require.Equal(t, 1800, len(msg600), "precondition: 600×'字' is 1800 bytes")

	result := truncateErrMsg(msg600, maxLen)

	assert.True(t, utf8.ValidString(result),
		"truncated multi-byte string must be valid UTF-8")
	assert.Equal(t, maxLen, utf8.RuneCountInString(result),
		"result must be exactly maxErrLen runes")
	assert.Equal(t, strings.Repeat("字", maxLen), result,
		"result must be the first maxErrLen runes of the input")
}

// TestTruncateErrMsg_ASCIIPassThrough verifies that plain ASCII messages
// are unaffected by the rune-boundary truncation.
func TestTruncateErrMsg_ASCIIPassThrough(t *testing.T) {
	const maxLen = 500
	short := "connection refused"
	assert.Equal(t, short, truncateErrMsg(short, maxLen))

	exact := strings.Repeat("x", maxLen)
	assert.Equal(t, exact, truncateErrMsg(exact, maxLen))

	long := strings.Repeat("x", maxLen+1)
	result := truncateErrMsg(long, maxLen)
	assert.Equal(t, maxLen, len(result))
	assert.True(t, utf8.ValidString(result))
}

// TestTruncateErrMsg_EmptyString verifies the empty-string edge case.
func TestTruncateErrMsg_EmptyString(t *testing.T) {
	assert.Equal(t, "", truncateErrMsg("", 500))
}

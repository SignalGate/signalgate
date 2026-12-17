package envelope

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestCodes_PublicMapping pins the data-plane error table: the four public
// codes are answered as they are, REPLAY_* as REQUEST_REJECTED, every other
// ENVELOPE_* code as INVALID_PAYLOAD, and the detail switch answers the raw
// code; each raw code has its envelopes_rejected_total reason.
func TestCodes_PublicMapping(t *testing.T) {
	want := map[string][2]string{ // raw -> (public, reason)
		"ENVELOPE_MISSING":            {"ENVELOPE_MISSING", "missing"},
		"ENVELOPE_FORMAT_UNSUPPORTED": {"ENVELOPE_FORMAT_UNSUPPORTED", "foreign_format"},
		"ENVELOPE_KEY_UNKNOWN":        {"ENVELOPE_KEY_UNKNOWN", "key_unknown"},
		"ENVELOPE_TENANT_MISMATCH":    {"ENVELOPE_TENANT_MISMATCH", "tenant_mismatch"},
		"ENVELOPE_TOO_LARGE":          {"INVALID_PAYLOAD", "invalid"},
		"ENVELOPE_BASE64_INVALID":     {"INVALID_PAYLOAD", "invalid"},
		"ENVELOPE_TOO_SHORT":          {"INVALID_PAYLOAD", "invalid"},
		"ENVELOPE_UNWRAP_FAILED":      {"INVALID_PAYLOAD", "decrypt"},
		"ENVELOPE_DECRYPT_FAILED":     {"INVALID_PAYLOAD", "decrypt"},
		"ENVELOPE_INFLATE_FAILED":     {"INVALID_PAYLOAD", "invalid"},
		"ENVELOPE_INNER_TOO_LARGE":    {"INVALID_PAYLOAD", "invalid"},
		"ENVELOPE_INNER_INVALID":      {"INVALID_PAYLOAD", "invalid"},
		"ENVELOPE_FIELD_INVALID":      {"INVALID_PAYLOAD", "invalid"},
		"REPLAY_TIMESTAMP_EXPIRED":    {"REQUEST_REJECTED", "replay"},
		"REPLAY_TIMESTAMP_FUTURE":     {"REQUEST_REJECTED", "replay"},
		"REPLAY_NONCE_REUSED":         {"REQUEST_REJECTED", "replay"},
	}
	codes := Codes()
	if len(codes) != len(want) {
		t.Fatalf("Codes() has %d codes, want %d", len(codes), len(want))
	}
	reasons := map[string]bool{}
	for _, r := range Reasons() {
		reasons[r] = true
	}
	used := map[string]bool{}
	for _, c := range codes {
		w, ok := want[c]
		if !ok {
			t.Errorf("unexpected code %s", c)
			continue
		}
		if got := PublicCode(c); got != w[0] {
			t.Errorf("PublicCode(%s) = %s, want %s", c, got, w[0])
		}
		if got := Reason(c); got != w[1] || !reasons[got] {
			t.Errorf("Reason(%s) = %s, want %s (one of Reasons())", c, got, w[1])
		}
		used[Reason(c)] = true
		if IsReplay(c) != strings.HasPrefix(c, "REPLAY_") {
			t.Errorf("IsReplay(%s) = %v", c, IsReplay(c))
		}
	}
	for r := range reasons {
		if !used[r] {
			t.Errorf("reason %s has no code", r)
		}
	}
	if PublicCode("SOMETHING_ELSE") != PublicInvalidPayload || Reason("SOMETHING_ELSE") != ReasonInvalid {
		t.Error("an unknown code is not sanitised to INVALID_PAYLOAD / invalid")
	}
}

// TestError_Matching: errors.Is matches a sentinel of the same code
// whatever the detail; CodeOf reads the code through wrapping.
func TestError_Matching(t *testing.T) {
	err := fail(CodeKeyUnknown, "no keyring key has kid 0011223344556677")
	if !errors.Is(err, ErrKeyUnknown) || errors.Is(err, ErrMissing) || errors.Is(ErrKeyUnknown, err) {
		t.Error("Is does not match by code")
	}
	wrapped := fmt.Errorf("check: %w", err)
	if CodeOf(wrapped) != CodeKeyUnknown || !errors.Is(wrapped, ErrKeyUnknown) {
		t.Error("CodeOf/Is do not see through wrapping")
	}
	if CodeOf(nil) != "" || CodeOf(errors.New("x")) != "" {
		t.Error("CodeOf of a non-envelope error is not empty")
	}
	if err.Error() != "ENVELOPE_KEY_UNKNOWN: no keyring key has kid 0011223344556677" || ErrMissing.Error() != "ENVELOPE_MISSING" {
		t.Errorf("Error() = %q", err.Error())
	}
}

// TestMessage: each public code has its own text; the integration hints of
// the public codes say what to do.
func TestMessage(t *testing.T) {
	seen := map[string]string{}
	for _, c := range Codes() {
		p := PublicCode(c)
		m := Message(p)
		if m == "" {
			t.Errorf("no message for %s", p)
		}
		if other, ok := seen[m]; ok && other != p {
			t.Errorf("%s and %s share the message %q", p, other, m)
		}
		seen[m] = p
	}
	if !strings.Contains(Message(CodeFormatUnsupported), "@signalgate/oss-browser") || !strings.Contains(Message(CodeKeyUnknown), "collector-config") {
		t.Error("the integration hints lost their pointers")
	}
}

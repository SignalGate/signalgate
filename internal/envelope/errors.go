package envelope

import "errors"

// Raw codes. Every failure of Open is an *Error carrying one of them; the
// raw code goes to the logs, the check row and envelopes_rejected_total.
// The data plane answers the four public codes as they are and sanitises
// the rest (PublicCode).
const (
	// CodeMissing: no envelope (the collector did not run on the page).
	CodeMissing = "ENVELOPE_MISSING"
	// CodeFormatUnsupported: the string does not start with the sgo1 tag
	// (for example a JSON object from another script).
	CodeFormatUnsupported = "ENVELOPE_FORMAT_UNSUPPORTED"
	// CodeKeyUnknown: no key of the keyring has the envelope's kid (a
	// config of another deployment, or a retired key).
	CodeKeyUnknown = "ENVELOPE_KEY_UNKNOWN"
	// CodeTenantMismatch: the sealed cid is not the tenant's collector_id.
	CodeTenantMismatch = "ENVELOPE_TENANT_MISMATCH"

	// CodeTooLarge: the envelope string is longer than MaxEnvelopeLength.
	CodeTooLarge = "ENVELOPE_TOO_LARGE"
	// CodeBase64Invalid: the part after the tag is not unpadded base64url.
	CodeBase64Invalid = "ENVELOPE_BASE64_INVALID"
	// CodeTooShort: the blob is shorter than MinBlobLength.
	CodeTooShort = "ENVELOPE_TOO_SHORT"
	// CodeUnwrapFailed: RSA-OAEP did not yield a 32-byte AES key.
	CodeUnwrapFailed = "ENVELOPE_UNWRAP_FAILED"
	// CodeDecryptFailed: AES-GCM authentication failed (a changed
	// ciphertext, tag, IV or header).
	CodeDecryptFailed = "ENVELOPE_DECRYPT_FAILED"
	// CodeInflateFailed: a gzip body that does not inflate.
	CodeInflateFailed = "ENVELOPE_INFLATE_FAILED"
	// CodeInnerTooLarge: the inflated or raw inner JSON is longer than
	// MaxInnerLength.
	CodeInnerTooLarge = "ENVELOPE_INNER_TOO_LARGE"
	// CodeInnerInvalid: the inner JSON is not {cid, ts, nonce, fp} with
	// valid members.
	CodeInnerInvalid = "ENVELOPE_INNER_INVALID"
	// CodeFieldInvalid: an fp value does not have its field-table type.
	CodeFieldInvalid = "ENVELOPE_FIELD_INVALID"

	// CodeReplayExpired: the inner ts is older than REPLAY_MAX_AGE.
	CodeReplayExpired = "REPLAY_TIMESTAMP_EXPIRED"
	// CodeReplayFuture: the inner ts is more than REPLAY_CLOCK_SKEW ahead.
	CodeReplayFuture = "REPLAY_TIMESTAMP_FUTURE"
	// CodeReplayNonceReused: the nonce was claimed before.
	CodeReplayNonceReused = "REPLAY_NONCE_REUSED"
)

// Public (sanitised) codes of the failures that are not answered as they
// are.
const (
	// PublicInvalidPayload stands for every ENVELOPE_* code that is not
	// public: base64url and size bounds, RSA unwrap, GCM open, inflate,
	// inner JSON and the field allowlist.
	PublicInvalidPayload = "INVALID_PAYLOAD"
	// PublicRequestRejected stands for every REPLAY_* code.
	PublicRequestRejected = "REQUEST_REJECTED"
)

// Values of the reason label of envelopes_rejected_total.
const (
	ReasonMissing        = "missing"
	ReasonForeignFormat  = "foreign_format"
	ReasonTenantMismatch = "tenant_mismatch"
	ReasonKeyUnknown     = "key_unknown"
	ReasonDecrypt        = "decrypt"
	ReasonReplay         = "replay"
	ReasonInvalid        = "invalid"
)

// Error is an envelope failure: a raw code and a detail for the logs. The
// detail never holds envelope content.
type Error struct {
	// Code is the raw code (one of the Code* constants).
	Code   string
	detail string
}

// Error returns the code, followed by the detail when there is one.
func (e *Error) Error() string {
	if e.detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.detail
}

// Is matches a sentinel of the same code, so errors.Is(err, ErrKeyUnknown)
// holds for every key-unknown failure whatever its detail.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.detail == "" && t.Code == e.Code
}

func fail(code, detail string) *Error { return &Error{Code: code, detail: detail} }

// Sentinels, one per raw code, for errors.Is.
var (
	ErrMissing           = &Error{Code: CodeMissing}
	ErrFormatUnsupported = &Error{Code: CodeFormatUnsupported}
	ErrKeyUnknown        = &Error{Code: CodeKeyUnknown}
	ErrTenantMismatch    = &Error{Code: CodeTenantMismatch}
	ErrTooLarge          = &Error{Code: CodeTooLarge}
	ErrBase64Invalid     = &Error{Code: CodeBase64Invalid}
	ErrTooShort          = &Error{Code: CodeTooShort}
	ErrUnwrapFailed      = &Error{Code: CodeUnwrapFailed}
	ErrDecryptFailed     = &Error{Code: CodeDecryptFailed}
	ErrInflateFailed     = &Error{Code: CodeInflateFailed}
	ErrInnerTooLarge     = &Error{Code: CodeInnerTooLarge}
	ErrInnerInvalid      = &Error{Code: CodeInnerInvalid}
	ErrFieldInvalid      = &Error{Code: CodeFieldInvalid}
	ErrTimestampExpired  = &Error{Code: CodeReplayExpired}
	ErrTimestampFuture   = &Error{Code: CodeReplayFuture}
	ErrNonceReused       = &Error{Code: CodeReplayNonceReused}
)

// codeTable is every raw code with its public code (as the data plane
// answers it) and its envelopes_rejected_total reason, in the order of the
// open steps.
var codeTable = []struct {
	code, public, reason string
}{
	{CodeMissing, CodeMissing, ReasonMissing},
	{CodeFormatUnsupported, CodeFormatUnsupported, ReasonForeignFormat},
	{CodeTooLarge, PublicInvalidPayload, ReasonInvalid},
	{CodeBase64Invalid, PublicInvalidPayload, ReasonInvalid},
	{CodeTooShort, PublicInvalidPayload, ReasonInvalid},
	{CodeKeyUnknown, CodeKeyUnknown, ReasonKeyUnknown},
	{CodeUnwrapFailed, PublicInvalidPayload, ReasonDecrypt},
	{CodeDecryptFailed, PublicInvalidPayload, ReasonDecrypt},
	{CodeInflateFailed, PublicInvalidPayload, ReasonInvalid},
	{CodeInnerTooLarge, PublicInvalidPayload, ReasonInvalid},
	{CodeInnerInvalid, PublicInvalidPayload, ReasonInvalid},
	{CodeFieldInvalid, PublicInvalidPayload, ReasonInvalid},
	{CodeTenantMismatch, CodeTenantMismatch, ReasonTenantMismatch},
	{CodeReplayExpired, PublicRequestRejected, ReasonReplay},
	{CodeReplayFuture, PublicRequestRejected, ReasonReplay},
	{CodeReplayNonceReused, PublicRequestRejected, ReasonReplay},
}

// Codes returns every raw code, in the order of the open steps.
func Codes() []string {
	out := make([]string, len(codeTable))
	for i, c := range codeTable {
		out[i] = c.code
	}
	return out
}

// Reasons returns the values of the reason label of
// envelopes_rejected_total.
func Reasons() []string {
	return []string{ReasonMissing, ReasonForeignFormat, ReasonTenantMismatch, ReasonKeyUnknown, ReasonDecrypt, ReasonReplay, ReasonInvalid}
}

// CodeOf returns the raw code of an Open failure, or "" for nil and for an
// error that is not an envelope failure.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// PublicCode is the code the data plane returns for a raw code: the four
// public codes as they are, REPLAY_* as REQUEST_REJECTED and every other
// ENVELOPE_* code as INVALID_PAYLOAD. An unknown code is INVALID_PAYLOAD.
func PublicCode(code string) string {
	for _, c := range codeTable {
		if c.code == code {
			return c.public
		}
	}
	return PublicInvalidPayload
}

// Reason is the envelopes_rejected_total reason of a raw code; an unknown
// code is "invalid".
func Reason(code string) string {
	for _, c := range codeTable {
		if c.code == code {
			return c.reason
		}
	}
	return ReasonInvalid
}

// IsReplay reports whether a raw code is a replay-guard rejection. Such an
// event is counted and not stored by /v1/log, because a client's log retry
// resends the same envelope after a lost response.
func IsReplay(code string) bool {
	return Reason(code) == ReasonReplay
}

// Message is the human text for a public code: the integration hints of
// the public codes and a generic text for the sanitised ones.
func Message(publicCode string) string {
	switch publicCode {
	case CodeMissing:
		return "no envelope: the collector did not run on this page (not loaded, or no WebCrypto)"
	case CodeFormatUnsupported:
		return "the envelope must be the sgo1 string produced by @signalgate/oss-browser"
	case CodeKeyUnknown:
		return "sealed for a key this server does not hold; rebuild with the config from GET /admin/v1/tenants/{t}/collector-config"
	case CodeTenantMismatch:
		return "the envelope was sealed with the collector config of another tenant"
	case PublicRequestRejected:
		return "the envelope is too old, too far in the future or already used"
	default:
		return "the envelope could not be opened"
	}
}

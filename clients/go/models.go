package signalgate

import "time"

// Event is the input of both Check and Log: one request of an end user at one
// step of your funnel.
//
// UserID, IP and Method are required (an empty string is a missing member).
// The server bounds UserID and Method to 128 characters and validates IP; the
// client sends them unchanged. Pass the client IP from your framework's
// trusted-proxy setting.
//
// Timestamp is optional: the zero time means now, taken when Check is called
// or when Log enqueues the event (a retried log resends the same value). It is
// sent as UTC RFC 3339 with milliseconds.
//
// Envelope is the opaque "sgo1.…" string from the browser collector, forwarded
// verbatim; leave it empty when the collector could not run (the server then
// answers with envelope_error ENVELOPE_MISSING). The string comes from the
// browser, so its length is the end user's to choose: one longer than the
// server accepts (48 KiB as the JSON body carries it, escapes included) is
// replaced by a fixed oversized envelope, which the server answers as an
// invalid envelope (a verdict on Check, a stored event on Log) instead of
// refusing the body; the first replacement is logged at WARN.
//
// Custom is an optional JSON object of your own (the server takes at most 16
// keys and 1 KiB): nil is omitted, an empty map is sent as {}. It is encoded
// when Check or Log is called, so the map may be reused or changed as soon as
// the call returns. Integers keep every digit; pass a value encoding/json
// cannot encode and Check returns a *ConfigError (Log drops the event).
type Event struct {
	UserID    string
	IP        string
	Method    string
	Timestamp time.Time
	Envelope  string
	Custom    map[string]any
}

// Action is a verdict of the server. Only ActionBlock blocks; a value this
// client does not know (from a later server) is passed through verbatim with a
// warning and does not block.
type Action string

// The actions a server of this version answers.
const (
	ActionAllow       Action = "allow"
	ActionDryRunBlock Action = "dry_run_block"
	ActionBlock       Action = "block"
)

// CheckResult is the verdict returned by Check.
type CheckResult struct {
	// CheckID is the server's UUIDv7 id of this check (the id the admin
	// plane's explain route takes); empty when the client failed open.
	CheckID string
	// Action is the verdict, verbatim.
	Action Action
	// EnvelopeError is the server's code for an envelope it could not use
	// (for example ENVELOPE_MISSING); empty when the envelope was fine. The
	// verdict is then the tenant's invalid_envelope_action, or a stricter
	// one from a rule on request fields (ip, method, tenant_id, user_id).
	EnvelopeError string
	// ProcessingTimeUS is the server's processing time in microseconds; 0
	// when the answer carries none.
	ProcessingTimeUS int64
	// RequestID is the X-Request-Id header of the server's answer; empty when
	// there was no answer or it had none.
	RequestID string
	// FailedOpen is true only for an allow the client made up because the
	// server could not give a verdict (a timeout, no connection, a 5xx or a
	// malformed answer). It is never read from the wire.
	FailedOpen bool
}

// IsBlock reports whether the verdict blocks: only ActionBlock does.
func (r CheckResult) IsBlock() bool { return r.Action == ActionBlock }

// knownAction reports whether a is one of the actions of this version.
func knownAction(a Action) bool {
	return a == ActionAllow || a == ActionDryRunBlock || a == ActionBlock
}

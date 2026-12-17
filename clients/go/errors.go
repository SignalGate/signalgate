package signalgate

import (
	"strconv"
	"strings"
)

// Error is the sealed root of the client's errors. Every error this package
// returns satisfies it, so callers can tell a client error from any other
// error in a chain. The unexported marker method keeps the set closed to this
// package: a type switch over the four concrete types below is exhaustive.
type Error interface {
	error
	sealed()
}

// ConfigError is returned by New for an invalid configuration, by Check for an
// event that cannot be sent (a missing UserID, IP or Method, text that is not
// UTF-8, a Custom value that is not JSON) and by Check once the client is
// closed.
type ConfigError struct {
	Message string
}

func (e *ConfigError) Error() string { return e.Message }
func (e *ConfigError) sealed()       {}

// TimeoutError is returned when a request exceeds its deadline (with
// WithFailOpen(false), or when the caller's context ends first; see
// Client.CheckContext).
type TimeoutError struct {
	Message string
	err     error
}

func (e *TimeoutError) Error() string { return e.Message }
func (e *TimeoutError) sealed()       {}

// Unwrap returns the cause, for example context.DeadlineExceeded.
func (e *TimeoutError) Unwrap() error { return e.err }

// NetworkError is returned when no answer arrived: a DNS, connection, TLS or
// I/O failure (with WithFailOpen(false)), or a cancelled caller context (see
// Client.CheckContext).
type NetworkError struct {
	Message string
	err     error
}

func (e *NetworkError) Error() string { return e.Message }
func (e *NetworkError) sealed()       {}

// Unwrap returns the cause, for example context.Canceled.
func (e *NetworkError) Unwrap() error { return e.err }

// Detail is one entry of a server error's details: the request field and what
// is wrong with it (for example {Field: "ip", Issue: "invalid"}).
type Detail struct {
	Field   string
	Issue   string
	Message string
}

// ServerError is returned for an answer that refuses the request: a 3xx (a
// redirect is never followed), a 4xx, and, with WithFailOpen(false), a 5xx or
// a malformed 2xx. A 4xx is a bug in the integration (a bad API key, a base
// URL that is not this server, a bad event); a bad envelope never gives one
// (it is a 200 verdict with an EnvelopeError).
type ServerError struct {
	// StatusCode is the HTTP status of the answer.
	StatusCode int
	// Code is the error code of the answer's body (for example
	// UNAUTHORIZED), REDIRECT_REFUSED for a 3xx, MALFORMED_RESPONSE for a
	// malformed 2xx, and empty when the answer carries no SignalGate error
	// (another kind of server, or a body over MaxAnswerBytes).
	Code string
	// Message is the server's message, verbatim.
	Message string
	// RequestID is the request_id of the error body, else the answer's
	// X-Request-Id header, else empty.
	RequestID string
	// Details are the body's details (empty when it has none).
	Details []Detail
	// Hint is BaseURLHint for a 401, a 404 or a refused redirect, else
	// empty; Error appends it.
	Hint string
}

// Error renders "[<status>] <code>: <message>; <hint>", leaving out the
// parts the answer did not carry.
func (e *ServerError) Error() string {
	var b strings.Builder
	b.WriteString("[")
	b.WriteString(strconv.Itoa(e.StatusCode))
	b.WriteString("]")
	if e.Code != "" {
		b.WriteString(" ")
		b.WriteString(e.Code)
	}
	switch {
	case e.Message != "" && e.Code != "":
		b.WriteString(": ")
		b.WriteString(e.Message)
	case e.Message != "":
		b.WriteString(" ")
		b.WriteString(e.Message)
	case e.Code == "":
		b.WriteString(" the answer carries no SignalGate Open Source error")
	}
	if e.Hint != "" {
		b.WriteString("; ")
		b.WriteString(e.Hint)
	}
	return b.String()
}
func (e *ServerError) sealed() {}

// Compile-time proof that every error type is part of the sealed set.
var (
	_ Error = (*ConfigError)(nil)
	_ Error = (*TimeoutError)(nil)
	_ Error = (*NetworkError)(nil)
	_ Error = (*ServerError)(nil)
)

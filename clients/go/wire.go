package signalgate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"
)

// timeLayout is the form of every timestamp the client sends: UTC RFC 3339
// with exactly three fractional digits and Z.
const timeLayout = "2006-01-02T15:04:05.000Z07:00"

// wireEvent is the body of POST /v1/check and POST /v1/log (the same body for
// both). Envelope and Custom are omitted when empty; Custom holds the
// caller's object already encoded, so an empty map is sent as {}.
type wireEvent struct {
	UserID    string          `json:"user_id"`
	IP        string          `json:"ip"`
	Method    string          `json:"method"`
	Timestamp string          `json:"timestamp"`
	Envelope  string          `json:"envelope,omitempty"`
	Custom    json.RawMessage `json:"custom,omitempty"`
}

// encodeEvent validates ev and encodes it once, on the caller's goroutine,
// into the bytes every attempt sends. A missing timestamp is now. An
// envelope longer than maxEnvelopeBytes as encoded is replaced by
// oversizedEnvelope (replaced reports it). The caller's Custom map is read
// only here, so a later change to it cannot race the log worker. Any
// failure, a panicking MarshalJSON included, is a *ConfigError.
func encodeEvent(ev Event, now time.Time) (body []byte, replaced bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			body, replaced, err = nil, false, &ConfigError{Message: fmt.Sprintf("event.custom cannot be encoded as JSON: %v", r)}
		}
	}()
	for _, m := range []struct{ name, value string }{
		{"user_id", ev.UserID},
		{"ip", ev.IP},
		{"method", ev.Method},
	} {
		if m.value == "" {
			return nil, false, &ConfigError{Message: "event." + m.name + " is required"}
		}
		if !utf8.ValidString(m.value) {
			return nil, false, &ConfigError{Message: "event." + m.name + " is not valid UTF-8"}
		}
	}
	if !utf8.ValidString(ev.Envelope) {
		return nil, false, &ConfigError{Message: "event.envelope is not valid UTF-8"}
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = now
	}
	ts = ts.UTC()
	if y := ts.Year(); y < 1 || y > 9999 {
		return nil, false, &ConfigError{Message: fmt.Sprintf("event.timestamp year %d is outside RFC 3339", y)}
	}
	w := wireEvent{
		UserID:    ev.UserID,
		IP:        ev.IP,
		Method:    ev.Method,
		Timestamp: ts.Format(timeLayout),
		Envelope:  ev.Envelope,
	}
	if envelopeTooLong(ev.Envelope) {
		w.Envelope, replaced = oversizedEnvelope, true
	}
	if ev.Custom != nil {
		raw, err := marshalJSON(ev.Custom)
		if err != nil {
			return nil, false, &ConfigError{Message: "event.custom cannot be encoded as JSON: " + err.Error()}
		}
		w.Custom = raw
	}
	out, err := marshalJSON(w)
	if err != nil {
		return nil, false, &ConfigError{Message: "event cannot be encoded as JSON: " + err.Error()}
	}
	return out, replaced, nil
}

// envelopeTooLong reports whether the envelope's JSON string content, as
// marshalJSON writes it (quotes excluded), is longer than maxEnvelopeBytes.
// The encoded form is measured because the body, which the server caps at
// 64 KiB, carries it encoded (a NUL is written \u0000, six bytes); the
// decoded string the server's own bound counts is never longer. An envelope
// of at most a sixth of the bound cannot pass it (no escape is longer than
// six bytes per input byte) and is not encoded twice.
func envelopeTooLong(envelope string) bool {
	if len(envelope)*6 <= maxEnvelopeBytes {
		return false
	}
	raw, err := marshalJSON(envelope)
	if err != nil {
		return len(envelope) > maxEnvelopeBytes
	}
	return len(raw)-2 > maxEnvelopeBytes
}

// marshalJSON is json.Marshal without HTML escaping, so text such as "<" and
// "&" is sent as written (the JSON value is the same either way).
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

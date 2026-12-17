package dataplane

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// Bounds of the request fields (DataPlaneRequest in docs/api/openapi.yaml).
const (
	// MaxIDLength bounds user_id and method, in characters.
	MaxIDLength = 128
	// MaxCustomKeys and MaxCustomBytes bound custom: its keys, and its
	// compact JSON text.
	MaxCustomKeys  = 16
	MaxCustomBytes = 1 << 10
)

// request is a /v1/check or /v1/log body that passed its checks.
type request struct {
	UserID string
	// IP is the canonical form of the ip field: unmapped and as
	// netip.Addr.String writes it.
	IP     string
	Method string
	// Timestamp is the RFC 3339 text as sent; At is its time.
	Timestamp string
	At        time.Time
	// Envelope is the envelope string, "" for a missing, null or empty
	// one. A value that is not a JSON string is kept as its JSON text, so
	// the opener refuses it as a foreign format.
	Envelope string
	// Custom is the analytics passthrough, nil when absent, null or empty;
	// numbers keep their JSON text.
	Custom map[string]any
}

// parseRequest checks a body against the rules of DataPlaneRequest in
// docs/api/openapi.yaml and returns every problem found, one detail per
// field. Unknown fields are ignored, so a newer client can send a field an
// older server does not know.
func parseRequest(body []byte) (request, []middleware.Detail) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		return request{}, []middleware.Detail{{Field: "body", Issue: middleware.IssueMalformed, Message: "the body is not a JSON object"}}
	}
	var (
		req     request
		details []middleware.Detail
	)
	bad := func(field, issue, msg string) {
		details = append(details, middleware.Detail{Field: field, Issue: issue, Message: msg})
	}

	if s, ok := requiredString(raw, "user_id", bad); ok {
		if utf8.RuneCountInString(s) > MaxIDLength {
			bad("user_id", middleware.IssueOutOfRange, fmt.Sprintf("user_id is longer than %d characters", MaxIDLength))
		}
		req.UserID = s
	}
	if s, ok := requiredString(raw, "ip", bad); ok {
		ip, err := canonicalIP(s)
		if err != nil {
			bad("ip", middleware.IssueInvalid, err.Error())
		}
		req.IP = ip
	}
	if s, ok := requiredString(raw, "method", bad); ok {
		if utf8.RuneCountInString(s) > MaxIDLength {
			bad("method", middleware.IssueOutOfRange, fmt.Sprintf("method is longer than %d characters", MaxIDLength))
		}
		req.Method = s
	}
	if s, ok := requiredString(raw, "timestamp", bad); ok {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			bad("timestamp", middleware.IssueInvalid, "timestamp is not an RFC 3339 time such as 2026-01-01T12:00:00Z")
		}
		req.Timestamp, req.At = s, t
	}
	req.Envelope = envelopeText(raw["envelope"])
	if v, present := raw["custom"]; present && !isNull(v) {
		custom, issue, msg := parseCustom(v)
		if issue != "" {
			bad("custom", issue, msg)
		}
		req.Custom = custom
	}
	return req, details
}

// requiredString reads a required string field; a missing, null or empty
// one is "required" and a value of another JSON type "invalid".
func requiredString(raw map[string]json.RawMessage, field string, bad func(field, issue, msg string)) (string, bool) {
	v, present := raw[field]
	if !present || isNull(v) {
		bad(field, middleware.IssueRequired, field+" is required")
		return "", false
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		bad(field, middleware.IssueInvalid, field+" must be a string")
		return "", false
	}
	if s == "" {
		bad(field, middleware.IssueRequired, field+" is required")
		return "", false
	}
	return s, true
}

// canonicalIP parses exactly one IP literal without a zone and returns it
// unmapped (::ffff:192.0.2.4 is 192.0.2.4) in the form netip writes (lower
// case, compressed): the form that is stored, mined and matched.
func canonicalIP(s string) (string, error) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("ip must be one IPv4 or IPv6 literal")
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("ip must not carry an IPv6 zone")
	}
	return addr.Unmap().String(), nil
}

// envelopeText is the envelope field as the opener takes it: "" when
// missing, null or empty; the string itself; or, for any other JSON value
// (an object of another script, a number), its JSON text, which never
// starts with the sgo1 tag.
func envelopeText(v json.RawMessage) string {
	if len(v) == 0 || isNull(v) {
		return ""
	}
	var s string
	if err := json.Unmarshal(v, &s); err == nil {
		return s
	}
	return string(bytes.TrimSpace(v))
}

// parseCustom reads custom: a JSON object of at most MaxCustomKeys keys
// whose compact text is at most MaxCustomBytes. Numbers keep their JSON
// text, so the stored passthrough is the one sent.
func parseCustom(v json.RawMessage) (map[string]any, string, string) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, v); err != nil {
		return nil, middleware.IssueInvalid, "custom must be a JSON object"
	}
	dec := json.NewDecoder(bytes.NewReader(compact.Bytes()))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, middleware.IssueInvalid, "custom must be a JSON object"
	}
	if len(m) > MaxCustomKeys {
		return nil, middleware.IssueOutOfRange, fmt.Sprintf("custom has more than %d keys", MaxCustomKeys)
	}
	if compact.Len() > MaxCustomBytes {
		return nil, middleware.IssueOutOfRange, fmt.Sprintf("custom is larger than %d bytes as JSON", MaxCustomBytes)
	}
	if len(m) == 0 {
		return nil, "", ""
	}
	return m, "", ""
}

func isNull(v json.RawMessage) bool { return string(bytes.TrimSpace(v)) == "null" }

// Package adminclient is the HTTP client of the operator commands: the
// admin plane (/admin/v1) for `signalgate admin` and the `keys retire`
// guard, and the data plane for `send` and `healthcheck`. It sends one
// bearer per client (the admin token, or an API key), never follows a
// redirect (a redirect would carry the bearer elsewhere), bounds every
// request by one timeout and every answer it reads, and decodes the API's
// answer envelope {ok, data, error{code, message, request_id, details[]}}.
//
// No error of this package holds a secret or any part of one: a URL is
// printed without its query or fragment, never when it holds an "@" (user
// info, or the tail of a password whose unescaped "/", "?" or "#" ended
// the host early) or an sga_ or sgk_ credential (one given where the URL
// was expected: ParseBaseURL refuses it, so no request is sent to a host
// named after a key and no resolver error names one), never when it does
// not parse, and never with the parser's text (ParseBaseURL); the bearer
// is never printed.
//
// The package adminclienttest holds a fake server for the tests of its
// callers, which checks every request and answer against the API document.
package adminclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SignalGate/signalgate/internal/cli/redact"
)

// MaxAnswerBytes bounds an answer the client reads (an export of a large
// tenant is the biggest).
const MaxAnswerBytes = 64 << 20

// UserAgent is the User-Agent of every request of the operator commands.
const UserAgent = "signalgate-cli"

// Client sends requests to one base URL with one bearer. It is safe for
// concurrent use.
type Client struct {
	base   *url.URL
	bearer string
	http   *http.Client
}

// New returns a client for base (a URL ParseBaseURL accepted) that sends
// bearer as `Authorization: Bearer …` on every request and gives each
// request at most timeout.
func New(base *url.URL, bearer string, timeout time.Duration) *Client {
	return &Client{base: base, bearer: bearer, http: NewHTTPClient(timeout)}
}

// NewPooled is New for a caller that sends up to conns requests at once
// (the demo's parallel senders): its transport keeps up to conns idle
// connections to a host, where http.DefaultTransport keeps two, so the
// parallel requests reuse their connections instead of opening a new one
// almost every time. conns below 1 is 1. Redirects are never followed.
func NewPooled(base *url.URL, bearer string, timeout time.Duration, conns int) *Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = max(conns, 1)
	hc := NewHTTPClient(timeout)
	hc.Transport = t
	return &Client{base: base, bearer: bearer, http: hc}
}

// Base returns the client's base URL.
func (c *Client) Base() *url.URL { return c.base }

// NewHTTPClient is the operator commands' HTTP client: one timeout per
// request and no redirects (a 3xx is returned as it is).
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ParseBaseURL checks a target URL: http or https, a host, no query, no
// fragment and no user info; a path is kept as a prefix (a reverse proxy
// that mounts the plane under one), without its trailing slashes. name is
// what the error calls it ("the admin URL"). The host is a name or an IP
// address; an IPv6 address is bracketed. A port, when given, is decimal 1
// to 65535.
//
// The error never holds a secret or any part of one. A URL that holds an
// sga_ or sgk_ credential anywhere (an admin token or an API key given
// where the URL was expected, as the URL, its host or a part of its path)
// is refused before it is parsed and is not printed: a host named after a
// key would otherwise be looked up, and the resolver's error names the
// host it could not find. A URL that holds an
// "@" is refused before it is parsed and is not printed: either it carries
// user info, or a password's unescaped "/", "?" or "#" ended the host
// early, which leaves the head of the password as the host or port (a
// head of digits even parses as a port) and its tail in the path, query or
// fragment. A URL that does not parse is not printed either, and neither
// is the parser's text, which quotes the port or host it refused (for
// "http://user:password", the password): the error names the kind of
// fault only. A host name holding a ":" outside brackets
// ("http://user:password:1", whose "@host" was left off) and a port no
// listener can have ("http://user:77777") are refused the same way. Any
// other refused URL is printed through Display.
func ParseBaseURL(name, raw string) (*url.URL, error) {
	const hidden = "; the URL is not printed, since it may hold a password"
	if redact.Credential(raw) {
		return nil, fmt.Errorf("%s holds an sga_ or sgk_ credential: a URL never does (an admin token or an API key goes in its own variable or file); the URL is not printed", name)
	}
	if strings.Contains(raw, "@") {
		return nil, fmt.Errorf(`%s holds an "@": user info is not allowed in the URL (write an "@" of a path as %%40)%s`, name, hidden)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not a URL (%s)%s", name, parseFault(err), hidden)
	}
	if fault := hostFault(u.Host); fault != "" {
		return nil, fmt.Errorf("%s is not a URL (%s)%s", name, fault, hidden)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("%s%s: the scheme must be http or https", name, quoted(u))
	case u.Host == "":
		return nil, fmt.Errorf("%s%s has no host", name, quoted(u))
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return nil, fmt.Errorf("%s%s: a query or fragment is not allowed", name, quoted(u))
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

// hostFault names what makes the authority host (url.URL.Host, as the
// parser split it) unusable, or "" when it is fine: a host name holding a
// ":" (under a go line before 1.26, or with GODEBUG=urlstrictcolons=0,
// net/url accepts "user:password:1" as a host, since it checks only that
// the text after its last ":" is digits; otherwise it refuses it itself,
// and parseFault names that refusal the same way), a bracketed host that
// is not an IP address, or a port outside 1 to 65535 (net/url checks only
// that a port is digits). An empty host is fine here; the caller refuses
// it with its own message.
func hostFault(host string) string {
	if host == "" {
		return ""
	}
	var hostname, port string
	if strings.HasPrefix(host, "[") {
		end := strings.LastIndex(host, "]")
		if end < 0 {
			return `an IPv6 host without its "]"`
		}
		hostname, port = host[1:end], strings.TrimPrefix(host[end+1:], ":")
		if unescaped, err := url.PathUnescape(hostname); err == nil {
			hostname = unescaped // a zone is written %25
		}
		if _, err := netip.ParseAddr(hostname); err != nil {
			return "a bracketed host that is not an IP address"
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		hostname, port = host[:i], host[i+1:]
		if strings.Contains(hostname, ":") {
			return `a ":" in the host name`
		}
	}
	if port != "" || strings.HasSuffix(host, ":") {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strings.TrimLeft(port, "0123456789") != "" {
			return "an invalid port"
		}
	}
	return ""
}

// parseFault names the kind of a url.Parse failure without the failure's
// text, which quotes the part of the URL it refused.
func parseFault(err error) string {
	var escape url.EscapeError
	var host url.InvalidHostError
	text := ErrorWithoutURL(err).Error()
	switch {
	case errors.As(err, &escape):
		return "an invalid %-escape"
	case errors.As(err, &host):
		return "an invalid character in the host"
	case strings.HasPrefix(text, "invalid port "):
		// Since Go 1.26 (urlstrictcolons=1, the default for a go 1.26
		// go line) the parser itself refuses a host name holding a ":"
		// outside brackets, and quotes all of it from the first ":" as
		// the port: name it as hostFault does. After a bracketed host the
		// quoted text is the port alone, so a ":" in it makes a bad port.
		if !bracketedHost(err) && strings.Count(strings.TrimPrefix(text, "invalid port "), ":") > 1 {
			return `a ":" in the host name`
		}
		return "an invalid port"
	case strings.Contains(text, "control character"):
		return "a control character"
	case strings.HasPrefix(text, "missing ']'"):
		return `an IPv6 host without its "]"`
	default:
		return "the URL parser refused it"
	}
}

// bracketedHost reports whether the URL a url.Parse error names has a
// bracketed (IP literal) host after its "//".
func bracketedHost(err error) bool {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return false
	}
	_, rest, ok := strings.Cut(ue.URL, "//")
	return ok && strings.HasPrefix(rest, "[")
}

// quoted is " <Display(u)>" quoted, or "" when Display has nothing to show.
func quoted(u *url.URL) string {
	if s := Display(u); s != "" {
		return fmt.Sprintf(" %q", s)
	}
	return ""
}

// Display is u as an error may print it: without its query and fragment
// (either may carry a token). A URL with user info (a lone user name may
// be a token too) or any other "@" (the tail of a password whose unescaped
// "/", "?" or "#" ended the host early, so that the host holds its head)
// is not printed at all, and neither is an opaque URL ("host:port" without
// a scheme parses as scheme "host", opaque "port"; "user:secret@host" as
// scheme "user") nor one that holds an sga_ or sgk_ credential anywhere (an
// admin token or an API key given where the URL was expected parses as a
// path, "sgk_…" as a URL without a scheme): "" is returned.
func Display(u *url.URL) string {
	if u == nil || u.Opaque != "" || u.User != nil {
		return ""
	}
	v := *u
	v.RawQuery, v.ForceQuery, v.Fragment, v.RawFragment = "", false, "", ""
	if s := u.String(); strings.Contains(s, "@") || redact.Credential(s) {
		return ""
	}
	return v.String()
}

// Detail is one entry of an error's details.
type Detail struct {
	Field   string `json:"field"`
	Issue   string `json:"issue"`
	Message string `json:"message,omitempty"`
}

// Error is an answer of the server that is not a success: the status and,
// when the body is the API's error envelope, its code, message, request id
// and details.
type Error struct {
	Method    string
	Path      string
	Status    int
	Code      string
	Message   string
	RequestID string
	Details   []Detail
}

// Error is "METHOD path: status CODE: message (request_id …)" with one
// "  - field: issue: message" line per detail.
func (e *Error) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s: %d", e.Method, e.Path, e.Status)
	if e.Code != "" {
		fmt.Fprintf(&b, " %s", e.Code)
	}
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	if e.RequestID != "" {
		fmt.Fprintf(&b, " (request_id %s)", e.RequestID)
	}
	for _, d := range e.Details {
		fmt.Fprintf(&b, "\n  - %s: %s", d.Field, d.Issue)
		if d.Message != "" {
			fmt.Fprintf(&b, ": %s", d.Message)
		}
	}
	return b.String()
}

// IsCode reports whether err is an *Error with that status and code.
func IsCode(err error, status int, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status && e.Code == code
}

// envelopeAnswer is the API's answer envelope.
type envelopeAnswer struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error *struct {
		Code      string   `json:"code"`
		Message   string   `json:"message"`
		RequestID string   `json:"request_id"`
		Details   []Detail `json:"details"`
	} `json:"error"`
}

// Segment escapes one path segment.
func Segment(s string) string { return url.PathEscape(s) }

// TenantPath is /admin/v1/tenants/<tenant> followed by more segments, each
// escaped.
func TenantPath(tenant string, more ...string) string {
	p := "/admin/v1/tenants/" + Segment(tenant)
	for _, s := range more {
		p += "/" + Segment(s)
	}
	return p
}

// Call sends one request: path below the base URL (its segments already
// escaped, as TenantPath gives them), the query (nil for none) and body
// (nil for none; json.RawMessage and []byte are sent as they are, anything
// else is marshalled without HTML escaping). It returns the status and the
// data member of a 2xx answer (nil for a 204), or an *Error for any other
// status. An answer larger than MaxAnswerBytes, or a 2xx that is not the
// answer envelope, is an error.
func (c *Client) Call(ctx context.Context, method, path string, query url.Values, body any) (int, json.RawMessage, error) {
	var rd io.Reader
	if body != nil {
		raw, err := encodeBody(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(raw)
	}
	target := c.base.String() + path // path's segments are escaped
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %v", method, path, ErrorWithoutURL(err))
	}
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", method, Display(c.base)+path, ErrorWithoutURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswerBytes+1))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%s %s: read the answer: %v", method, path, err)
	}
	if len(raw) > MaxAnswerBytes {
		return resp.StatusCode, nil, fmt.Errorf("%s %s: the answer is larger than %d bytes", method, path, MaxAnswerBytes)
	}
	return decodeAnswer(method, path, resp.StatusCode, raw)
}

// Do is Call with the data decoded into a T: the zero T for a 204, and an
// error naming the request when the data does not decode.
func Do[T any](ctx context.Context, c *Client, method, path string, query url.Values, body any) (T, error) {
	var v T
	status, data, err := c.Call(ctx, method, path, query, body)
	if err != nil || status == http.StatusNoContent {
		return v, err
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, fmt.Errorf("%s %s: the answer's data is not what the API documents: %v", method, path, err)
	}
	return v, nil
}

// ErrorWithoutURL drops the *url.Error wrapper, whose text repeats the URL
// (with any user info it holds).
func ErrorWithoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func encodeBody(body any) ([]byte, error) {
	switch b := body.(type) {
	case json.RawMessage:
		return b, nil
	case []byte:
		return b, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return nil, fmt.Errorf("encode the request body: %v", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// decodeAnswer turns an answer into the data of a success or an *Error.
func decodeAnswer(method, path string, status int, raw []byte) (int, json.RawMessage, error) {
	if status == http.StatusNoContent {
		return status, nil, nil
	}
	var env envelopeAnswer
	jsonErr := json.Unmarshal(raw, &env)
	if status >= 200 && status < 300 {
		if jsonErr != nil || !env.OK {
			return status, nil, fmt.Errorf("%s %s: %d with a body that is not the API's answer envelope", method, path, status)
		}
		return status, env.Data, nil
	}
	e := &Error{Method: method, Path: path, Status: status}
	switch {
	case jsonErr == nil && env.Error != nil:
		e.Code, e.Message, e.RequestID, e.Details = env.Error.Code, env.Error.Message, env.Error.RequestID, env.Error.Details
	case status >= 300 && status < 400:
		e.Message = "a redirect (the CLI does not follow redirects; check the URL)"
	default:
		e.Message = "the answer is not the API's error envelope (is the URL the right listener?)"
	}
	return status, nil, e
}

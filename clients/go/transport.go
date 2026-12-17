package signalgate

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// PostOptions carries the per-attempt values the Client hands the transport:
// the fresh X-Request-Id of this attempt.
type PostOptions struct {
	RequestID string
}

// HTTPResponse is one answer, whatever its status. Body holds at most
// MaxAnswerBytes; Truncated reports a longer answer, whose Body is then nil.
// BodyErr is a *TimeoutError or *NetworkError when the status and headers
// arrived but reading the body failed (the Client then decides on the status
// alone).
type HTTPResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	Truncated  bool
	BodyErr    error
}

// Transport is the injectable HTTP seam, chiefly so tests can substitute a
// fake for the network. Post makes one POST attempt with body, bound by ctx
// (its deadline is the attempt's timeout and covers reading the answer). It
// returns the answer whatever its status; with no answer at all it returns a
// *TimeoutError (ctx's deadline or a network timeout) or a *NetworkError
// (anything else, a cancelled ctx included). See WithTransport.
type Transport interface {
	Post(ctx context.Context, url string, body []byte, opts PostOptions) (HTTPResponse, error)
	Close() error
}

// HTTPTransport is the production transport: one pooled HTTP client that
// honours HTTP_PROXY, HTTPS_PROXY and NO_PROXY, follows no redirect (a 3xx is
// returned as the answer, so the API key never reaches another host), and
// reads at most MaxAnswerBytes of an answer. It never logs.
type HTTPTransport struct {
	apiKey    string
	userAgent string
	client    *http.Client
}

// NewHTTPTransport builds the production transport for apiKey, sending
// userAgent on every request.
func NewHTTPTransport(apiKey, userAgent string) *HTTPTransport {
	return &HTTPTransport{
		apiKey:    apiKey,
		userAgent: userAgent,
		client: &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   30 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ForceAttemptHTTP2:      true,
				MaxIdleConns:           10,
				MaxIdleConnsPerHost:    10,
				IdleConnTimeout:        90 * time.Second,
				TLSHandshakeTimeout:    10 * time.Second,
				ExpectContinueTimeout:  time.Second,
				MaxResponseHeaderBytes: MaxAnswerBytes,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Post is the production POST: one attempt, a JSON body and the four headers
// (Authorization, Content-Type, User-Agent, X-Request-Id), bound by ctx.
// Error messages name the server by scheme://host:port only.
func (t *HTTPTransport) Post(ctx context.Context, rawURL string, body []byte, opts PostOptions) (HTTPResponse, error) {
	server := originOfString(rawURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return HTTPResponse{}, &NetworkError{Message: "cannot build the request to " + server, err: err}
	}
	req.Header.Set("Authorization", "Bearer "+t.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", t.userAgent)
	req.Header.Set("X-Request-Id", opts.RequestID)

	resp, err := t.client.Do(req)
	if err != nil {
		return HTTPResponse{}, classify(ctx, err, "calling "+server)
	}
	defer resp.Body.Close()

	out := HTTPResponse{StatusCode: resp.StatusCode, Header: resp.Header}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswerBytes+1))
	switch {
	case err != nil:
		out.BodyErr = classify(ctx, err, "reading the answer of "+server)
	case len(b) > MaxAnswerBytes:
		out.Truncated = true
	default:
		out.Body = b
	}
	return out, nil
}

// classify turns a net/http failure into a *TimeoutError or *NetworkError.
// A *url.Error is unwrapped first, because its text repeats the whole URL.
func classify(ctx context.Context, err error, what string) error {
	cause := err
	var ue *url.Error
	if errors.As(err, &ue) {
		cause = ue.Err
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout()) {
		return &TimeoutError{Message: "timed out " + what, err: context.DeadlineExceeded}
	}
	if ctx.Err() != nil {
		return &NetworkError{Message: "cancelled " + what + ": " + ctx.Err().Error(), err: ctx.Err()}
	}
	return &NetworkError{Message: "network error " + what + ": " + cause.Error(), err: cause}
}

// Close releases the pooled connections.
func (t *HTTPTransport) Close() error {
	t.client.CloseIdleConnections()
	return nil
}

var _ Transport = (*HTTPTransport)(nil)

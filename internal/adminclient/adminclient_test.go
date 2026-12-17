package adminclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// TestParseBaseURL: http and https with a host are taken (a path is kept
// as a prefix without its trailing slashes); every refusal says why, and
// none prints any part of a user-info password or token, a query, a
// fragment, or the text of a URL that does not parse. Each password below
// is made of parts that each hold "secret" (or of digits, which parse as a
// port), so a part printed alone is caught too. A host name with a ":"
// outside brackets and a port outside 1 to 65535 are refused unprinted: a
// password whose "@host" was left off ("http://u:secret:1", or a password
// of digits, "http://u:77777") can never be a listener.
func TestParseBaseURL(t *testing.T) {
	for raw, want := range map[string]string{
		"http://127.0.0.1:8081":            "http://127.0.0.1:8081",
		"https://admin.example.com":        "https://admin.example.com",
		"http://proxy.example/signalgate/": "http://proxy.example/signalgate",
		"http://[::1]:8081//":              "http://[::1]:8081",
		"http://[::1]:8081":                "http://[::1]:8081",
		"http://[fe80::1%25en0]:8081":      "http://[fe80::1%25en0]:8081",
		"http://admin:8081":                "http://admin:8081", // a host and a port
		"http://localhost":                 "http://localhost",
		"http://h:1":                       "http://h:1",
		"http://h:65535":                   "http://h:65535",
		"http://h:08081":                   "http://h:08081",
	} {
		u, err := ParseBaseURL("the admin URL", raw)
		if err != nil || u.String() != want {
			t.Errorf("%q: (%v, %v), want %q", raw, u, err, want)
		}
	}
	const (
		hidden    = "; the URL is not printed, since it may hold a password"
		userInfo  = `the admin URL holds an "@": user info is not allowed in the URL (write an "@" of a path as %40)` + hidden
		badPort   = "the admin URL is not a URL (an invalid port)" + hidden
		colonHost = `the admin URL is not a URL (a ":" in the host name)` + hidden
	)
	for _, c := range []struct {
		raw, want string
		parts     []string // besides "secret"
	}{
		{"ftp://host", `the admin URL "ftp://host": the scheme must be http or https`, nil},
		{"server:8081", "the admin URL: the scheme must be http or https", []string{"8081"}},
		{"http:///path", `the admin URL "http:///path" has no host`, nil},
		{"http://127.0.0.1:1/?token=secret", `the admin URL "http://127.0.0.1:1/": a query or fragment is not allowed`, nil},
		{"http://127.0.0.1:1/#secret", `the admin URL "http://127.0.0.1:1/": a query or fragment is not allowed`, nil},
		{"http://127.0.0.1:1/?", `the admin URL "http://127.0.0.1:1/": a query or fragment is not allowed`, nil},
		{"http://host/%zz", "the admin URL is not a URL (an invalid %-escape)" + hidden, []string{"zz"}},
		{"http://ho st", "the admin URL is not a URL (an invalid character in the host)" + hidden, nil},
		{"http://[::1", `the admin URL is not a URL (an IPv6 host without its "]")` + hidden, nil},
		{"http://host/\n", "the admin URL is not a URL (a control character)" + hidden, nil},
		{"http://host:9z9", badPort, []string{"9z9"}},
		// User info, parsed as such.
		{"http://u:secret@127.0.0.1:1", userInfo, nil},
		{"http://secret@127.0.0.1:1", userInfo, nil}, // a token as the user name
		{"http://u:secret%zz@127.0.0.1:1", userInfo, []string{"zz"}},
		{"u:secret@127.0.0.1:1", userInfo, nil},
		// A password whose unescaped "/", "?" or "#" ends the host early.
		{"http://u:secretA/secretB@127.0.0.1:1", userInfo, nil},
		{"http://u:secretA?secretB@127.0.0.1:1", userInfo, nil},
		{"http://u:secretA#secretB@127.0.0.1:1", userInfo, nil},
		{"http://u:77777/secret@127.0.0.1:1", userInfo, []string{"77777"}},
		{"http://u:77777?secret@127.0.0.1:1", userInfo, []string{"77777"}},
		{"http://u:77777#secret@127.0.0.1:1", userInfo, []string{"77777"}},
		{"http://u:secretA@secretB/secretC@127.0.0.1:1", userInfo, nil},
		// A password without the "@host": the parser quotes it as the port.
		{"http://u:secret", badPort, nil},
		{"http://u:secretA/secretB", badPort, nil},
		// A password that ends in ":<digits>" without its "@host": the
		// parser refuses the host name holding a ":" (with
		// urlstrictcolons=0 it accepts it and hostFault refuses it), named
		// the same either way; one of digits as a port no listener can have.
		{"http://u:secret:1", colonHost, nil},
		{"http://u:secretA:secretB:8081", colonHost, nil},
		{"https://u:secret:1/path", colonHost, nil},
		{"ftp://u:secret:1", colonHost, nil}, // refused before its scheme is printed
		{"http://u:77777", badPort, []string{"77777"}},
		{"http://u:77777/secret", badPort, []string{"77777"}},
		{"http://h:0", badPort, nil},
		{"http://h:65536", badPort, []string{"65536"}},
		{"http://h:", badPort, nil},
		{"http://[::1]:77777", badPort, []string{"77777"}},
		// After a bracketed host a ":" in the port is a bad port, not a
		// host name holding a ":".
		{"http://[::1]:80:80", badPort, []string{"80:80"}},
	} {
		_, err := ParseBaseURL("the admin URL", c.raw)
		if err == nil || err.Error() != c.want {
			t.Errorf("%q: %v, want %q", c.raw, err, c.want)
			continue
		}
		for _, part := range append(c.parts, "secret") {
			if strings.Contains(err.Error(), part) {
				t.Errorf("%q: the error holds %q: %v", c.raw, part, err)
			}
		}
	}
}

// TestParseBaseURL_ACredentialIsNeverPrinted: an API key or an admin
// token given where the URL was expected (a swapped flag, or
// SIGNALGATE_URL=$SIGNALGATE_API_KEY), as the whole URL, as its host
// (with or without a port, or as a label of a longer name) or in its path,
// query or fragment, is refused before the URL is parsed, with a fixed
// message that prints no part of it. A host named after a key would
// otherwise be looked up, and the resolver's error names the host. A
// lone "sga_" or "sgk_" in a URL is refused the same way: no host name
// holds a "_", and no base path needs one. Display never shows such a URL
// either (a URL that did not come through ParseBaseURL).
func TestParseBaseURL_ACredentialIsNeverPrinted(t *testing.T) {
	const want = "the admin URL holds an sga_ or sgk_ credential: a URL never does (an admin token or an API key goes in its own variable or file); the URL is not printed"
	for _, kind := range []credential.Kind{credential.APIKey, credential.AdminToken} {
		v, err := credential.New(kind)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{
			v, "/" + v, "ftp://h/" + v, "http:///" + v,
			"http://" + v, "https://" + v + ":8080", "http://" + v + ".example.invalid", "http://" + v[:len(v)-1],
			"http://x" + v + ":1", "http://127.0.0.1:1/" + v, "http://127.0.0.1:1/x/" + v + "/",
			"http://127.0.0.1:1/" + v + "?q", "http://127.0.0.1:1/x#" + v, "http://127.0.0.1:1/x?k=" + v,
			"http://u:" + v + "@h", "http://" + v + ":secret:1",
		} {
			_, err := ParseBaseURL("the admin URL", raw)
			name := strings.ReplaceAll(strings.ReplaceAll(raw, v, "<credential>"), v[:len(v)-1], "<credential minus one>")
			if err == nil || err.Error() != want {
				t.Errorf("%s: %q, want %q", name, strings.ReplaceAll(fmt.Sprint(err), v[:len(v)-1], "<credential>"), want)
			}
			for _, part := range []string{v[4:20], v[20:36], v[36:]} {
				if err != nil && strings.Contains(err.Error(), part) {
					t.Errorf("%s: the error holds a part of the credential", name)
				}
			}
		}
		if got := Display(&url.URL{Scheme: "http", Host: "127.0.0.1:1", Path: "/" + v}); got != "" {
			t.Errorf("Display of a URL whose path holds a credential = %d bytes, want none", len(got))
		}
		if got := Display(&url.URL{Scheme: "http", Host: v}); got != "" {
			t.Errorf("Display of a URL whose host is a credential = %d bytes, want none", len(got))
		}
	}
	for _, raw := range []string{"http://sgk_x", "http://h/sga_", "http://h/a-sgk_b"} {
		if _, err := ParseBaseURL("the admin URL", raw); err == nil || err.Error() != want {
			t.Errorf("%q: %v, want %q", raw, err, want)
		}
	}
	// Neither prefix: accepted as before.
	for _, raw := range []string{"http://sgk-x:8081", "http://h/sgk", "http://h/sga-team"} {
		if _, err := ParseBaseURL("the admin URL", raw); err != nil {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

// TestHostFault: the host check behind ParseBaseURL, also for the forms
// that the URL parser already refuses under the go 1.26 line (a bracketed
// host that is not an IP address, a host name holding a ":").
func TestHostFault(t *testing.T) {
	for host, want := range map[string]string{
		"":                 "",
		"h":                "",
		"h:8081":           "",
		"[::1]":            "",
		"[::1]:8081":       "",
		"[fe80::1%25en0]":  "",
		"u:secret:1":       `a ":" in the host name`,
		"u:77777":          "an invalid port",
		"h:":               "an invalid port",
		"h:0":              "an invalid port",
		"[::1]:0":          "an invalid port",
		"[secret]:1":       "a bracketed host that is not an IP address",
		"[::1":             `an IPv6 host without its "]"`,
		"[127.0.0.1]:8081": "",
	} {
		if got := hostFault(host); got != want {
			t.Errorf("hostFault(%q) = %q, want %q", host, got, want)
		}
	}
}

// TestDisplay: the query and the fragment are dropped, and a URL with user
// info or any other "@", an opaque one, or one that holds an sga_ or sgk_
// prefix, is not shown at all.
func TestDisplay(t *testing.T) {
	for raw, want := range map[string]string{
		"https://h/p":                           "https://h/p",
		"https://h:1/p?q=secret#secret":         "https://h:1/p",
		"https://h/%40p":                        "https://h/%40p",
		"http://u:secret@h:1/p?q=secret#secret": "",
		"http://secret@h:1":                     "",
		"http://u:77777/secret@h":               "",
		"http://u:77777?secret@h":               "",
		"http://u:77777#secret@h":               "",
		"u:secret@h":                            "",
		"https://h/sgk_x":                       "",
		"https://h/a/sga_x":                     "",
		"sgk_x":                                 "",
		"https://h/sgk-x":                       "https://h/sgk-x",
		"https://h/p?t=sgk_x":                   "", // the whole URL is checked
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := Display(u); got != want {
			t.Errorf("%q: %q, want %q", raw, got, want)
		}
	}
	if Display(nil) != "" {
		t.Error("Display(nil) is not empty")
	}
}

// recorded is one request a test server saw.
type recorded struct {
	method, path, query, auth, accept, agent, ctype, body string
}

// testServer answers every request with handler and records it.
func testServer(t *testing.T, handler http.HandlerFunc) (*Client, func() []recorded) {
	t.Helper()
	var (
		mu   sync.Mutex
		seen []recorded
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, recorded{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"),
			r.Header.Get("Accept"), r.Header.Get("User-Agent"), r.Header.Get("Content-Type"), string(b)})
		mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	base, err := ParseBaseURL("the test URL", srv.URL+"/prefix")
	if err != nil {
		t.Fatal(err)
	}
	return New(base, "sga_bearer", 5*time.Second), func() []recorded {
		mu.Lock()
		defer mu.Unlock()
		return append([]recorded(nil), seen...)
	}
}

func answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// TestCall: the request carries the bearer, Accept, the User-Agent, the
// base URL's path prefix, the query and the body (raw JSON as it is,
// anything else marshalled without HTML escaping, with Content-Type); a 2xx
// gives its data, a 204 none, an error envelope an *Error with every
// member, and a non-envelope answer an error that says so.
func TestCall(t *testing.T) {
	c, seen := testServer(t, answer(http.StatusOK, `{"ok":true,"data":{"id":"acme"}}`))
	if c.Base().Path != "/prefix" {
		t.Errorf("base %v", c.Base())
	}
	status, data, err := c.Call(context.Background(), "POST", TenantPath("a b", "flows"), url.Values{"limit": {"5"}}, map[string]string{"name": "<x>"})
	if err != nil || status != 200 || string(data) != `{"id":"acme"}` {
		t.Fatalf("(%d, %s, %v)", status, data, err)
	}
	r := seen()[0]
	if r.method != "POST" || r.path != "/prefix/admin/v1/tenants/a%20b/flows" || r.query != "limit=5" || r.auth != "Bearer sga_bearer" ||
		r.accept != "application/json" || r.agent != UserAgent || r.ctype != "application/json" || r.body != `{"name":"<x>"}` {
		t.Errorf("request %+v", r)
	}
	for _, body := range []any{json.RawMessage(`{"a":1}`), []byte(`{"a":1}`)} {
		if _, _, err := c.Call(context.Background(), "PUT", "/x", nil, body); err != nil {
			t.Fatal(err)
		}
		if r := seen()[len(seen())-1]; r.body != `{"a":1}` {
			t.Errorf("raw body sent as %q", r.body)
		}
	}
	if _, _, err := c.Call(context.Background(), "GET", "/x", nil, nil); err != nil {
		t.Fatal(err)
	}
	if r := seen()[len(seen())-1]; r.ctype != "" || r.body != "" {
		t.Errorf("a request without a body: %+v", r)
	}

	c, _ = testServer(t, answer(http.StatusNoContent, ""))
	if status, data, err := c.Call(context.Background(), "DELETE", "/x", nil, nil); status != 204 || data != nil || err != nil {
		t.Errorf("204: (%d, %s, %v)", status, data, err)
	}

	c, _ = testServer(t, answer(http.StatusConflict,
		`{"ok":false,"error":{"code":"CONFLICT","message":"taken","request_id":"req-9","details":[{"field":"name","issue":"conflict","message":"used"}]}}`))
	_, _, err = c.Call(context.Background(), "POST", "/admin/v1/tenants", nil, nil)
	var e *Error
	if !errors.As(err, &e) || e.Status != 409 || e.Code != "CONFLICT" || e.Message != "taken" || e.RequestID != "req-9" ||
		len(e.Details) != 1 || e.Details[0] != (Detail{Field: "name", Issue: "conflict", Message: "used"}) {
		t.Fatalf("error answer: %#v", err)
	}
	if want := "POST /admin/v1/tenants: 409 CONFLICT: taken (request_id req-9)\n  - name: conflict: used"; err.Error() != want {
		t.Errorf("error text %q, want %q", err.Error(), want)
	}
	if !IsCode(err, 409, "CONFLICT") || IsCode(err, 409, "GUARD_TRIPPED") || IsCode(err, 400, "CONFLICT") || IsCode(errors.New("x"), 409, "CONFLICT") {
		t.Error("IsCode")
	}

	for status, body := range map[int]string{200: `not json`, 201: `{"ok":false}`} {
		c, _ = testServer(t, answer(status, body))
		if _, _, err := c.Call(context.Background(), "GET", "/x", nil, nil); err == nil || !strings.Contains(err.Error(), "not the API's answer envelope") {
			t.Errorf("%d %s: %v", status, body, err)
		}
	}
	c, _ = testServer(t, answer(http.StatusBadGateway, `<html>bad gateway</html>`))
	if _, _, err := c.Call(context.Background(), "GET", "/x", nil, nil); !errors.As(err, &e) || e.Status != 502 || e.Code != "" ||
		!strings.Contains(e.Message, "not the API's error envelope") {
		t.Errorf("502: %v", err)
	}
	chunk := strings.Repeat("x", 1<<20)
	c, _ = testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"data":"`)
		for i := 0; i <= MaxAnswerBytes>>20; i++ {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
	})
	if _, _, err := c.Call(context.Background(), "GET", "/x", nil, nil); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("an over-cap answer: %v", err)
	}
	if _, _, err := c.Call(context.Background(), "GET", "/x", nil, make(chan int)); err == nil || !strings.Contains(err.Error(), "encode the request body") {
		t.Errorf("an unencodable body: %v", err)
	}
}

// TestCall_NeverFollowsARedirect: a 3xx is an *Error that says so, and the
// redirect's target never sees the request (nor the bearer).
func TestCall_NeverFollowsARedirect(t *testing.T) {
	var reached sync.Once
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Do(func() { hit = true }) }))
	t.Cleanup(target.Close)
	c, _ := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/elsewhere", http.StatusTemporaryRedirect)
	})
	_, _, err := c.Call(context.Background(), "GET", "/admin/v1/tenants", nil, nil)
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusTemporaryRedirect || !strings.Contains(e.Message, "does not follow redirects") {
		t.Fatalf("redirect: %v", err)
	}
	if hit {
		t.Error("the redirect was followed")
	}
}

// TestCall_Unreachable: a transport failure names the method and the
// URL without repeating it through *url.Error.
func TestCall_Unreachable(t *testing.T) {
	base, err := ParseBaseURL("the admin URL", "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = New(base, "sga_x", time.Second).Call(context.Background(), "GET", "/admin/v1/status", nil, nil)
	var ue *url.Error
	if err == nil || !strings.HasPrefix(err.Error(), "GET http://127.0.0.1:1/admin/v1/status: ") || errors.As(err, &ue) {
		t.Errorf("unreachable: %v", err)
	}
}

// TestDo: the data decodes into T; a 204 is the zero T; data of another
// shape is an error naming the request; an error answer passes through.
func TestDo(t *testing.T) {
	type tenant struct {
		ID string `json:"id"`
	}
	c, _ := testServer(t, answer(http.StatusOK, `{"ok":true,"data":{"id":"acme"}}`))
	if got, err := Do[tenant](context.Background(), c, "GET", "/t", nil, nil); err != nil || got.ID != "acme" {
		t.Errorf("(%+v, %v)", got, err)
	}
	if _, err := Do[[]string](context.Background(), c, "GET", "/t", nil, nil); err == nil || !strings.Contains(err.Error(), "GET /t: the answer's data") {
		t.Errorf("another shape: %v", err)
	}
	c, _ = testServer(t, answer(http.StatusNoContent, ""))
	if got, err := Do[*tenant](context.Background(), c, "DELETE", "/t", nil, nil); err != nil || got != nil {
		t.Errorf("204: (%+v, %v)", got, err)
	}
	c, _ = testServer(t, answer(http.StatusNotFound, `{"ok":false,"error":{"code":"NOT_FOUND","message":"no","request_id":"r"}}`))
	if _, err := Do[tenant](context.Background(), c, "GET", "/t", nil, nil); !IsCode(err, 404, "NOT_FOUND") {
		t.Errorf("404: %v", err)
	}
}

// TestTenantPath escapes each segment.
func TestTenantPath(t *testing.T) {
	if got := TenantPath("acme", "flows", "a/b", "preview"); got != "/admin/v1/tenants/acme/flows/a%2Fb/preview" {
		t.Errorf("%q", got)
	}
	if got := TenantPath("t"); got != "/admin/v1/tenants/t" {
		t.Errorf("%q", got)
	}
}

// TestNewPooled: a pooled client sends its bearer, reuses its connections
// for parallel requests (where the default transport keeps two idle and
// opens new ones), and never follows a redirect.
//
// The server holds the requests of a round until all of them arrived, so
// the first round has conns requests in flight on conns connections with no
// dial left pending. (A fixed pause in its place let a slow dial outlast
// it: its request borrowed a connection that another one had just
// returned, and the dial's own connection was an extra in the next round.)
// net/http still drops a connection now and then on correct code: it does
// not reuse one whose request write it has not seen finish within 50 ms of
// reading the answer (maxWriteWaitBeforeConnReuse), which a loaded machine
// sometimes stalls past, and the next round redials. So the bound allows
// one round's worth of redials, 2*conns in all. Without the pooling every
// later round opens conns-2 new connections (6 + 19*4 = 82), and with one
// idle connection too few it opens one (6 + 19 = 25).
func TestNewPooled(t *testing.T) {
	const conns, rounds = 6, 20
	const bound = 2 * conns
	var (
		mu      sync.Mutex
		opened  int
		bearers = map[string]bool{}
	)
	arrived := make(chan struct{}, conns)
	gate := make(chan struct{})
	stop := make(chan struct{}) // closed when a round fails: releases every held request
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bearers[r.Header.Get("Authorization")] = true
		mu.Unlock()
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		arrived <- struct{}{}
		select {
		case <-gate:
		case <-stop:
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			mu.Lock()
			opened++
			mu.Unlock()
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	base, err := ParseBaseURL("the test URL", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := NewPooled(base, "sgk_bearer", 5*time.Second, conns)
	for round := range rounds {
		var wg sync.WaitGroup
		for range conns {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, _, err := c.Call(context.Background(), "POST", "/v1/log", nil, json.RawMessage(`{}`)); err != nil {
					t.Error(err)
				}
			}()
		}
		for n := range conns {
			select {
			case <-arrived:
			case <-time.After(10 * time.Second):
				close(stop)
				wg.Wait()
				t.Fatalf("round %d: %d of %d requests reached the server in 10s", round+1, n, conns)
			}
		}
		for range conns {
			gate <- struct{}{}
		}
		wg.Wait()
	}
	mu.Lock()
	got := opened
	mu.Unlock()
	t.Logf("%d rounds of %d parallel requests opened %d connections (at most %d allowed)", rounds, conns, got, bound)
	if got > bound {
		t.Errorf("%d rounds of %d parallel requests opened %d connections, want at most %d", rounds, conns, got, bound)
	}
	if _, _, err := c.Call(context.Background(), "GET", "/redirect", nil, nil); !strings.Contains(fmt.Sprint(err), "does not follow redirects") {
		t.Errorf("redirect: %v", err)
	}
	if len(bearers) != 1 || !bearers["Bearer sgk_bearer"] {
		t.Errorf("bearers sent: %v", bearers)
	}
}

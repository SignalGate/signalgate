package signalgate_test

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// newErr calls New with a capturing logger and returns its error.
func newErr(baseURL, apiKey string, opts ...signalgate.Option) error {
	logger, _ := newCapture()
	c, err := signalgate.New(baseURL, apiKey, append([]signalgate.Option{signalgate.WithLogger(logger)}, opts...)...)
	if c != nil {
		_ = c.Close(time.Second)
	}
	return err
}

// Constructor validation: an empty API key, or one with a space or control
// character, is a ConfigError whose message does not repeat the key.
func TestNewRejectsEmptyAPIKey(t *testing.T) {
	for _, key := range []string{"", "   ", "sgk_has space", "sgk_line\nbreak", "sgk_tab\t", "sgk_é"} {
		err := newErr("http://localhost:8080", key)
		var ce *signalgate.ConfigError
		if !errors.As(err, &ce) {
			t.Fatalf("New(api_key %q) error = %v, want *ConfigError", key, err)
		}
		if key != "" && strings.Contains(ce.Error(), strings.TrimSpace(key)) && strings.TrimSpace(key) != "" {
			t.Errorf("the error %q repeats the key", ce.Error())
		}
	}
	// Any visible ASCII key is sent as it is (the server decides).
	if err := newErr("http://localhost:8080", "key_of_another_product_0123456789"); err != nil {
		t.Errorf("New with a non-sgk_ key: %v", err)
	}
}

// Timeouts below 1 ms are refused, as are negative retry counts and bases
// and a queue capacity below 1; 1 ms timeouts and zero retries are taken.
func TestNewRejectsTimeoutsBelowOneMillisecond(t *testing.T) {
	for name, opt := range map[string]signalgate.Option{
		"check timeout 0":   signalgate.WithCheckTimeoutMS(0),
		"check timeout -1":  signalgate.WithCheckTimeoutMS(-1),
		"log timeout 0":     signalgate.WithLogTimeoutMS(0),
		"log timeout -5":    signalgate.WithLogTimeoutMS(-5),
		"retries -1":        signalgate.WithLogMaxRetries(-1),
		"retry base -1":     signalgate.WithLogRetryBaseMS(-1),
		"queue capacity 0":  signalgate.WithLogQueueCapacity(0),
		"queue capacity -1": signalgate.WithLogQueueCapacity(-1),
	} {
		var ce *signalgate.ConfigError
		if err := newErr("http://localhost:8080", testAPIKey, opt); !errors.As(err, &ce) {
			t.Errorf("%s: New error = %v, want *ConfigError", name, err)
		}
	}
	if err := newErr("http://localhost:8080", testAPIKey, signalgate.WithCheckTimeoutMS(1), signalgate.WithLogTimeoutMS(1),
		signalgate.WithLogMaxRetries(0), signalgate.WithLogRetryBaseMS(0), signalgate.WithLogQueueCapacity(1)); err != nil {
		t.Errorf("New with the smallest valid options: %v", err)
	}
}

// Constructor validation: a zero log queue capacity is a ConfigError.
func TestNewRejectsZeroQueueCapacity(t *testing.T) {
	var ce *signalgate.ConfigError
	if err := newErr("http://localhost:8080", testAPIKey, signalgate.WithLogQueueCapacity(0)); !errors.As(err, &ce) {
		t.Fatalf("New with log_queue_capacity=0 error = %v, want *ConfigError", err)
	}
}

// The base URL is required: an empty or blank one is a ConfigError, so there
// is no default host to fall back to.
func TestNewRejectsEmptyBaseURL(t *testing.T) {
	for _, baseURL := range []string{"", "   "} {
		var ce *signalgate.ConfigError
		if err := newErr(baseURL, testAPIKey); !errors.As(err, &ce) {
			t.Fatalf("New(%q, ...) error = %v, want *ConfigError", baseURL, err)
		}
	}
}

// The base URL must be an absolute http or https URL with a host and without
// a query or fragment. A host name may not hold a ":" outside the brackets of
// an IP address and a port may not pass 65535: url.Parse takes both (it
// checks only that the text after the last ":" is digits), so user info
// whose "@host" was left off would be the host, logged and looked up. The
// refusal names no part of the URL. Python and Node refuse the same URLs.
func TestNewRejectsInvalidBaseURL(t *testing.T) {
	for _, baseURL := range []string{
		"localhost:8080",
		"ftp://localhost:8080",
		"http://",
		"http://:8080",
		"/v1",
		"http://localhost:8080?x=1",
		"http://localhost:8080?",
		"http://localhost:8080#frag",
		"http://localhost:8080#",
		"http://local host:8080",
		"http://[::1",
	} {
		var ce *signalgate.ConfigError
		if err := newErr(baseURL, testAPIKey); !errors.As(err, &ce) {
			t.Errorf("New(%q, ...) error = %v, want *ConfigError", baseURL, err)
		}
	}
	for _, baseURL := range []string{
		"http://a:b:8080",
		"http://alice:s3cret:8080",
		"http://admin:pw:127.0.0.1:1",
		"http://alice:s3cretpw.localhost:8080",
		"http://alice:pw\uff20localhost:8080",
		"http://localhost:99999",
		"http://localhost:65536",
		"https://alice:s3cret:443/sg",
	} {
		logger, logs := newCapture()
		_, err := signalgate.New(baseURL, testAPIKey, signalgate.WithLogger(logger))
		var ce *signalgate.ConfigError
		if !errors.As(err, &ce) {
			t.Errorf("New(<a URL whose host or port no server can have>) error = %v, want *ConfigError", err)
			continue
		}
		for _, part := range []string{"alice", "s3cret", "admin", "pw", "localhost", "127.0.0.1", "99999", "65536", "a:b"} {
			if strings.Contains(ce.Error(), part) {
				t.Errorf("the error %q repeats a part of the URL (%q)", ce.Error(), part)
			}
		}
		if n := len(logs.records()); n != 0 {
			t.Errorf("%d log lines from a refused New", n)
		}
	}
}

// An IPv6 address in brackets, the scheme's default port and port 0 (which
// Python's urlsplit and the WHATWG URL parser accept too) are fine.
func TestNewAcceptsBracketedIPv6AndEveryPortUpTo65535(t *testing.T) {
	for baseURL, origin := range map[string]string{
		"http://[::1]:8080":       "http://[::1]:8080",
		"http://[2001:db8::7]":    "http://[2001:db8::7]:80",
		"http://localhost":        "http://localhost:80",
		"http://localhost:0":      "http://localhost:0",
		"http://localhost:65535/": "http://localhost:65535",
		"https://127.0.0.1:8443":  "https://127.0.0.1:8443",
	} {
		logger, logs := newCapture()
		c, err := signalgate.New(baseURL, testAPIKey, signalgate.WithLogger(logger))
		if err != nil {
			t.Errorf("New(%q) = %v, want a client", baseURL, err)
			continue
		}
		_ = c.Close(time.Second)
		if r := logs.records(); len(r) != 1 || r[0].Attrs["server"] != origin {
			t.Errorf("New(%q) logged %+v, want the server %s", baseURL, r, origin)
		}
	}
}

// Check and Log go to <base_url>/v1/check and <base_url>/v1/log, and nowhere
// else. Trailing slashes are stripped and a path prefix is kept, also one
// whose "@" is written %40 (a raw "@" is refused: TestUserInfoRefusedAndNeverPrinted).
func TestBaseURLRoutesCheckAndLog(t *testing.T) {
	for _, tc := range []struct{ suffix, prefix string }{
		{"", ""},
		{"/", ""},
		{"/sg//", "/sg"},
		{"/a/b", "/a/b"},
		{"/%40team/sg", "/@team/sg"},
	} {
		s := newStub(t, checkOrLog)
		client, _ := newClient(t, s.URL()+tc.suffix)
		if _, err := client.Check(sampleEvent()); err != nil {
			t.Fatalf("Check: %v", err)
		}
		client.Log(sampleEvent())
		if !waitFor(2*time.Second, func() bool { return s.count() == 2 }) {
			t.Fatalf("log never delivered; the stub received %d requests", s.count())
		}
		_ = client.Close(time.Second)

		reqs := s.requests()
		if len(reqs) != 2 {
			t.Fatalf("recorded requests = %d, want 2", len(reqs))
		}
		if want := tc.prefix + "/v1/check"; reqs[0].Path != want {
			t.Errorf("base suffix %q: check path = %q, want %q", tc.suffix, reqs[0].Path, want)
		}
		if want := tc.prefix + "/v1/log"; reqs[1].Path != want {
			t.Errorf("base suffix %q: log path = %q, want %q", tc.suffix, reqs[1].Path, want)
		}
	}
}

// New logs the server once at INFO, as scheme://host:port (the default port
// filled in), and Check logs no INFO line.
func TestNewLogsTheServerOnceAtInfo(t *testing.T) {
	s := newStub(t, checkOrLog)
	client, logs := newClient(t, s.URL()+"/prefix/")
	if _, err := client.Check(sampleEvent()); err != nil {
		t.Fatal(err)
	}
	var infos []logRecord
	for _, r := range logs.records() {
		if r.Level == slog.LevelInfo {
			infos = append(infos, r)
		}
	}
	if len(infos) != 1 || infos[0].Attrs["server"] != s.URL() || infos[0].Attrs["version"] != signalgate.Version {
		t.Fatalf("INFO lines %+v, want one naming %s", infos, s.URL())
	}

	logger, l2 := newCapture()
	c2, err := signalgate.New("https://signalgate.example.com/sg", testAPIKey, signalgate.WithLogger(logger))
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.Close(time.Second)
	if r := l2.records(); len(r) != 1 || r[0].Attrs["server"] != "https://signalgate.example.com:443" {
		t.Errorf("records %+v, want the server https://signalgate.example.com:443", r)
	}
}

// Without WithLogger the client logs through slog.Default() at the time of
// each line.
func TestDefaultLoggerIsSlogDefault(t *testing.T) {
	logger, logs := newCapture()
	prev := slog.Default()
	slog.SetDefault(logger)
	defer slog.SetDefault(prev)

	s := newStub(t, func(w http.ResponseWriter, r *http.Request, _ int) { verdict(w, r, "allow", "ENVELOPE_MISSING") })
	client, err := signalgate.New(s.URL(), testAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(time.Second)
	if _, err := client.Check(sampleEvent()); err != nil {
		t.Fatal(err)
	}
	if logs.count(slog.LevelInfo) != 1 || logs.count(slog.LevelWarn) != 1 {
		t.Errorf("records %+v, want the INFO server line and one WARN through slog.Default()", logs.records())
	}
}

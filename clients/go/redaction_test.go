package signalgate_test

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	signalgate "github.com/SignalGate/signalgate/clients/go"
)

// No log line carries the API key, a request body or a URL other than the
// server's scheme://host:port: driven through the real transport over every
// kind of line (INFO, the envelope and action warnings, a refused log, a
// failed-open check, a retried and an exhausted log, a drop at close), with
// the base URL's path prefix and the event's values looked for in every
// line.
func TestAPIKeyNeverInLogs(t *testing.T) {
	const secret = "sgk_super-secret-api-key-value-xyz"
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, n int) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/check") && n == 1:
			verdict(w, r, "notify", "ENVELOPE_MISSING")
		case strings.HasSuffix(r.URL.Path, "/check"):
			errorAnswer(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
		case n <= 3:
			errorAnswer(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid API key")
		default:
			errorAnswer(w, r, http.StatusServiceUnavailable, "INTERNAL_ERROR", "down")
		}
	})
	logger, logs := newCapture()
	client, err := signalgate.New(s.URL()+"/secret-prefix", secret, signalgate.WithLogger(logger), signalgate.WithLogRetryBaseMS(1))
	if err != nil {
		t.Fatal(err)
	}
	ev := sampleEvent()
	ev.UserID = "user-value-never-logged"
	if _, err := client.Check(ev); err != nil {
		t.Fatal(err)
	}
	if res, err := client.Check(ev); err != nil || !res.FailedOpen {
		t.Fatalf("second check = (%+v, %v), want failed open", res, err)
	}
	client.Log(ev)
	m := client.Metrics()
	waitFor(2*time.Second, func() bool { return dropped(m) == 1 })
	client.Log(ev)
	waitFor(5*time.Second, func() bool { return dropped(m) == 2 })
	_ = client.Close(time.Second)

	recs := logs.records()
	if len(recs) < 5 {
		t.Fatalf("only %d log lines: %+v", len(recs), recs)
	}
	for _, r := range recs {
		line := r.text()
		for _, banned := range []string{secret, "secret-prefix", "/v1/", "user-value-never-logged", "sgo1.", "Bearer"} {
			if strings.Contains(line, banned) {
				t.Errorf("log line carries %q: %s", banned, line)
			}
		}
		if srv, ok := r.Attrs["server"]; !ok || srv != s.URL() {
			t.Errorf("log line without the server's scheme://host:port %s: %s", s.URL(), line)
		}
	}
}

// A base URL with user info is refused, and no error or log line repeats
// any part of it, even when the URL does not parse, and even when a
// password's unescaped "/", "?" or "#" ends the authority early: then
// url.Parse sees no user info at all and takes the user name as the host
// and the head of the password as the port ("http://admin:2024/secret@…" is
// host admin, port 2024), so a URL with an "@" anywhere is refused before it
// is parsed. A scheme-less "user:secret@host" parses as scheme "user", which
// the error must not echo either.
func TestUserInfoRefusedAndNeverPrinted(t *testing.T) {
	for _, tc := range []struct {
		baseURL string
		banned  []string
	}{
		{"http://alice:s3cretpw@localhost:8080", []string{"alice", "s3cret"}},
		{"http://alice@localhost:8080", []string{"alice"}},
		{"https://alice:s3cretpw@signalgate.example.com/sg", []string{"alice", "s3cret", "example"}},
		{"http://alice:s3cret pw@localhost:8080", []string{"alice", "s3cret"}},
		{"http://alice:s3cretpw%zz@localhost:8080", []string{"alice", "s3cret", "zz"}},
		{"http://admin:2024/secret@localhost:8080", []string{"admin", "2024", "secret"}},
		{"http://alice/x@localhost:8080", []string{"alice"}},
		{"http://alice:12?x@localhost:8080", []string{"alice", "12"}},
		{"http://alice:12#x@localhost:8080", []string{"alice", "12"}},
		{"http://alice:12/x?y#z@localhost:8080", []string{"alice", "12"}},
		{"admin:secret@localhost:8080", []string{"admin", "secret"}},
		{"alice:s3cretpw@localhost:8080", []string{"alice", "s3cret"}},
		{"tok3nvalue:x@sg.example.com", []string{"tok3n"}},
		{"  http://alice:s3cretpw@localhost:8080  ", []string{"alice", "s3cret"}},
	} {
		logger, logs := newCapture()
		_, err := signalgate.New(tc.baseURL, testAPIKey, signalgate.WithLogger(logger))
		var ce *signalgate.ConfigError
		if !errors.As(err, &ce) {
			t.Errorf("New(<a URL with user info>) error = %v, want *ConfigError", err)
			continue
		}
		for _, part := range append(tc.banned, "localhost", "scheme \"") {
			if strings.Contains(ce.Error(), part) {
				t.Errorf("the error %q repeats a part of the URL (%q)", ce.Error(), part)
			}
		}
		if !strings.Contains(ce.Error(), "%40") {
			t.Errorf("the error %q does not say how to write an \"@\" of a path", ce.Error())
		}
		if n := len(logs.records()); n != 0 {
			t.Errorf("%d log lines from a refused New", n)
		}
	}
}

// A base URL without a scheme, or with one other than http and https, is
// refused without echoing the scheme: url.Parse reads "host:port" and
// "token:x" as an opaque URL whose scheme is the host or the token.
func TestRefusedSchemeIsNeverEchoed(t *testing.T) {
	for _, tc := range []struct {
		baseURL string
		banned  string
	}{
		{"localhost:8080", "localhost"},
		{"tok3nvalue:x", "tok3n"},
		{"tok3nvalue:x/y", "tok3n"},
		{"ftp://files.example.com", "ftp"},
		{"http:files.example.com", "files"},
	} {
		logger, logs := newCapture()
		_, err := signalgate.New(tc.baseURL, testAPIKey, signalgate.WithLogger(logger))
		var ce *signalgate.ConfigError
		if !errors.As(err, &ce) {
			t.Errorf("New(%q) error = %v, want *ConfigError", tc.baseURL, err)
			continue
		}
		if strings.Contains(ce.Error(), tc.banned) || strings.Contains(ce.Error(), "example") {
			t.Errorf("New(%q): the error %q repeats a part of the URL", tc.baseURL, ce.Error())
		}
		if n := len(logs.records()); n != 0 {
			t.Errorf("%d log lines from a refused New", n)
		}
	}
}

// User-Agent format: signalgate-oss-go/<version> (go/<version>; <os>), with
// a release version (MAJOR.MINOR.PATCH and an optional pre-release): 0.0.0
// until the first release commit, whose make set-version writes the
// release into every declaration.
func TestUserAgentFormat(t *testing.T) {
	ua := signalgate.UserAgent()
	re := regexp.MustCompile(`^signalgate-oss-go/\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)? \(go/[^;)]+; [^)]+\)$`)
	if !re.MatchString(ua) {
		t.Fatalf("User-Agent %q does not match %q", ua, re.String())
	}
	if !strings.HasPrefix(ua, signalgate.SDKName+"/"+signalgate.Version+" ") {
		t.Errorf("User-Agent %q must begin with %s/%s", ua, signalgate.SDKName, signalgate.Version)
	}
	if !regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`).MatchString(signalgate.Version) {
		t.Errorf("Version = %q, want MAJOR.MINOR.PATCH with an optional pre-release", signalgate.Version)
	}
}

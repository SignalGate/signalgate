package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient/adminclienttest"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

func runSend(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Send(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestSend_PostsASealedRequest: send POSTs /v1/check (or /v1/log) to
// --url, else SIGNALGATE_URL, with the API key as the bearer, the request
// fields at the current time and an envelope the config's key opens for
// its collector_id; it prints the verdict, and a refusal is exit 1.
func TestSend_PostsASealedRequest(t *testing.T) {
	fx := newSealFixture(t)
	f := newFakeServer(t, apitest.DataPlane)
	t.Setenv("SIGNALGATE_URL", f.URL())
	now := time.Now().UTC().Truncate(time.Millisecond)
	prev := sendNow
	sendNow = func() time.Time { return now }
	t.Cleanup(func() { sendNow = prev })
	key := mustNew(t, credential.APIKey)
	keyFile := filepath.Join(t.TempDir(), "api_key")
	os.WriteFile(keyFile, []byte(key+"\n"), 0o600)

	verdict := `{"check_id":"019a3b4c-5d6e-7f80-9a1b-2c3d4e5f6a7b","action":"allow","processing_time_us":95}`
	f.On("POST", "/v1/check", okData(verdict))
	f.On("POST", "/v1/log", fakeAnswer{Status: http.StatusAccepted, Body: `{"ok":true}`})

	code, out, errOut := runSend("--config", fx.config, "--api-key-file", keyFile, "--method", "login", "--fp", `{"screen_width":1920}`, "--custom", `{"plan":"pro"}`)
	if code != 0 || !jsonEq(t, out, verdict) {
		t.Fatalf("check: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	r := f.Only(t)
	if r.Auth != "Bearer "+key {
		t.Errorf("bearer %q", r.Auth)
	}
	var body struct {
		UserID    string            `json:"user_id"`
		IP        string            `json:"ip"`
		Method    string            `json:"method"`
		Timestamp string            `json:"timestamp"`
		Envelope  string            `json:"envelope"`
		Custom    map[string]string `json:"custom"`
	}
	if err := json.Unmarshal([]byte(r.Body), &body); err != nil {
		t.Fatal(err)
	}
	if body.UserID != "send-test" || body.IP != "192.0.2.1" || body.Method != "login" || body.Timestamp != now.Format(time.RFC3339Nano) || body.Custom["plan"] != "pro" {
		t.Errorf("body %s", r.Body)
	}
	op, err := fx.opener.Open(context.Background(), body.Envelope, envelope.Tenant{ID: "acme", CollectorID: fx.cid})
	if err != nil || op.Inner.Fields["screen_width"] != int64(1920) {
		t.Errorf("the envelope: (%+v, %v)", op, err)
	}

	code, out, errOut = runSend("--url", f.URL(), "--config", fx.config, "--api-key", key, "--method", "login", "--log", "--user-id", "u9", "--ip", "2001:db8::1")
	if code != 0 || !strings.HasPrefix(out, "accepted (202)") {
		t.Errorf("log: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if r := f.Requests()[1]; r.Path != "/v1/log" || !strings.Contains(r.Body, `"user_id":"u9"`) || !strings.Contains(r.Body, `"ip":"2001:db8::1"`) {
		t.Errorf("log request %+v", r)
	}

	f.On("POST", "/v1/check", fakeAnswer{Status: http.StatusUnprocessableEntity,
		Body: `{"ok":false,"error":{"code":"TIMESTAMP_OUT_OF_WINDOW","message":"the request timestamp is more than 10m0s from the server's clock","request_id":"req-1"}}`})
	if code, _, errOut = runSend("--config", fx.config, "--api-key", key, "--method", "login"); code != 1 || !strings.Contains(errOut, "422 TIMESTAMP_OUT_OF_WINDOW") {
		t.Errorf("a refusal: exit %d, stderr %q", code, errOut)
	}
}

// TestSend_APIKeyFromTheEnvironment: without --api-key-file or --api-key
// the key is SIGNALGATE_API_KEY_FILE's file or SIGNALGATE_API_KEY, checked
// offline; a flag wins over the environment; both variables, or a
// malformed value, are a usage error naming where the value came from and
// sending nothing.
func TestSend_APIKeyFromTheEnvironment(t *testing.T) {
	fx := newSealFixture(t)
	f := newFakeServer(t, apitest.DataPlane)
	t.Setenv("SIGNALGATE_URL", f.URL())
	f.On("POST", "/v1/log", adminclienttest.Accepted())
	envKey, flagKey := mustNew(t, credential.APIKey), mustNew(t, credential.APIKey)
	file := filepath.Join(t.TempDir(), "api_key")
	os.WriteFile(file, []byte(envKey+"\n"), 0o600)
	send := func(extra ...string) (int, string, string) {
		return runSend(append([]string{"--config", fx.config, "--method", "login", "--log"}, extra...)...)
	}
	lastAuth := func() string { reqs := f.Requests(); return reqs[len(reqs)-1].Auth }

	t.Setenv("SIGNALGATE_API_KEY", "")
	t.Setenv("SIGNALGATE_API_KEY_FILE", file)
	if code, _, errOut := send(); code != 0 || lastAuth() != "Bearer "+envKey {
		t.Fatalf("the _FILE variable: exit %d, stderr %q", code, errOut)
	}
	t.Setenv("SIGNALGATE_API_KEY_FILE", "")
	t.Setenv("SIGNALGATE_API_KEY", envKey)
	if code, _, errOut := send(); code != 0 || lastAuth() != "Bearer "+envKey {
		t.Fatalf("the inline variable: exit %d, stderr %q", code, errOut)
	}
	if code, _, errOut := send("--api-key", flagKey); code != 0 || lastAuth() != "Bearer "+flagKey {
		t.Fatalf("a flag over the variable: exit %d, stderr %q", code, errOut)
	}
	n := len(f.Requests())
	bad := filepath.Join(t.TempDir(), "bad_key")
	os.WriteFile(bad, []byte(envKey[:20]+"\n"), 0o600)
	for name, tc := range map[string]struct{ inline, file, want string }{
		"both variables":     {envKey, file, "SIGNALGATE_API_KEY and SIGNALGATE_API_KEY_FILE are both set"},
		"a malformed file":   {"", bad, "SIGNALGATE_API_KEY_FILE (" + bad + ") is not a usable API key"},
		"a malformed inline": {envKey[:20], "", "SIGNALGATE_API_KEY is not a usable API key"},
		"an admin token":     {mustNew(t, credential.AdminToken), "", "SIGNALGATE_API_KEY is not a usable API key"},
		"neither":            {"", "", "or set SIGNALGATE_API_KEY_FILE (or SIGNALGATE_API_KEY)"},
		"an unreadable file": {"", filepath.Join(t.TempDir(), "absent"), "SIGNALGATE_API_KEY_FILE: "},
	} {
		t.Setenv("SIGNALGATE_API_KEY", tc.inline)
		t.Setenv("SIGNALGATE_API_KEY_FILE", tc.file)
		code, out, errOut := send()
		if code != 2 || out != "" || !strings.Contains(errOut, tc.want) || strings.Contains(errOut, envKey[4:20]) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
	}
	if len(f.Requests()) != n {
		t.Errorf("refused keys still sent %d requests", len(f.Requests())-n)
	}
}

// TestSend_UsageErrors: exit 2 with the usage and no request for missing
// flags, a malformed API key (never echoed), both key forms, a bad config,
// fingerprint, custom or URL.
func TestSend_UsageErrors(t *testing.T) {
	t.Setenv("SIGNALGATE_API_KEY", "")
	t.Setenv("SIGNALGATE_API_KEY_FILE", "")
	fx := newSealFixture(t)
	f := newFakeServer(t, apitest.DataPlane)
	key := mustNew(t, credential.APIKey)
	admin := mustNew(t, credential.AdminToken)
	base := []string{"--url", f.URL(), "--config", fx.config, "--method", "login"}
	for name, args := range map[string][]string{
		"no key":        base,
		"no method":     {"--url", f.URL(), "--config", fx.config, "--api-key", key},
		"no config":     {"--url", f.URL(), "--method", "login", "--api-key", key},
		"bad checksum":  append(append([]string{}, base...), "--api-key", key[:len(key)-1]+otherChar(key[len(key)-1])),
		"admin token":   append(append([]string{}, base...), "--api-key", admin),
		"both forms":    append(append([]string{}, base...), "--api-key", key, "--api-key-file", "x"),
		"missing file":  append(append([]string{}, base...), "--api-key-file", filepath.Join(t.TempDir(), "absent")),
		"bad fp":        append(append([]string{}, base...), "--api-key", key, "--fp", `{"screen_width":"wide"}`),
		"bad custom":    append(append([]string{}, base...), "--api-key", key, "--custom", `[1]`),
		"bad url":       {"--url", "localhost:8080", "--config", fx.config, "--method", "login", "--api-key", key},
		"extra args":    append(append([]string{}, base...), "--api-key", key, "now"),
		"zero timeout":  append(append([]string{}, base...), "--api-key", key, "--timeout", "0s"),
		"unknown flags": append(append([]string{}, base...), "--api-key", key, "--verbose"),
	} {
		code, out, errOut := runSend(args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "usage: signalgate send") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
		if strings.Contains(errOut, key[4:]) || strings.Contains(errOut, admin[4:]) {
			t.Errorf("%s: stderr echoes a credential", name)
		}
	}
	if n := len(f.Requests()); n != 0 {
		t.Errorf("usage errors sent %d requests", n)
	}
	if code, out, _ := runSend("--help"); code != 0 || out != SendUsage {
		t.Errorf("--help: exit %d", code)
	}
}

func runHealth(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Healthcheck(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestHealthcheck: server probes /readyz (200 ok or degraded is healthy,
// 503 not), worker probes the ops /healthz (200 ok is healthy, printed
// "worker ok", 503 not); an unreachable listener is
// exit 1; the target is --url, else the listen address of SIGNALGATE_ADDR
// or OPS_ADDR on loopback.
func TestHealthcheck(t *testing.T) {
	f := newFakeServer(t, apitest.DataPlane)
	f.On("GET", "/readyz", fakeAnswer{Status: http.StatusOK, Body: `{"status":"degraded"}`})
	if code, out, errOut := runHealth("--url", f.URL()); code != 0 || out != "server degraded\n" {
		t.Errorf("degraded: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	f.On("GET", "/readyz", fakeAnswer{Status: http.StatusServiceUnavailable, Body: `{"status":"not_ready"}`})
	if code, _, errOut := runHealth("server", "--url", f.URL()); code != 1 || !strings.Contains(errOut, "503 (not_ready)") {
		t.Errorf("not ready: exit %d, stderr %q", code, errOut)
	}
	f.On("GET", "/readyz", fakeAnswer{Status: http.StatusOK, Body: `{"status":"ok"}`})
	t.Setenv("SIGNALGATE_ADDR", ":"+portOf(t, f.URL()))
	if code, out, errOut := runHealth(); code != 0 || out != "server ok\n" {
		t.Errorf("SIGNALGATE_ADDR: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// The worker's ops /healthz (obs.OpsHandler's answers): 200 ok is
	// healthy, 503 unhealthy is not.
	var opsHealthy atomic.Bool
	ops := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		if opsHealthy.Load() {
			w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"status":"unhealthy","reason":"reconcile heartbeat is 95s old"}`))
	}))
	t.Cleanup(ops.Close)
	t.Setenv("OPS_ADDR", "127.0.0.1:"+portOf(t, ops.URL))
	if code, _, errOut := runHealth("worker"); code != 1 || !strings.Contains(errOut, "503 (unhealthy: reconcile heartbeat is 95s old)") {
		t.Errorf("worker unhealthy: exit %d, stderr %q", code, errOut)
	}
	opsHealthy.Store(true)
	if code, out, errOut := runHealth("worker"); code != 0 || out != "worker ok\n" || errOut != "" {
		t.Errorf("worker healthy: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code, out, errOut := runHealth("worker", "--url", ops.URL); code != 0 || out != "worker ok\n" {
		t.Errorf("worker healthy (--url): exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	opsHealthy.Store(false)
	if code, _, errOut := runHealth("worker", "--url", "http://127.0.0.1:1"); code != 1 || !strings.Contains(errOut, "worker http://127.0.0.1:1/healthz") {
		t.Errorf("unreachable: exit %d, stderr %q", code, errOut)
	}
	for name, args := range map[string][]string{
		"unknown role": {"cache"},
		"extra":        {"server", "now"},
		"bad url":      {"--url", "server:8080"},
		"zero timeout": {"--timeout", "0s"},
	} {
		if code, _, errOut := runHealth(args...); code != 2 || !strings.Contains(errOut, "usage: signalgate healthcheck") {
			t.Errorf("%s: exit %d, stderr %q", name, code, errOut)
		}
	}
	t.Setenv("OPS_ADDR", "9090")
	if code, _, errOut := runHealth("worker"); code != 2 || !strings.Contains(errOut, `OPS_ADDR "9090" is not host:port`) {
		t.Errorf("bad OPS_ADDR: exit %d, stderr %q", code, errOut)
	}
}

func portOf(t *testing.T, rawURL string) string {
	t.Helper()
	i := strings.LastIndex(rawURL, ":")
	return rawURL[i+1:]
}

// TestProbeURL: a wildcard or empty host probes the loopback address of
// its family; a set host is kept; unset is the default.
func TestProbeURL(t *testing.T) {
	for addr, want := range map[string]string{
		"":               "http://127.0.0.1:8080",
		":8080":          "http://127.0.0.1:8080",
		"0.0.0.0:8080":   "http://127.0.0.1:8080",
		"[::]:9090":      "http://[::1]:9090",
		"127.0.0.1:9091": "http://127.0.0.1:9091",
		"server:8080":    "http://server:8080",
	} {
		if got, err := probeURL("SIGNALGATE_ADDR", addr, defaultServerProbe); err != nil || got != want {
			t.Errorf("%q: (%q, %v), want %q", addr, got, err, want)
		}
	}
}

// TestSendAPIKey_ByteOrderMarks: --api-key-file reads a key file as the
// _FILE variables do: a UTF-8 byte-order mark is not part of the key, and
// a file saved as UTF-16 (Windows PowerShell 5.1's >) is refused with that
// cause, never with the value.
func TestSendAPIKey_ByteOrderMarks(t *testing.T) {
	key := mustNew(t, credential.APIKey)
	dir := t.TempDir()
	utf8 := filepath.Join(dir, "utf8")
	if err := os.WriteFile(utf8, append([]byte{0xEF, 0xBB, 0xBF}, key+"\r\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := sendAPIKey("", utf8); err != nil || got != key {
		t.Errorf("a UTF-8 file with a byte-order mark: the key read back %v, error %v", got == key, err)
	}
	utf16 := filepath.Join(dir, "utf16")
	if err := os.WriteFile(utf16, utf16LE(key+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := sendAPIKey("", utf16)
	want := "--api-key-file (" + utf16 + ") is UTF-16 (Windows PowerShell's > writes UTF-16): save it as UTF-8 or ASCII"
	if err == nil || err.Error() != want {
		t.Errorf("a UTF-16 file: %v; want %q", err, want)
	}
}

// utf16LE is s in UTF-16 little-endian with its byte-order mark, as
// Windows PowerShell 5.1's > writes it (s is ASCII).
func utf16LE(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, c := range []byte(s) {
		out = append(out, c, 0)
	}
	return out
}

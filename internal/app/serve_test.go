package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/server/admin"
	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
	"github.com/SignalGate/signalgate/internal/testinfra"
)

// bootTimeout bounds every wait on a starting or stopping server.
const bootTimeout = 60 * time.Second

// serveVars lists every variable RunServe reads.
var serveVars = []string{
	"SIGNALGATE_ENV",
	"DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_PASSWORD_FILE", "DB_SSL_MODE",
	"CH_HOST", "CH_PORT", "CH_DATABASE", "CH_USER", "CH_PASSWORD", "CH_PASSWORD_FILE", "CH_TLS",
	"CH_RETENTION_DAYS", "CH_MANAGE_SCHEMA", "CH_RETENTION_ALLOW_SHRINK",
	"REDIS_HOST", "REDIS_PORT", "REDIS_PASSWORD", "REDIS_PASSWORD_FILE", "REDIS_TLS", "LOG_LEVEL", "LOG_FORMAT", "OPS_ADDR",
	"SIGNALGATE_ADDR", "SIGNALGATE_RSA_KEYS_DIR",
	"SIGNALGATE_ADMIN_ADDR", "SIGNALGATE_ADMIN_TOKEN", "SIGNALGATE_ADMIN_TOKEN_FILE", "SIGNALGATE_ADMIN_ALLOW_REMOTE",
	"SIGNALGATE_PUBLIC_URL",
	"EVENT_SINK", "SINK_BUFFER",
	"REPLAY_MAX_AGE", "REPLAY_CLOCK_SKEW",
}

// freshDatabase creates an empty database named after the test on the shared
// Postgres and returns its DSN. A random suffix keeps the name unique when a
// test runs more than once (-count). It skips the test under -short and
// where Docker is not reachable.
func freshDatabase(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	dsn, err := testPG.NewDatabase(t.Context(), testinfra.UniqueDatabaseName(t.Name()))
	if err != nil {
		t.Fatalf("create database: %v", err)
	}
	return dsn
}

// createTenants makes the tenants a test writes flows or rules for directly
// (API keys, flows and rules reference a tenants row; issueKey creates its
// tenant through the admin plane).
func createTenants(t *testing.T, dsn string, ids ...string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if err := testinfra.EnsureTenants(t.Context(), conn, ids...); err != nil {
		t.Fatalf("create tenants: %v", err)
	}
}

// roleEnv points every variable RunServe reads at the test services: a
// fresh, empty database on the shared Postgres, the shared Valkey, no event
// sink, a keyring directory holding the envelopetest deployment key and a
// fresh admin token (testAdminToken reads it back), in production mode.
// overrides win. It returns the database DSN. Nothing is migrated (see
// serveEnv).
func roleEnv(t *testing.T, overrides map[string]string) (dsn string) {
	t.Helper()
	dsn = freshDatabase(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	password, _ := u.User.Password()
	redisHost, redisPort, err := net.SplitHostPort(testValkey.Addr)
	if err != nil {
		t.Fatalf("valkey addr %q: %v", testValkey.Addr, err)
	}
	token, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}

	for _, k := range serveVars {
		t.Setenv(k, "")
	}
	env := map[string]string{
		"DB_HOST": u.Hostname(), "DB_PORT": u.Port(), "DB_NAME": strings.TrimPrefix(u.Path, "/"),
		"DB_USER": u.User.Username(), "DB_PASSWORD": password, "DB_SSL_MODE": "disable",
		"REDIS_HOST": redisHost, "REDIS_PORT": redisPort,
		"EVENT_SINK":              "none",
		"SIGNALGATE_ADMIN_TOKEN":  token,
		"SIGNALGATE_RSA_KEYS_DIR": envelopetest.KeyDir(t),
		"LOG_LEVEL":               "warn",
		// An ephemeral port: serve and worker share the default ops
		// address, and tests run several roles in one process.
		"OPS_ADDR": "127.0.0.1:0",
	}
	for k, v := range overrides {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	// Long enough that a rule change can only arrive through the Valkey
	// invalidation within the test, not through the periodic reload.
	setVar(t, &ruleSyncInterval, time.Hour)
	return dsn
}

// serveEnv is roleEnv with the fresh database migrated, as signalgate
// migrate leaves it (Postgres only: serve never migrates and refuses an
// unmigrated schema).
func serveEnv(t *testing.T, overrides map[string]string) (dsn string) {
	t.Helper()
	dsn = roleEnv(t, overrides)
	if _, err := migrate.Run(t.Context(), migrate.Config{PostgresDSN: dsn}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return dsn
}

// testAdminToken is the admin token roleEnv configured for this test.
func testAdminToken(t *testing.T) string {
	t.Helper()
	tok := os.Getenv("SIGNALGATE_ADMIN_TOKEN")
	if tok == "" {
		t.Fatal("no SIGNALGATE_ADMIN_TOKEN (roleEnv sets one; dev-mode tests read the printed one)")
	}
	return tok
}

// noListen makes the test fail if RunServe gets as far as opening a
// listener.
func noListen(t *testing.T) {
	t.Helper()
	prev := listen
	listen = func(name, _ string) (net.Listener, error) {
		t.Errorf("RunServe must not open its %s listener here", name)
		return nil, errors.New("listener refused by the test")
	}
	t.Cleanup(func() { listen = prev })
}

// servedRole is a RunServe running in the background on loopback ports.
type servedRole struct {
	base string
	// admin is the base URL of the admin listener, ops the ops listener's.
	admin, ops string
	// addr, adminAddr and opsAddr are the addresses RunServe asked to
	// listen on (SIGNALGATE_ADDR, SIGNALGATE_ADMIN_ADDR, OPS_ADDR).
	addr, adminAddr, opsAddr string
	cancel                   context.CancelFunc
	done                     chan error
	finished                 bool  // RunServe has returned
	err                      error // its result, once finished
}

// stop cancels the run context and waits up to timeout for RunServe to
// return. returned is false when it did not return in time; a later call
// waits again.
func (s *servedRole) stop(timeout time.Duration) (returned bool, err error) {
	s.cancel()
	if s.finished {
		return true, s.err
	}
	select {
	case s.err = <-s.done:
		s.finished = true
		return true, s.err
	case <-time.After(timeout):
		return false, nil
	}
}

// launchServe runs RunServe on three ephemeral loopback ports (whatever
// SIGNALGATE_ADDR, SIGNALGATE_ADMIN_ADDR and OPS_ADDR say, which it
// records) and waits until /readyz answers 200; every answer of that poll
// is checked against the API document (checkAnswer), the 503s of a server
// still syncing included. Cleanup stops the role and requires a clean
// (nil) return within bootTimeout, before the listen seam is restored.
func launchServe(t *testing.T) *servedRole {
	t.Helper()
	s := bootServe(t)
	deadline := time.Now().Add(bootTimeout)
	for {
		resp, err := http.Get(s.base + "/readyz")
		if err == nil {
			raw, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				t.Fatalf("GET /readyz: read the body: %v", readErr)
			}
			checkAnswer(t, resp.Request, resp, raw)
			if resp.StatusCode == http.StatusOK {
				return s
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz did not answer 200 within %v (last error %v)", bootTimeout, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// bootServe is launchServe up to the three open listeners, without waiting
// for /readyz (a test of a server that is not ready yet polls it itself).
func bootServe(t *testing.T) *servedRole {
	t.Helper()
	type bound struct{ name, asked, got string }
	addrCh := make(chan bound, 3)
	prev := listen
	listen = func(name, addr string) (net.Listener, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			addrCh <- bound{name, addr, ln.Addr().String()}
		}
		return ln, err
	}
	t.Cleanup(func() { listen = prev })

	ctx, cancel := context.WithCancel(context.Background())
	s := &servedRole{cancel: cancel, done: make(chan error, 1)}
	go func() { s.done <- RunServe(ctx, "v-test") }()
	t.Cleanup(func() {
		returned, err := s.stop(bootTimeout)
		switch {
		case !returned:
			t.Errorf("RunServe did not stop within %v of cancel", bootTimeout)
		case err != nil:
			t.Errorf("RunServe after cancel = %v, want nil", err)
		}
	})

	for s.base == "" || s.admin == "" || s.ops == "" {
		select {
		case b := <-addrCh:
			switch b.name {
			case listenerData:
				s.base, s.addr = "http://"+b.got, b.asked
				servesPlane(t, b.got, apitest.DataPlane)
			case listenerAdmin:
				s.admin, s.adminAddr = "http://"+b.got, b.asked
				servesPlane(t, b.got, apitest.AdminPlane)
			case listenerOps:
				s.ops, s.opsAddr = "http://"+b.got, b.asked
			default:
				t.Fatalf("RunServe opened an unknown listener %q", b.name)
			}
		case err := <-s.done:
			// Reported here; the cleanup then sees a finished role.
			s.finished = true
			t.Fatalf("RunServe returned before listening: %v", err)
		case <-time.After(bootTimeout):
			t.Fatalf("RunServe did not open its listeners within %v", bootTimeout)
		}
	}
	return s
}

// servesPlane records that the listener at host serves plane until the
// test ends (send validates its answers).
func servesPlane(t *testing.T, host string, plane apitest.Plane) {
	t.Helper()
	listenerPlanes.Store(host, plane)
	t.Cleanup(func() { listenerPlanes.Delete(host) })
}

// startServe is launchServe for tests that only need the base URL.
func startServe(t *testing.T) string {
	t.Helper()
	return launchServe(t).base
}

// apiResponse is the envelope of every JSON response.
type apiResponse struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error *struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	} `json:"error"`
}

// String prints the response as JSON, so failure messages show the data
// rather than its bytes.
func (r apiResponse) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

// call sends one request and decodes the response envelope (a 204 has none).
func call(t *testing.T, method, rawURL, bearer string, body []byte) (int, apiResponse) {
	t.Helper()
	status, raw := callRaw(t, method, rawURL, bearer, body)
	return status, decodeAnswer(t, method, rawURL, raw)
}

// decodeAnswer decodes a response envelope (a 204 has none).
func decodeAnswer(t *testing.T, method, rawURL string, raw []byte) apiResponse {
	t.Helper()
	var out apiResponse
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s %s: response is not JSON: %v (%s)", method, rawURL, err, raw)
		}
	}
	return out
}

// callRaw sends one request and returns the status and the body.
func callRaw(t *testing.T, method, rawURL, bearer string, body []byte) (int, []byte) {
	t.Helper()
	return do(t, newCall(t, method, rawURL, bearer, body))
}

// newCall prepares one request with a JSON body (nil: none) and a bearer
// ("" for none).
func newCall(t *testing.T, method, rawURL, bearer string, body []byte) *http.Request {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return req
}

// do sends a prepared request.
func do(t *testing.T, req *http.Request) (int, []byte) {
	t.Helper()
	resp, raw := send(t, req)
	return resp.StatusCode, raw
}

// send sends a prepared request and returns the response (its body
// closed) and the body, which checkAnswer checks against the API document:
// call, callRaw, do and adminCall all send through here, launchServe's
// readiness poll checks its answers the same way, and the CLI tests
// (admin_cli_test.go) send through validating proxies (newPlaneProxy). So
// every answer of a real server, from real stores, to a documented route
// of the listener's plane is validated, but one: a handler that panics is
// answered 500 INTERNAL_ERROR by middleware.Recovery on any route, which
// the document's info text states once and no operation lists (no test
// of this package provokes one).
func send(t *testing.T, req *http.Request) (*http.Response, []byte) {
	t.Helper()
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	checkAnswer(t, req, resp, raw)
	return resp, raw
}

// checkAnswer checks the answer to req of a listener launchServe started
// (listenerPlanes) against the API document when that listener's plane
// documents req's route. A request the plane does not document (an unknown
// path or method, the other plane's path: the listener's NoRoute answers
// it) and a request to another server (the ops listener, a fake) are not
// checked.
func checkAnswer(t *testing.T, req *http.Request, resp *http.Response, raw []byte) {
	t.Helper()
	if v, ok := listenerPlanes.Load(req.URL.Host); ok {
		if plane := v.(apitest.Plane); apitest.Documented(t, plane, req) {
			validatedAnswers.Add(1)
			apitest.ValidateResponse(t, plane, req, resp, raw)
		}
	}
}

// listenerPlanes maps the host:port of each data and admin listener
// launchServe started, while it runs, to the plane it serves.
var listenerPlanes sync.Map // host:port -> apitest.Plane

// validatedAnswers counts the answers send checked against the document
// (TestMain logs it).
var validatedAnswers atomic.Int64

// keyCollectorIDs holds the collector id of each API key issueKey made, so
// checkBody seals for the key's tenant.
var keyCollectorIDs sync.Map // raw key -> collector id

// adminCall sends one admin request to the served role's admin listener
// with the test's admin token; send checks the answer against the API
// document.
func adminCall(t *testing.T, s *servedRole, method, path string, body []byte) (int, apiResponse) {
	t.Helper()
	resp, raw := send(t, newCall(t, method, s.admin+path, testAdminToken(t), body))
	return resp.StatusCode, decodeAnswer(t, method, path, raw)
}

// ensureTenant creates tenant through the admin plane, or reads it when it
// exists already, and returns its collector id.
func ensureTenant(t *testing.T, s *servedRole, tenant string) string {
	t.Helper()
	status, resp := adminCall(t, s, http.MethodPost, "/admin/v1/tenants", []byte(fmt.Sprintf(`{"id":%q}`, tenant)))
	if status == http.StatusConflict {
		status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/"+tenant, nil)
	}
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("tenant %s: status %d, response %+v", tenant, status, resp)
	}
	var tn struct {
		CollectorID string `json:"collector_id"`
	}
	if err := json.Unmarshal(resp.Data, &tn); err != nil || tn.CollectorID == "" {
		t.Fatalf("tenant %s: no collector id in %s (%v)", tenant, resp.Data, err)
	}
	return tn.CollectorID
}

// issueKey creates an API key for tenant through the admin plane (creating
// the tenant first when it is missing) and returns the raw key and its id;
// it records the tenant's collector id for checkBody.
func issueKey(t *testing.T, s *servedRole, tenant string) (raw, id string) {
	t.Helper()
	cid := ensureTenant(t, s, tenant)
	status, created := adminCall(t, s, http.MethodPost, "/admin/v1/tenants/"+tenant+"/api-keys", []byte(`{"name":"test"}`))
	if status != http.StatusCreated {
		t.Fatalf("POST …/api-keys: status %d, response %+v", status, created)
	}
	var key struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal(created.Data, &key); err != nil {
		t.Fatal(err)
	}
	keyCollectorIDs.Store(key.Key, cid)
	return key.Key, key.ID
}

// testFP is the fingerprint the serve tests seal.
var testFP = map[string]any{"gpu_renderer": "ANGLE (boot test)", "screen_width": 1280}

// sealFor seals testFP for the deployment key (the serve tests' keyring)
// and a collector id, with the inner ts and nonce given ("" for a fresh
// nonce).
func sealFor(t *testing.T, collectorID string, ts time.Time, nonce string) string {
	t.Helper()
	env, err := envelopetest.DeploymentSealer(t, collectorID).Seal(testFP, envelope.SealOptions{TS: ts.UnixMilli(), Nonce: nonce})
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return env
}

// keyCID is the collector id issueKey recorded for a key.
func keyCID(t *testing.T, apiKey string) string {
	t.Helper()
	v, ok := keyCollectorIDs.Load(apiKey)
	if !ok {
		t.Fatal("a key issueKey did not make")
	}
	return v.(string)
}

// randomNonce returns 16 random characters of [0-9a-f].
func randomNonce(t *testing.T) string {
	t.Helper()
	nonceBytes := make([]byte, 8)
	if _, err := rand.Read(nonceBytes); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(nonceBytes)
}

// requestBody is a /v1/check or /v1/log body for userID (method login, ip
// 198.51.100.7) at requestTime; envelope "" leaves it out.
func requestBody(t *testing.T, userID, env string, requestTime time.Time) []byte {
	t.Helper()
	b := map[string]any{
		"user_id":   userID,
		"ip":        "198.51.100.7",
		"method":    "login",
		"timestamp": requestTime.UTC().Format(time.RFC3339Nano),
	}
	if env != "" {
		b["envelope"] = env
	}
	body, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// checkBody is a body for userID around a fresh envelope of apiKey's
// tenant: sealed now for the deployment key with a random nonce.
func checkBody(t *testing.T, apiKey, userID string) []byte {
	t.Helper()
	now := time.Now()
	return requestBody(t, userID, sealFor(t, keyCID(t, apiKey), now, ""), now)
}

// checkResult is the data of a /v1/check verdict.
type checkResult struct {
	CheckID          string `json:"check_id"`
	Action           string `json:"action"`
	ProcessingTimeUs int64  `json:"processing_time_us"`
	EnvelopeError    string `json:"envelope_error"`
}

// verdict POSTs body to /v1/check and returns the verdict; the request must
// succeed and the data must carry exactly the verdict's keys.
func verdict(t *testing.T, base, apiKey string, body []byte) checkResult {
	t.Helper()
	status, resp := call(t, http.MethodPost, base+"/v1/check", apiKey, body)
	if status != http.StatusOK || !resp.OK {
		t.Fatalf("/v1/check: status %d, response %+v", status, resp)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(resp.Data, &keys); err != nil {
		t.Fatalf("decode check data: %v", err)
	}
	for k := range keys {
		switch k {
		case "check_id", "action", "processing_time_us", "envelope_error":
		default:
			t.Errorf("/v1/check data carries %q: %s", k, resp.Data)
		}
	}
	var out checkResult
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		t.Fatalf("decode check result: %v", err)
	}
	return out
}

var apiKeyRE = regexp.MustCompile(`^sgk_[A-Za-z0-9_-]{48}$`)

// readyz fetches /readyz: the status code and the body's status.
func readyz(t *testing.T, base string) (int, string) {
	t.Helper()
	status, raw := callRaw(t, http.MethodGet, base+"/readyz", "", nil)
	var body struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("/readyz: %v (%s)", err, raw)
	}
	return status, body.Status
}

// TestRunServe_BootsAndAnswersCheck boots `signalgate serve` against the
// Postgres and Valkey containers with EVENT_SINK=none and a keyring
// directory, and drives /v1 with real sgo1 envelopes: /healthz and /readyz
// answer ok, an sgk_ key is issued through the admin listener,
// /v1/check answers allow without rules and block once a rule is inserted
// in Postgres and announced on Valkey, a reused envelope is a verdict with
// REQUEST_REJECTED (the nonce is in Valkey), a missing envelope is the
// tenant's invalid_envelope_action, a broken envelope of the user the rule
// names is still blocked, bad bearers get 401, /v1/log answers 202, every
// /v0 data-plane path is 404 API_VERSION_UNSUPPORTED, and the role stops
// cleanly on cancel.
func TestRunServe_BootsAndAnswersCheck(t *testing.T) {
	dsn := serveEnv(t, nil)
	served := launchServe(t)
	base := served.base
	ctx := t.Context()

	if status, raw := callRaw(t, http.MethodGet, base+"/healthz", "", nil); status != http.StatusOK || strings.TrimSpace(string(raw)) != `{"status":"ok"}` {
		t.Errorf("/healthz: %d %s", status, raw)
	}
	if status, state := readyz(t, base); status != http.StatusOK || state != "ok" {
		t.Errorf("/readyz: %d %s, want 200 ok", status, state)
	}

	// The admin plane needs the admin token.
	if status, _ := call(t, http.MethodPost, served.admin+"/admin/v1/tenants", "", []byte(`{"id":"acme"}`)); status != http.StatusUnauthorized {
		t.Errorf("POST /admin/v1/tenants without the admin token: status %d, want 401", status)
	}
	key, _ := issueKey(t, served, "acme")
	if !apiKeyRE.MatchString(key) || credential.Check(credential.APIKey, key) != nil {
		t.Fatalf("issued key does not match %s or fails its checksum", apiKeyRE)
	}
	cid := keyCID(t, key)

	// No rules yet: allow, with a UUIDv7 check id.
	got := verdict(t, base, key, checkBody(t, key, "u_blocked"))
	if id, err := uuid.Parse(got.CheckID); got.Action != "allow" || got.EnvelopeError != "" || got.ProcessingTimeUs < 1 || err != nil || id.Version() != 7 {
		t.Errorf("first verdict = %+v, want allow with a UUIDv7 and a processing time", got)
	}

	// A reused envelope (same nonce) is refused by the replay guard, which
	// keeps its nonces in Valkey: a verdict, not an error. Production mode:
	// the sanitised code.
	now := time.Now()
	env := sealFor(t, cid, now, "")
	if got := verdict(t, base, key, requestBody(t, "u_other", env, now)); got.EnvelopeError != "" {
		t.Fatalf("first use of an envelope: %+v", got)
	}
	if got := verdict(t, base, key, requestBody(t, "u_other", env, now)); got.Action != "dry_run_block" || got.EnvelopeError != "REQUEST_REJECTED" {
		t.Errorf("replayed envelope: %+v, want dry_run_block with REQUEST_REJECTED", got)
	}
	// No envelope: the tenant's invalid_envelope_action.
	if got := verdict(t, base, key, requestBody(t, "u_blocked", "", now)); got.Action != "dry_run_block" || got.EnvelopeError != "ENVELOPE_MISSING" {
		t.Errorf("no envelope: %+v, want dry_run_block with ENVELOPE_MISSING", got)
	}

	// Keys outside the issued format get 401 with the format hint; a
	// well-formed key this server never issued gets the generic 401.
	last := byte('x')
	if key[len(key)-1] == last {
		last = 'y'
	}
	unknown, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	for bearer, message := range map[string]string{
		"pk_" + strings.TrimPrefix(key, "sgk_"): "expected an sgk_ API key issued by this server",
		key[:len(key)-1] + string(last):         "expected an sgk_ API key issued by this server",
		unknown:                                 "Invalid API key",
	} {
		status, resp := call(t, http.MethodPost, base+"/v1/check", bearer, checkBody(t, key, "u_blocked"))
		if status != http.StatusUnauthorized || resp.Error == nil || resp.Error.Code != "UNAUTHORIZED" || resp.Error.Message != message {
			t.Errorf("bearer %.12s…: status %d, response %+v; want 401 UNAUTHORIZED %q", bearer, status, resp, message)
		}
	}

	// A block rule written to Postgres reaches the engine through the Valkey
	// invalidation (the periodic reload is an hour away).
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, `
		INSERT INTO rules (tenant_id, method, rule_type, predicates, action, priority)
		VALUES ('acme', 'login', 'manual', '{"user_id":{"operator":"equal","value":"u_blocked"}}', 'block', 100)`); err != nil {
		t.Fatalf("insert rule: %v", err)
	}
	publisher, err := storage.NewRuleCache(testValkey.Addr, "", false)
	if err != nil {
		t.Fatalf("valkey publisher: %v", err)
	}
	defer func() { _ = publisher.Close() }()
	deadline := time.Now().Add(15 * time.Second)
	for {
		// Publish on every round: the server subscribes after its initial
		// load, so an early message could be missed.
		if err := publisher.PublishInvalidation(ctx, "acme", "login"); err != nil {
			t.Fatalf("publish invalidation: %v", err)
		}
		if got = verdict(t, base, key, checkBody(t, key, "u_blocked")); got.Action == "block" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("verdict for u_blocked is still %q after the rule was announced", got.Action)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := verdict(t, base, key, checkBody(t, key, "u_other")); got.Action != "allow" {
		t.Errorf("verdict for a user the rule does not match = %q, want allow", got.Action)
	}
	// A bad envelope leaves the event without fingerprint fields, but the
	// rule names a request field only, so it still blocks the user.
	if got := verdict(t, base, key, requestBody(t, "u_blocked", "sgo1.AAAA", time.Now())); got.Action != "block" || got.EnvelopeError != "INVALID_PAYLOAD" {
		t.Errorf("a broken envelope of the blocked user: %+v, want block with INVALID_PAYLOAD", got)
	}
	if got := verdict(t, base, key, requestBody(t, "u_other", "sgo1.AAAA", time.Now())); got.Action != "dry_run_block" || got.EnvelopeError != "INVALID_PAYLOAD" {
		t.Errorf("a broken envelope of another user: %+v, want dry_run_block with INVALID_PAYLOAD", got)
	}

	// /v1/log accepts an event and evaluates nothing.
	if status, raw := callRaw(t, http.MethodPost, base+"/v1/log", key, checkBody(t, key, "u_blocked")); status != http.StatusAccepted || strings.TrimSpace(string(raw)) != `{"ok":true}` {
		t.Errorf("/v1/log: status %d, %s", status, raw)
	}

	// The data plane of another API version and the verbose health route
	// are gone: every /v0 path is 404 API_VERSION_UNSUPPORTED, the admin
	// token included.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v0/check"}, {http.MethodPost, "/v0/log"}, {http.MethodGet, "/v0/health"}, {http.MethodGet, "/v0/health?verbose=true"},
	} {
		status, resp := call(t, tc.method, base+tc.path, key, checkBody(t, key, "u_v0"))
		if status != http.StatusNotFound || resp.Error == nil || resp.Error.Code != "API_VERSION_UNSUPPORTED" ||
			resp.Error.Message != dataplane.MsgAPIVersionUnsupported {
			t.Errorf("%s %s: %d %+v, want 404 API_VERSION_UNSUPPORTED", tc.method, tc.path, status, resp)
		}
		status, resp = call(t, tc.method, base+tc.path, testAdminToken(t), []byte(`{}`))
		if status != http.StatusNotFound || resp.Error == nil || resp.Error.Code != "API_VERSION_UNSUPPORTED" {
			t.Errorf("%s %s with the admin token: %d %+v, want 404 API_VERSION_UNSUPPORTED", tc.method, tc.path, status, resp)
		}
	}
}

// TestRunServe_ClickHouseSinkPersists: signalgate migrate brings a fresh
// ClickHouse database to the schema, then the server boots with the default
// ClickHouse sink on it: a /v1/check lands in the checks table with its
// verdict, the sealed fingerprint and the check_id the response returned (a
// UUIDv7), a /v1/log in the events table; a check and a log without a valid
// envelope are stored with the raw code and no fingerprint field, a
// replayed /v1/log is not stored; and a graceful stop drains the sink (the
// rows are there once RunServe has returned, although the flush interval is
// far longer than the test).
func TestRunServe_ClickHouseSinkPersists(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	serveEnv(t, withClickHouse(chDB, map[string]string{"EVENT_SINK": "clickhouse"}))
	setVar(t, &sinkFlush, time.Hour)
	if err := RunMigrate(ctx, "v-test"); err != nil {
		t.Fatalf("RunMigrate: %v", err)
	}
	ch := testCH
	var checkID, badCheckID string

	// Run the server in a sub-test so its cleanup (cancel and wait for a
	// clean return) has finished before the tables are read.
	t.Run("serve", func(t *testing.T) {
		served := launchServe(t)
		base := served.base
		key, _ := issueKey(t, served, "acme")

		// The admin status probes the ClickHouse schema the sink writes.
		var st struct {
			Checks struct {
				ClickHouse        *bool `json:"clickhouse"`
				MigrationsApplied bool  `json:"migrations_applied"`
			} `json:"checks"`
			Schema struct {
				CHVersion *uint `json:"ch_version"`
				CHTTLDays *int  `json:"ch_ttl_days"`
			} `json:"schema"`
		}
		if status, resp := adminCall(t, served, http.MethodGet, "/admin/v1/status", nil); status != http.StatusOK || json.Unmarshal(resp.Data, &st) != nil {
			t.Fatalf("/admin/v1/status: %d %+v", status, resp)
		}
		if st.Checks.ClickHouse == nil || !*st.Checks.ClickHouse || !st.Checks.MigrationsApplied ||
			st.Schema.CHVersion == nil || *st.Schema.CHVersion != 1 || st.Schema.CHTTLDays == nil || *st.Schema.CHTTLDays != 30 {
			t.Errorf("status with the ClickHouse sink: %+v", st)
		}

		got := verdict(t, base, key, checkBody(t, key, "u_sink_check"))
		if id, err := uuid.Parse(got.CheckID); got.Action != "allow" || err != nil || id.Version() != 7 {
			t.Errorf("verdict = %+v, want allow with a UUIDv7", got)
		}
		checkID = got.CheckID
		bad := verdict(t, base, key, requestBody(t, "u_sink_bad", "sgo1.AAAA", time.Now()))
		badCheckID = bad.CheckID
		if status, _ := callRaw(t, http.MethodPost, base+"/v1/log", key, checkBody(t, key, "u_sink_log")); status != http.StatusAccepted {
			t.Errorf("/v1/log: status %d", status)
		}
		if status, _ := callRaw(t, http.MethodPost, base+"/v1/log", key, requestBody(t, "u_sink_log_missing", "", time.Now())); status != http.StatusAccepted {
			t.Errorf("/v1/log without an envelope: status %d", status)
		}
		now := time.Now()
		env := sealFor(t, keyCID(t, key), now, "")
		for i := 0; i < 2; i++ {
			if status, _ := callRaw(t, http.MethodPost, base+"/v1/log", key, requestBody(t, "u_sink_log_replay", env, now)); status != http.StatusAccepted {
				t.Errorf("/v1/log replay %d: status %d", i, status)
			}
		}
	})
	if t.Failed() {
		return
	}

	conn, err := ch.Open(ctx)
	if err != nil {
		t.Fatalf("open clickhouse: %v", err)
	}
	defer func() { _ = conn.Close() }()
	row := func(table, user string) (verdict, gpu, checkID, envErr string) {
		t.Helper()
		cols := "'' , gpu_renderer, '', envelope_error"
		if table == "checks" {
			cols = "verdict, gpu_renderer, toString(check_id), envelope_error"
		}
		if err := conn.QueryRow(ctx, `SELECT `+cols+` FROM `+chDB+`.`+table+` WHERE tenant_id = 'acme' AND user_id = ?`, user).
			Scan(&verdict, &gpu, &checkID, &envErr); err != nil {
			t.Fatalf("read the %s row of %s: %v", table, user, err)
		}
		return
	}
	if v, gpu, id, e := row("checks", "u_sink_check"); v != "allow" || gpu != "ANGLE (boot test)" || id != checkID || e != "" {
		t.Errorf("check row = (%q, %q, %q, %q), want (allow, the sealed value, %s, empty)", v, gpu, id, e, checkID)
	}
	if v, gpu, id, e := row("checks", "u_sink_bad"); v != "dry_run_block" || gpu != "" || id != badCheckID || e != "ENVELOPE_TOO_SHORT" {
		t.Errorf("bad-envelope check row = (%q, %q, %q, %q), want (dry_run_block, no field, %s, the raw code)", v, gpu, id, e, badCheckID)
	}
	if _, gpu, _, e := row("events", "u_sink_log"); gpu != "ANGLE (boot test)" || e != "" {
		t.Errorf("event row = (%q, %q), want the sealed value and no code", gpu, e)
	}
	if _, gpu, _, e := row("events", "u_sink_log_missing"); gpu != "" || e != "ENVELOPE_MISSING" {
		t.Errorf("envelope-less event row = (%q, %q), want no field and ENVELOPE_MISSING", gpu, e)
	}
	count := func(query string) uint64 {
		t.Helper()
		var n uint64
		if err := conn.QueryRow(ctx, query).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}
	if n := count(`SELECT count() FROM ` + chDB + `.events WHERE user_id = 'u_sink_log_replay'`); n != 1 {
		t.Errorf("events of the replayed log = %d, want 1 (the replay is not stored)", n)
	}
	if n := count(`SELECT (SELECT count() FROM ` + chDB + `.events WHERE user_id LIKE 'u_sink_check%' OR user_id = 'u_sink_bad') + (SELECT count() FROM ` + chDB + `.checks WHERE user_id LIKE 'u_sink_log%')`); n != 0 {
		t.Errorf("%d row(s) landed in the other table", n)
	}
}

// TestRunServe_ValkeyDownIsFatalOutsideDev: outside SIGNALGATE_ENV=dev a
// Valkey that cannot be reached at boot stops serve before it listens.
func TestRunServe_ValkeyDownIsFatalOutsideDev(t *testing.T) {
	serveEnv(t, map[string]string{"REDIS_HOST": "127.0.0.1", "REDIS_PORT": "1"})
	noListen(t)
	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()
	err := RunServe(ctx, "v-test")
	if err == nil || !strings.Contains(err.Error(), "valkey 127.0.0.1:1") || !strings.Contains(err.Error(), "SIGNALGATE_ENV=dev") {
		t.Fatalf("RunServe = %v, want the Valkey error naming dev mode", err)
	}
}

// TestRunServe_DevModeWithoutValkey: with SIGNALGATE_ENV=dev the server
// boots without Valkey and answers verdicts; /readyz is 200 "degraded";
// the replay guard still refuses a stale inner timestamp (answered
// REQUEST_REJECTED, stored with REPLAY_TIMESTAMP_EXPIRED), and only its
// nonce check fails open, so a reused envelope is accepted and every nonce
// check is counted in replay_fail_open_total. The admin writes that
// publish on Valkey succeed through the no-op publisher.
func TestRunServe_DevModeWithoutValkey(t *testing.T) {
	chDB := chDatabaseName(t)
	serveEnv(t, withClickHouse(chDB, map[string]string{
		"SIGNALGATE_ENV": "dev", "SIGNALGATE_ADDR": "127.0.0.1:0",
		"REDIS_HOST": "127.0.0.1", "REDIS_PORT": "1", "EVENT_SINK": "clickhouse",
	}))
	if err := RunMigrate(t.Context(), "v-test"); err != nil {
		t.Fatalf("RunMigrate: %v", err)
	}
	served := launchServe(t)
	base := served.base
	key, _ := issueKey(t, served, "acme")
	if status, state := readyz(t, base); status != http.StatusOK || state != "degraded" {
		t.Errorf("/readyz = %d %s, want 200 degraded", status, state)
	}
	// The same envelope twice: the nonce check fails open both times.
	now := time.Now()
	body := requestBody(t, "u_any", sealFor(t, keyCID(t, key), now, ""), now)
	for i := 0; i < 2; i++ {
		before := obs.M.ReplayFailOpen.Get()
		if got := verdict(t, base, key, body); got.Action != "allow" || got.EnvelopeError != "" {
			t.Errorf("check %d: %+v, want allow", i+1, got)
		}
		if d := obs.M.ReplayFailOpen.Get() - before; d != 1 {
			t.Errorf("check %d: replay_fail_open_total rose by %d, want 1 (the nonce check fails open)", i+1, d)
		}
	}
	// The timestamp checks do not need Valkey.
	before := obs.M.ReplayFailOpen.Get()
	stale := requestBody(t, "u_any", sealFor(t, keyCID(t, key), now.Add(-10*time.Minute), ""), now)
	staleCheck := verdict(t, base, key, stale)
	if staleCheck.Action != "dry_run_block" || staleCheck.EnvelopeError != "REQUEST_REJECTED" {
		t.Errorf("a stale inner ts: %+v, want dry_run_block with REQUEST_REJECTED", staleCheck)
	}
	if d := obs.M.ReplayFailOpen.Get() - before; d != 0 {
		t.Errorf("replay_fail_open_total rose by %d on a timestamp refusal, want 0", d)
	}

	// The admin writes that publish succeed through the no-op publisher:
	// a flow's create, action change and delete, a manual rule, and the
	// tenant's delete.
	for _, w := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPost, "/admin/v1/tenants/acme/flows", `{"name":"signup","method":"signup","target_method":"signup_verified"}`, http.StatusCreated},
		{http.MethodPatch, "/admin/v1/tenants/acme/flows/signup", `{"action":"block"}`, http.StatusOK},
		{http.MethodPost, "/admin/v1/tenants/acme/rules",
			`{"method":"login","predicates":{"ip":{"operator":"equal","value":"192.0.2.4"}},"action":"allow","priority":1001,"description":"no valkey"}`, http.StatusCreated},
		{http.MethodDelete, "/admin/v1/tenants/acme/flows/signup", "", http.StatusNoContent},
		{http.MethodDelete, "/admin/v1/tenants/acme", "", http.StatusNoContent},
	} {
		var body []byte
		if w.body != "" {
			body = []byte(w.body)
		}
		if status, resp := adminCall(t, served, w.method, w.path, body); status != w.want {
			t.Errorf("%s %s without Valkey: %d %+v, want %d", w.method, w.path, status, resp, w.want)
		}
	}

	// The stored row keeps the raw code. A graceful stop drains the sink.
	if returned, err := served.stop(bootTimeout); !returned || err != nil {
		t.Fatalf("stop: returned %v, err %v", returned, err)
	}
	conn, err := testCH.Open(t.Context())
	if err != nil {
		t.Fatalf("open clickhouse: %v", err)
	}
	defer func() { _ = conn.Close() }()
	var code string
	if err := conn.QueryRow(t.Context(), `SELECT envelope_error FROM `+chDB+`.checks WHERE toString(check_id) = ?`, staleCheck.CheckID).Scan(&code); err != nil {
		t.Fatalf("read the stale check's row: %v", err)
	}
	if code != "REPLAY_TIMESTAMP_EXPIRED" {
		t.Errorf("the stale check's stored code = %q, want REPLAY_TIMESTAMP_EXPIRED", code)
	}
}

// TestRunServe_RefusesAnUnmigratedPostgres: serve never applies a
// migration: on a Postgres database signalgate migrate has not brought to
// this build's version it stops before it listens, naming the fix, and
// writes nothing; once migrated it boots.
func TestRunServe_RefusesAnUnmigratedPostgres(t *testing.T) {
	dsn := roleEnv(t, nil)
	t.Run("refused", func(t *testing.T) {
		noListen(t)
		ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
		defer cancel()
		err := RunServe(ctx, "v-test")
		if err == nil || !errors.Is(err, migrate.ErrPostgresNotMigrated) || !strings.Contains(err.Error(), "run signalgate migrate") {
			t.Fatalf("RunServe = %v, want the not-migrated refusal", err)
		}
	})
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	var tables int
	if err := conn.QueryRow(t.Context(), `SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("serve created %d table(s) (%v)", tables, err)
	}
	if _, err := migrate.Run(t.Context(), migrate.Config{PostgresDSN: dsn}); err != nil {
		t.Fatal(err)
	}
	startServe(t)
}

// TestRunServe_Keyring: outside dev mode serve refuses to start without a
// usable keyring (no SIGNALGATE_RSA_KEYS_DIR, an empty or missing
// directory, the test-only key, a file that is not a key), before it
// touches Postgres; in dev mode an unset or empty keyring gives an
// ephemeral key, so serve boots and an envelope sealed for another key is
// ENVELOPE_KEY_UNKNOWN.
func TestRunServe_Keyring(t *testing.T) {
	empty := t.TempDir()
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "0123456789abcdef.pem"), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, dir, want string
	}{
		{"unset", "", "SIGNALGATE_RSA_KEYS_DIR is not set"},
		{"empty", empty, envelope.ErrNoKeys.Error()},
		{"missing", filepath.Join(empty, "nope"), "read the keyring directory"},
		{"test-only key", filepath.Dir(envelopetest.KeyFile()), "test-only key"},
		{"not a key", bad, "bad keyring file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serveEnv(t, map[string]string{"SIGNALGATE_RSA_KEYS_DIR": tc.dir, "DB_HOST": "127.0.0.1", "DB_PORT": "1"})
			noListen(t)
			err := RunServe(context.Background(), "v-test")
			if err == nil || !strings.HasPrefix(err.Error(), "keyring: ") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("RunServe = %v, want the keyring error %q (before Postgres)", err, tc.want)
			}
		})
	}
	for name, dir := range map[string]string{"dev without a keyring": "", "dev with an empty keyring": t.TempDir()} {
		t.Run(name, func(t *testing.T) {
			serveEnv(t, map[string]string{"SIGNALGATE_ENV": "dev", "SIGNALGATE_RSA_KEYS_DIR": dir})
			served := launchServe(t)
			key, _ := issueKey(t, served, "acme")
			if got := verdict(t, served.base, key, checkBody(t, key, "u_dev")); got.EnvelopeError != "ENVELOPE_KEY_UNKNOWN" {
				t.Errorf("an envelope for another key on an ephemeral keyring: %+v, want ENVELOPE_KEY_UNKNOWN", got)
			}
		})
	}
}

// TestRunServe_ReloadsTheKeyringOnSIGHUP: a key added to the keyring
// directory opens envelopes once SIGHUP has reloaded it, and the keys
// loaded before keep opening theirs; a reload that finds a bad file keeps
// the loaded keys.
func TestRunServe_ReloadsTheKeyringOnSIGHUP(t *testing.T) {
	reload := make(chan os.Signal, 1)
	prev := notifyReload
	notifyReload = func() (<-chan os.Signal, func()) { return reload, func() {} }
	t.Cleanup(func() { notifyReload = prev })
	dir := envelopetest.KeyDir(t)
	serveEnv(t, map[string]string{"SIGNALGATE_RSA_KEYS_DIR": dir})
	served := launchServe(t)
	base := served.base
	key, _ := issueKey(t, served, "acme")
	cid := keyCID(t, key)

	added, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sealAdded := func() []byte {
		now := time.Now()
		env, err := envelopetest.SealerFor(t, &added.PublicKey, cid).Seal(testFP, envelope.SealOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return requestBody(t, "u_rotate", env, now)
	}
	if got := verdict(t, base, key, sealAdded()); got.EnvelopeError != "ENVELOPE_KEY_UNKNOWN" {
		t.Fatalf("before the rotation: %+v, want ENVELOPE_KEY_UNKNOWN", got)
	}
	if _, err := envelope.WriteKeyFile(dir, added); err != nil {
		t.Fatal(err)
	}
	reload <- syscallHUP
	deadline := time.Now().Add(10 * time.Second)
	for verdict(t, base, key, sealAdded()).EnvelopeError != "" {
		if time.Now().After(deadline) {
			t.Fatal("the added key does not open envelopes after the reload")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := verdict(t, base, key, checkBody(t, key, "u_old")); got.EnvelopeError != "" {
		t.Errorf("the key loaded at boot after the reload: %+v", got)
	}

	if err := os.WriteFile(filepath.Join(dir, "fedcba9876543210.pem"), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	reload <- syscallHUP
	time.Sleep(200 * time.Millisecond)
	if got := verdict(t, base, key, sealAdded()); got.EnvelopeError != "" {
		t.Errorf("after a failed reload: %+v, want the loaded keys kept", got)
	}
}

// TestRunServe_ListensOnTheConfiguredAddress: serve listens on
// SIGNALGATE_ADDR, :8080 by default and 127.0.0.1:8080 in dev mode; a dev
// address that is not loopback is refused at load.
func TestRunServe_ListensOnTheConfiguredAddress(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want string
	}{
		{nil, ":8080"},
		{map[string]string{"SIGNALGATE_ENV": "dev"}, "127.0.0.1:8080"},
		{map[string]string{"SIGNALGATE_ADDR": "127.0.0.1:9123"}, "127.0.0.1:9123"},
	} {
		serveEnv(t, tc.env)
		if s := launchServe(t); s.addr != tc.want {
			t.Errorf("env %v: listened on %q, want %q", tc.env, s.addr, tc.want)
		}
	}
	serveEnv(t, map[string]string{"SIGNALGATE_ENV": "dev", "SIGNALGATE_ADDR": ":8080"})
	noListen(t)
	if err := RunServe(context.Background(), "v-test"); err == nil || !strings.Contains(err.Error(), "SIGNALGATE_ADDR must be a loopback address") {
		t.Errorf("a wildcard address in dev mode: %v", err)
	}
}

// TestRunServe_CollectorRoutes: the collector routes serve the embedded
// build (the alias here: the test binary is not a release), and a binary
// without a build answers 503 COLLECTOR_NOT_BUILT; a bad embedded build
// stops serve at boot.
func TestRunServe_CollectorRoutes(t *testing.T) {
	built, err := browser.Load(fsWith(browser.ScriptFile, `var SignalGateOSS={};`), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		bundle *browser.Bundle
		status int
	}{{built, http.StatusOK}, {&browser.Bundle{}, http.StatusServiceUnavailable}} {
		withBundle(t, tc.bundle, nil)
		serveEnv(t, nil)
		base := startServe(t)
		if status, raw := callRaw(t, http.MethodGet, base+"/v1/collector.js", "", nil); status != tc.status {
			t.Errorf("built %v: /v1/collector.js %d %s, want %d", tc.bundle.Built(), status, raw, tc.status)
		}
	}
	withBundle(t, nil, errors.New("collector build: previous/stray: not a file of the slot"))
	serveEnv(t, nil)
	noListen(t)
	if err := RunServe(context.Background(), "v-test"); err == nil || !strings.HasPrefix(err.Error(), "collector: ") {
		t.Errorf("a bad embedded build: %v", err)
	}
}

// setVar sets a package variable of serve or worker for one test.
func setVar[T any](t *testing.T, v *T, value T) {
	t.Helper()
	prev := *v
	*v = value
	t.Cleanup(func() { *v = prev })
}

// withBundle replaces the embedded collector for one test.
func withBundle(t *testing.T, b *browser.Bundle, err error) {
	t.Helper()
	prev := collectorBundle
	collectorBundle = func() (*browser.Bundle, error) { return b, err }
	t.Cleanup(func() { collectorBundle = prev })
}

// TestRunServe_StopsWhenValkeyStopsAnswering: Valkey answers the boot ping
// and then never confirms the rule-invalidation subscription, which leaves
// the syncer in a read that does not watch the context. A cancel must still
// stop the role promptly, and so reach the sink's drain: serve closes the
// Valkey client before it waits for the syncer.
func TestRunServe_StopsWhenValkeyStopsAnswering(t *testing.T) {
	valkey := startSilentValkey(t)
	host, port, err := net.SplitHostPort(valkey.addr)
	if err != nil {
		t.Fatal(err)
	}
	serveEnv(t, map[string]string{"REDIS_HOST": host, "REDIS_PORT": port})
	s := launchServe(t)
	// Runs before launchServe's cleanup: should the role hang, dropping the
	// fake's connections ends the read, so the cleanup does not wait too.
	t.Cleanup(valkey.close)

	// The syncer subscribes after its initial rule load.
	select {
	case <-valkey.subscribed:
	case <-time.After(bootTimeout):
		t.Fatal("the server did not subscribe to rule invalidations")
	}
	const stopBound = 10 * time.Second
	start := time.Now()
	returned, err := s.stop(stopBound)
	if !returned {
		t.Fatalf("RunServe did not return within %v of cancel while its subscription was unconfirmed", stopBound)
	}
	if err != nil {
		t.Fatalf("RunServe after cancel = %v, want nil", err)
	}
	t.Logf("RunServe returned %v after cancel", time.Since(start).Round(time.Millisecond))
}

// silentValkey is a fake Valkey on a loopback port that answers the
// connection handshake and PING but never confirms a SUBSCRIBE: a Valkey
// that stops answering after the server's boot ping.
type silentValkey struct {
	addr       string
	subscribed chan struct{} // closed at the first SUBSCRIBE

	ln        net.Listener
	mu        sync.Mutex
	conns     []net.Conn
	closeOnce sync.Once
}

// startSilentValkey starts the fake; cleanup closes it.
func startSilentValkey(t *testing.T) *silentValkey {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	v := &silentValkey{addr: ln.Addr().String(), subscribed: make(chan struct{}), ln: ln}
	t.Cleanup(v.close)
	var subscribeOnce sync.Once
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			v.mu.Lock()
			v.conns = append(v.conns, c)
			v.mu.Unlock()
			go func() {
				defer func() { _ = c.Close() }()
				rd := bufio.NewReader(c)
				for {
					args, err := readRESPCommand(rd)
					if err != nil {
						return
					}
					var reply string
					switch strings.ToUpper(args[0]) {
					case "PING":
						reply = "+PONG\r\n"
					case "HELLO":
						// Unknown here, so the client falls back to RESP2.
						reply = "-ERR unknown command 'HELLO'\r\n"
					case "SUBSCRIBE":
						subscribeOnce.Do(func() { close(v.subscribed) })
						continue // never confirmed
					default: // CLIENT SETINFO
						reply = "+OK\r\n"
					}
					if _, err := io.WriteString(c, reply); err != nil {
						return
					}
				}
			}()
		}
	}()
	return v
}

// close stops accepting and drops every open connection. Safe to call again.
func (v *silentValkey) close() {
	v.closeOnce.Do(func() {
		_ = v.ln.Close()
		v.mu.Lock()
		defer v.mu.Unlock()
		for _, c := range v.conns {
			_ = c.Close()
		}
	})
}

// readRESPCommand reads one client command, a RESP array of bulk strings.
func readRESPCommand(rd *bufio.Reader) ([]string, error) {
	line, err := rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "*")))
	if !strings.HasPrefix(line, "*") || err != nil || n < 1 {
		return nil, fmt.Errorf("unexpected command header %q", line)
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := rd.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(hdr, "$")))
		if !strings.HasPrefix(hdr, "$") || err != nil || size < 0 {
			return nil, fmt.Errorf("unexpected bulk header %q", hdr)
		}
		buf := make([]byte, size+2) // the value and its CRLF
		if _, err := io.ReadFull(rd, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

// TestRunServe_ClickHouseSinkFailsFast: with the default sink and ClickHouse
// unreachable the role returns an error before it listens. The schema check
// is the first ClickHouse contact, so the error comes from it.
func TestRunServe_ClickHouseSinkFailsFast(t *testing.T) {
	serveEnv(t, map[string]string{"EVENT_SINK": "", "CH_HOST": "127.0.0.1", "CH_PORT": "1"})
	noListen(t)
	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()
	err := RunServe(ctx, "v-test")
	if err == nil || !strings.Contains(err.Error(), "clickhouse schema: clickhouse ping 127.0.0.1:1") {
		t.Fatalf("RunServe = %v, want the ClickHouse connection error", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("RunServe took until the deadline instead of failing fast")
	}
}

// TestRunServe_PostgresUnreachableFails: the role returns the Postgres error
// before it touches Valkey, the sink or the listener.
func TestRunServe_PostgresUnreachableFails(t *testing.T) {
	serveEnv(t, map[string]string{"DB_HOST": "127.0.0.1", "DB_PORT": "1"})
	noListen(t)
	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()
	err := RunServe(ctx, "v-test")
	if err == nil || !strings.HasPrefix(err.Error(), "postgres:") {
		t.Fatalf("RunServe = %v, want the Postgres error", err)
	}
}

// TestRunServe_ListenErrorFails: when the listener cannot be opened the role
// returns that error after a full boot, and its cleanup (rule sync, Valkey,
// Postgres) does not hang.
func TestRunServe_ListenErrorFails(t *testing.T) {
	serveEnv(t, nil)
	prev := listen
	listen = func(string, string) (net.Listener, error) { return nil, errors.New("address already in use") }
	t.Cleanup(func() { listen = prev })

	done := make(chan error, 1)
	go func() { done <- RunServe(context.Background(), "v-test") }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "listen: address already in use") {
			t.Fatalf("RunServe = %v, want the listen error", err)
		}
	case <-time.After(bootTimeout):
		t.Fatal("RunServe did not return after the listen error")
	}
}

// TestNewRouter_Routes pins the HTTP surface of the data listener: the
// data plane, the collector, health and readiness; nothing else (no /v0
// route: every /v0 path is NoRoute's API_VERSION_UNSUPPORTED, and no admin
// route is mounted here).
func TestNewRouter_Routes(t *testing.T) {
	guard, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: time.Minute, ClockSkew: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	dp := dataplane.New(dataplane.Deps{
		Opener:    envelope.NewOpener(envelopetest.Ring(t), guard),
		Evaluator: engine.NewEngine(),
		Sink:      sink.Noop{},
		Collector: &browser.Bundle{},
		Readiness: readiness{},
	}, dataplane.Config{})
	r := newRouter(dp, nil)
	var got []string
	for _, route := range r.Routes() {
		got = append(got, route.Method+" "+route.Path)
	}
	sort.Strings(got)
	want := []string{
		"GET /healthz",
		"GET /readyz",
		"GET /v1/collector.js",
		"GET /v1/collector/:file",
		"POST /v1/check",
		"POST /v1/log",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("routes:\n got %v\nwant %v", got, want)
	}
	for _, route := range got {
		if strings.Contains(route, "/admin") || strings.Contains(route, "/v0") {
			t.Errorf("the data listener mounts %s", route)
		}
	}
}

// TestNewAdminRouter_Routes: the admin listener mounts exactly the
// /admin/v1 routes, behind the admin token, and nothing of the data plane
// or /v0; an unknown path is 404 NOT_FOUND without a redirect.
func TestNewAdminRouter_Routes(t *testing.T) {
	token, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	ring := envelopetest.Ring(t)
	h := admin.New(admin.Deps{
		Tenants: &storage.TenantStore{}, APIKeys: &storage.APIKeyStore{}, KeyUsage: &storage.KeyUsageStore{},
		Flows: &storage.FlowSpecStore{}, Previews: &storage.FlowPreviewStore{}, Rules: &storage.RuleAdminStore{},
		Checks: sink.NoChecks{}, Publisher: storage.NoPublisher{},
		KeyCache: middleware.NewKeyCache(&storage.APIKeyStore{}, middleware.KeyCacheFresh, 1),
		Keyring:  ring, Usage: envelope.NewOpener(ring, mustGuard(t)), Collector: &browser.Bundle{},
		Engine: engine.NewEngine(), Health: serveHealth{}, Sink: queueDepth{sink.Noop{}}, Shares: dataplane.NewEnvelopeShares(),
		CollectorRequests: dataplane.NewCollectorRequests(),
	}, admin.Config{Version: "v-test"})
	r := newAdminRouter(h, token)
	var got []string
	for _, route := range r.Routes() {
		got = append(got, route.Method+" "+route.Path)
		if !strings.HasPrefix(route.Path, "/admin/v1/") {
			t.Errorf("the admin listener mounts %s %s", route.Method, route.Path)
		}
	}
	if len(got) != 28 {
		t.Errorf("admin routes = %v, want the 28 of the admin plane", got)
	}
	for _, path := range []string{"/v1/check", "/healthz", "/v0/flows/acme", "/admin/v1/tenants/"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"code":"NOT_FOUND"`) {
			t.Errorf("GET %s on the admin router: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

// mustGuard is a replay guard without Valkey.
func mustGuard(t *testing.T) *envelope.ReplayGuard {
	t.Helper()
	g, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: time.Minute, ClockSkew: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// syscallHUP is the keyring's reload signal, sent on the notifyReload
// seam.
var syscallHUP os.Signal = syscall.SIGHUP

// fsWith is a file system holding one file.
func fsWith(name, content string) fstest.MapFS {
	return fstest.MapFS{name: &fstest.MapFile{Data: []byte(content)}}
}

// TestRunServe_LogsOneVersion: every JSON line serve writes at boot and at
// shutdown carries the build's version once, and the Postgres schema check
// names the schema's version schema_version.
func TestRunServe_LogsOneVersion(t *testing.T) {
	serveEnv(t, map[string]string{"LOG_FORMAT": "json"})
	logs := roleLogs(t)
	s := launchServe(t)
	if returned, err := s.stop(bootTimeout); !returned || err != nil {
		t.Fatalf("RunServe stopped %v with %v, want a clean return", returned, err)
	}
	text := logs.String()
	found := false
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if n := strings.Count(line, `"version":`); n != 1 {
			t.Errorf("%d version attributes, want 1: %s", n, line)
		}
		if strings.Contains(line, `"msg":"postgres schema checked"`) {
			found = true
			if n := strings.Count(line, `"schema_version":`); n != 1 {
				t.Errorf("%d schema_version attributes, want 1: %s", n, line)
			}
		}
	}
	if !found {
		t.Errorf("no postgres schema checked line in %s", text)
	}
}

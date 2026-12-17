package middleware

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/storage"
)

// logCapture is a JSON slog handler at debug level installed as the default
// for one test; records returns every record written so far.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logCapture) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logCapture) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *logCapture) records(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(l.text()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("a log line is not one JSON record: %q", line)
		}
		out = append(out, rec)
	}
	return out
}

// requests returns the access-log records ("request").
func (l *logCapture) requests(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, rec := range l.records(t) {
		if rec["msg"] == "request" {
			out = append(out, rec)
		}
	}
	return out
}

func captureLogs(t *testing.T) *logCapture {
	t.Helper()
	l := &logCapture{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return l
}

// accessRouter mounts the middleware as the listeners do (RequestID,
// AccessLog, Recovery) with test routes behind it.
func accessRouter(keys KeyLookup) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID(), AccessLog("data"), Recovery())
	r.GET("/ok", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/not-modified", func(c *gin.Context) { c.Status(http.StatusNotModified) })
	r.GET("/bad", func(c *gin.Context) {
		Abort(c, http.StatusBadRequest, CodeValidationFailed, "bad", Detail{Field: "user_id", Issue: IssueRequired})
	})
	r.GET("/boom", func(c *gin.Context) { panic("a handler bug") })
	r.GET("/admin/v1/tenants/:tenant", func(c *gin.Context) { c.Status(http.StatusTeapot) })
	// A refused envelope is a verdict: 200 on /v1/check, 202 on /v1/log.
	refuse := func(status int) gin.HandlerFunc {
		return func(c *gin.Context) {
			AddEnvelopeRefusal(c, "ENVELOPE_MISSING", "missing")
			c.Status(status)
		}
	}
	r.POST("/v1/check", APIKeyAuth(keys), refuse(http.StatusOK))
	r.POST("/v1/log", APIKeyAuth(keys), refuse(http.StatusAccepted))
	return r
}

func send(r http.Handler, method, path, auth, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

// TestAccessLog_SamplesSuccessesLogsFailures: one success in
// AccessLogSampleEvery is logged, the first one included, counting a 304 as
// a success; every answer of 400 or more is logged, at ERROR from 500 on.
func TestAccessLog_SamplesSuccessesLogsFailures(t *testing.T) {
	logs := captureLogs(t)
	r := accessRouter(&fakeKeys{})
	for i := 0; i < 2*AccessLogSampleEvery+50; i++ {
		send(r, http.MethodGet, "/ok", "", "")
	}
	if got := len(logs.requests(t)); got != 3 {
		t.Fatalf("%d success lines for 250 successes, want 3 (the 1st, 101st and 201st)", got)
	}
	for i := 0; i < AccessLogSampleEvery-50; i++ {
		send(r, http.MethodGet, "/not-modified", "", "")
	}
	if got := len(logs.requests(t)); got != 3 {
		t.Fatalf("a 304 is a sampled success: %d lines, want 3", got)
	}
	send(r, http.MethodGet, "/not-modified", "", "") // the 301st success
	if got := len(logs.requests(t)); got != 4 {
		t.Fatalf("the 301st success is logged: %d lines, want 4", got)
	}

	before := len(logs.requests(t))
	for i := 0; i < 5; i++ {
		send(r, http.MethodGet, "/bad", "", "")
	}
	send(r, http.MethodGet, "/nowhere", "", "")
	reqs := logs.requests(t)
	if len(reqs)-before != 6 {
		t.Fatalf("%d failure lines, want every one of 6", len(reqs)-before)
	}
	bad := reqs[before]
	for k, want := range map[string]any{
		"level": "INFO", "listener": "data", "route": "/bad", "method": "GET",
		"status": float64(400), "code": CodeValidationFailed,
	} {
		if bad[k] != want {
			t.Errorf("the 400 line has %s=%v, want %v: %v", k, bad[k], want, bad)
		}
	}
	if id, _ := bad["request_id"].(string); !ValidRequestID(id) {
		t.Errorf("the line has no request id: %v", bad)
	}
	if _, ok := bad["latency_ms"].(float64); !ok {
		t.Errorf("the line has no latency_ms: %v", bad)
	}
	if _, ok := bad["tenant"]; ok {
		t.Errorf("no tenant is known on this route: %v", bad)
	}
	if last := reqs[len(reqs)-1]; last["route"] != "unmatched" || last["status"] != float64(404) {
		t.Errorf("an unknown path is logged as route unmatched, never the raw path: %v", last)
	}
}

// TestAccessLog_EveryEnvelopeRefusal: a refused envelope answers 200
// (/v1/check) or 202 (/v1/log), and every one of them is written, at INFO,
// with the raw code, its reason, the tenant and the route; the record never
// holds the envelope. Refusals are not sampled successes: they do not move
// the success counter, so the other successes stay sampled one in
// AccessLogSampleEvery.
func TestAccessLog_EveryEnvelopeRefusal(t *testing.T) {
	logs := captureLogs(t)
	key := testAPIKey("access-refusal")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{hashOf(key): keyRow("k1", "acme", nil)}}
	r := accessRouter(keys)
	const refusals = 150
	const env = "sgo1.ZW52ZWxvcGUtYm9keS1mb3ItdGhlLWxvZw"
	const body = `{"user_id":"u-1","envelope":"` + env + `"}`

	send(r, http.MethodGet, "/ok", "", "") // the first success: logged
	for i := 0; i < refusals; i++ {
		path := "/v1/check"
		if i%2 == 1 {
			path = "/v1/log"
		}
		if rec := send(r, http.MethodPost, path, "Bearer "+key, body); rec.Code >= http.StatusBadRequest {
			t.Fatalf("%s answered %d", path, rec.Code)
		}
	}
	for i := 0; i < AccessLogSampleEvery-1; i++ {
		send(r, http.MethodGet, "/ok", "", "") // successes 2..100: none logged
	}

	var refused, ok int
	for _, rec := range logs.requests(t) {
		if rec["route"] == "/ok" {
			ok++
			continue
		}
		refused++
		want := map[string]any{
			"level": "INFO", "listener": "data", "tenant": "acme", "method": "POST",
			"envelope_error": "ENVELOPE_MISSING", "envelope_reason": "missing",
		}
		if rec["route"] == "/v1/check" {
			want["status"] = float64(http.StatusOK)
		} else {
			want["route"], want["status"] = "/v1/log", float64(http.StatusAccepted)
		}
		for k, v := range want {
			if rec[k] != v {
				t.Errorf("a refusal record has %s=%v, want %v: %v", k, rec[k], v, rec)
			}
		}
	}
	if refused != refusals {
		t.Errorf("%d refusal records for %d refused envelopes, want one each", refused, refusals)
	}
	if ok != 1 {
		t.Errorf("%d success records for %d successes, want 1: the refusals moved the success counter", ok, AccessLogSampleEvery)
	}
	send(r, http.MethodGet, "/ok", "", "") // the 101st success: logged
	if got := len(logs.requests(t)); got != refusals+2 {
		t.Errorf("%d records after the 101st success, want %d", got, refusals+2)
	}
	if out := logs.text(); strings.Contains(out, env) || strings.Contains(out, env[5:30]) || strings.Contains(out, key) {
		t.Errorf("a record holds the envelope or the key: %s", out)
	}
}

// TestRecovery_LogsAndAnswers500: a panic is answered 500 INTERNAL_ERROR
// with the request id, logged at ERROR with the panic and the stack, and
// its access-log line is written at ERROR.
func TestRecovery_LogsAndAnswers500(t *testing.T) {
	logs := captureLogs(t)
	rec := send(accessRouter(&fakeKeys{}), http.MethodGet, "/boom", "", "")
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusInternalServerError ||
		resp.Error == nil || resp.Error.Code != CodeInternalError || resp.Error.RequestID == "" {
		t.Fatalf("a panic answered %d %s", rec.Code, rec.Body.String())
	}
	var panicked, accessed bool
	for _, r := range logs.records(t) {
		switch r["msg"] {
		case "panic in a request handler":
			panicked = r["level"] == "ERROR" && r["panic"] == "a handler bug" &&
				strings.Contains(r["stack"].(string), "goroutine") && r["route"] == "/boom"
		case "request":
			accessed = r["level"] == "ERROR" && r["status"] == float64(500) && r["code"] == CodeInternalError
		}
	}
	if !panicked || !accessed {
		t.Errorf("panic logged %v, access line %v: %s", panicked, accessed, logs.text())
	}
}

// TestAccessLog_Tenant: the data plane's line names the API key's tenant,
// the admin plane's a valid :tenant path parameter; an invalid parameter is
// left out. Attributes added with AddLogAttrs are on the line.
func TestAccessLog_Tenant(t *testing.T) {
	logs := captureLogs(t)
	key := testAPIKey("access-tenant")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{hashOf(key): keyRow("k1", "acme", nil)}}
	r := accessRouter(keys)
	send(r, http.MethodPost, "/v1/check", "Bearer "+key, `{}`)
	send(r, http.MethodGet, "/admin/v1/tenants/globex", "", "")
	send(r, http.MethodGet, "/admin/v1/tenants/not%20valid", "", "")
	reqs := logs.requests(t)
	if len(reqs) != 3 {
		t.Fatalf("%d lines, want 3: %s", len(reqs), logs.text())
	}
	if reqs[0]["tenant"] != "acme" || reqs[0]["envelope_error"] != "ENVELOPE_MISSING" || reqs[0]["route"] != "/v1/check" {
		t.Errorf("the data-plane line: %v", reqs[0])
	}
	if reqs[1]["tenant"] != "globex" || reqs[1]["route"] != "/admin/v1/tenants/:tenant" {
		t.Errorf("the admin line: %v", reqs[1])
	}
	if _, ok := reqs[2]["tenant"]; ok {
		t.Errorf("an invalid tenant id is not logged: %v", reqs[2])
	}
}

// TestAccessLog_NeverWritesSecrets: across accepted and refused API keys,
// an admin token, a request body with device values and an id in the query
// string, no log line at any level holds the Authorization value, any part
// of the credentials, the body or the query; the refusal reasons are there.
func TestAccessLog_NeverWritesSecrets(t *testing.T) {
	logs := captureLogs(t)
	key, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	other, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{
		hashOf(key):     keyRow("k1", "acme", nil),
		hashOf(revoked): keyRow("k2", "acme", func(kt *storage.KeyTenant) { kt.Key.Status = "revoked" }),
	}}
	r := accessRouter(keys)
	admin := gin.New()
	admin.Use(RequestID(), AccessLog("admin"), Recovery())
	admin.GET("/admin/v1/status", AdminAuth(token), func(c *gin.Context) { c.Status(http.StatusOK) })

	const body = `{"user_id":"user-4f2a","ip":"198.51.100.23","envelope":"sgo1.ZmluZ2VycHJpbnQ","custom":{"plan":"gold-tier"}}`
	for _, auth := range []string{
		"Bearer " + key, "Bearer " + revoked, "Bearer " + otherLastChar(key), "Basic " + key,
		"Bearer " + token, "Bearer sgk_short", "",
	} {
		send(r, http.MethodPost, "/v1/check?user=user-4f2a", auth, body)
	}
	for _, auth := range []string{"Bearer " + token, "Bearer " + key, "Bearer " + otherLastChar(token), "Bearer " + other} {
		send(admin, http.MethodGet, "/admin/v1/status?user=user-4f2a", auth, "")
	}

	out := logs.text()
	if !strings.Contains(out, `"reason":"the API key is revoked"`) || !strings.Contains(out, `"reason":"no Authorization header"`) ||
		!strings.Contains(out, `"reason":"not this deployment's admin token"`) {
		t.Fatalf("the refusal reasons are missing: %s", out)
	}
	for _, secret := range []string{key, revoked, token, other, key[4:20], token[4:20], other[4:20], revoked[len(revoked)-16:],
		hashOf(key), "user-4f2a", "198.51.100.23", "sgo1.ZmluZ2VycHJpbnQ", "gold-tier"} {
		if strings.Contains(out, secret) {
			t.Errorf("a log line holds %q", secret)
		}
	}
}

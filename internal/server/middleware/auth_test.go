package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/storage"
)

// fakeKeys is the lookup each test fills: keys by hash, or one error for
// every lookup; it counts the lookups.
type fakeKeys struct {
	byHash  map[string]*storage.KeyTenant
	err     error
	lookups int
}

func (f *fakeKeys) FindWithTenant(_ context.Context, keyHash string) (*storage.KeyTenant, error) {
	f.lookups++
	if f.err != nil {
		return nil, f.err
	}
	kt, ok := f.byHash[keyHash]
	if !ok {
		return nil, storage.ErrAPIKeyNotFound
	}
	return kt, nil
}

// hashOf is the stored hash of a key, written out independently of
// credential.Hash.
func hashOf(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// testAPIKey is a well-formed API key derived from label, written out
// independently of internal/core/credential: sgk_ and the base64url of
// SHA-256(label) followed by its CRC32-IEEE, big-endian.
func testAPIKey(label string) string {
	sum := sha256.Sum256([]byte(label))
	raw := binary.BigEndian.AppendUint32(sum[:], crc32.ChecksumIEEE(sum[:]))
	return "sgk_" + base64.RawURLEncoding.EncodeToString(raw)
}

// otherLastChar breaks the checksum (CRC32 detects every change of one
// character).
func otherLastChar(key string) string {
	last := byte('x')
	if key[len(key)-1] == last {
		last = 'y'
	}
	return key[:len(key)-1] + string(last)
}

// keyRow is a stored key of tenant with its tenant row.
func keyRow(id, tenant string, mod func(*storage.KeyTenant)) *storage.KeyTenant {
	kt := &storage.KeyTenant{
		Key: model.APIKey{ID: id, TenantID: tenant, Status: "active"},
		Tenant: model.Tenant{ID: tenant, CollectorID: "cid-" + tenant,
			InvalidEnvelopeAction: rule.ActionDryRunBlock},
	}
	if mod != nil {
		mod(kt)
	}
	return kt
}

// probe runs one POST /v1/check through RequestID and the auth on the given
// clock, with a handler that echoes the caller; it checks the answer
// against the API document when it is a refusal (the handler's 200 is a
// stand-in, not the route's answer).
func probe(t *testing.T, keys KeyLookup, now func() time.Time, header string) (*httptest.ResponseRecorder, Caller) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID())
	var got Caller
	r.POST("/v1/check", apiKeyAuth(keys, now), func(c *gin.Context) {
		got, _ = CallerFrom(c)
		c.Status(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/check", nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		apitest.Validate(t, req, rec)
	}
	return rec, got
}

// errorOf decodes the error body of a refusal.
func errorOf(t *testing.T, rec *httptest.ResponseRecorder) ErrorBody {
	t.Helper()
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error == nil {
		t.Fatalf("not an error body: %v (%s)", err, rec.Body.String())
	}
	return *resp.Error
}

// TestAPIKeyAuth: a well-formed, active, unexpired key of a live tenant
// passes with its tenant's collector id and invalid_envelope_action in the
// Caller; every other bearer is the same 401 UNAUTHORIZED, with the format
// hint exactly for the values credential.Check refuses.
func TestAPIKeyAuth(t *testing.T) {
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	active, revoked, expired, later, gone := testAPIKey("active"), testAPIKey("revoked"), testAPIKey("expired"), testAPIKey("later"), testAPIKey("gone")
	body := strings.TrimPrefix(active, "sgk_")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{
		hashOf(active): keyRow("key-1", "tenant-a", func(kt *storage.KeyTenant) {
			kt.Tenant.InvalidEnvelopeAction = rule.ActionBlock
		}),
		hashOf(revoked): keyRow("key-2", "tenant-b", func(kt *storage.KeyTenant) {
			kt.Key.Status, kt.Key.RevokedAt = "revoked", &past
		}),
		hashOf(expired): keyRow("key-3", "tenant-c", func(kt *storage.KeyTenant) { kt.Key.ExpiresAt = &past }),
		hashOf(later):   keyRow("key-4", "tenant-d", func(kt *storage.KeyTenant) { kt.Key.ExpiresAt = &future }),
		hashOf(gone):    keyRow("key-5", "tenant-e", func(kt *storage.KeyTenant) { kt.Tenant.DeletedAt = &past }),
	}}

	for _, tc := range []struct {
		name, header string
		caller       *Caller // nil: refused
		hint         bool
	}{
		{"active key", "Bearer " + active, &Caller{APIKeyID: "key-1", TenantID: "tenant-a", CollectorID: "cid-tenant-a", InvalidEnvelopeAction: rule.ActionBlock}, false},
		{"key with a future expiry", "Bearer " + later, &Caller{APIKeyID: "key-4", TenantID: "tenant-d", CollectorID: "cid-tenant-d", InvalidEnvelopeAction: rule.ActionDryRunBlock}, false},
		{"no header", "", nil, false},
		{"basic scheme", "Basic " + active, nil, false},
		{"lower-case bearer", "bearer " + active, nil, false},
		{"unknown key", "Bearer " + testAPIKey("nobody"), nil, false},
		{"revoked key", "Bearer " + revoked, nil, false},
		{"expired key", "Bearer " + expired, nil, false},
		{"deleted tenant", "Bearer " + gone, nil, false},
		{"another prefix", "Bearer pk_" + body, nil, true},
		{"prefix only", "Bearer sgk_", nil, true},
		{"truncated", "Bearer " + active[:len(active)-1], nil, true},
		{"bad checksum", "Bearer " + otherLastChar(active), nil, true},
		{"admin token", "Bearer sga_" + body, nil, true},
		{"documented example", "Bearer " + credential.Example(credential.APIKey), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, got := probe(t, keys, time.Now, tc.header)
			if tc.caller != nil {
				if rec.Code != http.StatusNoContent || got != *tc.caller {
					t.Fatalf("status %d, caller %+v; want it through as %+v", rec.Code, got, *tc.caller)
				}
				return
			}
			want := MsgInvalidAPIKey
			if tc.hint {
				want = MsgExpectedAPIKey
			}
			if e := errorOf(t, rec); rec.Code != http.StatusUnauthorized || e.Code != CodeUnauthorized || e.Message != want {
				t.Errorf("status %d, error %+v; want 401 UNAUTHORIZED %q", rec.Code, e, want)
			}
		})
	}
}

// TestAPIKeyAuth_OneAnswerForEveryRefusal: the refusals that are not
// format failures answer byte for byte the same body (a fixed request id),
// so no answer tells an unknown key from a revoked or expired one or from a
// deleted tenant.
func TestAPIKeyAuth_OneAnswerForEveryRefusal(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	revoked, expired, gone := testAPIKey("r"), testAPIKey("e"), testAPIKey("g")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{
		hashOf(revoked): keyRow("k1", "a", func(kt *storage.KeyTenant) { kt.Key.Status = "revoked"; kt.Key.RevokedAt = &past }),
		hashOf(expired): keyRow("k2", "a", func(kt *storage.KeyTenant) { kt.Key.ExpiresAt = &past }),
		hashOf(gone):    keyRow("k3", "a", func(kt *storage.KeyTenant) { kt.Tenant.DeletedAt = &past }),
	}}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID())
	r.POST("/v1/check", APIKeyAuth(keys), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	var first string
	for _, bearer := range []string{testAPIKey("unknown"), revoked, expired, gone} {
		req := httptest.NewRequest(http.MethodPost, "/v1/check", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set(RequestIDHeader, "req-fixed")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		apitest.Validate(t, req, rec)
		if first == "" {
			first = rec.Body.String()
		}
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != first {
			t.Errorf("bearer %.12s…: %d %s, want the one 401 body %s", bearer, rec.Code, rec.Body.String(), first)
		}
	}
}

// TestAPIKeyAuth_LookupErrorFailsClosed: a lookup failure other than "not
// found" is 500 INTERNAL_ERROR, never a pass.
func TestAPIKeyAuth_LookupErrorFailsClosed(t *testing.T) {
	keys := &fakeKeys{err: errors.New("connection refused")}
	rec, _ := probe(t, keys, time.Now, "Bearer "+testAPIKey("any"))
	if e := errorOf(t, rec); rec.Code != http.StatusInternalServerError || e.Code != CodeInternalError {
		t.Fatalf("status %d, error %+v; want 500 INTERNAL_ERROR", rec.Code, e)
	}
	if strings.Contains(rec.Body.String(), "connection refused") {
		t.Error("the lookup error reached the answer")
	}
}

// stalledKeys is a lookup that never answers on its own, like a Postgres
// that accepts the query and stalls: as pgx does, it returns its context's
// error when the context ends. release ends it anyway, so a lookup without
// a deadline cannot hang the test. It records the deadline it was given.
type stalledKeys struct {
	release time.Duration

	mu          sync.Mutex
	hasDeadline bool
	budget      time.Duration // the time left to the deadline at the call
}

func (s *stalledKeys) FindWithTenant(ctx context.Context, _ string) (*storage.KeyTenant, error) {
	deadline, ok := ctx.Deadline()
	s.mu.Lock()
	s.hasDeadline = ok
	if ok {
		s.budget = time.Until(deadline)
	}
	s.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(s.release):
		return nil, errors.New("the stalled lookup was released by the test")
	}
}

// TestAPIKeyAuth_StalledLookupFailsClosedAtTheDeadline: a lookup that does
// not answer is cut off 1 s after it began and answers 500 INTERNAL_ERROR,
// well inside the clients' 3 s timeout, never a pass. The request context
// is still live, so it is a server error: logged at ERROR as "api key
// lookup failed", with an ERROR access record.
func TestAPIKeyAuth_StalledLookupFailsClosedAtTheDeadline(t *testing.T) {
	const deadline = time.Second // the documented bound of one key lookup
	logs := captureLogs(t)
	keys := &stalledKeys{release: 5 * time.Second}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID(), AccessLog("data"))
	reached := false
	r.POST("/v1/check", APIKeyAuth(keys), func(c *gin.Context) { reached = true })
	req := httptest.NewRequest(http.MethodPost, "/v1/check", nil)
	req.Header.Set("Authorization", "Bearer "+testAPIKey("stalled"))
	rec := httptest.NewRecorder()

	start := time.Now()
	r.ServeHTTP(rec, req)
	took := time.Since(start)

	if reached {
		t.Fatal("a stalled lookup reached the handler")
	}
	if e := errorOf(t, rec); rec.Code != http.StatusInternalServerError || e.Code != CodeInternalError {
		t.Fatalf("status %d, error %+v; want 500 INTERNAL_ERROR", rec.Code, e)
	}
	apitest.Validate(t, req, rec)
	if took < deadline-50*time.Millisecond || took > deadline+500*time.Millisecond {
		t.Errorf("a lookup that never answers was answered after %s, want about %s", took, deadline)
	}
	keys.mu.Lock()
	hasDeadline, budget := keys.hasDeadline, keys.budget
	keys.mu.Unlock()
	if !hasDeadline || budget <= deadline-100*time.Millisecond || budget > deadline {
		t.Errorf("the lookup's context: deadline set %v, %s left at the call; want %s", hasDeadline, budget, deadline)
	}
	levels := map[string]any{}
	for _, rec := range logs.records(t) {
		levels[rec["msg"].(string)] = rec["level"]
	}
	if levels["api key lookup failed"] != "ERROR" || levels["request"] != "ERROR" || levels["request cancelled during the key lookup"] != nil {
		t.Errorf("a stalled lookup logged %v, want the ERROR lookup failure and an ERROR access record", levels)
	}
}

// TestAPIKeyAuth_CancelledLookupIsNoServerError: a lookup that fails
// because the request context had already ended (the client hung up, the
// server is stopping) still aborts the request, and is logged at INFO as
// "request cancelled during the key lookup", with an INFO access record;
// the same failure on a live context is the ERROR "api key lookup failed"
// with an ERROR access record.
func TestAPIKeyAuth_CancelledLookupIsNoServerError(t *testing.T) {
	logs := captureLogs(t)
	r := gin.New()
	r.Use(RequestID(), AccessLog("data"))
	reached := false
	r.POST("/v1/check", APIKeyAuth(&fakeKeys{err: context.Canceled}), func(c *gin.Context) { reached = true })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/v1/check", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+testAPIKey("gone"))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if reached || rec.Code != http.StatusInternalServerError {
		t.Fatalf("a cancelled lookup: handler reached %v, status %d", reached, rec.Code)
	}
	var cancelled, access map[string]any
	for _, rec := range logs.records(t) {
		switch rec["msg"] {
		case "request cancelled during the key lookup":
			cancelled = rec
		case "request":
			access = rec
		case "api key lookup failed":
			t.Errorf("a cancelled lookup was logged as a server error: %v", rec)
		}
	}
	if cancelled == nil || cancelled["level"] != "INFO" || cancelled["route"] != "/v1/check" {
		t.Errorf("the cancellation line %v", cancelled)
	}
	if access == nil || access["level"] != "INFO" || access["status"] != float64(500) || access["reason"] != "request cancelled during the key lookup" {
		t.Errorf("the access record %v", access)
	}

	logs = captureLogs(t)
	r = gin.New()
	r.Use(RequestID(), AccessLog("data"))
	r.POST("/v1/check", APIKeyAuth(&fakeKeys{err: errors.New("connection refused")}), func(c *gin.Context) {})
	req = httptest.NewRequest(http.MethodPost, "/v1/check", nil)
	req.Header.Set("Authorization", "Bearer "+testAPIKey("live"))
	r.ServeHTTP(httptest.NewRecorder(), req)
	levels := map[string]any{}
	for _, rec := range logs.records(t) {
		levels[rec["msg"].(string)] = rec["level"]
	}
	if levels["api key lookup failed"] != "ERROR" || levels["request"] != "ERROR" || levels["request cancelled during the key lookup"] != nil {
		t.Errorf("a live lookup failure logged %v", levels)
	}
}

// TestAPIKeyAuth_MalformedKeyNeverLooksUp: a value credential.Check refuses
// gets the format hint without a lookup, even when its hash is stored.
func TestAPIKeyAuth_MalformedKeyNeverLooksUp(t *testing.T) {
	key := testAPIKey("malformed")
	body := strings.TrimPrefix(key, "sgk_")
	zero := make([]byte, 32)
	for name, bearer := range map[string]string{
		"pk_ prefix":           "pk_" + body,
		"upper-case prefix":    "SGK_" + body,
		"padded":               key + "=",
		"bad character":        "sgk_" + body[:len(body)-1] + "+",
		"too long":             key + "A",
		"too short":            key[:len(key)-1],
		"bad checksum":         otherLastChar(key),
		"43 characters":        "sgk_" + body[:43],
		"admin token":          "sga_" + body,
		"documented example":   credential.Example(credential.APIKey),
		"example admin token":  credential.Example(credential.AdminToken),
		"placeholder all zero": "sgk_" + base64.RawURLEncoding.EncodeToString(binary.BigEndian.AppendUint32(zero, crc32.ChecksumIEEE(zero))),
	} {
		t.Run(name, func(t *testing.T) {
			keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{hashOf(bearer): keyRow("planted", "acme", nil)}}
			rec, _ := probe(t, keys, time.Now, "Bearer "+bearer)
			if rec.Code != http.StatusUnauthorized || keys.lookups != 0 || errorOf(t, rec).Message != MsgExpectedAPIKey {
				t.Errorf("status %d, %d lookups, message %q; want 401 with the hint and no lookup", rec.Code, keys.lookups, errorOf(t, rec).Message)
			}
		})
	}
}

// TestAPIKeyAuth_ExpiryBoundary: on an injected clock a key passes up to
// the instant before its expires_at and is refused from that instant on.
func TestAPIKeyAuth_ExpiryBoundary(t *testing.T) {
	expires := time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
	key := testAPIKey("expiry-boundary")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{
		hashOf(key): keyRow("k-exp", "acme", func(kt *storage.KeyTenant) { kt.Key.ExpiresAt = &expires }),
	}}
	for _, tc := range []struct {
		now  time.Time
		want int
	}{
		{expires.Add(-time.Hour), http.StatusNoContent},
		{expires.Add(-time.Nanosecond), http.StatusNoContent},
		{expires, http.StatusUnauthorized},
		{expires.Add(time.Second), http.StatusUnauthorized},
	} {
		now := tc.now
		if rec, _ := probe(t, keys, func() time.Time { return now }, "Bearer "+key); rec.Code != tc.want {
			t.Errorf("now = expires_at + (%s): status %d, want %d", tc.now.Sub(expires), rec.Code, tc.want)
		}
	}
}

// TestAPIKeyAuth_UsesTheStoredHash: the lookup key is credential.Hash of
// the whole bearer value, the form the admin create stores.
func TestAPIKeyAuth_UsesTheStoredHash(t *testing.T) {
	key := testAPIKey("hash")
	if credential.Hash(key) != hashOf(key) {
		t.Fatal("credential.Hash is not the hex SHA-256 of the key")
	}
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{credential.Hash(key): keyRow("k", "acme", nil)}}
	if rec, got := probe(t, keys, time.Now, "Bearer "+key); rec.Code != http.StatusNoContent || got.APIKeyID != "k" {
		t.Errorf("status %d, caller %+v", rec.Code, got)
	}
}

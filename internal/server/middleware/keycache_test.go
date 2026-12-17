package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/storage"
)

// testClock is a clock a test moves by hand; the cache and APIKeyAuth read
// it.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// lookupCounts reads api_key_lookups_total by result.
func lookupCounts() map[string]uint64 {
	m := map[string]uint64{}
	for _, r := range LookupResults() {
		m[r] = obs.M.APIKeyLookups.Get(r)
	}
	return m
}

// countedSince is what api_key_lookups_total counted since before, by
// result, without the results that did not move.
func countedSince(before map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for r, v := range lookupCounts() {
		if d := v - before[r]; d != 0 {
			out[r] = d
		}
	}
	return out
}

// assertCounted checks what api_key_lookups_total counted since before.
func assertCounted(t *testing.T, before map[string]uint64, want map[string]uint64) {
	t.Helper()
	got := countedSince(before)
	if len(got) != len(want) {
		t.Errorf("api_key_lookups_total moved by %v, want %v", got, want)
		return
	}
	for r, n := range want {
		if got[r] != n {
			t.Errorf("api_key_lookups_total moved by %v, want %v", got, want)
			return
		}
	}
}

// cached reports whether the cache holds a row for the key.
func (c *KeyCache) cached(raw string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.entries[hashOf(raw)]
	return ok
}

// TestKeyCache_AFreshKeyAnswersWithoutALookup: the first call reads the
// key, the calls of the next 30 s answer from the cache with the same
// caller, and the first call at 30 s reads it again.
func TestKeyCache_AFreshKeyAnswersWithoutALookup(t *testing.T) {
	clk := newTestClock()
	key := testAPIKey("fresh")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-fresh", "acme", nil)}}
	cache := newKeyCache(keys, KeyCacheFresh, 4, clk.now)
	want := Caller{APIKeyID: "k-fresh", TenantID: "acme", CollectorID: "cid-acme", InvalidEnvelopeAction: "dry_run_block"}

	for _, step := range []struct {
		advance time.Duration
		reads   int
		result  string
	}{
		{0, 1, LookupMiss},
		{29 * time.Second, 1, LookupHit},
		{time.Second - time.Nanosecond, 1, LookupHit},
		{time.Nanosecond, 2, LookupRefresh}, // 30 s after the first read
		{29 * time.Second, 2, LookupHit},
	} {
		clk.add(step.advance)
		before := lookupCounts()
		rec, got := probe(t, cache, clk.now, "Bearer "+key)
		if rec.Code != http.StatusNoContent || got != want {
			t.Fatalf("status %d, caller %+v; want it through as %+v", rec.Code, got, want)
		}
		if keys.lookups != step.reads {
			t.Errorf("after %s more: %d reads, want %d", step.advance, keys.lookups, step.reads)
		}
		assertCounted(t, before, map[string]uint64{step.result: 1})
	}
}

// TestKeyCache_ChecksRunOnEveryCachedRow: a revoked key, an expired key and
// a key of a deleted tenant are cached like any other row, and every call
// still checks the row: they get the one 401 body, byte for byte, from the
// cache as on their first read, with no second read; a cached key is
// refused from the instant of its expires_at on, without a read.
func TestKeyCache_ChecksRunOnEveryCachedRow(t *testing.T) {
	clk := newTestClock()
	past, expiresAt := clk.now().Add(-time.Hour), clk.now().Add(20*time.Second)
	revoked, expired, gone, expiring := testAPIKey("c-r"), testAPIKey("c-e"), testAPIKey("c-g"), testAPIKey("c-x")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{
		hashOf(revoked):  keyRow("k1", "a", func(kt *storage.KeyTenant) { kt.Key.Status = "revoked"; kt.Key.RevokedAt = &past }),
		hashOf(expired):  keyRow("k2", "a", func(kt *storage.KeyTenant) { kt.Key.ExpiresAt = &past }),
		hashOf(gone):     keyRow("k3", "a", func(kt *storage.KeyTenant) { kt.Tenant.DeletedAt = &past }),
		hashOf(expiring): keyRow("k4", "a", func(kt *storage.KeyTenant) { kt.Key.ExpiresAt = &expiresAt }),
	}}
	cache := newKeyCache(keys, KeyCacheFresh, 4, clk.now)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID())
	r.POST("/v1/check", apiKeyAuth(cache, clk.now), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	call := func(bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/check", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set(RequestIDHeader, "req-fixed")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			apitest.Validate(t, req, rec)
		}
		return rec
	}

	first := call(testAPIKey("unknown")).Body.String()
	for pass := 1; pass <= 2; pass++ {
		for _, bearer := range []string{revoked, expired, gone} {
			if rec := call(bearer); rec.Code != http.StatusUnauthorized || rec.Body.String() != first {
				t.Errorf("pass %d, bearer %.12s…: %d %s, want the one 401 body %s", pass, bearer, rec.Code, rec.Body.String(), first)
			}
			if !cache.cached(bearer) {
				t.Errorf("pass %d: the refused row of %.12s… is not cached", pass, bearer)
			}
		}
		clk.add(10 * time.Second)
	}
	if keys.lookups != 4 {
		t.Errorf("%d reads, want 4: the unknown key and each refused key once", keys.lookups)
	}

	// The expiry is checked on the cached row: the key passes until the
	// instant before its expires_at and is refused from that instant on.
	clk.add(-20 * time.Second)
	if rec := call(expiring); rec.Code != http.StatusNoContent {
		t.Fatalf("a key 20 s before its expiry: %d", rec.Code)
	}
	clk.add(20*time.Second - time.Nanosecond)
	if rec := call(expiring); rec.Code != http.StatusNoContent {
		t.Errorf("a cached key 1 ns before its expiry: %d, want it through", rec.Code)
	}
	clk.add(time.Nanosecond)
	if rec := call(expiring); rec.Code != http.StatusUnauthorized || rec.Body.String() != first {
		t.Errorf("a cached key at its expiry: %d %s, want the one 401", rec.Code, rec.Body.String())
	}
	if keys.lookups != 5 {
		t.Errorf("%d reads, want 5: the expiring key was read once", keys.lookups)
	}
}

// TestKeyCache_AFailedRefreshAnswersFromTheCacheForFiveMinutes: a key read
// once, whose refresh then fails, still gets its verdict (204 here) up to
// 5 minutes after Postgres last returned it, each failed refresh logged at
// WARN and each answer counted as stale; from 5 minutes on the call fails
// closed (500) as an uncached one does, and once Postgres answers again the
// key is fresh. A key that was never read gets 500 meanwhile.
func TestKeyCache_AFailedRefreshAnswersFromTheCacheForFiveMinutes(t *testing.T) {
	clk := newTestClock()
	t0 := clk.now()
	key := testAPIKey("stale")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-stale", "acme", nil)}}
	cache := newKeyCache(keys, KeyCacheFresh, 4, clk.now)
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusNoContent {
		t.Fatalf("first call: %d", rec.Code)
	}

	keys.err = errors.New("dial tcp: connection refused")
	for _, at := range []time.Duration{31 * time.Second, 4 * time.Minute, KeyCacheStale - time.Nanosecond} {
		clk.set(t0.Add(at))
		logs := captureLogs(t)
		before := lookupCounts()
		rec, got := probe(t, cache, clk.now, "Bearer "+key)
		if rec.Code != http.StatusNoContent || got.APIKeyID != "k-stale" {
			t.Fatalf("%s after the read, Postgres failing: status %d, caller %+v; want the cached key through", at, rec.Code, got)
		}
		assertCounted(t, before, map[string]uint64{LookupStale: 1})
		var warn map[string]any
		for _, r := range logs.records(t) {
			if r["msg"] == "api key refresh failed; the cached key answers" {
				warn = r
			}
		}
		if warn == nil || warn["level"] != "WARN" || warn["key_id"] != "k-stale" || warn["tenant"] != "acme" ||
			!strings.Contains(warn["err"].(string), "connection refused") {
			t.Errorf("%s: the stale answer's log record %v", at, warn)
		}
	}

	clk.set(t0.Add(KeyCacheStale))
	before := lookupCounts()
	rec, _ := probe(t, cache, clk.now, "Bearer "+key)
	if e := errorOf(t, rec); rec.Code != http.StatusInternalServerError || e.Code != CodeInternalError {
		t.Errorf("5 minutes after the read, Postgres failing: status %d, error %+v; want 500 INTERNAL_ERROR", rec.Code, e)
	}
	assertCounted(t, before, map[string]uint64{LookupError: 1})
	before = lookupCounts()
	if rec, _ := probe(t, cache, clk.now, "Bearer "+testAPIKey("never read")); rec.Code != http.StatusInternalServerError {
		t.Errorf("a key never read, Postgres failing: status %d, want 500", rec.Code)
	}
	assertCounted(t, before, map[string]uint64{LookupError: 1})

	keys.err = nil
	before = lookupCounts()
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusNoContent {
		t.Errorf("Postgres answering again: status %d", rec.Code)
	}
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusNoContent {
		t.Errorf("the next call: status %d", rec.Code)
	}
	assertCounted(t, before, map[string]uint64{LookupRefresh: 1, LookupHit: 1})
}

// TestKeyCache_StalledRefreshAnswersAtTheDeadline: a refresh Postgres does
// not answer is cut off at the lookup's 1 s deadline, and the cached key
// then answers; a key that was never read gets 500 at the same deadline.
func TestKeyCache_StalledRefreshAnswersAtTheDeadline(t *testing.T) {
	const deadline = time.Second // the documented bound of one key lookup
	clk := newTestClock()
	key := testAPIKey("stalled refresh")
	keys := &switchKeys{rows: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-st", "acme", nil)}}
	cache := newKeyCache(keys, KeyCacheFresh, 4, clk.now)
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusNoContent {
		t.Fatalf("first call: %d", rec.Code)
	}
	keys.stall(true)
	clk.add(KeyCacheFresh)
	for _, tc := range []struct {
		bearer string
		want   int
	}{
		{key, http.StatusNoContent},
		{testAPIKey("not cached"), http.StatusInternalServerError},
	} {
		start := time.Now()
		rec, _ := probe(t, cache, clk.now, "Bearer "+tc.bearer)
		took := time.Since(start)
		if rec.Code != tc.want {
			t.Errorf("%.12s…: status %d, want %d", tc.bearer, rec.Code, tc.want)
		}
		if took < deadline-50*time.Millisecond || took > deadline+500*time.Millisecond {
			t.Errorf("%.12s…: answered after %s, want about %s", tc.bearer, took, deadline)
		}
	}
}

// TestKeyCache_LookupErrorWithAnEmptyCacheFailsClosed: with nothing cached,
// a lookup failure is 500 INTERNAL_ERROR, never a pass, and the error does
// not reach the answer.
func TestKeyCache_LookupErrorWithAnEmptyCacheFailsClosed(t *testing.T) {
	cache := NewKeyCache(&fakeKeys{err: errors.New("connection refused")}, KeyCacheFresh, 4)
	before := lookupCounts()
	rec, _ := probe(t, cache, time.Now, "Bearer "+testAPIKey("any"))
	if e := errorOf(t, rec); rec.Code != http.StatusInternalServerError || e.Code != CodeInternalError {
		t.Fatalf("status %d, error %+v; want 500 INTERNAL_ERROR", rec.Code, e)
	}
	if strings.Contains(rec.Body.String(), "connection refused") {
		t.Error("the lookup error reached the answer")
	}
	assertCounted(t, before, map[string]uint64{LookupError: 1})
}

// TestKeyCache_CancelledRequestIsNoServerError: a request whose context
// had ended before its lookup answered still aborts, logged at INFO as
// "request cancelled during the key lookup"; it is answered from no cached
// row and counted nowhere. The reads those requests started go on in the
// background, as a shared read does; the test waits for them to end, so
// none outlives it.
func TestKeyCache_CancelledRequestIsNoServerError(t *testing.T) {
	clk := newTestClock()
	key := testAPIKey("cancelled")
	release := make(chan struct{})
	keys := &switchKeys{rows: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-c", "acme", nil)}, release: release}
	cache := newKeyCache(keys, KeyCacheFresh, 4, clk.now)
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusNoContent {
		t.Fatalf("first call: %d", rec.Code)
	}
	// Postgres does not answer until release closes: the requests below
	// end first.
	keys.stall(true)
	defer func() {
		close(release)
		waitFor(t, "the background reads to end", func() bool { reads, n, _ := keys.counts(); return reads == 3 && n == 0 })
	}()
	clk.add(KeyCacheFresh)
	for _, bearer := range []string{key, testAPIKey("not cached")} {
		logs := captureLogs(t)
		r := gin.New()
		r.Use(RequestID(), AccessLog("data"))
		reached := false
		r.POST("/v1/check", apiKeyAuth(cache, clk.now), func(c *gin.Context) { reached = true })
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest(http.MethodPost, "/v1/check", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+bearer)
		before := lookupCounts()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if reached || rec.Code != http.StatusInternalServerError {
			t.Errorf("%.12s…: handler reached %v, status %d; want the abort", bearer, reached, rec.Code)
		}
		assertCounted(t, before, map[string]uint64{})
		levels := map[string]any{}
		for _, rec := range logs.records(t) {
			levels[rec["msg"].(string)] = rec["level"]
		}
		if levels["request cancelled during the key lookup"] != "INFO" || levels["request"] != "INFO" ||
			levels["api key lookup failed"] != nil {
			t.Errorf("%.12s…: logged %v, want the INFO cancellation and an INFO access record", bearer, levels)
		}
	}
}

// TestKeyCache_AHangUpDoesNotFailTheSharedRead: when the call that started
// a key's read ends (its client hung up) while another call waits for the
// same read, the read goes on: the other call gets the key from that one
// read, and the call that ended is counted nowhere.
func TestKeyCache_AHangUpDoesNotFailTheSharedRead(t *testing.T) {
	captureLogs(t)
	key := testAPIKey("hang-up")
	release := make(chan struct{})
	keys := &switchKeys{rows: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-hang", "acme", nil)}, release: release}
	keys.stall(true)
	cache := NewKeyCache(keys, KeyCacheFresh, 4)
	before := lookupCounts()

	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	first := make(chan int, 1)
	go func() {
		r := gin.New()
		r.Use(RequestID())
		r.POST("/v1/check", APIKeyAuth(cache), func(c *gin.Context) { c.Status(http.StatusNoContent) })
		req := httptest.NewRequest(http.MethodPost, "/v1/check", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+key)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		first <- rec.Code
	}()
	waitFor(t, "the first call's read", func() bool { _, n, _ := keys.counts(); return n == 1 })
	type answer struct {
		code   int
		caller Caller
	}
	joined := make(chan answer, 1)
	go func() {
		rec, got := probe(t, cache, time.Now, "Bearer "+key)
		joined <- answer{rec.Code, got}
	}()
	time.Sleep(50 * time.Millisecond) // the second call joins the read

	hangUp()
	if code := <-first; code != http.StatusInternalServerError {
		t.Errorf("the call that hung up: %d, want the abort (500)", code)
	}
	close(release)
	if got := <-joined; got.code != http.StatusNoContent || got.caller.APIKeyID != "k-hang" {
		t.Errorf("the call that joined the read: status %d, caller %+v; want the key through", got.code, got.caller)
	}
	if reads, _, _ := keys.counts(); reads != 1 {
		t.Errorf("%d reads, want 1: the hang-up must not end the shared read", reads)
	}
	assertCounted(t, before, map[string]uint64{LookupMiss: 1})
}

// TestKeyCache_InvalidateTenantDropsItsKeysAtOnce: a key revoked in
// Postgres still answers from the cache until the cache drops its tenant;
// from then on its next call reads the revoked row (401), while another
// tenant's key keeps answering from the cache.
func TestKeyCache_InvalidateTenantDropsItsKeysAtOnce(t *testing.T) {
	clk := newTestClock()
	acmeKey, globexKey := testAPIKey("inv-acme"), testAPIKey("inv-globex")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{
		hashOf(acmeKey):   keyRow("k-a", "acme", nil),
		hashOf(globexKey): keyRow("k-g", "globex", nil),
	}}
	cache := newKeyCache(keys, KeyCacheFresh, 4, clk.now)
	for _, k := range []string{acmeKey, globexKey} {
		if rec, _ := probe(t, cache, clk.now, "Bearer "+k); rec.Code != http.StatusNoContent {
			t.Fatalf("first call: %d", rec.Code)
		}
	}
	past := clk.now()
	keys.byHash[hashOf(acmeKey)] = keyRow("k-a", "acme", func(kt *storage.KeyTenant) {
		kt.Key.Status, kt.Key.RevokedAt = "revoked", &past
	})
	clk.add(time.Second)
	if rec, _ := probe(t, cache, clk.now, "Bearer "+acmeKey); rec.Code != http.StatusNoContent {
		t.Fatalf("before the invalidation the cached row answers: %d", rec.Code)
	}

	cache.InvalidateTenant("acme")
	if cache.cached(acmeKey) || !cache.cached(globexKey) {
		t.Fatalf("after InvalidateTenant(acme): acme cached %v, globex cached %v; want only globex", cache.cached(acmeKey), cache.cached(globexKey))
	}
	reads := keys.lookups
	if rec, _ := probe(t, cache, clk.now, "Bearer "+acmeKey); rec.Code != http.StatusUnauthorized {
		t.Errorf("the revoked key after the invalidation: %d, want 401", rec.Code)
	}
	if rec, _ := probe(t, cache, clk.now, "Bearer "+globexKey); rec.Code != http.StatusNoContent {
		t.Errorf("another tenant's key: %d, want 204", rec.Code)
	}
	if keys.lookups != reads+1 {
		t.Errorf("%d reads after the invalidation, want 1 (the acme key)", keys.lookups-reads)
	}
}

// switchKeys is a lookup safe for concurrent use: rows by hash, and a
// switch that makes every read stall until its context ends (a Postgres
// that accepts queries and does not answer), or only the reads of hashes
// it holds no row for. It counts the reads, the reads in flight and their
// peak, and each read takes the row as it is when the read begins.
type switchKeys struct {
	mu          sync.Mutex
	rows        map[string]*storage.KeyTenant
	stallAll    bool
	stallAbsent bool
	release     chan struct{} // when set, stalled reads also end when it closes
	reads       int
	inFlight    int
	peak        int
}

func (s *switchKeys) stall(all bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stallAll = all
}

func (s *switchKeys) set(hash string, kt *storage.KeyTenant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[hash] = kt
}

func (s *switchKeys) counts() (reads, inFlight, peak int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads, s.inFlight, s.peak
}

func (s *switchKeys) FindWithTenant(ctx context.Context, keyHash string) (*storage.KeyTenant, error) {
	s.mu.Lock()
	s.reads++
	s.inFlight++
	s.peak = max(s.peak, s.inFlight)
	row, found := s.rows[keyHash]
	var kt storage.KeyTenant
	if found {
		kt = *row
	}
	stall := s.stallAll || (s.stallAbsent && !found)
	release := s.release
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inFlight--
		s.mu.Unlock()
	}()
	if stall {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
		}
	}
	if !found {
		return nil, storage.ErrAPIKeyNotFound
	}
	return &kt, nil
}

// waitFor polls cond for up to 5 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestKeyCache_AReadThatRacesAnInvalidationIsNotKept: a read that began
// before an invalidation returns its row to the calls already waiting for
// it, but the cache does not keep that row, and a call made after the
// invalidation does not join it: it reads the changed row.
func TestKeyCache_AReadThatRacesAnInvalidationIsNotKept(t *testing.T) {
	clk := newTestClock()
	key := testAPIKey("race")
	release := make(chan struct{})
	keys := &switchKeys{rows: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-race", "acme", nil)}, release: release}
	keys.stall(true)
	cache := newKeyCache(keys, KeyCacheFresh, 4, clk.now)

	early := make(chan int, 1)
	go func() {
		rec, _ := probe(t, cache, clk.now, "Bearer "+key)
		early <- rec.Code
	}()
	waitFor(t, "the first read", func() bool { _, n, _ := keys.counts(); return n == 1 })

	// The revoke commits, then the admin plane drops the tenant's keys.
	past := clk.now()
	keys.set(hashOf(key), keyRow("k-race", "acme", func(kt *storage.KeyTenant) {
		kt.Key.Status, kt.Key.RevokedAt = "revoked", &past
	}))
	keys.stall(false)
	cache.InvalidateTenant("acme")
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusUnauthorized {
		t.Errorf("a call after the invalidation: %d, want 401 from its own read", rec.Code)
	}
	close(release)
	if code := <-early; code != http.StatusNoContent {
		t.Errorf("the call that began before the revoke: %d, want the row its read returned (204)", code)
	}
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusUnauthorized {
		t.Errorf("the next call: %d, want 401: the early read's row must not be kept", rec.Code)
	}
	if reads, _, _ := keys.counts(); reads != 2 {
		t.Errorf("%d reads, want 2: the early one and the one after the invalidation", reads)
	}
}

// TestKeyCache_OneReadPerKeyAtATime: the calls for one key that arrive
// while its read runs share that read.
func TestKeyCache_OneReadPerKeyAtATime(t *testing.T) {
	key := testAPIKey("burst")
	release := make(chan struct{})
	keys := &switchKeys{rows: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-burst", "acme", nil)}, release: release}
	keys.stall(true)
	cache := NewKeyCache(keys, KeyCacheFresh, 4)
	const calls = 20
	codes := make(chan int, calls)
	for range calls {
		go func() {
			rec, _ := probe(t, cache, time.Now, "Bearer "+key)
			codes <- rec.Code
		}()
	}
	waitFor(t, "the read", func() bool { _, n, _ := keys.counts(); return n == 1 })
	time.Sleep(50 * time.Millisecond) // the other calls join it meanwhile
	close(release)
	for range calls {
		if code := <-codes; code != http.StatusNoContent {
			t.Errorf("a call: %d, want 204", code)
		}
	}
	if reads, _, _ := keys.counts(); reads != 1 {
		t.Errorf("%d reads for %d concurrent calls of one key, want 1", reads, calls)
	}
}

// TestKeyCache_UncachedReadsAreCapped: a flood of unknown keys against a
// Postgres that does not answer runs at most the cap's reads at once; the
// calls over the cap wait for a slot within the lookup's deadline, then get
// 500 (counted as busy), and every call ends at that deadline. Meanwhile
// the refresh of a cached key takes no slot: it reads at once and gets its
// verdict.
func TestKeyCache_UncachedReadsAreCapped(t *testing.T) {
	const slots, flood = 2, 10
	clk := newTestClock()
	key := testAPIKey("in use")
	keys := &switchKeys{rows: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-use", "acme", nil)}, stallAbsent: true}
	cache := newKeyCache(keys, KeyCacheFresh, slots, clk.now)
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusNoContent {
		t.Fatalf("first call: %d", rec.Code)
	}
	clk.add(KeyCacheFresh) // the key in use needs a refresh

	before := lookupCounts()
	codes := make(chan int, flood)
	start := time.Now()
	for i := range flood {
		go func() {
			rec, _ := probe(t, cache, clk.now, "Bearer "+testAPIKey("unknown "+string(rune('a'+i))))
			codes <- rec.Code
		}()
	}
	waitFor(t, "the slots to fill", func() bool { _, n, _ := keys.counts(); return n == slots })
	time.Sleep(50 * time.Millisecond) // the rest of the flood waits for a slot

	refreshStart := time.Now()
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusNoContent {
		t.Errorf("the key in use during the flood: %d, want 204", rec.Code)
	}
	if took := time.Since(refreshStart); took > 200*time.Millisecond {
		t.Errorf("the refresh of the key in use took %s while the slots were taken: it must not wait for one", took)
	}

	for range flood {
		if code := <-codes; code != http.StatusInternalServerError {
			t.Errorf("a call of the flood: %d, want 500", code)
		}
	}
	if took := time.Since(start); took > KeyLookupTimeout+500*time.Millisecond {
		t.Errorf("the flood took %s, want every call ended at the lookup's deadline", took)
	}
	_, _, peak := keys.counts()
	if peak != slots+1 {
		// The slots' reads, plus the refresh of the key in use.
		t.Errorf("at most %d reads ran at once, want %d (the cap, plus the refresh)", peak, slots+1)
	}
	// A call that never got a slot is busy; one that got a slot freed at
	// the deadline is an error.
	got := countedSince(before)
	if got[LookupRefresh] != 1 || got[LookupBusy] == 0 || got[LookupBusy]+got[LookupError] != flood {
		t.Errorf("api_key_lookups_total moved by %v, want 1 refresh and the %d calls of the flood as busy or error, some busy",
			got, flood)
	}
}

// TestKeyCache_AKeyNoLongerStoredIsDropped: a refresh that finds no row
// drops the cached one: the call gets 401, and the next call reads again.
func TestKeyCache_AKeyNoLongerStoredIsDropped(t *testing.T) {
	clk := newTestClock()
	key := testAPIKey("dropped")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{hashOf(key): keyRow("k-d", "acme", nil)}}
	cache := newKeyCache(keys, KeyCacheFresh, 4, clk.now)
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusNoContent {
		t.Fatalf("first call: %d", rec.Code)
	}
	delete(keys.byHash, hashOf(key))
	clk.add(KeyCacheFresh)
	before := lookupCounts()
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusUnauthorized {
		t.Errorf("the refresh found no row: %d, want 401", rec.Code)
	}
	if cache.cached(key) {
		t.Error("the row Postgres no longer has is still cached")
	}
	if rec, _ := probe(t, cache, clk.now, "Bearer "+key); rec.Code != http.StatusUnauthorized {
		t.Errorf("the next call: %d, want 401", rec.Code)
	}
	assertCounted(t, before, map[string]uint64{LookupRefresh: 1, LookupMiss: 1})
}

// fakeChanges is a KeyChangeSource whose subscriptions the test drives:
// each attempt takes the next outcome of results, and blocks when there is
// none until ctx ends.
type fakeChanges struct {
	mu       sync.Mutex
	results  []changeResult
	attempts int
}

type changeResult struct {
	ch  chan string
	err error
}

func (f *fakeChanges) SubscribeKeysChanged(ctx context.Context) (<-chan string, error) {
	f.mu.Lock()
	f.attempts++
	if len(f.results) == 0 {
		f.mu.Unlock()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r := f.results[0]
	f.results = f.results[1:]
	f.mu.Unlock()
	return r.ch, r.err
}

func (f *fakeChanges) attemptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts
}

// TestKeyCache_FollowDropsTheTenantsOfEachMessage: Follow drops the cached
// keys of the tenant each api_keys_changed message names and ignores a
// message that is not a tenant id; a subscription that fails, or one whose
// channel closes, is logged at WARN and tried again; Follow returns when
// its context ends.
func TestKeyCache_FollowDropsTheTenantsOfEachMessage(t *testing.T) {
	logs := captureLogs(t)
	acmeKey, globexKey := testAPIKey("follow-acme"), testAPIKey("follow-globex")
	keys := &fakeKeys{byHash: map[string]*storage.KeyTenant{
		hashOf(acmeKey):   keyRow("k-a", "acme", nil),
		hashOf(globexKey): keyRow("k-g", "globex", nil),
	}}
	cache := NewKeyCache(keys, KeyCacheFresh, 4)
	cache.retry = 10 * time.Millisecond
	fill := func() {
		for _, k := range []string{acmeKey, globexKey} {
			if rec, _ := probe(t, cache, time.Now, "Bearer "+k); rec.Code != http.StatusNoContent {
				t.Fatalf("a call: %d", rec.Code)
			}
		}
	}
	fill()

	first, second := make(chan string), make(chan string)
	src := &fakeChanges{results: []changeResult{
		{err: errors.New("subscribe to api_keys_changed: not confirmed within 5s")},
		{ch: first},
		{ch: second},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		cache.Follow(ctx, src)
	}()

	first <- "acme"
	first <- "*" // not a tenant id: ignored
	first <- "globex"
	first <- "not a tenant id"
	waitFor(t, "both tenants dropped", func() bool { return !cache.cached(acmeKey) && !cache.cached(globexKey) })
	fill()
	close(first)
	second <- "acme"
	waitFor(t, "acme dropped through the new subscription", func() bool { return !cache.cached(acmeKey) })
	if !cache.cached(globexKey) {
		t.Error("a message for acme dropped globex's key")
	}
	if n := src.attemptCount(); n != 3 {
		t.Errorf("%d subscription attempts, want 3: the failed one, the one that closed, the live one", n)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Follow did not return when its context ended")
	}
	var failed, ended bool
	for _, r := range logs.records(t) {
		msg, _ := r["msg"].(string)
		switch {
		case strings.HasPrefix(msg, "api_keys_changed subscription failed") && r["level"] == "WARN":
			failed = true
		case strings.HasPrefix(msg, "api_keys_changed subscription ended") && r["level"] == "WARN":
			ended = true
		}
	}
	if !failed || !ended {
		t.Errorf("logged the failed subscription %v and the ended one %v, want both at WARN", failed, ended)
	}
}

// TestNewKeyCache_NeedsALookup: a cache without a lookup is a wiring bug.
func TestNewKeyCache_NeedsALookup(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("NewKeyCache(nil, …) did not panic")
		}
	}()
	NewKeyCache(nil, KeyCacheFresh, 1)
}

// panicKeys is a lookup with a bug: every read panics.
type panicKeys struct{}

func (panicKeys) FindWithTenant(context.Context, string) (*storage.KeyTenant, error) {
	panic("a store bug")
}

// TestKeyCache_APanickingLookupFailsClosed: a lookup that panics fails the
// call closed with 500 INTERNAL_ERROR, as a lookup error does, and logs the
// panic at ERROR; the process goes on. The read runs in a goroutine of its
// own, outside the request's Recovery, so a panic there must not escape it.
func TestKeyCache_APanickingLookupFailsClosed(t *testing.T) {
	logs := captureLogs(t)
	cache := NewKeyCache(panicKeys{}, KeyCacheFresh, 4)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID(), Recovery())
	r.POST("/v1/check", APIKeyAuth(cache), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	before := lookupCounts()
	for range 2 {
		req := httptest.NewRequest(http.MethodPost, "/v1/check", nil)
		req.Header.Set("Authorization", "Bearer "+testAPIKey("panics"))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if e := errorOf(t, rec); rec.Code != http.StatusInternalServerError || e.Code != CodeInternalError {
			t.Fatalf("status %d, error %+v; want 500 INTERNAL_ERROR", rec.Code, e)
		}
		if strings.Contains(rec.Body.String(), "a store bug") {
			t.Error("the panic reached the answer")
		}
	}
	assertCounted(t, before, map[string]uint64{LookupError: 2})
	var panicked, failed bool
	for _, rec := range logs.records(t) {
		switch rec["msg"] {
		case "panic in the api key lookup":
			panicked = rec["level"] == "ERROR" && strings.Contains(fmt.Sprint(rec["panic"]), "a store bug")
		case "api key lookup failed":
			failed = rec["level"] == "ERROR"
		}
	}
	if !panicked || !failed {
		t.Errorf("logged the panic %v and the failed lookup %v, want both at ERROR", panicked, failed)
	}
}

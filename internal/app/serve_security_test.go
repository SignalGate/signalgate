package app

// The server's security settings end to end, against the Postgres and Valkey
// containers, with real sgo1 envelopes: the replay windows, the derived
// nonce TTL and nonce reuse, the request-timestamp window, the tenant
// scoping of API-key revoke on the admin plane, the optional key expiry,
// and the API-key cache: through a Postgres stall, the key changes it
// carries from one server to another, and the same changes on a server
// without Valkey.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"

	"github.com/SignalGate/signalgate/internal/obs"
)

// noncePTTL reads the remaining TTL of the nonce key the replay guard wrote.
func noncePTTL(t *testing.T, tenant, nonce string) time.Duration {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: testValkey.Addr})
	defer func() { _ = client.Close() }()
	ttl, err := client.PTTL(t.Context(), "nonce:"+tenant+":"+nonce).Result()
	if err != nil {
		t.Fatalf("PTTL: %v", err)
	}
	return ttl
}

// rawVerdict POSTs body to /v1/check under a request id of its own and
// returns the verdict and the raw envelope code of the request's access-log
// record in logs (roleLogs), waiting for the record; "" when the envelope
// opened.
func rawVerdict(t *testing.T, logs *lockedBuffer, base, apiKey string, body []byte) (checkResult, string) {
	t.Helper()
	id := "raw-" + randomNonce(t)
	req := newCall(t, http.MethodPost, base+"/v1/check", apiKey, body)
	req.Header.Set("X-Request-Id", id)
	resp, raw := send(t, req)
	var got checkResult
	if answer := decodeAnswer(t, req.Method, req.URL.String(), raw); resp.StatusCode != http.StatusOK || json.Unmarshal(answer.Data, &got) != nil {
		t.Fatalf("/v1/check: %d %s", resp.StatusCode, raw)
	}
	if got.EnvelopeError == "" {
		return got, ""
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, rec := range jsonRecords(t, logs.String()) {
			if rec["msg"] == "request" && rec["request_id"] == id {
				code, _ := rec["envelope_error"].(string)
				return got, code
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no access-log record of request %s", id)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRunServe_ReplaySettings: the replay guard runs with REPLAY_MAX_AGE and
// REPLAY_CLOCK_SKEW, the nonce key in Valkey lives for max age + skew + 1s
// (5m31s with the defaults; a REPLAY_NONCE_TTL variable changes nothing), a
// second use of a nonce is refused on both routes (/v1/check and /v1/log
// share one nonce space), and the outer window (10m, narrowed by the second
// run) bounds the request timestamp of /v1/check and /v1/log with 422
// TIMESTAMP_OUT_OF_WINDOW, before the envelope is opened (its nonce stays
// unclaimed). The verdicts carry REQUEST_REJECTED; the raw codes are read
// from the access log.
func TestRunServe_ReplaySettings(t *testing.T) {
	for _, tc := range []struct {
		name      string
		env       map[string]string
		tenant    string
		ttl       time.Duration
		maxAge    time.Duration
		skew      time.Duration
		outerSpan time.Duration
		narrow    bool // set replayOuterWindow to outerSpan
	}{
		{
			name:   "defaults",
			tenant: "replay-defaults", ttl: 331 * time.Second,
			maxAge: 5 * time.Minute, skew: 30 * time.Second, outerSpan: 10 * time.Minute,
		},
		{
			name: "configured",
			env: map[string]string{
				"REPLAY_MAX_AGE": "2m", "REPLAY_CLOCK_SKEW": "10s", "REPLAY_NONCE_TTL": "1s",
			},
			tenant: "replay-configured", ttl: 131 * time.Second,
			maxAge: 2 * time.Minute, skew: 10 * time.Second, outerSpan: time.Minute, narrow: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serveEnv(t, tc.env)
			if tc.narrow {
				setVar(t, &replayOuterWindow, tc.outerSpan)
			}
			logs := roleLogs(t)
			served := launchServe(t)
			base := served.base
			key, _ := issueKey(t, served, tc.tenant)
			cid := keyCID(t, key)
			now := time.Now()

			// The nonce of an accepted check is held for the derived TTL, and
			// a second use on either route is a replay.
			nonce := randomNonce(t) + "ttl"
			env := sealFor(t, cid, now, nonce)
			if got := verdict(t, base, key, requestBody(t, "u_ttl", env, now)); got.EnvelopeError != "" {
				t.Fatalf("first use: %+v", got)
			}
			if got := noncePTTL(t, tc.tenant, nonce); got > tc.ttl || got < tc.ttl-5*time.Second {
				t.Errorf("nonce PTTL = %s, want just under %s", got, tc.ttl)
			}
			if got, code := rawVerdict(t, logs, base, key, requestBody(t, "u_ttl", env, now)); code != "REPLAY_NONCE_REUSED" ||
				got.EnvelopeError != "REQUEST_REJECTED" || got.Action != "dry_run_block" {
				t.Errorf("second use on /v1/check: %+v with %q, want dry_run_block with REQUEST_REJECTED for REPLAY_NONCE_REUSED", got, code)
			}
			logNonce := randomNonce(t) + "log"
			logEnv := sealFor(t, cid, now, logNonce)
			for i := 0; i < 2; i++ {
				if status, raw := callRaw(t, http.MethodPost, base+"/v1/log", key, requestBody(t, "u_ttl", logEnv, now)); status != http.StatusAccepted {
					t.Errorf("/v1/log use %d: %d %s", i+1, status, raw)
				}
			}
			if got := noncePTTL(t, tc.tenant, logNonce); got <= 0 {
				t.Errorf("/v1/log claimed no nonce (PTTL %s)", got)
			}
			if got, code := rawVerdict(t, logs, base, key, requestBody(t, "u_ttl", logEnv, now)); code != "REPLAY_NONCE_REUSED" {
				t.Errorf("a nonce claimed by /v1/log on /v1/check: %+v with %q, want REPLAY_NONCE_REUSED", got, code)
			}

			// The windows of the inner ts, just inside and just outside.
			for _, w := range []struct {
				name  string
				inner time.Time
				code  string // "" = accepted
			}{
				{"inner ts 5s inside the max age", now.Add(-tc.maxAge + 5*time.Second), ""},
				{"inner ts 5s beyond the max age", now.Add(-tc.maxAge - 5*time.Second), "REPLAY_TIMESTAMP_EXPIRED"},
				{"inner ts 5s inside the skew", now.Add(tc.skew - 5*time.Second), ""},
				{"inner ts 5s beyond the skew", now.Add(tc.skew + 5*time.Second), "REPLAY_TIMESTAMP_FUTURE"},
			} {
				got, code := rawVerdict(t, logs, base, key, requestBody(t, "u_window", sealFor(t, cid, w.inner, ""), now))
				if code != w.code {
					t.Errorf("%s: %+v with %q, want the raw code %q", w.name, got, code, w.code)
				}
			}

			// The request timestamp, on both routes, decided before the
			// envelope: a refused request leaves its nonce unclaimed.
			for _, route := range []string{"/v1/check", "/v1/log"} {
				for _, o := range []struct {
					offset time.Duration
					ok     bool
				}{
					{-tc.outerSpan + 15*time.Second, true},
					{-tc.outerSpan - 15*time.Second, false},
					{tc.outerSpan + 15*time.Second, false},
				} {
					n := randomNonce(t) + "out"
					body := requestBody(t, "u_outer", sealFor(t, cid, time.Now(), n), time.Now().Add(o.offset))
					status, resp := call(t, http.MethodPost, base+route, key, body)
					switch {
					case o.ok && status != http.StatusOK && status != http.StatusAccepted:
						t.Errorf("%s, request timestamp %s off: status %d, response %+v; want accepted", route, o.offset, status, resp)
					case !o.ok && (status != http.StatusUnprocessableEntity || resp.Error == nil || resp.Error.Code != "TIMESTAMP_OUT_OF_WINDOW"):
						t.Errorf("%s, request timestamp %s off: status %d, response %+v; want 422 TIMESTAMP_OUT_OF_WINDOW", route, o.offset, status, resp)
					case !o.ok && noncePTTL(t, tc.tenant, n) != -2*time.Nanosecond:
						t.Errorf("%s, request timestamp %s off: the envelope's nonce was claimed", route, o.offset)
					}
				}
			}
		})
	}
}

// TestRunServe_APIKeyRevokeAndExpiry: revoke takes the tenant from the
// admin path; a key of another tenant is the same 404 as an unknown id (and
// as an id that is not a key id, and a second revoke), with a byte-identical
// error body, and it keeps working; the owner's revoke stops the key at
// once, although the key is cached; a key created with expires_at works
// until then and is refused (401) from then on; an expires_at in the past
// is refused at create. An expiry moved by direct SQL reaches the server
// when the cached row is read again: the cache's freshness is cut to 1 s
// here (30 s in a deployment).
func TestRunServe_APIKeyRevokeAndExpiry(t *testing.T) {
	dsn := serveEnv(t, nil)
	setVar(t, &keyCacheFresh, time.Second)
	served := launchServe(t)
	acmeKey, acmeID := issueKey(t, served, "acme")
	globexKey, globexID := issueKey(t, served, "globex")

	revoke := func(tenant, id string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodDelete, served.admin+"/admin/v1/tenants/"+tenant+"/api-keys/"+id, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+testAdminToken(t))
		req.Header.Set("X-Request-Id", "req-revoke")
		status, raw := do(t, req)
		return status, string(raw)
	}
	works := func(key string) bool {
		t.Helper()
		status, _ := call(t, http.MethodPost, served.base+"/v1/check", key, checkBody(t, key, "u_key"))
		return status == http.StatusOK
	}

	status, wrongTenant := revoke("globex", acmeID)
	if status != http.StatusNotFound || !strings.Contains(wrongTenant, `"code":"NOT_FOUND"`) {
		t.Errorf("revoke of acme's key under globex: %d %s, want 404 NOT_FOUND", status, wrongTenant)
	}
	if !works(acmeKey) {
		t.Fatal("acme's key stopped working after another tenant's revoke")
	}
	for name, id := range map[string]string{"unknown id": uuid.NewString(), "not a key id": "k-123"} {
		if status, body := revoke("acme", id); status != http.StatusNotFound || body != wrongTenant {
			t.Errorf("revoke of an %s: %d %s, want the same 404 body as another tenant's key (%s)", name, status, body, wrongTenant)
		}
	}
	if status, body := revoke("acme", acmeID); status != http.StatusNoContent || body != "" {
		t.Errorf("owner's revoke: %d %q, want 204 without a body", status, body)
	}
	if works(acmeKey) {
		t.Error("a revoked key still authenticates")
	}
	if status, body := revoke("acme", acmeID); status != http.StatusNotFound || body != wrongTenant {
		t.Errorf("second revoke: %d %s, want the same 404", status, body)
	}
	if !works(globexKey) {
		t.Error("globex's key stopped working")
	}
	if status, _ := revoke("globex", globexID); status != http.StatusNoContent {
		t.Errorf("globex's own revoke: %d, want 204", status)
	}

	// expires_at: in the past is refused; in the future the key works and
	// the response carries the time.
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	status, resp := adminCall(t, served, http.MethodPost, "/admin/v1/tenants/acme/api-keys",
		[]byte(fmt.Sprintf(`{"name":"old","expires_at":%q}`, past)))
	if status != http.StatusBadRequest || resp.Error == nil || resp.Error.Code != "VALIDATION_FAILED" {
		t.Errorf("create with a past expires_at: status %d, response %+v; want 400 VALIDATION_FAILED", status, resp)
	}
	future := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	status, resp = adminCall(t, served, http.MethodPost, "/admin/v1/tenants/acme/api-keys",
		[]byte(fmt.Sprintf(`{"name":"temp","expires_at":%q}`, future.Format(time.RFC3339))))
	if status != http.StatusCreated {
		t.Fatalf("create with expires_at: status %d, response %+v", status, resp)
	}
	var temp struct {
		ID        string     `json:"id"`
		Key       string     `json:"key"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(resp.Data, &temp); err != nil {
		t.Fatal(err)
	}
	if temp.ExpiresAt == nil || !temp.ExpiresAt.Equal(future) {
		t.Errorf("response expires_at = %v, want %s", temp.ExpiresAt, future)
	}
	keyCollectorIDs.Store(temp.Key, ensureTenant(t, served, "acme"))
	if !works(temp.Key) {
		t.Fatal("a key before its expires_at does not authenticate")
	}

	// Move the stored expiry into the past: the next request after the
	// cached row has gone stale is refused.
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	var stored time.Time
	if err := conn.QueryRow(t.Context(), `SELECT expires_at FROM api_keys WHERE id = $1`, temp.ID).Scan(&stored); err != nil {
		t.Fatalf("read expires_at: %v", err)
	}
	if !stored.Equal(future) {
		t.Errorf("stored expires_at = %s, want %s", stored, future)
	}
	if _, err := conn.Exec(t.Context(), `UPDATE api_keys SET expires_at = now() - interval '1 second' WHERE id = $1`, temp.ID); err != nil {
		t.Fatalf("expire the key: %v", err)
	}
	time.Sleep(keyCacheFresh)
	status, resp = call(t, http.MethodPost, served.base+"/v1/check", temp.Key, checkBody(t, temp.Key, "u_key"))
	if status != http.StatusUnauthorized || resp.Error == nil || resp.Error.Code != "UNAUTHORIZED" {
		t.Errorf("expired key: status %d, response %+v; want 401 UNAUTHORIZED", status, resp)
	}
}

// TestRunServe_StalledKeyLookupFailsClosedAtItsDeadline: while another
// session holds a lock that blocks the key lookup's read of api_keys
// (Postgres accepts the query and does not answer), /v1/check with a key
// the server has not cached answers 500 INTERNAL_ERROR about 1 s after it
// began, well inside the clients' 3 s timeout, instead of waiting for
// Postgres; the server logs the lookup at ERROR with the deadline as the
// cause. A key it read in the last 30 s gets its verdict from the cache at
// once. Once the lock is released the uncached key gets a verdict too.
func TestRunServe_StalledKeyLookupFailsClosedAtItsDeadline(t *testing.T) {
	const deadline = time.Second // the documented bound of one key lookup
	dsn := serveEnv(t, nil)
	logs := roleLogs(t)
	served := launchServe(t)
	cachedKey, _ := issueKey(t, served, "acme")
	key, _ := issueKey(t, served, "acme") // never used before the stall
	if status, resp := call(t, http.MethodPost, served.base+"/v1/check", cachedKey, checkBody(t, cachedKey, "u_stall")); status != http.StatusOK {
		t.Fatalf("/v1/check before the stall: %d %+v", status, resp)
	}

	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	locked := true
	unlock := func() {
		if locked {
			locked = false
			if err := tx.Rollback(context.WithoutCancel(t.Context())); err != nil {
				t.Errorf("release the lock: %v", err)
			}
		}
	}
	defer unlock()
	if _, err := tx.Exec(t.Context(), `LOCK TABLE api_keys IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock api_keys: %v", err)
	}

	body := checkBody(t, key, "u_stall")
	req := newCall(t, http.MethodPost, served.base+"/v1/check", key, body)
	req.Header.Set("X-Request-Id", "req-stalled-lookup")
	start := time.Now()
	resp, raw := send(t, req)
	took := time.Since(start)
	if answer := decodeAnswer(t, req.Method, req.URL.String(), raw); resp.StatusCode != http.StatusInternalServerError ||
		answer.Error == nil || answer.Error.Code != "INTERNAL_ERROR" {
		t.Fatalf("/v1/check during the stall: %d %s, want 500 INTERNAL_ERROR", resp.StatusCode, raw)
	}
	if took < deadline-100*time.Millisecond || took > deadline+1500*time.Millisecond {
		t.Errorf("/v1/check during the stall answered after %s, want about %s", took, deadline)
	}
	waitForRecord := func() map[string]any {
		end := time.Now().Add(10 * time.Second)
		for {
			for _, rec := range jsonRecords(t, logs.String()) {
				if rec["msg"] == "api key lookup failed" && rec["request_id"] == "req-stalled-lookup" {
					return rec
				}
			}
			if time.Now().After(end) {
				return nil
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if rec := waitForRecord(); rec == nil || rec["level"] != "ERROR" || !strings.Contains(fmt.Sprint(rec["err"]), "context deadline exceeded") {
		t.Errorf("the stalled lookup's log record %v, want an ERROR naming the context deadline", rec)
	}
	start = time.Now()
	if status, resp := call(t, http.MethodPost, served.base+"/v1/check", cachedKey, checkBody(t, cachedKey, "u_stall")); status != http.StatusOK {
		t.Errorf("/v1/check with the cached key during the stall: %d %+v, want a verdict", status, resp)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("the cached key's check took %s during the stall, want it answered without Postgres", took)
	}

	unlock()
	if status, resp := call(t, http.MethodPost, served.base+"/v1/check", key, checkBody(t, key, "u_stall")); status != http.StatusOK {
		t.Errorf("/v1/check after the lock was released: %d %+v, want a verdict", status, resp)
	}
}

// lockAPIKeys holds a lock that blocks every read of api_keys (Postgres
// accepts the query and does not answer it) until the returned function,
// or the test's end, releases it.
func lockAPIKeys(t *testing.T, dsn string) (unlock func()) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(t.Context(), `LOCK TABLE api_keys IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock api_keys: %v", err)
	}
	var once sync.Once
	unlock = func() {
		once.Do(func() {
			ctx := context.WithoutCancel(t.Context())
			if err := tx.Rollback(ctx); err != nil {
				t.Errorf("release the lock: %v", err)
			}
			_ = conn.Close(ctx)
		})
	}
	t.Cleanup(unlock)
	return unlock
}

// TestRunServe_CachedKeyAnswersThroughAPostgresStall: a key the server
// read before Postgres stalled keeps getting verdicts once its cached row
// is due for a refresh: the refresh is cut off at the lookup's 1 s
// deadline, the cached row answers, the server logs a WARN and counts
// api_key_lookups_total{result="stale"}. A key it never read gets 500. The
// cache's freshness is cut to 300 ms here (30 s in a deployment), so the
// test need not wait for it.
func TestRunServe_CachedKeyAnswersThroughAPostgresStall(t *testing.T) {
	dsn := serveEnv(t, nil)
	setVar(t, &keyCacheFresh, 300*time.Millisecond)
	logs := roleLogs(t)
	served := launchServe(t)
	key, keyID := issueKey(t, served, "acme")
	other, _ := issueKey(t, served, "acme")
	if status, resp := call(t, http.MethodPost, served.base+"/v1/check", key, checkBody(t, key, "u_stale")); status != http.StatusOK {
		t.Fatalf("/v1/check before the stall: %d %+v", status, resp)
	}

	unlock := lockAPIKeys(t, dsn)
	time.Sleep(keyCacheFresh)
	stale := obs.M.APIKeyLookups.Get("stale")
	start := time.Now()
	if status, resp := call(t, http.MethodPost, served.base+"/v1/check", key, checkBody(t, key, "u_stale")); status != http.StatusOK {
		t.Fatalf("/v1/check with the cached key during the stall: %d %+v, want a verdict", status, resp)
	}
	if took := time.Since(start); took < 900*time.Millisecond || took > 2500*time.Millisecond {
		t.Errorf("the cached key's check took %s, want about 1 s: its refresh waited for the deadline", took)
	}
	if d := obs.M.APIKeyLookups.Get("stale") - stale; d != 1 {
		t.Errorf("api_key_lookups_total{result=\"stale\"} rose by %d, want 1", d)
	}
	var warn map[string]any
	for end := time.Now().Add(10 * time.Second); warn == nil && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		for _, rec := range jsonRecords(t, logs.String()) {
			if rec["msg"] == "api key refresh failed; the cached key answers" && rec["key_id"] == keyID {
				warn = rec
			}
		}
	}
	if warn == nil || warn["level"] != "WARN" || warn["tenant"] != "acme" || !strings.Contains(fmt.Sprint(warn["err"]), "context deadline exceeded") {
		t.Errorf("the stale answer's log record %v, want a WARN naming the key and the deadline", warn)
	}
	if status, resp := call(t, http.MethodPost, served.base+"/v1/check", other, checkBody(t, other, "u_stale")); status != http.StatusInternalServerError ||
		resp.Error == nil || resp.Error.Code != "INTERNAL_ERROR" {
		t.Errorf("/v1/check with a key never read, during the stall: %d %+v, want 500 INTERNAL_ERROR", status, resp)
	}

	unlock()
	for _, k := range []string{key, other} {
		if status, resp := call(t, http.MethodPost, served.base+"/v1/check", k, checkBody(t, k, "u_stale")); status != http.StatusOK {
			t.Errorf("/v1/check after the lock was released: %d %+v, want a verdict", status, resp)
		}
	}
}

// TestRunServe_KeyChangesReachEveryServer: two servers share Postgres and
// Valkey, and each has the tenant's keys cached (with the default 30 s
// freshness). A revoke on one refuses the key there at once and on the
// other as soon as the api_keys_changed message arrives, well inside 30 s;
// a tenant change on the second reaches the first's next check the same
// way, and so does a tenant delete.
func TestRunServe_KeyChangesReachEveryServer(t *testing.T) {
	serveEnv(t, nil)
	one := launchServe(t)
	two := launchServe(t)
	revoked, revokedID := issueKey(t, one, "acme")
	kept, _ := issueKey(t, one, "acme")
	check := func(s *servedRole, key string) (int, checkResult) {
		t.Helper()
		status, resp := call(t, http.MethodPost, s.base+"/v1/check", key, checkBody(t, key, "u_spread"))
		var got checkResult
		if status == http.StatusOK {
			if err := json.Unmarshal(resp.Data, &got); err != nil {
				t.Fatal(err)
			}
		}
		return status, got
	}
	// within waits until cond holds, well before the cache's 30 s.
	within := func(what string, cond func() bool) {
		t.Helper()
		start := time.Now()
		for !cond() {
			if time.Since(start) > 10*time.Second {
				t.Fatalf("%s: not within 10 s (the cache alone would take up to 30 s)", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// Each server subscribes to api_keys_changed as it boots; a message
	// published before Valkey counts both subscriptions would be lost.
	valkey := redis.NewClient(&redis.Options{Addr: testValkey.Addr})
	defer func() { _ = valkey.Close() }()
	within("both servers subscribed", func() bool {
		n, err := valkey.PubSubNumSub(t.Context(), "api_keys_changed").Result()
		return err == nil && n["api_keys_changed"] >= 2
	})
	for _, s := range []*servedRole{one, two} {
		for _, k := range []string{revoked, kept} {
			if status, _ := check(s, k); status != http.StatusOK {
				t.Fatalf("a first check: %d", status)
			}
		}
	}

	if status, resp := adminCall(t, one, http.MethodDelete, "/admin/v1/tenants/acme/api-keys/"+revokedID, nil); status != http.StatusNoContent {
		t.Fatalf("revoke: %d %+v", status, resp)
	}
	if status, _ := check(one, revoked); status != http.StatusUnauthorized {
		t.Errorf("the revoked key on the server that revoked it: %d, want 401 at once", status)
	}
	within("the revoke on the other server", func() bool { status, _ := check(two, revoked); return status == http.StatusUnauthorized })
	if status, _ := check(two, kept); status != http.StatusOK {
		t.Errorf("the tenant's other key on the other server: %d, want a verdict", status)
	}

	// A check without an envelope gets the tenant's invalid_envelope_action.
	noEnvelope := requestBody(t, "u_spread", "", time.Now())
	if got := verdict(t, one.base, kept, noEnvelope); got.Action != "dry_run_block" {
		t.Fatalf("before the change: %+v", got)
	}
	if status, resp := adminCall(t, two, http.MethodPatch, "/admin/v1/tenants/acme", []byte(`{"invalid_envelope_action":"block"}`)); status != http.StatusOK {
		t.Fatalf("tenant change: %d %+v", status, resp)
	}
	if got := verdict(t, two.base, kept, requestBody(t, "u_spread", "", time.Now())); got.Action != "block" {
		t.Errorf("the change on the server that made it: %+v, want block at once", got)
	}
	within("the tenant change on the other server", func() bool {
		return verdict(t, one.base, kept, requestBody(t, "u_spread", "", time.Now())).Action == "block"
	})

	if status, resp := adminCall(t, two, http.MethodDelete, "/admin/v1/tenants/acme", nil); status != http.StatusNoContent {
		t.Fatalf("tenant delete: %d %+v", status, resp)
	}
	if status, _ := check(two, kept); status != http.StatusUnauthorized {
		t.Errorf("a deleted tenant's key on the server that deleted it: %d, want 401 at once", status)
	}
	within("the tenant delete on the other server", func() bool { status, _ := check(one, kept); return status == http.StatusUnauthorized })
}

// TestRunServe_KeyChangesApplyAtOnceWithoutValkey: a server without Valkey
// (dev mode) has no api_keys_changed subscription and hears no message of
// its own, so only the admin plane's drop of the tenant's cached keys can
// make a change reach its next check. With the default 30 s freshness and
// both keys cached, a revoke refuses the revoked key on the next check and
// leaves the other key working, a tenant change reaches the next check, and
// a tenant delete refuses the tenant's other key on the next check.
func TestRunServe_KeyChangesApplyAtOnceWithoutValkey(t *testing.T) {
	serveEnv(t, map[string]string{
		"SIGNALGATE_ENV": "dev", "SIGNALGATE_ADDR": "127.0.0.1:0",
		"REDIS_HOST": "127.0.0.1", "REDIS_PORT": "1",
	})
	served := launchServe(t)
	revoked, revokedID := issueKey(t, served, "acme")
	kept, _ := issueKey(t, served, "acme")
	check := func(key string) int {
		t.Helper()
		status, _ := call(t, http.MethodPost, served.base+"/v1/check", key, checkBody(t, key, "u_local"))
		return status
	}
	// Two checks of each key: the second answers from the cache.
	hits := obs.M.APIKeyLookups.Get("hit")
	for _, k := range []string{revoked, kept} {
		for range 2 {
			if status := check(k); status != http.StatusOK {
				t.Fatalf("a check before the changes: %d", status)
			}
		}
	}
	if d := obs.M.APIKeyLookups.Get("hit") - hits; d != 2 {
		t.Fatalf("api_key_lookups_total{result=\"hit\"} rose by %d, want 2: both keys cached", d)
	}

	if status, resp := adminCall(t, served, http.MethodDelete, "/admin/v1/tenants/acme/api-keys/"+revokedID, nil); status != http.StatusNoContent {
		t.Fatalf("revoke: %d %+v", status, resp)
	}
	if status := check(revoked); status != http.StatusUnauthorized {
		t.Errorf("the revoked key on the next check: %d, want 401", status)
	}
	if status := check(kept); status != http.StatusOK {
		t.Errorf("the tenant's other key after the revoke: %d, want a verdict", status)
	}

	// A check without an envelope gets the tenant's invalid_envelope_action.
	if got := verdict(t, served.base, kept, requestBody(t, "u_local", "", time.Now())); got.Action != "dry_run_block" {
		t.Fatalf("before the change: %+v", got)
	}
	if status, resp := adminCall(t, served, http.MethodPatch, "/admin/v1/tenants/acme", []byte(`{"invalid_envelope_action":"block"}`)); status != http.StatusOK {
		t.Fatalf("tenant change: %d %+v", status, resp)
	}
	if got := verdict(t, served.base, kept, requestBody(t, "u_local", "", time.Now())); got.Action != "block" {
		t.Errorf("the next check after the tenant change: %+v, want block", got)
	}

	if status, resp := adminCall(t, served, http.MethodDelete, "/admin/v1/tenants/acme", nil); status != http.StatusNoContent {
		t.Fatalf("tenant delete: %d %+v", status, resp)
	}
	if status := check(kept); status != http.StatusUnauthorized {
		t.Errorf("a deleted tenant's key on the next check: %d, want 401", status)
	}
}

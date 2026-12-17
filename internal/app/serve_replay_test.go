package app

// The replay guard as serve wires it. A client that hangs up after sending
// its body (net/http then cancels the request context) neither leaves the
// envelope's nonce unclaimed nor puts the guard into fail-open: its retry of
// the same envelope is a replay, stored once, and /readyz stays ok. Serve's
// Valkey client honours context deadlines, so the guard's own claim timeout
// bounds a claim that Valkey never answers.

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/obs"
)

// hangUp sends a whole request to the server over a fresh connection and
// closes the connection without reading the answer: a client that gave up.
func hangUp(t *testing.T, base, path, apiKey string, body []byte) {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		t.Fatalf("write the request: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("hang up: %v", err)
	}
}

// TestRunServe_ClientHangUpStillClaimsTheNonce: a /v1/log whose client hangs
// up once the request is sent still claims its nonce in Valkey; the client's
// retry of the same envelope is answered 202 and not stored, a /v1/check
// with it is REQUEST_REJECTED and stored as REPLAY_NONCE_REUSED,
// replay_fail_open_total does not move and /readyz answers ok. ClickHouse
// holds exactly one event of that envelope.
func TestRunServe_ClientHangUpStillClaimsTheNonce(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	serveEnv(t, withClickHouse(chDB, map[string]string{"EVENT_SINK": "clickhouse"}))
	setVar(t, &sinkFlush, time.Hour)
	if err := RunMigrate(ctx, "v-test"); err != nil {
		t.Fatalf("RunMigrate: %v", err)
	}
	const tenant = "hangup"

	// The server runs in a sub-test so its cleanup (cancel, HTTP shutdown,
	// the sink's drain) has finished before the tables are read.
	t.Run("serve", func(t *testing.T) {
		served := launchServe(t)
		base := served.base
		key, _ := issueKey(t, served, tenant)
		failOpen := obs.M.ReplayFailOpen.Get()
		now := time.Now()
		nonce := randomNonce(t) + "hangup"
		body := requestBody(t, "u_hangup", sealFor(t, keyCID(t, key), now, nonce), now)

		hangUp(t, base, "/v1/log", key, body)
		deadline := time.Now().Add(10 * time.Second)
		for noncePTTL(t, tenant, nonce) <= 0 {
			if time.Now().After(deadline) {
				t.Fatal("the nonce of a /v1/log whose client hung up was never claimed")
			}
			time.Sleep(20 * time.Millisecond)
		}

		if status, raw := callRaw(t, http.MethodPost, base+"/v1/log", key, body); status != http.StatusAccepted {
			t.Errorf("the retry: %d %s, want 202", status, raw)
		}
		if got := verdict(t, base, key, body); got.EnvelopeError != envelope.PublicRequestRejected || got.Action != "dry_run_block" {
			t.Errorf("/v1/check with the same envelope: %+v, want dry_run_block with %s", got, envelope.PublicRequestRejected)
		}
		if d := obs.M.ReplayFailOpen.Get() - failOpen; d != 0 {
			t.Errorf("replay_fail_open_total grew by %d, want 0 (a client hang-up is no Valkey failure)", d)
		}
		if status, state := readyz(t, base); status != http.StatusOK || state != "ok" {
			t.Errorf("/readyz = %d %q, want 200 ok", status, state)
		}
	})
	if t.Failed() {
		return
	}

	conn, err := testCH.Open(ctx)
	if err != nil {
		t.Fatalf("open clickhouse: %v", err)
	}
	defer func() { _ = conn.Close() }()
	var events, checks uint64
	if err := conn.QueryRow(ctx, `SELECT count() FROM `+chDB+`.events WHERE tenant_id = ? AND user_id = 'u_hangup'`, tenant).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Errorf("events stored from one envelope = %d, want 1 (the retry is a replay)", events)
	}
	var code string
	if err := conn.QueryRow(ctx, `SELECT count(), any(envelope_error) FROM `+chDB+`.checks WHERE tenant_id = ? AND user_id = 'u_hangup'`, tenant).Scan(&checks, &code); err != nil {
		t.Fatal(err)
	}
	if checks != 1 || code != envelope.CodeReplayNonceReused {
		t.Errorf("checks rows = %d with code %q, want 1 with %s", checks, code, envelope.CodeReplayNonceReused)
	}
}

// TestReplayValkeyOptions: the replay client's options carry the address,
// the password and TLS from Common, and honour context deadlines.
func TestReplayValkeyOptions(t *testing.T) {
	opts := replayValkeyOptions(config.Common{RedisHost: "kv.internal", RedisPort: "6380", RedisPassword: "rp", RedisTLS: true})
	if opts.Addr != "kv.internal:6380" || opts.Password != "rp" || opts.TLSConfig == nil || opts.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("options = addr %q, password set %v, TLS %+v", opts.Addr, opts.Password != "", opts.TLSConfig)
	}
	if !opts.ContextTimeoutEnabled {
		t.Error("ContextTimeoutEnabled is off: the claim timeout would not bound a claim's reads")
	}
	if opts := replayValkeyOptions(config.Common{RedisHost: "localhost", RedisPort: "6379"}); opts.TLSConfig != nil {
		t.Errorf("TLS without REDIS_TLS: %+v", opts.TLSConfig)
	}
}

// TestReplayGuard_HungValkeyFailsOpenAtTheClaimTimeout: against a Valkey
// that accepts connections and never answers, a nonce check through serve's
// client options fails open about envelope.NonceClaimTimeout after it began
// (the client's own read timeout, 3s, and its retries would make it far
// longer), counted, with the guard failing open.
func TestReplayGuard_HungValkeyFailsOpenAtTheClaimTimeout(t *testing.T) {
	host, port, err := net.SplitHostPort(hungListener(t))
	if err != nil {
		t.Fatal(err)
	}
	client := redis.NewClient(replayValkeyOptions(config.Common{RedisHost: host, RedisPort: port}))
	t.Cleanup(func() { _ = client.Close() })
	guard, err := envelope.NewReplayGuard(client, envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	failOpen := obs.M.ReplayFailOpen.Get()

	start := time.Now()
	if err := guard.Check(context.Background(), "acme", time.Now().UnixMilli(), "nonce-hung-valkey-0001"); err != nil {
		t.Fatalf("Check = %v, want nil (fail open)", err)
	}
	took := time.Since(start)
	if took < envelope.NonceClaimTimeout-100*time.Millisecond || took > envelope.NonceClaimTimeout+1500*time.Millisecond {
		t.Errorf("a claim Valkey never answers took %s, want about %s", took, envelope.NonceClaimTimeout)
	}
	if d := obs.M.ReplayFailOpen.Get() - failOpen; d != 1 {
		t.Errorf("replay_fail_open_total grew by %d, want 1", d)
	}
	if !guard.FailingOpen() {
		t.Error("the guard is not failing open after a claim that timed out")
	}
}

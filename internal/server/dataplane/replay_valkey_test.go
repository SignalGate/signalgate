package dataplane

// The data plane against a real Valkey: a request whose context is cancelled
// before the nonce claim (a client that hung up after sending its body, as a
// client's per-attempt log timeout does; net/http cancels the request
// context once the body has been read and the connection closes) still
// claims its nonce. The client's retry of the same envelope is then a
// replay, answered and not stored again, and the hang-up is no Valkey
// failure: replay_fail_open_total does not move and the guard is not
// failing open. A replayed check still meets the rules on request fields.
// Where Docker is not reachable (testinfra.ProbeDocker) the tests skip;
// CI's skip budget fails a run in which they skip, so they stay part of
// the green build. `go test -short` skips them.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/testinfra"
)

// startValkey boots a throwaway Valkey for one test and returns a client.
// It skips the test under -short and where Docker is not reachable.
func startValkey(t *testing.T) *redis.Client {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	v, err := testinfra.StartValkey(t.Context())
	if err != nil {
		t.Fatalf("%v (Docker is required; use -short to skip this test)", err)
	}
	t.Cleanup(func() { _ = v.Terminate(context.Background()) })
	client := redis.NewClient(&redis.Options{Addr: v.Addr})
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// postRequest is the request post sends: a JSON body to path as tenant tt.
func postRequest(t *testing.T, path string, tt testTenant, body any) *http.Request {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tt.key)
	return req
}

// TestReplay_ClientGoneStillClaimsTheNonce: on both routes, a request whose
// context is already cancelled is answered as usual, stores its row and
// claims nonce:{tenant}:{nonce} with the derived TTL; the same envelope sent
// again is REPLAY_NONCE_REUSED (counted; on /v1/check answered
// REQUEST_REJECTED with the raw code in the stored row, on /v1/log not
// stored), and neither request counts as a fail-open.
func TestReplay_ClientGoneStillClaimsTheNonce(t *testing.T) {
	client := startValkey(t)
	guard, err := envelope.NewReplayGuard(client, harnessReplayConfig)
	if err != nil {
		t.Fatal(err)
	}
	hs := newHarness(t, withGuard(guard))
	acme := hs.tenants["acme"]
	replays := envelope.Reason(envelope.CodeReplayNonceReused)

	for _, route := range []string{"/v1/log", "/v1/check"} {
		t.Run(route, func(t *testing.T) {
			b := make([]byte, 12)
			if _, err := rand.Read(b); err != nil {
				t.Fatal(err)
			}
			nonce := hex.EncodeToString(b)
			env, err := envelopetest.Sealer(t, acme.collectorID).Seal(fp, envelope.SealOptions{Nonce: nonce})
			if err != nil {
				t.Fatal(err)
			}
			failOpen := obs.M.ReplayFailOpen.Get()
			rejected := obs.M.EnvelopesRejected.Get(replays)
			checksBefore, eventsBefore := hs.sink.rows()
			stored := func() int {
				checks, events := hs.sink.rows()
				if route == "/v1/check" {
					return len(checks) - len(checksBefore)
				}
				return len(events) - len(eventsBefore)
			}

			// The first try: the client has gone by the time the envelope
			// is opened.
			first := postRequest(t, route, acme, body("u_gone", env))
			ctx, cancel := context.WithCancel(first.Context())
			cancel()
			rec := hs.serve(first.WithContext(ctx), true)
			switch route {
			case "/v1/log":
				if rec.Code != http.StatusAccepted {
					t.Fatalf("first try: %d %s, want 202", rec.Code, rec.Body.String())
				}
			case "/v1/check":
				if got := checkAnswer(t, rec); got.EnvelopeError != "" || got.Action != "allow" {
					t.Fatalf("first try: %+v, want allow without an envelope error", got)
				}
			}
			if n := stored(); n != 1 {
				t.Fatalf("first try stored %d rows, want 1", n)
			}
			key := "nonce:" + acme.id + ":" + nonce
			ttl := harnessReplayConfig.NonceTTL()
			if pttl, err := client.PTTL(t.Context(), key).Result(); err != nil || pttl > ttl || pttl < ttl-5*time.Second {
				t.Errorf("PTTL %s after the first try = (%s, %v), want just under %s (the nonce is claimed)", key, pttl, err, ttl)
			}
			if guard.FailingOpen() {
				t.Error("the guard is failing open after a cancelled request with Valkey healthy")
			}

			// The retry of the same envelope is a replay.
			rec = hs.post(route, acme, body("u_gone", env))
			switch route {
			case "/v1/log":
				if rec.Code != http.StatusAccepted {
					t.Errorf("retry: %d %s, want 202", rec.Code, rec.Body.String())
				}
				if n := stored(); n != 1 {
					t.Errorf("rows stored from one envelope = %d, want 1 (the retry is a replay)", n)
				}
			case "/v1/check":
				if got := checkAnswer(t, rec); got.EnvelopeError != envelope.PublicRequestRejected || got.Action != acme.invalidAction {
					t.Errorf("retry: %+v, want %s with %s", got, acme.invalidAction, envelope.PublicRequestRejected)
				}
				checks, _ := hs.sink.rows()
				if code := checks[len(checks)-1].EnvelopeError; code != envelope.CodeReplayNonceReused {
					t.Errorf("retry: stored code %q, want %s", code, envelope.CodeReplayNonceReused)
				}
			}
			if d := obs.M.EnvelopesRejected.Get(replays) - rejected; d != 1 {
				t.Errorf("envelopes_rejected_total{reason=%q} grew by %d, want 1 (the retry)", replays, d)
			}
			if d := obs.M.ReplayFailOpen.Get() - failOpen; d != 0 {
				t.Errorf("replay_fail_open_total grew by %d, want 0 (Valkey is healthy)", d)
			}
			if guard.FailingOpen() {
				t.Error("the guard is failing open with Valkey healthy")
			}
		})
	}
}

// TestReplay_RequestFieldBlockHoldsOnAReplay: with the nonce claimed in
// Valkey, an envelope sent a second time for a user that a block rule on
// user_id matches is answered block, as its first use was, on a
// dry_run_block tenant: REQUEST_REJECTED with the rule on the row, the raw
// code REPLAY_NONCE_REUSED. The same replay for a user no rule matches gets
// the tenant's action.
func TestReplay_RequestFieldBlockHoldsOnAReplay(t *testing.T) {
	client := startValkey(t)
	guard, err := envelope.NewReplayGuard(client, harnessReplayConfig)
	if err != nil {
		t.Fatal(err)
	}
	hs := newHarness(t, withGuard(guard))
	acme := hs.tenants["acme"]
	hs.engine.Reload(rule.PartitionKey("acme", "signup"), []rule.Rule{{
		ID: "r-user", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
		Predicates: map[string]rule.Predicate{"user_id": {Operator: rule.OpEqual, Value: "u_replayed"}}}})
	env := hs.seal(acme, fp, time.Time{})
	if got := checkAnswer(t, hs.post("/v1/check", acme, body("u_replayed", env))); got.Action != rule.ActionBlock || got.EnvelopeError != "" {
		t.Fatalf("first use: %+v, want block with no envelope error", got)
	}
	for _, tc := range []struct {
		user   string
		action rule.Action
		rules  []string
	}{
		{"u_replayed", rule.ActionBlock, []string{"r-user"}},
		{"u_other", acme.invalidAction, []string{}},
	} {
		got := checkAnswer(t, hs.post("/v1/check", acme, body(tc.user, env)))
		if got.Action != tc.action || got.EnvelopeError != envelope.PublicRequestRejected {
			t.Errorf("replay for %s: %+v, want %s with %s", tc.user, got, tc.action, envelope.PublicRequestRejected)
		}
		checks, _ := hs.sink.rows()
		row := checks[len(checks)-1]
		if row.EnvelopeError != envelope.CodeReplayNonceReused || row.Verdict != string(tc.action) || !slices.Equal(row.Rules, tc.rules) {
			t.Errorf("replay for %s: row (code %q, verdict %q, rules %v), want (%s, %s, %v)",
				tc.user, row.EnvelopeError, row.Verdict, row.Rules, envelope.CodeReplayNonceReused, tc.action, tc.rules)
		}
	}
}

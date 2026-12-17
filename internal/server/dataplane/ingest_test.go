package dataplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/sink"
)

// fp is a fingerprint the tests seal.
var fp = map[string]any{"gpu_renderer": "ANGLE (dataplane test)", "screen_width": 1280, "cookie_enabled": true}

// TestCheck_ValidEnvelope: a valid envelope opens, its fields are on the
// event, the engine answers allow without rules, and the answer is exactly
// {check_id, action, processing_time_us}: a UUIDv7 that the one checks row
// is stored under, with the verdict, no rules and no envelope error.
// Nothing goes to events.
func TestCheck_ValidEnvelope(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	rec := hs.post("/v1/check", acme, body("u_ok", hs.seal(acme, fp, time.Time{})))
	got := checkAnswer(t, rec)
	if got.Action != rule.ActionAllow || got.EnvelopeError != "" || got.ProcessingTimeUS < 1 || got.CheckID.Version() != 7 {
		t.Fatalf("verdict %+v, want allow, no envelope error, a time and a UUIDv7", got)
	}
	var keys map[string]json.RawMessage
	var resp struct{ Data json.RawMessage }
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	_ = json.Unmarshal(resp.Data, &keys)
	if names := sortedKeys(keys); !slices.Equal(names, []string{"action", "check_id", "processing_time_us"}) {
		t.Errorf("data keys %v, want check_id, action, processing_time_us only (no rules, tenant or score)", names)
	}
	checks, events := hs.sink.rows()
	if len(checks) != 1 || len(events) != 0 {
		t.Fatalf("rows: %d checks, %d events; want one check", len(checks), len(events))
	}
	e := checks[0]
	if e.CheckID != got.CheckID || e.Verdict != "allow" || len(e.Rules) != 0 || e.EnvelopeError != "" ||
		e.ProcessingTimeUS != got.ProcessingTimeUS {
		t.Errorf("check row %+v does not match the answer %+v", e, got)
	}
	if e.TenantID != "acme" || e.UserID != "u_ok" || e.Method != "signup" || e.IP != "198.51.100.7" {
		t.Errorf("request fields of the row: %+v", e)
	}
	if e.GPURenderer != "ANGLE (dataplane test)" || e.ScreenWidth == nil || *e.ScreenWidth != 1280 ||
		e.CookieEnabled == nil || !*e.CookieEnabled {
		t.Errorf("fingerprint fields of the row: gpu %q, width %v, cookies %v", e.GPURenderer, e.ScreenWidth, e.CookieEnabled)
	}
}

// TestCheck_RulesDecide: with a valid envelope the engine evaluates the
// tenant:method partition; a matching block rule blocks, and the row lists
// every matched rule, the losing one included.
func TestCheck_RulesDecide(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	hs.engine.ReloadAll(map[string][]rule.Rule{
		rule.PartitionKey("acme", "signup"): {
			{ID: "r-block", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 20, Enabled: true,
				Predicates: map[string]rule.Predicate{"user_id": {Operator: rule.OpEqual, Value: "u_bot"}}},
			{ID: "r-shadow", TenantID: "acme", Method: "signup", Action: rule.ActionDryRunBlock, Priority: 10, Enabled: true,
				Predicates: map[string]rule.Predicate{"gpu_renderer": {Operator: rule.OpPrefix, Value: "ANGLE"}}},
		},
	})
	got := checkAnswer(t, hs.post("/v1/check", acme, body("u_bot", hs.seal(acme, fp, time.Time{}))))
	if got.Action != rule.ActionBlock {
		t.Fatalf("action %s, want block", got.Action)
	}
	checks, _ := hs.sink.rows()
	if rules := slices.Sorted(slices.Values(checks[0].Rules)); !slices.Equal(rules, []string{"r-block", "r-shadow"}) {
		t.Errorf("stored rules %v, want both matched rules", rules)
	}
	if got := checkAnswer(t, hs.post("/v1/check", acme, body("u_human", hs.seal(acme, map[string]any{"gpu_renderer": "Apple GPU"}, time.Time{})))); got.Action != rule.ActionAllow {
		t.Errorf("an event no rule matches: %s, want allow", got.Action)
	}
}

// TestCheck_EnvelopeFailuresAreVerdicts: a missing envelope and every
// failure to open one answer 200 with the tenant's invalid_envelope_action
// (dry_run_block by default, block when the tenant says so) and the
// sanitised code; an allow rule on user_id alone matches the user and is
// applied, but cannot lower that action, so the row lists it; the row
// keeps the raw code and no fingerprint field, and the raw reason is
// counted.
func TestCheck_EnvelopeFailuresAreVerdicts(t *testing.T) {
	hs := newHarness(t)
	strict := hs.addTenant("strict", rule.ActionBlock)
	for _, id := range []string{"acme", "strict"} {
		hs.engine.Reload(rule.PartitionKey(id, "signup"), []rule.Rule{{
			ID: "r-" + id, TenantID: id, Method: "signup", Action: rule.ActionAllow, Priority: 100, Enabled: true,
			Predicates: map[string]rule.Predicate{"user_id": {Operator: rule.OpEqual, Value: "u_any"}}}})
	}
	for _, tt := range []testTenant{hs.tenants["acme"], strict} {
		s := hs.sealers(tt)
		for _, tc := range []struct {
			name     string
			envelope any // nil: absent
			raw      string
			reason   string
		}{
			{"absent", nil, envelope.CodeMissing, envelope.ReasonMissing},
			{"null", json.RawMessage(`null`), envelope.CodeMissing, envelope.ReasonMissing},
			{"empty", "", envelope.CodeMissing, envelope.ReasonMissing},
			{"a JSON object", map[string]any{"token": "x"}, envelope.CodeFormatUnsupported, envelope.ReasonForeignFormat},
			{"a number", 7, envelope.CodeFormatUnsupported, envelope.ReasonForeignFormat},
			{"another tag", "sgo2.AAAA", envelope.CodeFormatUnsupported, envelope.ReasonForeignFormat},
			{"not base64url", "sgo1.a+b/c=", envelope.CodeBase64Invalid, envelope.ReasonInvalid},
			{"too short", "sgo1.AAAA", envelope.CodeTooShort, envelope.ReasonInvalid},
			{"another server's key", seal(t, s.OtherKey, 0), envelope.CodeKeyUnknown, envelope.ReasonKeyUnknown},
			{"another tenant", seal(t, s.OtherTenant, 0), envelope.CodeTenantMismatch, envelope.ReasonTenantMismatch},
			{"tampered", tamper(t, seal(t, s.Own, 0)), envelope.CodeDecryptFailed, envelope.ReasonDecrypt},
			{"expired", seal(t, s.Own, -10*time.Minute), envelope.CodeReplayExpired, envelope.ReasonReplay},
			{"future", seal(t, s.Own, 10*time.Minute), envelope.CodeReplayFuture, envelope.ReasonReplay},
		} {
			b := body("u_any", "")
			if tc.envelope != nil {
				b["envelope"] = tc.envelope
			}
			before := obs.M.EnvelopesRejected.Get(tc.reason)
			got := checkAnswer(t, hs.post("/v1/check", tt, b))
			want := envelope.PublicCode(tc.raw)
			if got.Action != tt.invalidAction || got.EnvelopeError != want {
				t.Errorf("%s, %s: verdict (%s, %s), want (%s, %s)", tt.id, tc.name, got.Action, got.EnvelopeError, tt.invalidAction, want)
			}
			if d := obs.M.EnvelopesRejected.Get(tc.reason) - before; d != 1 {
				t.Errorf("%s: envelopes_rejected_total{%s} rose by %d, want 1", tc.name, tc.reason, d)
			}
			checks, _ := hs.sink.rows()
			row := checks[len(checks)-1]
			if row.EnvelopeError != tc.raw || row.Verdict != string(tt.invalidAction) || !slices.Equal(row.Rules, []string{"r-" + tt.id}) ||
				row.GPURenderer != "" || row.ScreenWidth != nil || row.CheckID != got.CheckID {
				t.Errorf("%s: row (code %q, verdict %q, rules %v, gpu %q); want the raw code, the tenant's action, the allow rule, no field",
					tc.name, row.EnvelopeError, row.Verdict, row.Rules, row.GPURenderer)
			}
		}
	}
}

// replayingOpener stands in for the replay guard's nonce claim, which
// needs Valkey (replay_valkey_test.go runs the real one): an envelope that
// opened once is refused as REPLAY_NONCE_REUSED when it comes again.
type replayingOpener struct {
	Opener
	mu   sync.Mutex
	used map[string]bool
}

func (o *replayingOpener) Open(ctx context.Context, env string, t envelope.Tenant) (*envelope.Opened, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.used[env] {
		return nil, envelope.ErrNonceReused
	}
	opened, err := o.Opener.Open(ctx, env, t)
	if err == nil {
		o.used[env] = true
	}
	return opened, err
}

// TestCheck_RequestFieldBlockHoldsWithoutAnEnvelope: a block rule whose
// every predicate names a request field still applies when the envelope is
// missing, broken or replayed (expired, or its nonce used before): a
// dry_run_block tenant answers block with the envelope code, and the row
// lists the rule. A request no rule matches keeps the tenant's action.
func TestCheck_RequestFieldBlockHoldsWithoutAnEnvelope(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	hs.h.deps.Opener = &replayingOpener{Opener: hs.h.deps.Opener, used: map[string]bool{}}
	hs.engine.Reload(rule.PartitionKey("acme", "signup"), []rule.Rule{
		{ID: "r-user", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
			Predicates: map[string]rule.Predicate{"user_id": {Operator: rule.OpEqual, Value: "u_banned"}}},
		{ID: "r-net", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
			Predicates: map[string]rule.Predicate{"ip": {Operator: rule.OpMask, Value: "203.0.113.0/24"}}},
	})
	s := hs.sealers(acme)
	used := seal(t, s.Own, 0)
	if got := checkAnswer(t, hs.post("/v1/check", acme, body("u_banned", used))); got.Action != rule.ActionBlock || got.EnvelopeError != "" {
		t.Fatalf("the envelope's first use: %+v, want block with no envelope error", got)
	}
	for _, tc := range []struct{ name, env, raw string }{
		{"missing", "", envelope.CodeMissing},
		{"broken", "sgo1.AAAA", envelope.CodeTooShort},
		{"expired", seal(t, s.Own, -10*time.Minute), envelope.CodeReplayExpired},
		{"replayed", used, envelope.CodeReplayNonceReused},
	} {
		for _, rc := range []struct {
			who, user, ip string
			action        rule.Action
			rules         []string
		}{
			{"the banned user", "u_banned", "198.51.100.7", rule.ActionBlock, []string{"r-user"}},
			{"the blocked network", "u_other", "203.0.113.9", rule.ActionBlock, []string{"r-net"}},
			{"a request no rule matches", "u_other", "198.51.100.7", acme.invalidAction, []string{}},
		} {
			b := body(rc.user, tc.env)
			b["ip"] = rc.ip
			got := checkAnswer(t, hs.post("/v1/check", acme, b))
			if got.Action != rc.action || got.EnvelopeError != envelope.PublicCode(tc.raw) {
				t.Errorf("%s, %s: verdict (%s, %s), want (%s, %s)", tc.name, rc.who, got.Action, got.EnvelopeError, rc.action, envelope.PublicCode(tc.raw))
			}
			checks, _ := hs.sink.rows()
			row := checks[len(checks)-1]
			if row.Verdict != string(rc.action) || row.EnvelopeError != tc.raw || !slices.Equal(row.Rules, rc.rules) {
				t.Errorf("%s, %s: row (verdict %q, code %q, rules %v), want (%s, %s, %v)",
					tc.name, rc.who, row.Verdict, row.EnvelopeError, row.Rules, rc.action, tc.raw, rc.rules)
			}
		}
	}
}

// TestCheck_MixedRuleNotAppliedWithoutAnEnvelope: after an envelope
// failure the event has no fingerprint field, so a rule that tests one is
// not applied, even where its missing predicate would match that empty
// event: a block on user_id and gpu_renderer missing, and a block on
// screen_width missing alone, leave the tenant's action, and the row lists
// neither. With an envelope that opened, the same rules apply as usual.
func TestCheck_MixedRuleNotAppliedWithoutAnEnvelope(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	hs.engine.Reload(rule.PartitionKey("acme", "signup"), []rule.Rule{
		{ID: "r-mixed", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
			Predicates: map[string]rule.Predicate{
				"user_id":      {Operator: rule.OpEqual, Value: "u_mixed"},
				"gpu_renderer": {Operator: rule.OpMissing},
			}},
		{ID: "r-fingerprint", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
			Predicates: map[string]rule.Predicate{"screen_width": {Operator: rule.OpMissing}}},
	})
	for _, env := range []string{"", "sgo1.AAAA"} {
		got := checkAnswer(t, hs.post("/v1/check", acme, body("u_mixed", env)))
		if got.Action != acme.invalidAction || got.EnvelopeError == "" {
			t.Errorf("envelope %q: verdict (%s, %s), want the tenant's %s with an envelope error", env, got.Action, got.EnvelopeError, acme.invalidAction)
		}
		checks, _ := hs.sink.rows()
		if row := checks[len(checks)-1]; row.Verdict != string(acme.invalidAction) || len(row.Rules) != 0 {
			t.Errorf("envelope %q: row (verdict %q, rules %v), want the tenant's action and no rule", env, row.Verdict, row.Rules)
		}
	}
	got := checkAnswer(t, hs.post("/v1/check", acme, body("u_mixed", hs.seal(acme, map[string]any{"cookie_enabled": true}, time.Time{}))))
	if got.Action != rule.ActionBlock || got.EnvelopeError != "" {
		t.Errorf("an opened envelope without gpu_renderer and screen_width: %+v, want block", got)
	}
	checks, _ := hs.sink.rows()
	if rules := slices.Sorted(slices.Values(checks[len(checks)-1].Rules)); !slices.Equal(rules, []string{"r-fingerprint", "r-mixed"}) {
		t.Errorf("an opened envelope: rules %v, want both", rules)
	}
}

// TestCheck_RequestFieldAllowKeepsTheTenantsAction: after an envelope
// failure, an allow rule on user_id that outranks a block rule on ip wins
// among the request-field rules, as it would with an envelope, but it
// cannot lower the tenant's invalid_envelope_action: a dry_run_block tenant
// answers dry_run_block, a block tenant block, and the row lists both
// rules. With an envelope that opened, the allow decides.
func TestCheck_RequestFieldAllowKeepsTheTenantsAction(t *testing.T) {
	hs := newHarness(t)
	strict := hs.addTenant("strict", rule.ActionBlock)
	for _, tt := range []testTenant{hs.tenants["acme"], strict} {
		hs.engine.Reload(rule.PartitionKey(tt.id, "signup"), []rule.Rule{
			{ID: "r-allow", TenantID: tt.id, Method: "signup", Action: rule.ActionAllow, Priority: 1001, Enabled: true,
				Predicates: map[string]rule.Predicate{"user_id": {Operator: rule.OpEqual, Value: "u_trusted"}}},
			{ID: "r-block", TenantID: tt.id, Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
				Predicates: map[string]rule.Predicate{"ip": {Operator: rule.OpMask, Value: "198.51.100.0/24"}}},
		})
		got := checkAnswer(t, hs.post("/v1/check", tt, body("u_trusted", "")))
		if got.Action != tt.invalidAction || got.EnvelopeError != envelope.PublicCode(envelope.CodeMissing) {
			t.Errorf("%s, no envelope: verdict (%s, %s), want the tenant's %s", tt.id, got.Action, got.EnvelopeError, tt.invalidAction)
		}
		checks, _ := hs.sink.rows()
		row := checks[len(checks)-1]
		if rules := slices.Sorted(slices.Values(row.Rules)); row.Verdict != string(tt.invalidAction) || !slices.Equal(rules, []string{"r-allow", "r-block"}) {
			t.Errorf("%s, no envelope: row (verdict %q, rules %v), want the tenant's action and both rules", tt.id, row.Verdict, rules)
		}
		if got := checkAnswer(t, hs.post("/v1/check", tt, body("u_trusted", hs.seal(tt, fp, time.Time{})))); got.Action != rule.ActionAllow {
			t.Errorf("%s, an opened envelope: %s, want allow (the allow rule outranks the block)", tt.id, got.Action)
		}
	}
}

// TestCheck_FailedEnvelopeRowListsTheKeptRules: the row of a check whose
// envelope failed lists every request-field rule that matched, the one
// that lost the resolution included, and none of the rules that test a
// fingerprint field.
func TestCheck_FailedEnvelopeRowListsTheKeptRules(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	hs.engine.Reload(rule.PartitionKey("acme", "signup"), []rule.Rule{
		{ID: "r-net", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
			Predicates: map[string]rule.Predicate{"ip": {Operator: rule.OpMask, Value: "198.51.100.0/24"}}},
		{ID: "r-user", TenantID: "acme", Method: "signup", Action: rule.ActionDryRunBlock, Priority: 50, Enabled: true,
			Predicates: map[string]rule.Predicate{
				"user_id":   {Operator: rule.OpIn, Value: `["u_listed","u_other"]`},
				"method":    {Operator: rule.OpEqual, Value: "signup"},
				"tenant_id": {Operator: rule.OpEqual, Value: "acme"},
			}},
		{ID: "r-mixed", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
			Predicates: map[string]rule.Predicate{
				"user_id":      {Operator: rule.OpEqual, Value: "u_listed"},
				"gpu_renderer": {Operator: rule.OpMissing},
			}},
		{ID: "r-fingerprint", TenantID: "acme", Method: "signup", Action: rule.ActionBlock, Priority: 100, Enabled: true,
			Predicates: map[string]rule.Predicate{"cookie_enabled": {Operator: rule.OpMissing}}},
	})
	got := checkAnswer(t, hs.post("/v1/check", acme, body("u_listed", "")))
	if got.Action != rule.ActionBlock {
		t.Errorf("verdict %s, want block (the ip rule)", got.Action)
	}
	checks, _ := hs.sink.rows()
	row := checks[len(checks)-1]
	if rules := slices.Sorted(slices.Values(row.Rules)); !slices.Equal(rules, []string{"r-net", "r-user"}) || row.Verdict != "block" {
		t.Errorf("row (verdict %q, rules %v), want block with r-net and r-user only", row.Verdict, rules)
	}
}

func seal(t *testing.T, s *envelope.Sealer, offset time.Duration) string {
	t.Helper()
	env, err := s.Seal(fp, envelope.SealOptions{TS: time.Now().Add(offset).UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// tamper changes one ciphertext byte of an envelope.
func tamper(t *testing.T, env string) string {
	t.Helper()
	b := []byte(env)
	i := len(envelope.Tag) + 400 // well inside the ciphertext's base64url
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	return string(b)
}

// TestLog_StoresEveryEventButReplays: /v1/log answers 202 {ok: true}
// whatever the envelope; a valid one stores its fields with no envelope
// error, a missing or broken one stores the event with the raw code and no
// fingerprint field (so the miners see that cohort), and a replay-guard
// refusal is counted and not stored. Nothing goes to checks.
func TestLog_StoresEveryEventButReplays(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	s := hs.sealers(acme)
	for _, tc := range []struct {
		name, env, raw string
		stored         bool
	}{
		{"valid", seal(t, s.Own, 0), "", true},
		{"missing", "", envelope.CodeMissing, true},
		{"another server's key", seal(t, s.OtherKey, 0), envelope.CodeKeyUnknown, true},
		{"tampered", tamper(t, seal(t, s.Own, 0)), envelope.CodeDecryptFailed, true},
		{"expired", seal(t, s.Own, -10*time.Minute), envelope.CodeReplayExpired, false},
		{"future", seal(t, s.Own, 10*time.Minute), envelope.CodeReplayFuture, false},
	} {
		_, before := hs.sink.rows()
		rec := hs.post("/v1/log", acme, body("u_log", tc.env))
		if rec.Code != http.StatusAccepted || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Errorf("%s: %d %s, want 202 {\"ok\":true}", tc.name, rec.Code, rec.Body.String())
		}
		checks, events := hs.sink.rows()
		if len(checks) != 0 {
			t.Fatalf("%s: /v1/log wrote %d checks rows", tc.name, len(checks))
		}
		if !tc.stored {
			if len(events) != len(before) {
				t.Errorf("%s: a replay-guard refusal was stored", tc.name)
			}
			continue
		}
		if len(events) != len(before)+1 {
			t.Fatalf("%s: %d new events, want 1", tc.name, len(events)-len(before))
		}
		e := events[len(events)-1]
		withFields := e.GPURenderer != "" && e.ScreenWidth != nil
		if e.EnvelopeError != tc.raw || withFields != (tc.raw == "") || e.Verdict != "" || e.CheckID != uuid.Nil {
			t.Errorf("%s: event (code %q, fields %v, verdict %q, check id %s)", tc.name, e.EnvelopeError, withFields, e.Verdict, e.CheckID)
		}
	}
}

// TestCheck_ShareOfInvalidEnvelopes: every /v1/check counts in the tenant's
// invalid-envelope share, with or without an envelope error; /v1/log does
// not count.
func TestCheck_ShareOfInvalidEnvelopes(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	hs.post("/v1/check", acme, body("u1", hs.seal(acme, fp, time.Time{})))
	hs.post("/v1/check", acme, body("u2", ""))
	hs.post("/v1/check", acme, body("u3", "sgo1.AAAA"))
	hs.post("/v1/log", acme, body("u4", ""))
	if got := hs.h.Shares().Of("acme"); got.Total != 3 || got.Invalid != 2 {
		t.Errorf("share %+v, want 2 invalid of 3", got)
	}
	if all := hs.h.Shares().All(); len(all) != 1 || all[0].TenantID != "acme" {
		t.Errorf("All = %+v", all)
	}
}

// TestCheck_CheckIDFailureIs500: when no check id can be drawn the answer
// is 500 INTERNAL_ERROR and nothing is stored or counted.
func TestCheck_CheckIDFailureIs500(t *testing.T) {
	hs := newHarness(t, withOptions(WithCheckIDs(func() (uuid.UUID, error) { return uuid.Nil, errors.New("no entropy") })))
	acme := hs.tenants["acme"]
	before := obs.M.CheckRequests.Get("allow")
	rec := hs.post("/v1/check", acme, body("u1", hs.seal(acme, fp, time.Time{})))
	if e := errorAnswer(t, rec); rec.Code != http.StatusInternalServerError || e.Code != "INTERNAL_ERROR" {
		t.Fatalf("%d %+v, want 500 INTERNAL_ERROR", rec.Code, e)
	}
	if checks, _ := hs.sink.rows(); len(checks) != 0 || obs.M.CheckRequests.Get("allow") != before {
		t.Error("a failed check was stored or counted")
	}
}

// TestCheck_CountsVerdicts: check_requests_total{verdict} counts each
// verdict, the invalid_envelope_action of a bad envelope included.
func TestCheck_CountsVerdicts(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	allow, shadow := obs.M.CheckRequests.Get("allow"), obs.M.CheckRequests.Get("dry_run_block")
	hs.post("/v1/check", acme, body("u1", hs.seal(acme, fp, time.Time{})))
	hs.post("/v1/check", acme, body("u2", ""))
	if obs.M.CheckRequests.Get("allow")-allow != 1 || obs.M.CheckRequests.Get("dry_run_block")-shadow != 1 {
		t.Error("check_requests_total did not count one allow and one dry_run_block")
	}
}

// TestCheck_ProcessingTimeSpansTheRequest: processing_time_us is measured
// from the request's start (RequestID), so it covers the key lookup and the
// envelope, and the stored value is the answered one.
func TestCheck_ProcessingTimeSpansTheRequest(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	start := time.Now()
	got := checkAnswer(t, hs.post("/v1/check", acme, body("u1", hs.seal(acme, fp, time.Time{}))))
	if elapsed := time.Since(start).Microseconds(); got.ProcessingTimeUS > elapsed || got.ProcessingTimeUS < 100 {
		t.Errorf("processing_time_us %d, want the RSA-bearing request's time (at most %d)", got.ProcessingTimeUS, elapsed)
	}
}

// TestCheck_CustomIsStoredAsSent: custom rides to the row with its numbers
// as sent (no float rounding) and its nested values.
func TestCheck_CustomIsStoredAsSent(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	b := body("u1", "")
	b["custom"] = json.RawMessage(`{"order":12345678901234567890,"ratio":0.1,"tags":["a",{"b":1e3}]}`)
	hs.post("/v1/check", acme, b)
	checks, _ := hs.sink.rows()
	got, err := json.Marshal(checks[0].Custom)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"order":12345678901234567890,"ratio":0.1,"tags":["a",{"b":1e3}]}` {
		t.Errorf("stored custom %s", got)
	}
}

// TestNew_PortsAreRequired: every port must be given (sink.Noop for no
// storage); New panics on a missing one.
func TestNew_PortsAreRequired(t *testing.T) {
	hs := newHarness(t)
	full := hs.h.deps
	for name, deps := range map[string]Deps{
		"opener":    {Evaluator: full.Evaluator, Sink: full.Sink, Collector: full.Collector, Readiness: full.Readiness},
		"evaluator": {Opener: full.Opener, Sink: full.Sink, Collector: full.Collector, Readiness: full.Readiness},
		"sink":      {Opener: full.Opener, Evaluator: full.Evaluator, Collector: full.Collector, Readiness: full.Readiness},
		"collector": {Opener: full.Opener, Evaluator: full.Evaluator, Sink: full.Sink, Readiness: full.Readiness},
		"readiness": {Opener: full.Opener, Evaluator: full.Evaluator, Sink: full.Sink, Collector: full.Collector},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("New without the %s did not panic", name)
				}
			}()
			New(deps, Config{})
		}()
	}
	h := New(Deps{Opener: full.Opener, Evaluator: full.Evaluator, Sink: sink.Noop{}, Collector: full.Collector, Readiness: full.Readiness}, Config{})
	if h.Shares() == nil || h.cfg.OuterWindow != 10*time.Minute {
		t.Errorf("defaults: shares %v, outer window %s", h.Shares(), h.cfg.OuterWindow)
	}
}

// TestIntake_RouteWithoutAuthIs500: a data-plane handler mounted without
// the auth (a wiring bug) refuses with 500 instead of serving a tenant-less
// request.
func TestIntake_RouteWithoutAuthIs500(t *testing.T) {
	hs := newHarness(t)
	raw, _ := json.Marshal(body("u1", ""))
	req := httptest.NewRequest(http.MethodPost, "/v1/check", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	c, _ := ginContext(rec, req)
	hs.h.Check(c)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status %d, want 500", rec.Code)
	}
}

func sortedKeys(m map[string]json.RawMessage) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestCheck_EnvelopeCannotSetServerFields: an envelope whose fingerprint
// names the fields the server sets (verdict, rules, check_id,
// envelope_error, the request fields), with values of any type, still opens:
// those names are dropped and counted, the request is answered 200, and the
// stored row carries the server's values only.
func TestCheck_EnvelopeCannotSetServerFields(t *testing.T) {
	hs := newHarness(t)
	acme := hs.tenants["acme"]
	before := obs.M.EnvelopeFieldsDropped.Get(envelope.DropServerSet)
	env := hs.seal(acme, map[string]any{
		"gpu_renderer": "ANGLE (dataplane test)",
		"check_id":     "not-a-uuid", "envelope_error": 5, "verdict": "block", "rules": []int{1},
		"processing_time_us": "x", "user_id": "u_forged", "ip": 7, "tenant_id": "globex", "custom": "x",
	}, time.Time{})
	got := checkAnswer(t, hs.post("/v1/check", acme, body("u_real", env)))
	if got.Action != rule.ActionAllow || got.EnvelopeError != "" {
		t.Fatalf("verdict %+v, want allow with no envelope error", got)
	}
	if d := obs.M.EnvelopeFieldsDropped.Get(envelope.DropServerSet) - before; d != 9 {
		t.Errorf("envelope_fields_dropped_total{server_set} rose by %d, want 9", d)
	}
	checks, _ := hs.sink.rows()
	e := checks[0]
	if e.CheckID != got.CheckID || e.EnvelopeError != "" || e.Verdict != "allow" || len(e.Rules) != 0 ||
		e.UserID != "u_real" || e.IP != "198.51.100.7" || e.TenantID != "acme" || e.Custom != nil ||
		e.GPURenderer != "ANGLE (dataplane test)" {
		t.Errorf("row %+v carries a value the envelope set", e)
	}
}

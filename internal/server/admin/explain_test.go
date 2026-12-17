package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// checkIDAt is a UUIDv7 carrying at.
func checkIDAt(t *testing.T, at time.Time) uuid.UUID {
	t.Helper()
	id, err := uuid.NewV7FromReader(bytes.NewReader(make([]byte, 64)))
	if err != nil {
		t.Fatal(err)
	}
	ms := at.UnixMilli()
	for i := 5; i >= 0; i-- {
		id[i] = byte(ms)
		ms >>= 8
	}
	return id
}

// explainData is explain's data.
type explainData struct {
	CheckID          string    `json:"check_id"`
	Timestamp        time.Time `json:"timestamp"`
	Method           string    `json:"method"`
	UserID           string    `json:"user_id"`
	IP               string    `json:"ip"`
	Verdict          string    `json:"verdict"`
	EnvelopeError    string    `json:"envelope_error"`
	ProcessingTimeUS int64     `json:"processing_time_us"`
	Matched          []struct {
		RuleID   string             `json:"rule_id"`
		Action   string             `json:"action"`
		Priority *int               `json:"priority"`
		Rule     *ruleData          `json:"rule"`
		Values   map[string]*string `json:"values"`
	} `json:"matched"`
}

// TestCheckIDTime: the time of a UUIDv7 is its first 48 bits, in
// milliseconds; check ids of the data plane parse, others do not.
func TestCheckIDTime(t *testing.T) {
	at := time.Date(2030, 1, 2, 23, 59, 59, 123_000_000, time.UTC)
	id := checkIDAt(t, at)
	if got := checkIDTime(id); !got.Equal(at) {
		t.Errorf("time %v, want %v", got, at)
	}
	fresh, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	if got := checkIDTime(fresh); time.Since(got).Abs() > time.Minute {
		t.Errorf("a fresh v7's time %v", got)
	}
	for s, want := range map[string]bool{
		id.String():                              true,
		strings.ToUpper(id.String()):             true,
		uuid.NewString():                         false, // v4
		"urn:uuid:" + id.String():                false,
		strings.ReplaceAll(id.String(), "-", ""): false,
		"{" + id.String() + "}":                  false,
		"not-a-uuid":                             false,
		"":                                       false,
	} {
		if _, ok := parseCheckID(s); ok != want {
			t.Errorf("parseCheckID(%q) = %v, want %v", s, ok, want)
		}
	}
}

// TestExplain: the check row read within t ± the outer window of the
// time in its check_id, its verdict and each matched rule with its current
// definition (a rule soft-deleted since included, with deleted_at; a rule
// the tenant does not have is null) and the values the event had for the
// rule's fields (null for an absent one).
func TestExplain(t *testing.T) {
	h := flowsHarness(t, withConfig(Config{Version: "0.1.0", OuterWindow: 2 * time.Minute}))
	at := t0.Add(-10 * time.Minute)
	id := checkIDAt(t, at)
	manual := h.createRule(`{"method":"login","predicates":{"ip":{"operator":"equal","value":"192.0.2.4"},"timezone":{"operator":"missing"}},` +
		`"action":"block","description":"d"}`)
	if rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/rules/"+manual.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Body.String())
	}
	auto := h.rules.addAuto("acme", "login-flow", "login", map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "Example"}}, rule.ActionDryRunBlock, 20)
	other := h.rules.addAuto("globex", "x", "login", map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: "Example"}}, rule.ActionBlock, 20)
	stored := at.Add(30 * time.Second)
	h.checks.add("acme", &sink.StoredCheck{At: stored, Event: model.Event{
		IP: "192.0.2.4", Method: "login", TenantID: "acme", UserID: "u_1", Timestamp: stored.Format(time.RFC3339Nano),
		Verdict: "block", ProcessingTimeUS: 812, CheckID: id, Rules: []string{manual.ID, auto.ID, other.ID},
		GPUVendor: "Example",
	}})

	var e explainData
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+id.String(), nil), http.StatusOK, &e)
	if e.CheckID != id.String() || !e.Timestamp.Equal(stored) || e.Method != "login" || e.UserID != "u_1" || e.IP != "192.0.2.4" ||
		e.Verdict != "block" || e.ProcessingTimeUS != 812 || e.EnvelopeError != "" || len(e.Matched) != 3 {
		t.Fatalf("explain %+v", e)
	}
	m := e.Matched[0]
	if m.RuleID != manual.ID || m.Rule == nil || m.Rule.DeletedAt == nil || m.Rule.Active || m.Action != "" || m.Priority != nil ||
		m.Values["ip"] == nil || *m.Values["ip"] != "192.0.2.4" || m.Values["timezone"] != nil || len(m.Values) != 2 {
		t.Errorf("the deleted manual rule %+v (%+v)", m, m.Rule)
	}
	if m := e.Matched[1]; m.Rule == nil || m.Rule.SourceFlow != "login-flow" || m.Values["gpu_vendor"] == nil || *m.Values["gpu_vendor"] != "Example" {
		t.Errorf("the auto rule %+v", m)
	}
	if m := e.Matched[2]; m.RuleID != other.ID || m.Rule != nil || len(m.Values) != 0 {
		t.Errorf("another tenant's rule id %+v", m)
	}
	read := h.checks.reads[len(h.checks.reads)-1]
	if read.tenant != "acme" || read.checkID != id || !read.from.Equal(at.Add(-2*time.Minute-envelope.NonceClaimTimeout-ExplainSlack)) ||
		!read.to.Equal(at.Add(2*time.Minute)) {
		t.Errorf("read %+v, want acme within [%v - (2m + %v + %v), %v + 2m]", read, at, envelope.NonceClaimTimeout, ExplainSlack, at)
	}
	// Another tenant's path does not find acme's check.
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/globex/checks/"+id.String(), nil), http.StatusNotFound, middleware.CodeNotFound)
}

// TestExplain_NotFound: a check not found is NOT_YET_VISIBLE while its time
// is less than a minute old (or ahead of the clock) and NOT_FOUND after.
func TestExplain_NotFound(t *testing.T) {
	h := flowsHarness(t)
	for _, tc := range []struct {
		age  time.Duration
		code string
	}{
		{0, middleware.CodeNotYetVisible},
		{59 * time.Second, middleware.CodeNotYetVisible},
		{-30 * time.Second, middleware.CodeNotYetVisible},
		{NotYetVisibleFor, middleware.CodeNotFound},
		{24 * time.Hour, middleware.CodeNotFound},
	} {
		id := checkIDAt(t, t0.Add(-tc.age))
		rec := h.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+id.String(), nil)
		expectError(t, rec, http.StatusNotFound, tc.code)
	}
	// A row outside the window is not found either: later than the window
	// ahead, or earlier than the window plus the open's longest gap behind.
	at := t0.Add(-time.Hour)
	lower := DefaultOuterWindow + envelope.NonceClaimTimeout + ExplainSlack
	for _, tc := range []struct {
		offset time.Duration
		found  bool
	}{
		{DefaultOuterWindow + time.Millisecond, false},
		{DefaultOuterWindow, true},
		{-lower, true},
		{-lower - time.Millisecond, false},
	} {
		id := checkIDAt(t, at.Add(time.Duration(len(h.checks.rows))*time.Millisecond))
		cid := checkIDTime(id)
		h.checks.add("acme", &sink.StoredCheck{At: cid.Add(tc.offset), Event: model.Event{CheckID: id, Method: "login", UserID: "u1",
			IP: "192.0.2.4", Verdict: string(rule.ActionAllow), ProcessingTimeUS: 7}})
		rec := h.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+id.String(), nil)
		if tc.found && rec.Code != http.StatusOK || !tc.found && rec.Code != http.StatusNotFound {
			t.Errorf("a row %v from the check_id time: %d %s", tc.offset, rec.Code, rec.Body.String())
		}
	}
}

// rowSink records the checks rows of the data plane.
type rowSink struct {
	mu   sync.Mutex
	rows []model.Event
}

func (s *rowSink) SendCheck(e *model.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows = append(s.rows, *e)
}
func (s *rowSink) SendEvent(*model.Event)      {}
func (s *rowSink) Close(context.Context) error { return nil }
func (s *rowSink) checks() []model.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.Event(nil), s.rows...)
}

// oneKey is a key lookup that knows one API key of tenant acme.
type oneKey struct{ hash, collectorID string }

func (k oneKey) FindWithTenant(_ context.Context, hash string) (*storage.KeyTenant, error) {
	if hash != k.hash {
		return nil, storage.ErrAPIKeyNotFound
	}
	return &storage.KeyTenant{
		Key:    model.APIKey{ID: "7d9c5f0e-1a2b-4c3d-8e9f-0a1b2c3d4e5f", TenantID: "acme", Status: "active"},
		Tenant: model.Tenant{ID: "acme", CollectorID: k.collectorID, InvalidEnvelopeAction: rule.ActionDryRunBlock},
	}, nil
}

type readyStub struct{}

func (readyStub) Ready(context.Context) dataplane.ReadyState { return dataplane.Ready }

// TestExplain_FindsACheckAtTheWindowEdge: the data plane checks a request
// timestamp against its clock at intake and draws the check_id only after
// the envelope opened, here a whole envelope.NonceClaimTimeout later (the
// longest a nonce claim may take). A request stamped the outer window
// minus 1ms behind the intake clock is accepted; explain finds its stored
// row by the check_id, although the row is older than the check_id's time
// minus the window.
func TestExplain_FindsACheckAtTheWindowEdge(t *testing.T) {
	const window = 10 * time.Minute
	intake := time.Now().UTC().Truncate(time.Millisecond)
	drawnAt := intake.Add(envelope.NonceClaimTimeout)
	cid := "AAAAAAAAAAAAAAAAAAAAAA"
	guard, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rows := &rowSink{}
	dp := dataplane.New(dataplane.Deps{
		Opener: envelope.NewOpener(envelopetest.Ring(t), guard), Evaluator: engine.NewEngine(), Sink: rows,
		Collector: &browser.Bundle{}, Readiness: readyStub{},
	}, dataplane.Config{Version: "0.1.0", OuterWindow: window},
		dataplane.WithClock(func() time.Time { return intake }),
		dataplane.WithCheckIDs(func() (uuid.UUID, error) { return checkIDAt(t, drawnAt), nil }))
	key, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	r.Use(middleware.RequestID())
	dp.Register(r, middleware.APIKeyAuth(oneKey{hash: credential.Hash(key), collectorID: cid}))
	env, err := envelopetest.Sealer(t, cid).Seal(map[string]any{"screen_width": 1920}, envelope.SealOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stamped := intake.Add(-window + time.Millisecond)
	body, _ := json.Marshal(map[string]any{"user_id": "u_edge", "ip": "192.0.2.7", "method": "login",
		"timestamp": stamped.Format(time.RFC3339Nano), "envelope": env})
	req := httptest.NewRequest(http.MethodPost, "/v1/check", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	var answer struct {
		Data struct {
			CheckID       string `json:"check_id"`
			EnvelopeError string `json:"envelope_error"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || rec.Code != http.StatusOK || answer.Data.EnvelopeError != "" {
		t.Fatalf("check: %d %s", rec.Code, rec.Body.String())
	}
	stored := rows.checks()
	if len(stored) != 1 || stored[0].CheckID.String() != answer.Data.CheckID {
		t.Fatalf("stored rows %+v", stored)
	}
	at, err := time.Parse(time.RFC3339Nano, stored[0].Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	if !at.Before(checkIDTime(stored[0].CheckID).Add(-window)) {
		t.Fatalf("the stored time %v is inside the check_id time minus the window: the case does not reach the edge", at)
	}

	// Explain reads the row back within its bounds, as ClickHouse would.
	h := flowsHarness(t, withConfig(Config{Version: "0.1.0", OuterWindow: window}))
	h.checks.add("acme", &sink.StoredCheck{At: at, Event: stored[0]})
	var got explainData
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+answer.Data.CheckID, nil), http.StatusOK, &got)
	if got.CheckID != answer.Data.CheckID || got.UserID != "u_edge" {
		t.Errorf("explain %+v", got)
	}
}

// TestExplain_Refusals: a check_id that is no UUIDv7 is 400; a tenant that
// is not there 404; without a check store (EVENT_SINK=none) and on a
// ClickHouse failure 500 naming the cause, never the driver's text.
func TestExplain_Refusals(t *testing.T) {
	h := flowsHarness(t)
	for _, s := range []string{"not-a-uuid", uuid.NewString(), "00000000-0000-0000-0000-000000000000"} {
		details := expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+s, nil), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, "check_id", middleware.IssueInvalid) {
			t.Errorf("%s: details %+v", s, details)
		}
	}
	id := checkIDAt(t, t0)
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/nobody/checks/"+id.String(), nil), http.StatusNotFound, middleware.CodeNotFound)

	h.checks.err = errors.New("clickhouse: dial tcp ch.internal:9000: connection refused")
	rec := h.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+id.String(), nil)
	expectError(t, rec, http.StatusInternalServerError, middleware.CodeInternalError)
	if msg := decode(t, rec).Error.Message; msg != msgExplainClickHouse || strings.Contains(rec.Body.String(), "ch.internal") {
		t.Errorf("message %q", msg)
	}

	n := flowsHarness(t, withoutChecks())
	rec = n.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+id.String(), nil)
	expectError(t, rec, http.StatusInternalServerError, middleware.CodeInternalError)
	if msg := decode(t, rec).Error.Message; !strings.Contains(msg, "EVENT_SINK=none") {
		t.Errorf("message %q", msg)
	}

	h.checks.err = nil
	h.checks.add("acme", &sink.StoredCheck{At: t0, Event: model.Event{CheckID: id, Rules: []string{uuid.NewString()}}})
	h.rules.err = errStore
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+id.String(), nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestExplain_EnvelopeError: a check whose envelope was refused carries the
// raw code and no matched rule.
func TestExplain_EnvelopeError(t *testing.T) {
	h := flowsHarness(t)
	id := checkIDAt(t, t0.Add(-time.Minute))
	h.checks.add("acme", &sink.StoredCheck{At: t0.Add(-time.Minute), Event: model.Event{CheckID: id, Verdict: "dry_run_block", EnvelopeError: envelope.CodeReplayExpired}})
	var e explainData
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/checks/"+id.String(), nil), http.StatusOK, &e)
	if e.EnvelopeError != envelope.CodeReplayExpired || e.Verdict != "dry_run_block" || e.Matched == nil || len(e.Matched) != 0 {
		t.Errorf("explain %+v", e)
	}
	if got := fmt.Sprint(len(h.rules.creates)); got != "0" {
		t.Errorf("explain wrote: %s", got)
	}
}

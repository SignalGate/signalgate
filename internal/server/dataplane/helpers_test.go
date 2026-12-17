package dataplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/storage"
)

// recordingSink keeps every row the handlers send.
type recordingSink struct {
	mu     sync.Mutex
	checks []*model.Event
	events []*model.Event
}

func (s *recordingSink) SendCheck(e *model.Event) {
	s.mu.Lock()
	s.checks = append(s.checks, e)
	s.mu.Unlock()
}
func (s *recordingSink) SendEvent(e *model.Event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}
func (s *recordingSink) Close(context.Context) error { return nil }

func (s *recordingSink) rows() (checks, events []*model.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*model.Event(nil), s.checks...), append([]*model.Event(nil), s.events...)
}

// keyStore is the key lookup of the tests: the keys of the tenants made by
// addTenant, and lookupFailure, whose lookup errors.
type keyStore struct {
	mu            sync.Mutex
	byHash        map[string]*storage.KeyTenant
	lookupFailure string
}

func (k *keyStore) FindWithTenant(_ context.Context, keyHash string) (*storage.KeyTenant, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if keyHash == credential.Hash(k.lookupFailure) {
		return nil, errors.New("postgres: connection refused")
	}
	kt, ok := k.byHash[keyHash]
	if !ok {
		return nil, storage.ErrAPIKeyNotFound
	}
	return kt, nil
}

// readiness is a settable Readiness.
type readinessStub struct {
	mu    sync.Mutex
	state ReadyState
}

func (r *readinessStub) Ready(context.Context) ReadyState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

func (r *readinessStub) set(s ReadyState) { r.mu.Lock(); r.state = s; r.mu.Unlock() }

// harness is a data plane on a gin engine as serve mounts it, with the
// test-only key as its keyring, a replay guard without Valkey (the nonce
// check fails open; the age and skew checks run) unless withGuard gives
// one, the real engine, and
// fakes for the key lookup, the sink and the readiness.
type harness struct {
	t      *testing.T
	h      *Handler
	r      *gin.Engine
	sink   *recordingSink
	keys   *keyStore
	engine *engine.Engine
	ready  *readinessStub
	// tenants by id: their key and collector id.
	tenants map[string]testTenant
}

type testTenant struct {
	id, key, collectorID string
	invalidAction        rule.Action
}

type harnessOption struct {
	cfg       Config
	bundle    *browser.Bundle
	handlerOp []Option
	guard     *envelope.ReplayGuard // nil: a guard without Valkey
}

func newHarness(t *testing.T, opts ...func(*harnessOption)) *harness {
	t.Helper()
	o := harnessOption{cfg: Config{Version: "0.1.0"}, bundle: builtBundle(t, "")}
	for _, f := range opts {
		f(&o)
	}
	guard := o.guard
	if guard == nil {
		var err error
		guard, err = envelope.NewReplayGuard(nil, harnessReplayConfig)
		if err != nil {
			t.Fatal(err)
		}
	}
	hs := &harness{
		t:       t,
		sink:    &recordingSink{},
		keys:    &keyStore{byHash: map[string]*storage.KeyTenant{}, lookupFailure: testKey("lookup-failure")},
		engine:  engine.NewEngine(),
		ready:   &readinessStub{state: Ready},
		tenants: map[string]testTenant{},
	}
	hs.h = New(Deps{
		Opener:    envelope.NewOpener(envelopetest.Ring(t), guard),
		Evaluator: hs.engine,
		Sink:      hs.sink,
		Collector: o.bundle,
		Readiness: hs.ready,
	}, o.cfg, o.handlerOp...)
	gin.SetMode(gin.TestMode)
	hs.r = gin.New()
	hs.r.RedirectTrailingSlash = false
	hs.r.Use(middleware.RequestID())
	hs.h.Register(hs.r, middleware.APIKeyAuth(hs.keys))
	hs.addTenant("acme", rule.ActionDryRunBlock)
	return hs
}

// harnessReplayConfig is the server's default replay windows.
var harnessReplayConfig = envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second}

func withConfig(c Config) func(*harnessOption) { return func(o *harnessOption) { o.cfg = c } }
func withGuard(g *envelope.ReplayGuard) func(*harnessOption) {
	return func(o *harnessOption) { o.guard = g }
}
func withBundle(b *browser.Bundle) func(*harnessOption) {
	return func(o *harnessOption) { o.bundle = b }
}
func withOptions(opts ...Option) func(*harnessOption) {
	return func(o *harnessOption) { o.handlerOp = opts }
}

// testKey is a well-formed API key derived from a label.
func testKey(label string) string {
	k, err := credential.NewFrom(credential.APIKey, bytes.NewReader(sha256Of(label)))
	if err != nil {
		panic(err)
	}
	return k
}

func sha256Of(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// addTenant makes a live tenant with one active key.
func (hs *harness) addTenant(id string, invalid rule.Action) testTenant {
	hs.t.Helper()
	cid, err := tenant.NewCollectorID()
	if err != nil {
		hs.t.Fatal(err)
	}
	tt := testTenant{id: id, key: testKey("key-" + id), collectorID: cid, invalidAction: invalid}
	hs.keys.mu.Lock()
	hs.keys.byHash[credential.Hash(tt.key)] = &storage.KeyTenant{
		Key:    model.APIKey{ID: "key-" + id, TenantID: id, Status: "active"},
		Tenant: model.Tenant{ID: id, CollectorID: cid, InvalidEnvelopeAction: invalid},
	}
	hs.keys.mu.Unlock()
	hs.tenants[id] = tt
	return tt
}

// sealers are the fixture sealers of a tenant: its own config, a key the
// keyring does not hold (the deployment key of envelopetest), another
// collector id.
func (hs *harness) sealers(tt testTenant) apitest.Sealers {
	other, err := tenant.NewCollectorID()
	if err != nil {
		hs.t.Fatal(err)
	}
	return apitest.Sealers{
		Own:         envelopetest.Sealer(hs.t, tt.collectorID),
		OtherKey:    envelopetest.DeploymentSealer(hs.t, tt.collectorID),
		OtherTenant: envelopetest.Sealer(hs.t, other),
	}
}

// seal seals fp for a tenant at ts (zero: now).
func (hs *harness) seal(tt testTenant, fp any, ts time.Time) string {
	hs.t.Helper()
	opts := envelope.SealOptions{}
	if !ts.IsZero() {
		opts.TS = ts.UnixMilli()
	}
	env, err := envelopetest.Sealer(hs.t, tt.collectorID).Seal(fp, opts)
	if err != nil {
		hs.t.Fatal(err)
	}
	return env
}

// serve sends a request and, when the document documents its route,
// checks both sides against the API document: the request
// (apitest.CheckRequest: its parameters, headers and body) and the answer.
// A request the document accepts may still be refused (a 4xx for what the
// schema cannot say, such as an IP with a zone), but a 2xx needs a request
// the document accepts, and a request the document refuses must be
// answered with a 4xx. documented=false is for a request the document must
// not know, which is checked too: a documented request always has both
// sides validated.
func (hs *harness) serve(req *http.Request, documented bool) *httptest.ResponseRecorder {
	hs.t.Helper()
	if got := apitest.Documented(hs.t, apitest.DataPlane, req); got != documented {
		hs.t.Errorf("%s %s: the API document documents it: %v, the test says %v", req.Method, req.URL.Path, got, documented)
	}
	var refused error
	if documented {
		checkedRequests.Add(1)
		refused = apitest.CheckRequest(apitest.DataPlane, req, readBody(hs.t, req))
	}
	rec := httptest.NewRecorder()
	hs.r.ServeHTTP(rec, req)
	if documented {
		requireRequestAgrees(hs.t, req, rec.Code, refused)
		apitest.Validate(hs.t, req, rec)
	}
	return rec
}

// checkedRequests counts the requests serve checked against the API
// document, each with its answer (TestMain prints it).
var checkedRequests atomic.Int64

// readBody reads req's body and puts an unread copy back, for the request
// check before the handler reads it.
func readBody(t *testing.T, req *http.Request) []byte {
	t.Helper()
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("read the request body: %v", err)
	}
	_ = req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(raw))
	return raw
}

// requireRequestAgrees fails the test when the answer's status and the
// document's verdict on the request (refused: CheckRequest's error, nil when
// it accepts the request) disagree: a 2xx to a request the document
// refuses, or anything but a 4xx to one it refuses.
func requireRequestAgrees(t *testing.T, req *http.Request, status int, refused error) {
	t.Helper()
	switch {
	case refused != nil && status >= 200 && status < 300:
		t.Errorf("apitest: %s %s was answered %d, but the API document refuses the request: %v", req.Method, req.URL.Path, status, refused)
	case refused != nil && (status < 400 || status >= 500):
		t.Errorf("apitest: %s %s was answered %d, but a request the API document refuses must get a 4xx: %v", req.Method, req.URL.Path, status, refused)
	}
}

// post sends a JSON body to path as tenant tt.
func (hs *harness) post(path string, tt testTenant, body any) *httptest.ResponseRecorder {
	hs.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		hs.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tt.key)
	return hs.serve(req, true)
}

// body is a valid request body for user with the envelope (omitted when
// empty) and the request time now.
func body(user, env string) map[string]any {
	b := map[string]any{
		"user_id":   user,
		"ip":        "198.51.100.7",
		"method":    "signup",
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
	}
	if env != "" {
		b["envelope"] = env
	}
	return b
}

// checkAnswer decodes a /v1/check 200.
func checkAnswer(t *testing.T, rec *httptest.ResponseRecorder) CheckData {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool      `json:"ok"`
		Data CheckData `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("not a verdict: %v (%s)", err, rec.Body.String())
	}
	return resp.Data
}

// errorAnswer decodes an error answer.
func errorAnswer(t *testing.T, rec *httptest.ResponseRecorder) middleware.ErrorBody {
	t.Helper()
	var resp middleware.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.OK || resp.Error == nil {
		t.Fatalf("not an error answer: %v (%s)", err, rec.Body.String())
	}
	return *resp.Error
}

// iife is a stand-in IIFE build.
func iife(tag string) []byte {
	return []byte(`var SignalGateOSS=(function(){return{tag:"` + tag + `"}})();`)
}

// builtBundle is a bundle with a current build and, when previous is a
// version, a previous-minor build of it.
func builtBundle(t *testing.T, previous string) *browser.Bundle {
	t.Helper()
	slot := fstest.MapFS{}
	if previous != "" {
		slot[previous+".js"] = &fstest.MapFile{Data: iife("previous " + previous)}
	}
	b, err := browser.Load(fstest.MapFS{browser.ScriptFile: &fstest.MapFile{Data: iife("current")}}, slot)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// emptyBundle is a binary without a collector build.
func emptyBundle(t *testing.T) *browser.Bundle {
	t.Helper()
	b, err := browser.Load(fstest.MapFS{}, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// digest names a body, to compare served bytes.
func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ginContext is a bare gin context for a request, without any middleware.
func ginContext(rec *httptest.ResponseRecorder, req *http.Request) (*gin.Context, *gin.Engine) {
	c, r := gin.CreateTestContext(rec)
	c.Request = req
	return c, r
}

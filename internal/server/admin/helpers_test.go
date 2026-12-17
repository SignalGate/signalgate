package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/server/apitest"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// t0 is the fakes' clock: tenants and keys are created one second apart
// from it.
var t0 = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

// fakeTenants is an in-memory TenantStore with the Postgres store's
// semantics: ids are never reused, a deleted tenant is not found, and a
// list is in (created_at, id) order. calls counts every method call.
type fakeTenants struct {
	mu    sync.Mutex
	rows  map[string]*model.Tenant
	next  int
	err   error // returned by every method when set
	calls int
}

func newFakeTenants() *fakeTenants { return &fakeTenants{rows: map[string]*model.Tenant{}} }

func (f *fakeTenants) add(id string) *model.Tenant {
	t, err := f.Create(context.Background(), storage.TenantCreate{ID: id})
	if err != nil {
		panic(err)
	}
	f.calls = 0
	return t
}

func (f *fakeTenants) Create(_ context.Context, in storage.TenantCreate) (*model.Tenant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if _, taken := f.rows[in.ID]; taken {
		return nil, storage.ErrTenantExists
	}
	cid, err := tenant.NewCollectorID()
	if err != nil {
		return nil, err
	}
	name, action := in.Name, in.InvalidEnvelopeAction
	if name == "" {
		name = in.ID
	}
	if action == "" {
		action = tenant.DefaultInvalidEnvelopeAction
	}
	f.next++
	t := &model.Tenant{ID: in.ID, Name: name, CollectorID: cid, InvalidEnvelopeAction: action, CreatedAt: t0.Add(time.Duration(f.next) * time.Second)}
	f.rows[in.ID] = t
	c := *t
	return &c, nil
}

func (f *fakeTenants) Get(_ context.Context, id string) (*model.Tenant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	t, ok := f.rows[id]
	if !ok || t.DeletedAt != nil {
		return nil, storage.ErrTenantNotFound
	}
	c := *t
	return &c, nil
}

func (f *fakeTenants) ListPage(_ context.Context, after *storage.Position, limit int) ([]model.Tenant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	var all []model.Tenant
	for _, t := range f.rows {
		if t.DeletedAt == nil {
			all = append(all, *t)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.Before(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})
	var out []model.Tenant
	for _, t := range all {
		if after != nil && (t.CreatedAt.Before(after.CreatedAt) || (t.CreatedAt.Equal(after.CreatedAt) && t.ID <= after.ID)) {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, t)
	}
	return out, nil
}

func (f *fakeTenants) Update(_ context.Context, id string, p storage.TenantPatch) (*model.Tenant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	t, ok := f.rows[id]
	if !ok || t.DeletedAt != nil {
		return nil, storage.ErrTenantNotFound
	}
	if p.Name != nil {
		t.Name = *p.Name
		if t.Name == "" {
			t.Name = id
		}
	}
	if p.InvalidEnvelopeAction != nil {
		t.InvalidEnvelopeAction = *p.InvalidEnvelopeAction
	}
	c := *t
	return &c, nil
}

func (f *fakeTenants) Delete(_ context.Context, id string) (*storage.TenantDeletion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	t, ok := f.rows[id]
	if !ok || t.DeletedAt != nil {
		return nil, storage.ErrTenantNotFound
	}
	at := t0.Add(time.Hour)
	t.DeletedAt = &at
	c := *t
	return &storage.TenantDeletion{Tenant: &c, KeysRevoked: 2, FlowsDeleted: 1, RulesDeleted: 3}, nil
}

// createdKey records one APIKeyStore.Create.
type createdKey struct {
	tenant, name, hash, prefix string
	expiresAt                  *time.Time
}

// fakeKeys is an in-memory APIKeyStore scoped by tenant like the Postgres
// store; a create for a tenant fakeTenants does not hold live is
// ErrTenantNotFound.
type fakeKeys struct {
	mu       sync.Mutex
	tenants  *fakeTenants
	rows     map[string]*model.APIKey
	next     int
	err      error
	creates  []createdKey
	revokes  [][2]string // tenant, id
	listings []string    // tenant of each ListPage
	calls    int
}

func newFakeKeys(tenants *fakeTenants) *fakeKeys {
	return &fakeKeys{tenants: tenants, rows: map[string]*model.APIKey{}}
}

func (f *fakeKeys) Create(_ context.Context, tenantID, name, keyHash, keyPrefix string, expiresAt *time.Time) (*model.APIKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.creates = append(f.creates, createdKey{tenantID, name, keyHash, keyPrefix, expiresAt})
	if f.err != nil {
		return nil, f.err
	}
	f.tenants.mu.Lock()
	t, ok := f.tenants.rows[tenantID]
	f.tenants.mu.Unlock()
	if !ok || t.DeletedAt != nil {
		return nil, storage.ErrTenantNotFound
	}
	f.next++
	k := &model.APIKey{ID: uuid.NewString(), TenantID: tenantID, Name: name, KeyHash: keyHash, Prefix: keyPrefix,
		Status: "active", CreatedAt: t0.Add(time.Duration(f.next) * time.Second), ExpiresAt: expiresAt}
	f.rows[k.ID] = k
	c := *k
	c.KeyHash = ""
	return &c, nil
}

func (f *fakeKeys) ListPage(_ context.Context, tenantID string, after *storage.Position, limit int) ([]model.APIKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.listings = append(f.listings, tenantID)
	if f.err != nil {
		return nil, f.err
	}
	var all []model.APIKey
	for _, k := range f.rows {
		if k.TenantID == tenantID {
			c := *k
			c.KeyHash = ""
			all = append(all, c)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.Before(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})
	var out []model.APIKey
	for _, k := range all {
		if after != nil && (k.CreatedAt.Before(after.CreatedAt) || (k.CreatedAt.Equal(after.CreatedAt) && k.ID <= after.ID)) {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, k)
	}
	return out, nil
}

func (f *fakeKeys) Revoke(_ context.Context, tenantID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.revokes = append(f.revokes, [2]string{tenantID, id})
	if f.err != nil {
		return f.err
	}
	// Each miss wraps the sentinel with its own detail, so a handler that
	// let the detail through would answer differently per cause.
	k, ok := f.rows[id]
	switch {
	case !ok:
		return storage.ErrAPIKeyNotFound
	case k.TenantID != tenantID:
		return fmt.Errorf("key of tenant %s: %w", k.TenantID, storage.ErrAPIKeyNotFound)
	case k.Status != "active":
		return fmt.Errorf("key already %s: %w", k.Status, storage.ErrAPIKeyNotFound)
	}
	k.Status = "revoked"
	at := t0.Add(time.Hour)
	k.RevokedAt = &at
	return nil
}

// fakeKeyUsage is the key_usage table.
type fakeKeyUsage struct {
	rows  []storage.KeyUsage
	err   error
	calls int
}

func (f *fakeKeyUsage) List(context.Context) ([]storage.KeyUsage, error) {
	f.calls++
	return f.rows, f.err
}

// fakeUsage is the opener's in-memory use.
type fakeUsage struct{ rows []envelope.KeyUsage }

func (f *fakeUsage) Usage() []envelope.KeyUsage { return f.rows }

// fakePublisher records the publishes.
type fakePublisher struct {
	mu         sync.Mutex
	full       int
	flows      []string
	partitions []string
	keys       []string // the tenants of api_keys_changed
	err        error
}

func (f *fakePublisher) PublishKeysChanged(_ context.Context, tenantID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = append(f.keys, tenantID)
	return f.err
}

// keysPublished returns the tenants published on api_keys_changed so far
// and forgets them.
func (f *fakePublisher) keysPublished() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	keys := f.keys
	f.keys = nil
	return keys
}

// fakeKeyCache records the tenants whose cached keys were dropped.
type fakeKeyCache struct {
	mu      sync.Mutex
	dropped []string
}

func (f *fakeKeyCache) InvalidateTenant(tenantID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropped = append(f.dropped, tenantID)
}

// invalidated returns the tenants dropped so far and forgets them.
func (f *fakeKeyCache) invalidated() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.dropped
	f.dropped = nil
	return d
}

func (f *fakePublisher) PublishInvalidation(_ context.Context, tenantID, method string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.partitions = append(f.partitions, rule.FormatInvalidation(tenantID, method))
	return f.err
}

// published returns what was published so far and forgets it.
func (f *fakePublisher) published() (full int, flows, partitions []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	full, flows, partitions = f.full, f.flows, f.partitions
	f.full, f.flows, f.partitions = 0, nil, nil
	return full, flows, partitions
}

func (f *fakePublisher) PublishFullInvalidation(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.full++
	return f.err
}

func (f *fakePublisher) PublishFlowsChanged(_ context.Context, key flowspec.FlowKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flows = append(f.flows, flowspec.FormatFlowsChanged(key))
	return f.err
}

// fakeHealth returns a fixed Health and counts its calls.
type fakeHealth struct {
	h     Health
	calls int
}

func (f *fakeHealth) Health(context.Context) Health { f.calls++; return f.h }

// fakeDepth is a sink's queue depth.
type fakeDepth int

func (d fakeDepth) QueueDepth() int { return int(d) }

// harness is the admin plane on a gin engine as serve mounts it, over
// fakes.
type harness struct {
	t             *testing.T
	token         string
	tenants       *fakeTenants
	keys          *fakeKeys
	flows         *fakeFlows
	previews      *fakePreviews
	rules         *fakeRules
	checks        *fakeChecks
	noChecks      bool
	usage         *fakeKeyUsage
	opened        *fakeUsage
	publisher     *fakePublisher
	keyCache      *fakeKeyCache
	health        *fakeHealth
	ring          Keyring
	engine        *engine.Engine
	shares        *dataplane.EnvelopeShares
	collectorReqs *dataplane.CollectorRequests
	bundle        *browser.Bundle
	cfg           Config
	opts          []Option
	auth          gin.HandlerFunc // nil: AdminAuth(token)
	noPub         bool
	h             *Handler
	r             *gin.Engine
}

type harnessOption func(*harness)

func withConfig(c Config) harnessOption          { return func(h *harness) { h.cfg = c } }
func withBundle(b *browser.Bundle) harnessOption { return func(h *harness) { h.bundle = b } }
func withAuth(a gin.HandlerFunc) harnessOption   { return func(h *harness) { h.auth = a } }

// withoutPublisher wires storage.NoPublisher (serve without Valkey).
func withoutPublisher() harnessOption { return func(h *harness) { h.noPub = true } }

// withoutChecks wires sink.NoChecks (serve with EVENT_SINK=none).
func withoutChecks() harnessOption     { return func(h *harness) { h.noChecks = true } }
func withRing(k Keyring) harnessOption { return func(h *harness) { h.ring = k } }
func withOptions(o ...Option) harnessOption {
	return func(h *harness) { h.opts = append(h.opts, o...) }
}

// newHarness builds the harness: the test-only key's ring, an empty
// engine, empty shares, no collector build, version 0.1.0 and the default
// public URL, the clock at t0.
func newHarness(t *testing.T, opts ...harnessOption) *harness {
	t.Helper()
	gin.SetMode(gin.TestMode)
	token, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	tenants := newFakeTenants()
	flows := newFakeFlows(tenants)
	h := &harness{
		t: t, token: token, tenants: tenants, keys: newFakeKeys(tenants),
		flows: flows, previews: newFakePreviews(flows), rules: newFakeRules(tenants), checks: newFakeChecks(),
		usage: &fakeKeyUsage{}, opened: &fakeUsage{}, publisher: &fakePublisher{}, keyCache: &fakeKeyCache{},
		health: &fakeHealth{}, ring: envelopetest.Ring(t), engine: engine.NewEngine(),
		shares: dataplane.NewEnvelopeShares(), collectorReqs: dataplane.NewCollectorRequests(), bundle: &browser.Bundle{},
		cfg: Config{Version: "0.1.0", PublicURL: "http://localhost:8080", Started: t0.Add(-90 * time.Second),
			FlowLimits: flowspec.Limits{RetentionDays: 30}},
	}
	for _, o := range opts {
		o(h)
	}
	deps := Deps{
		Tenants: h.tenants, APIKeys: h.keys, Flows: h.flows, Previews: h.previews, Rules: h.rules,
		Checks: h.checks, KeyUsage: h.usage, Keyring: h.ring, Usage: h.opened, Publisher: h.publisher,
		KeyCache: h.keyCache, Collector: h.bundle, Engine: h.engine, Health: h.health, Sink: fakeDepth(7), Shares: h.shares,
		CollectorRequests: h.collectorReqs,
	}
	// The explicit no-ops serve wires without ClickHouse or Valkey.
	if h.noChecks {
		deps.Checks = sink.NoChecks{}
	}
	if h.noPub {
		deps.Publisher = storage.NoPublisher{}
	}
	h.h = New(deps, h.cfg, append([]Option{WithClock(func() time.Time { return t0 })}, h.opts...)...)
	h.r = gin.New()
	h.r.Use(middleware.RequestID())
	auth := h.auth
	if auth == nil {
		auth = middleware.AdminAuth(token)
	}
	h.h.Register(h.r, auth)
	return h
}

// do sends one request with the admin token and a fixed request id.
func (h *harness) do(method, path string, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	return h.doAs(h.token, method, path, body)
}

// doAs sends one request with the given bearer ("" for none).
func (h *harness) doAs(bearer, method, path string, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			h.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set(middleware.RequestIDHeader, "req-admin")
	return h.serve(req)
}

// serve sends a prepared request and, when the admin plane documents the
// request's route, checks both sides against the API document: the
// request (apitest.CheckRequest: its parameters, headers and body), and the
// answer. A request the document accepts may still be refused (a 4xx for
// what the schema cannot say, such as an unknown tenant), but a 2xx needs a
// request the document accepts, and a request the document refuses must
// be answered with a 4xx. A request only NoRoute answers (an unknown path
// or method, a data-plane path) is not checked: TestRegister_Routes pins
// that every mounted route is documented. A document that does not load
// fails the test.
func (h *harness) serve(req *http.Request) *httptest.ResponseRecorder {
	h.t.Helper()
	documented := apitest.Documented(h.t, apitest.AdminPlane, req)
	var refused error
	if documented {
		checkedRequests.Add(1)
		refused = apitest.CheckRequest(apitest.AdminPlane, req, readBody(h.t, req))
	}
	rec := httptest.NewRecorder()
	h.r.ServeHTTP(rec, req)
	if documented {
		requireRequestAgrees(h.t, req, rec.Code, refused)
		apitest.ValidateAdmin(h.t, req, rec)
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

// envelope is a decoded answer.
type answer struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error *struct {
		Code      string              `json:"code"`
		Message   string              `json:"message"`
		RequestID string              `json:"request_id"`
		Details   []middleware.Detail `json:"details"`
	} `json:"error"`
}

// decode reads an answer and checks the envelope's invariants: ok with
// data and no error, or not ok with an error carrying the request id.
func decode(t *testing.T, rec *httptest.ResponseRecorder) answer {
	t.Helper()
	var a answer
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatalf("answer is not JSON: %v (%s)", err, rec.Body.String())
	}
	if a.OK != (a.Error == nil) {
		t.Fatalf("ok=%v with error %+v: %s", a.OK, a.Error, rec.Body.String())
	}
	if a.Error != nil && a.Error.RequestID != "req-admin" {
		t.Errorf("error request_id = %q, want the request's", a.Error.RequestID)
	}
	return a
}

// expectError requires status and code and returns the error's details.
func expectError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) []middleware.Detail {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	a := decode(t, rec)
	if a.Error == nil || a.Error.Code != code {
		t.Fatalf("error %+v, want %s: %s", a.Error, code, rec.Body.String())
	}
	return a.Error.Details
}

// expectData requires status and decodes the data into v.
func expectData(t *testing.T, rec *httptest.ResponseRecorder, status int, v any) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	a := decode(t, rec)
	if !a.OK {
		t.Fatalf("not ok: %s", rec.Body.String())
	}
	if v != nil {
		if err := json.Unmarshal(a.Data, v); err != nil {
			t.Fatalf("data: %v (%s)", err, a.Data)
		}
	}
}

// hasDetail reports whether details hold field with issue.
func hasDetail(details []middleware.Detail, field, issue string) bool {
	for _, d := range details {
		if d.Field == field && d.Issue == issue {
			return true
		}
	}
	return false
}

// builtBundle is a collector build holding a stand-in IIFE.
func builtBundle(t *testing.T) *browser.Bundle {
	t.Helper()
	b, err := browser.Load(fstest.MapFS{browser.ScriptFile: &fstest.MapFile{Data: []byte(`var SignalGateOSS={};`)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// errStore is a store failure whose text must never reach an answer.
var errStore = errors.New("postgres: connection refused to db.internal:5432")

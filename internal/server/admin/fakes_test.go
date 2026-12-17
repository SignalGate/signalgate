package admin

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// The in-memory stores of the flow, preview, rule and explain routes, with
// the Postgres stores' semantics: every method is scoped by the tenant, a
// write for a tenant fakeTenants does not hold live is ErrTenantNotFound,
// and lists are in (created_at, id) order.

// liveTenant reports whether the fake tenants hold id live.
func (f *fakeTenants) live(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.rows[id]
	return ok && t.DeletedAt == nil
}

// flowKey is the fake's composite primary key.
func flowKey(tenantID, name string) string { return tenantID + "\x00" + name }

// specString reads one string member of a stored spec ("" when absent).
func specString(spec []byte, key string) string {
	var probe map[string]any
	_ = json.Unmarshal(spec, &probe)
	v, _ := probe[key].(string)
	return v
}

// fakeFlows is an in-memory FlowStore.
type fakeFlows struct {
	mu      sync.Mutex
	tenants *fakeTenants
	rows    map[string]*model.FlowSpecRow
	next    int
	err     error // returned by every method when set
	// ruleMethods are the methods of the flow's live auto rules an action
	// change rewrites (the real store returns those of the rules it
	// changed).
	ruleMethods []string
	// autoDeleted is what Delete reports as the soft-deleted auto rules.
	autoDeleted int64
	calls       int
	creates     []model.FlowSpecRow
	updates     []bool // force of each Update
	patches     []storage.FlowPatch
	deletes     []string // flowKey of each Delete
}

func newFakeFlows(tenants *fakeTenants) *fakeFlows {
	return &fakeFlows{tenants: tenants, rows: map[string]*model.FlowSpecRow{}}
}

func (f *fakeFlows) Create(_ context.Context, tenantID, name string, enabled bool, specJSON []byte) (*model.FlowSpecRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.creates = append(f.creates, model.FlowSpecRow{TenantID: tenantID, Name: name, Enabled: enabled, Spec: append([]byte(nil), specJSON...)})
	if f.err != nil {
		return nil, f.err
	}
	if !f.tenants.live(tenantID) {
		return nil, storage.ErrTenantNotFound
	}
	k := flowKey(tenantID, name)
	if _, dup := f.rows[k]; dup {
		return nil, storage.ErrFlowNameTaken
	}
	f.next++
	at := t0.Add(time.Duration(f.next) * time.Second)
	row := &model.FlowSpecRow{TenantID: tenantID, Name: name, Enabled: enabled, Spec: append([]byte(nil), specJSON...), CreatedAt: at, UpdatedAt: at}
	f.rows[k] = row
	c := *row
	return &c, nil
}

func (f *fakeFlows) Get(_ context.Context, tenantID, name string) (*model.FlowSpecRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	row, ok := f.rows[flowKey(tenantID, name)]
	if !ok {
		return nil, storage.ErrFlowNotFound
	}
	c := *row
	return &c, nil
}

func (f *fakeFlows) sorted(tenantID string) []model.FlowSpecRow {
	var all []model.FlowSpecRow
	for _, r := range f.rows {
		if tenantID == "" || r.TenantID == tenantID {
			all = append(all, *r)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.Before(all[j].CreatedAt)
		}
		return all[i].Name < all[j].Name
	})
	return all
}

func (f *fakeFlows) ListPage(_ context.Context, tenantID string, after *storage.Position, limit int) ([]model.FlowSpecRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	var out []model.FlowSpecRow
	for _, r := range f.sorted(tenantID) {
		if after != nil && (r.CreatedAt.Before(after.CreatedAt) || (r.CreatedAt.Equal(after.CreatedAt) && r.Name <= after.ID)) {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeFlows) List(_ context.Context, filter storage.ListFilter) ([]model.FlowSpecRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	all := f.sorted(filter.TenantID)
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	return all, nil
}

// guardGoLive is the real store's go-live guard on the fake's row.
func guardGoLive(row *model.FlowSpecRow, next rule.Action, force bool) error {
	if force || next != rule.ActionBlock || row.LastRunStatus == nil || *row.LastRunStatus != "guard_tripped" {
		return nil
	}
	e := &storage.GuardTrippedError{}
	if row.LastError != nil {
		e.LastError = *row.LastError
	}
	return e
}

func (f *fakeFlows) Update(_ context.Context, tenantID, name string, enabled bool, specJSON []byte, force bool) (*storage.FlowWrite, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.updates = append(f.updates, force)
	if f.err != nil {
		return nil, f.err
	}
	row, ok := f.rows[flowKey(tenantID, name)]
	if !ok {
		return nil, storage.ErrFlowNotFound
	}
	if stored, next := specString(row.Spec, "method"), specString(specJSON, "method"); stored != next {
		return nil, &storage.MethodChangedError{Stored: stored, Requested: next}
	}
	w := &storage.FlowWrite{}
	next := rule.Action(specString(specJSON, "action"))
	if w.ActionChanged = specString(row.Spec, "action") != string(next); w.ActionChanged {
		if err := guardGoLive(row, next, force); err != nil {
			return nil, err
		}
		w.RulesUpdated, w.Methods = int64(len(f.ruleMethods)), f.ruleMethods
	}
	row.Enabled = enabled
	row.Spec = append([]byte(nil), specJSON...)
	row.UpdatedAt = row.UpdatedAt.Add(time.Minute)
	c := *row
	w.Row = &c
	return w, nil
}

func (f *fakeFlows) Patch(_ context.Context, tenantID, name string, p storage.FlowPatch) (*storage.FlowWrite, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.patches = append(f.patches, p)
	if f.err != nil {
		return nil, f.err
	}
	row, ok := f.rows[flowKey(tenantID, name)]
	if !ok {
		return nil, storage.ErrFlowNotFound
	}
	w := &storage.FlowWrite{}
	if p.Action != nil {
		if err := guardGoLive(row, *p.Action, p.Force); err != nil {
			return nil, err
		}
		w.ActionChanged = specString(row.Spec, "action") != string(*p.Action)
		spec := map[string]any{}
		_ = json.Unmarshal(row.Spec, &spec)
		spec["action"] = string(*p.Action)
		row.Spec, _ = json.Marshal(spec)
		w.RulesUpdated, w.Methods = int64(len(f.ruleMethods)), f.ruleMethods
	}
	if p.Enabled != nil {
		row.Enabled = *p.Enabled
	}
	c := *row
	w.Row = &c
	return w, nil
}

func (f *fakeFlows) Delete(_ context.Context, tenantID, name string) (bool, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.deletes = append(f.deletes, flowKey(tenantID, name))
	if f.err != nil {
		return false, 0, f.err
	}
	k := flowKey(tenantID, name)
	_, existed := f.rows[k]
	delete(f.rows, k)
	return existed, f.autoDeleted, nil
}

// fakePreviews is an in-memory PreviewStore over fakeFlows: a request reads
// the flow's stored spec, and a newer request replaces the row.
type fakePreviews struct {
	mu    sync.Mutex
	flows *fakeFlows
	rows  map[string]*model.FlowPreviewRow
	at    time.Time
	err   error
	calls int
}

func newFakePreviews(flows *fakeFlows) *fakePreviews {
	return &fakePreviews{flows: flows, rows: map[string]*model.FlowPreviewRow{}, at: t0}
}

func (f *fakePreviews) Request(ctx context.Context, tenantID, name string, build storage.PreviewBuilder) (*model.FlowPreviewRow, error) {
	f.count()
	if f.err != nil {
		return nil, f.err
	}
	flow, err := f.flows.Get(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	override, spec, err := build(flow.Spec)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at = f.at.Add(time.Second)
	row := &model.FlowPreviewRow{TenantID: tenantID, Name: name, RequestedAt: f.at, Override: override, Spec: spec,
		Status: preview.StatusPending.String()}
	f.rows[flowKey(tenantID, name)] = row
	c := *row
	return &c, nil
}

func (f *fakePreviews) Get(ctx context.Context, tenantID, name string) (*model.FlowPreviewRow, error) {
	f.count()
	if f.err != nil {
		return nil, f.err
	}
	if _, err := f.flows.Get(ctx, tenantID, name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	row, ok := f.rows[flowKey(tenantID, name)]
	if !ok {
		return nil, storage.ErrPreviewNotFound
	}
	c := *row
	return &c, nil
}

func (f *fakePreviews) count() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
}

// fakeRules is an in-memory RuleStore.
type fakeRules struct {
	mu      sync.Mutex
	tenants *fakeTenants
	rows    map[string]*storage.StoredRule
	next    int
	err     error
	calls   int
	creates []storage.ManualRule
	patches []storage.RulePatch
	filters []storage.RuleFilter
}

func newFakeRules(tenants *fakeTenants) *fakeRules {
	return &fakeRules{tenants: tenants, rows: map[string]*storage.StoredRule{}}
}

// addAuto stores a mined rule of the tenant's flow.
func (f *fakeRules) addAuto(tenantID, flow, method string, preds map[string]rule.Predicate, action rule.Action, priority int) storage.StoredRule {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	at := t0.Add(time.Duration(f.next) * time.Second)
	r := &storage.StoredRule{Rule: rule.Rule{ID: uuid.NewString(), RuleType: rule.RuleTypeAuto, TenantID: tenantID,
		Method: method, Predicates: preds, Action: action, Priority: priority, Enabled: true, SourceFlow: flow,
		Description: "auto:" + flow, CreatedAt: at, UpdatedAt: at}}
	f.rows[r.ID] = r
	return *r
}

func (f *fakeRules) Create(_ context.Context, tenantID string, in storage.ManualRule) (*storage.StoredRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.creates = append(f.creates, in)
	if f.err != nil {
		return nil, f.err
	}
	if !f.tenants.live(tenantID) {
		return nil, storage.ErrTenantNotFound
	}
	f.next++
	at := t0.Add(time.Duration(f.next) * time.Second)
	r := &storage.StoredRule{Rule: rule.Rule{ID: uuid.NewString(), RuleType: rule.RuleTypeManual, TenantID: tenantID,
		Method: in.Method, Predicates: in.Predicates, Action: in.Action, Priority: in.Priority, Enabled: in.Enabled,
		ExpirationTime: in.ExpiresAt, Description: in.Description, CreatedAt: at, UpdatedAt: at}}
	f.rows[r.ID] = r
	c := *r
	return &c, nil
}

// live returns the tenant's live rule with the id.
func (f *fakeRules) live(tenantID, id string) (*storage.StoredRule, error) {
	r, ok := f.rows[id]
	if !ok || r.TenantID != tenantID || r.DeletedAt != nil {
		return nil, storage.ErrRuleNotFound
	}
	return r, nil
}

func (f *fakeRules) Get(_ context.Context, tenantID, id string) (*storage.StoredRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	r, err := f.live(tenantID, id)
	if err != nil {
		return nil, err
	}
	c := *r
	return &c, nil
}

func (f *fakeRules) ListPage(_ context.Context, tenantID string, flt storage.RuleFilter, after *storage.Position, limit int) ([]storage.StoredRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.filters = append(f.filters, flt)
	if f.err != nil {
		return nil, f.err
	}
	var all []storage.StoredRule
	for _, r := range f.rows {
		if r.TenantID != tenantID || r.DeletedAt != nil ||
			(flt.Type != "" && r.RuleType != flt.Type) || (flt.Flow != "" && r.SourceFlow != flt.Flow) ||
			(flt.Method != "" && r.Method != flt.Method) {
			continue
		}
		if flt.Active != nil {
			active := r.Enabled && (r.ExpirationTime == nil || r.ExpirationTime.After(t0))
			if active != *flt.Active {
				continue
			}
		}
		all = append(all, *r)
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.Before(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})
	var out []storage.StoredRule
	for _, r := range all {
		if after != nil && (r.CreatedAt.Before(after.CreatedAt) || (r.CreatedAt.Equal(after.CreatedAt) && r.ID <= after.ID)) {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeRules) Update(_ context.Context, tenantID, id string, p storage.RulePatch) (*storage.StoredRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.patches = append(f.patches, p)
	if f.err != nil {
		return nil, f.err
	}
	r, err := f.live(tenantID, id)
	if err != nil {
		return nil, err
	}
	if r.RuleType != rule.RuleTypeManual {
		return nil, storage.ErrRuleAutoReadonly
	}
	if p.Enabled != nil {
		r.Enabled = *p.Enabled
	}
	if p.Priority != nil {
		r.Priority = *p.Priority
	}
	if p.Action != nil {
		r.Action = *p.Action
	}
	if p.SetExpiresAt {
		r.ExpirationTime = p.ExpiresAt
	}
	if p.Description != nil {
		r.Description = *p.Description
	}
	r.UpdatedAt = r.UpdatedAt.Add(time.Minute)
	c := *r
	return &c, nil
}

func (f *fakeRules) Delete(_ context.Context, tenantID, id string) (*storage.StoredRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	r, err := f.live(tenantID, id)
	if err != nil {
		return nil, err
	}
	if r.RuleType != rule.RuleTypeManual {
		return nil, storage.ErrRuleAutoReadonly
	}
	at := t0.Add(time.Hour)
	r.DeletedAt = &at
	c := *r
	return &c, nil
}

func (f *fakeRules) Definitions(_ context.Context, tenantID string, ids []string) ([]storage.StoredRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	var out []storage.StoredRule
	for _, id := range ids {
		if r, ok := f.rows[id]; ok && r.TenantID == tenantID {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (f *fakeRules) ListManual(_ context.Context, tenantID string) ([]storage.StoredRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	var out []storage.StoredRule
	for _, r := range f.rows {
		if r.TenantID == tenantID && r.RuleType == rule.RuleTypeManual && r.DeletedAt == nil {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// readCall records one ReadCheck.
type readCall struct {
	tenant   string
	checkID  uuid.UUID
	from, to time.Time
}

// fakeChecks is an in-memory CheckReader: rows by tenant and check id, each
// found only within the read's time bounds.
type fakeChecks struct {
	mu    sync.Mutex
	rows  map[string]*sink.StoredCheck
	err   error
	reads []readCall
}

func newFakeChecks() *fakeChecks { return &fakeChecks{rows: map[string]*sink.StoredCheck{}} }

func (f *fakeChecks) add(tenantID string, c *sink.StoredCheck) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[tenantID+"\x00"+c.Event.CheckID.String()] = c
}

func (f *fakeChecks) ReadCheck(_ context.Context, tenantID string, checkID uuid.UUID, from, to time.Time) (*sink.StoredCheck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, readCall{tenantID, checkID, from, to})
	if f.err != nil {
		return nil, f.err
	}
	c, ok := f.rows[tenantID+"\x00"+checkID.String()]
	if !ok || c.At.Before(from) || c.At.After(to) {
		return nil, sink.ErrCheckNotFound
	}
	cp := *c
	return &cp, nil
}

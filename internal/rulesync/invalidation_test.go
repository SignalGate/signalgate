package rulesync

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/storage"
)

// grammarFixture is the shared rule_invalidation grammar, owned by
// internal/core/rule (publisher and parser tests read the same file).
var grammarFixture = filepath.Join("..", "core", "rule", "testdata", "rule-invalidation-grammar.v1.json")

type invalidationGrammarFixture struct {
	Contract          string `json:"contract"`
	Channel           string `json:"channel"`
	FullReloadMessage string `json:"full_reload_message"`
	Cases             []struct {
		Message string `json:"message"`
		Kind    string `json:"kind"`
		Tenant  string `json:"tenant"`
		Method  string `json:"method"`
		Note    string `json:"note"`
	} `json:"cases"`
}

func loadGrammarFixture(t *testing.T) invalidationGrammarFixture {
	t.Helper()
	b, err := os.ReadFile(grammarFixture)
	if err != nil {
		t.Fatalf("read grammar fixture: %v", err)
	}
	var fx invalidationGrammarFixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatalf("unmarshal grammar fixture: %v", err)
	}
	if fx.Contract != "rule-invalidation-grammar" {
		t.Fatalf("wrong fixture loaded: contract = %q", fx.Contract)
	}
	if len(fx.Cases) == 0 {
		t.Fatal("fixture must carry cases")
	}
	return fx
}

// partitionFetch is one FetchByPartition call.
type partitionFetch struct{ tenant, method string }

// fakeRuleSource records the syncer's fetches. FetchAllEnabled returns all;
// FetchByPartition returns one blocking rule for whatever partition is asked.
// A fetch it is told to stall blocks until its context ends and returns the
// context's error, as pgx does for a query Postgres never answers.
type fakeRuleSource struct {
	mu         sync.Mutex
	all        []rule.Rule
	err        error
	fullCalls  int
	partitions []partitionFetch

	// stallFull is the number (from 1) of the FetchAllEnabled call that
	// stalls, 0 for none; stallPartitions stalls every FetchByPartition.
	stallFull       int
	stallPartitions bool
	// stalled holds the error each stalled fetch returned, in order.
	stalled []error
}

// stall blocks a stalled fetch until its context ends, records the
// context's error and returns it. Call it without f.mu held.
func (f *fakeRuleSource) stall(ctx context.Context) error {
	<-ctx.Done()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stalled = append(f.stalled, ctx.Err())
	return ctx.Err()
}

func (f *fakeRuleSource) FetchAllEnabled(ctx context.Context) ([]rule.Rule, error) {
	f.mu.Lock()
	f.fullCalls++
	if f.fullCalls == f.stallFull {
		f.mu.Unlock()
		return nil, f.stall(ctx)
	}
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.all, nil
}

func (f *fakeRuleSource) FetchByPartition(ctx context.Context, tenantID, method string) ([]rule.Rule, error) {
	f.mu.Lock()
	f.partitions = append(f.partitions, partitionFetch{tenantID, method})
	if f.stallPartitions {
		f.mu.Unlock()
		return nil, f.stall(ctx)
	}
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return []rule.Rule{blockIP(tenantID, method, "p1")}, nil
}

func (f *fakeRuleSource) calls() (full int, partitions []partitionFetch) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fullCalls, append([]partitionFetch(nil), f.partitions...)
}

// stalledErrs returns the errors the stalled fetches returned so far.
func (f *fakeRuleSource) stalledErrs() []error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]error(nil), f.stalled...)
}

const matchIP = "203.0.113.7"

// blockIP is a rule of partition tenant:method that blocks matchIP.
func blockIP(tenant, method, id string) rule.Rule {
	return rule.Rule{
		ID:       id,
		TenantID: tenant,
		Method:   method,
		Action:   rule.ActionBlock,
		Priority: 10,
		Enabled:  true,
		Predicates: map[string]rule.Predicate{
			"ip": {Operator: rule.OpEqual, Value: matchIP},
		},
	}
}

// newTestSyncer returns a syncer whose engine holds one seed rule in
// partition seed:login, and whose full reload yields two rules in
// partition full:all (so a full reload is told apart from a partial one by
// the rule count and by the seed partition disappearing). Its invalidation
// source is the no-op one; a test that needs messages sets its own.
func newTestSyncer() (*Syncer, *fakeRuleSource) {
	eng := engine.NewEngine()
	eng.ReloadAll(map[string][]rule.Rule{
		rule.PartitionKey("seed", "login"): {blockIP("seed", "login", "seed")},
	})
	src := &fakeRuleSource{all: []rule.Rule{blockIP("full", "all", "f1"), blockIP("full", "all", "f2")}}
	return &Syncer{rules: src, invalidations: storage.NoInvalidations{}, engine: eng, reloadTimeout: ReloadTimeout}, src
}

func blocks(eng *engine.Engine, tenant, method string) bool {
	action, _ := eng.Evaluate(tenant, method, &model.Event{IP: matchIP})
	return action == rule.ActionBlock
}

// TestHandleInvalidation_GrammarFixture (subscriber side): for every case
// of the shared grammar fixture the syncer does what the case's kind says:
// "*" is a full reload and nothing else, a partial message reloads exactly
// (tenant, method) as the fixture splits it (a:b:c keeps the colons in the
// method; "*:" is a partition of a tenant named "*", not a full reload), and
// an ignored message causes no fetch at all.
func TestHandleInvalidation_GrammarFixture(t *testing.T) {
	fx := loadGrammarFixture(t)
	if fx.FullReloadMessage != rule.FullReloadMessage {
		t.Fatalf("fixture full_reload_message = %q, want %q", fx.FullReloadMessage, rule.FullReloadMessage)
	}

	kinds := map[string]bool{}
	for _, tc := range fx.Cases {
		kinds[tc.Kind] = true
		t.Run(tc.Message, func(t *testing.T) {
			s, src := newTestSyncer()
			s.handleInvalidation(context.Background(), tc.Message)
			full, partitions := src.calls()

			switch tc.Kind {
			case string(rule.InvalidationFullReload):
				if full != 1 || len(partitions) != 0 {
					t.Fatalf("%q: got %d full and %d partial fetches, want 1 full only (%s)", tc.Message, full, len(partitions), tc.Note)
				}
				if got := s.engine.TotalRuleCount(); got != 2 {
					t.Errorf("%q: engine holds %d rules after a full reload, want 2", tc.Message, got)
				}
				if blocks(s.engine, "seed", "login") {
					t.Errorf("%q: the seed partition survived a full reload", tc.Message)
				}
			case string(rule.InvalidationPartial):
				want := []partitionFetch{{tc.Tenant, tc.Method}}
				if full != 0 || len(partitions) != 1 || partitions[0] != want[0] {
					t.Fatalf("%q: got %d full fetches and partitions %v, want only %v (%s)", tc.Message, full, partitions, want, tc.Note)
				}
				if !blocks(s.engine, tc.Tenant, tc.Method) {
					t.Errorf("%q: partition %q was not reloaded", tc.Message, rule.PartitionKey(tc.Tenant, tc.Method))
				}
				if !blocks(s.engine, "seed", "login") {
					t.Errorf("%q: a partial reload dropped another partition", tc.Message)
				}
			case string(rule.InvalidationIgnored):
				if full != 0 || len(partitions) != 0 {
					t.Fatalf("%q: got %d full and %d partial fetches, want none (%s)", tc.Message, full, len(partitions), tc.Note)
				}
				if got := s.engine.TotalRuleCount(); got != 1 {
					t.Errorf("%q: engine changed on an ignored message: %d rules", tc.Message, got)
				}
			default:
				t.Fatalf("case %q: unknown kind %q", tc.Message, tc.Kind)
			}
		})
	}
	for _, k := range []rule.InvalidationKind{rule.InvalidationFullReload, rule.InvalidationPartial, rule.InvalidationIgnored} {
		if !kinds[string(k)] {
			t.Errorf("fixture has no %q case", k)
		}
	}
}

// TestHandleInvalidation_RequiredCases pins the load-bearing cases on the
// syncer itself, independently of the fixture file.
func TestHandleInvalidation_RequiredCases(t *testing.T) {
	cases := []struct {
		msg      string
		wantFull int
		wantPart []partitionFetch
	}{
		{"acme:login", 0, []partitionFetch{{"acme", "login"}}},
		{"*", 1, nil},
		// "*:" is a partial for tenant "*" and method "": the full-reload
		// check is an exact match on "*".
		{"*:", 0, []partitionFetch{{"*", ""}}},
		// Everything after the first colon is the method.
		{"a:b:c", 0, []partitionFetch{{"a", "b:c"}}},
		{"acme", 0, nil},
		{"", 0, nil},
	}

	for _, tc := range cases {
		s, src := newTestSyncer()
		s.handleInvalidation(context.Background(), tc.msg)
		full, partitions := src.calls()
		if full != tc.wantFull || len(partitions) != len(tc.wantPart) {
			t.Errorf("%q: got %d full fetches and partitions %v, want %d and %v", tc.msg, full, partitions, tc.wantFull, tc.wantPart)
			continue
		}
		for i := range partitions {
			if partitions[i] != tc.wantPart[i] {
				t.Errorf("%q: partition fetch %v, want %v", tc.msg, partitions[i], tc.wantPart[i])
			}
		}
	}
}

// TestHandleInvalidation_HungReloadTimesOut: a full or a partial reload
// whose fetch never answers is cut off at the reload deadline: the handler
// returns, the reload counts as outcome=error under its trigger, and the
// engine keeps the rules it had.
func TestHandleInvalidation_HungReloadTimesOut(t *testing.T) {
	const timeout = 100 * time.Millisecond
	for _, tc := range []struct {
		msg, trigger string
	}{
		{rule.FullReloadMessage, TriggerInvalidationFull},
		{rule.FormatInvalidation("seed", "login"), TriggerInvalidationPartial},
	} {
		t.Run(tc.trigger, func(t *testing.T) {
			s, src := newTestSyncer()
			s.reloadTimeout = timeout
			src.stallFull, src.stallPartitions = 1, true
			errorsBefore := obs.M.RulesyncReloads.Get(tc.trigger, OutcomeError)

			returned := make(chan time.Duration, 1)
			go func() {
				start := time.Now()
				// t.Context ends when the test does, so a fetch with no
				// deadline of its own cannot outlive a failed test.
				s.handleInvalidation(t.Context(), tc.msg)
				returned <- time.Since(start)
			}()
			select {
			case took := <-returned:
				if took < timeout-10*time.Millisecond {
					t.Errorf("the hung reload returned after %s, before its %s deadline", took, timeout)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("a reload whose fetch never answers did not return within 5s (deadline %s)", timeout)
			}
			if errs := src.stalledErrs(); len(errs) != 1 || !errors.Is(errs[0], context.DeadlineExceeded) {
				t.Errorf("the stalled fetch ended with %v, want one context.DeadlineExceeded", errs)
			}
			if d := obs.M.RulesyncReloads.Get(tc.trigger, OutcomeError) - errorsBefore; d != 1 {
				t.Errorf("%s/error counted %d times, want 1", tc.trigger, d)
			}
			if got := s.engine.TotalRuleCount(); got != 1 || !blocks(s.engine, "seed", "login") {
				t.Errorf("a timed-out reload changed the engine (%d rules)", got)
			}
		})
	}
}

// TestHandleInvalidation_FailedReloadKeepsRules: a fetch error on either
// trigger leaves the engine serving the rules it had.
func TestHandleInvalidation_FailedReloadKeepsRules(t *testing.T) {
	for _, msg := range []string{rule.FullReloadMessage, rule.FormatInvalidation("seed", "login")} {
		s, src := newTestSyncer()
		src.err = errors.New("postgres unavailable")
		s.handleInvalidation(context.Background(), msg)
		if got := s.engine.TotalRuleCount(); got != 1 || !blocks(s.engine, "seed", "login") {
			t.Errorf("%q: a failed reload changed the engine (%d rules)", msg, got)
		}
	}
}

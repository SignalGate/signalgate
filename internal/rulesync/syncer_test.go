package rulesync

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/storage"
)

// fakeInvalidations hands the syncer a channel the test feeds.
type fakeInvalidations struct {
	ch  chan string
	err error
}

func (f *fakeInvalidations) SubscribeInvalidations(context.Context) (<-chan string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.ch, nil
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	waitWithin(t, 5*time.Second, what, cond)
}

// waitWithin is waitFor with its own bound.
func waitWithin(t *testing.T, bound time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestRun_LoadsThenFollowsInvalidations: Run does the initial full load,
// then applies the messages of the subscription, and keeps running (on its
// periodic reload) after the subscription channel closes, until ctx ends.
func TestRun_LoadsThenFollowsInvalidations(t *testing.T) {
	s, src := newTestSyncer()
	s.interval = time.Hour // no periodic tick during the test
	sub := &fakeInvalidations{ch: make(chan string)}
	s.invalidations = sub

	initialOK := obs.M.RulesyncReloads.Get("initial", "ok")
	partialOK := obs.M.RulesyncReloads.Get("invalidation_partial", "ok")
	fullOK := obs.M.RulesyncReloads.Get("invalidation_full", "ok")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()

	// The subscription is only read after the initial load, so this send
	// also proves the initial load ran first.
	sub.ch <- "acme:login"
	waitFor(t, "the partial reload", func() bool { _, p := src.calls(); return len(p) == 1 })
	if full, p := src.calls(); full != 1 || p[0] != (partitionFetch{"acme", "login"}) {
		t.Fatalf("got %d full fetches and partitions %v, want the initial load and acme:login", full, p)
	}
	sub.ch <- "*"
	waitFor(t, "the full reload", func() bool { full, _ := src.calls(); return full == 2 })

	close(sub.ch)
	// After the subscription ends the loop keeps running until ctx ends.
	select {
	case <-done:
		t.Fatal("Run returned when the subscription closed")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after ctx was cancelled")
	}

	if d := obs.M.RulesyncReloads.Get("initial", "ok") - initialOK; d != 1 {
		t.Errorf("initial/ok counted %d times, want 1", d)
	}
	// Run has returned, so every count it made is visible.
	if d := obs.M.RulesyncReloads.Get("invalidation_partial", "ok") - partialOK; d != 1 {
		t.Errorf("invalidation_partial/ok counted %d times, want 1", d)
	}
	if d := obs.M.RulesyncReloads.Get("invalidation_full", "ok") - fullOK; d != 1 {
		t.Errorf("invalidation_full/ok counted %d times, want 1", d)
	}
}

// TestRun_SubscribeErrorFallsBackToPeriodic: when the subscription fails the
// syncer still loads at start and then on every interval tick.
func TestRun_SubscribeErrorFallsBackToPeriodic(t *testing.T) {
	s, src := newTestSyncer()
	s.interval = 10 * time.Millisecond
	s.invalidations = &fakeInvalidations{err: errors.New("valkey unavailable")}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	waitFor(t, "two periodic reloads", func() bool { full, _ := src.calls(); return full >= 3 })
	cancel()
	<-done
	if got := s.engine.TotalRuleCount(); got != 2 {
		t.Errorf("engine holds %d rules, want the 2 of the full reload", got)
	}
}

// TestRun_HungReloadTimesOutAndTheNextOneRuns: a reload whose fetch never
// answers (Postgres accepts the query and stalls) no longer holds the loop:
// it is cut off at the reload deadline, counted as outcome=error with the
// engine keeping its rules, and the next periodic reload runs. Both a
// periodic full reload and a partial reload from an invalidation are
// covered.
func TestRun_HungReloadTimesOutAndTheNextOneRuns(t *testing.T) {
	const timeout = 100 * time.Millisecond
	for _, tc := range []struct {
		name    string
		trigger string
		message string // sent once the initial load is done; "" for none
	}{
		{name: "periodic full reload", trigger: TriggerPeriodic},
		{name: "partial reload from an invalidation", trigger: TriggerInvalidationPartial, message: "acme:login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, src := newTestSyncer()
			s.interval = 20 * time.Millisecond
			s.reloadTimeout = timeout
			sub := &fakeInvalidations{ch: make(chan string)}
			s.invalidations = sub
			if tc.message == "" {
				src.stallFull = 2 // the initial load answers, the first periodic one stalls
			} else {
				src.stallPartitions = true
			}
			errorsBefore := obs.M.RulesyncReloads.Get(tc.trigger, OutcomeError)

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.Run(ctx)
			}()
			t.Cleanup(func() { cancel(); <-done })

			if tc.message != "" {
				// Received only after the initial load.
				sub.ch <- tc.message
			}
			waitFor(t, "the hung reload to be cut off", func() bool { return len(src.stalledErrs()) == 1 })
			if err := src.stalledErrs()[0]; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("the stalled fetch ended with %v, want context.DeadlineExceeded", err)
			}
			afterStall, _ := src.calls()
			waitFor(t, "a periodic reload after the hung one", func() bool { full, _ := src.calls(); return full >= afterStall+2 })
			cancel()
			<-done

			if d := obs.M.RulesyncReloads.Get(tc.trigger, OutcomeError) - errorsBefore; d != 1 {
				t.Errorf("%s/error counted %d times, want 1", tc.trigger, d)
			}
			if got := s.engine.TotalRuleCount(); got != 2 {
				t.Errorf("engine holds %d rules, want the 2 of the full reloads", got)
			}
			if !s.Synced() {
				t.Error("not synced after full reloads that succeeded")
			}
		})
	}
}

// TestNewSyncer_RefusesNilPorts: every port of the syncer is required: a
// nil rule source, a nil invalidation source (also a nil *RuleCache, which
// is a non-nil interface that would panic in Run) and a nil engine are
// refused at construction; a server without Valkey passes
// storage.NoInvalidations.
func TestNewSyncer_RefusesNilPorts(t *testing.T) {
	src := &fakeRuleSource{}
	eng := engine.NewEngine()
	var cache *storage.RuleCache
	var store *storage.RuleStore
	for name, build := range map[string]func(){
		"nil rule source":         func() { NewSyncer(nil, storage.NoInvalidations{}, eng, time.Minute) },
		"nil *RuleStore":          func() { NewSyncer(store, storage.NoInvalidations{}, eng, time.Minute) },
		"nil invalidation source": func() { NewSyncer(src, nil, eng, time.Minute) },
		"nil *RuleCache":          func() { NewSyncer(src, cache, eng, time.Minute) },
		"nil engine":              func() { NewSyncer(src, storage.NoInvalidations{}, nil, time.Minute) },
	} {
		func() {
			defer func() {
				r := recover()
				if r == nil || !strings.Contains(fmt.Sprint(r), "every port is required") {
					t.Errorf("%s: recovered %v, want the every-port panic", name, r)
				}
			}()
			build()
		}()
	}
	s := NewSyncer(src, storage.NoInvalidations{}, eng, time.Minute)
	if s.invalidations != (storage.NoInvalidations{}) {
		t.Fatalf("invalidations = %#v, want storage.NoInvalidations", s.invalidations)
	}
}

// TestNewSyncer_BoundsEachFetchAtTheReloadTimeout: NewSyncer gives every
// rule fetch the documented 30 s, under the 60 s periodic interval.
func TestNewSyncer_BoundsEachFetchAtTheReloadTimeout(t *testing.T) {
	if ReloadTimeout != 30*time.Second {
		t.Errorf("ReloadTimeout = %s, want the documented 30s", ReloadTimeout)
	}
	s := NewSyncer(&fakeRuleSource{}, storage.NoInvalidations{}, engine.NewEngine(), time.Minute)
	if s.reloadTimeout != ReloadTimeout {
		t.Errorf("a new syncer bounds each fetch at %s, want %s", s.reloadTimeout, ReloadTimeout)
	}
}

// TestRun_NoInvalidationsReloadsPeriodically: with the no-op source of a
// server without Valkey the syncer subscribes once, gets no message, and
// keeps its periodic reloads.
func TestRun_NoInvalidationsReloadsPeriodically(t *testing.T) {
	s, src := newTestSyncer()
	s.interval = 10 * time.Millisecond
	s.invalidations = storage.NoInvalidations{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	waitFor(t, "two periodic reloads", func() bool { full, _ := src.calls(); return full >= 3 })
	cancel()
	<-done
}

// TestSynced_SetByTheFirstSuccessfulFullReload: a syncer is not synced
// before its first full reload succeeds; a failed initial load leaves it
// unsynced (readiness stays off), and the next periodic reload that
// succeeds sets it for good.
func TestSynced_SetByTheFirstSuccessfulFullReload(t *testing.T) {
	s, src := newTestSyncer()
	if s.Synced() {
		t.Fatal("a new syncer reports a successful sync")
	}
	src.mu.Lock()
	src.err = errors.New("postgres unavailable")
	src.mu.Unlock()
	s.interval = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	waitFor(t, "a failed periodic reload", func() bool { full, _ := src.calls(); return full >= 2 })
	if s.Synced() {
		t.Fatal("Synced after failed reloads only")
	}
	src.mu.Lock()
	src.err = nil
	src.mu.Unlock()
	waitFor(t, "a successful periodic reload", s.Synced)
	cancel()
	<-done
	if !s.Synced() {
		t.Error("Synced was cleared")
	}
}

package rulesync

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/storage"
)

// TestRun_UnconfirmedSubscriptionKeepsThePeriodicReloads: a Valkey that
// answers the boot PING but never confirms the rule_invalidation
// SUBSCRIBE (one that stops answering after the boot ping) does not hold
// up the loop: the periodic reloads run while the subscription waits.
func TestRun_UnconfirmedSubscriptionKeepsThePeriodicReloads(t *testing.T) {
	v := startFakeValkey(t, false)
	cache, err := storage.NewRuleCache(v.addr, "", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cache.Close() })
	s, _ := newTestSyncer()
	s.interval = 20 * time.Millisecond
	s.invalidations = cache

	before := obs.M.RulesyncReloads.Get("periodic", "ok")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			// Drop the fake's connections so a read that ignores ctx
			// ends, then wait again.
			v.close()
			_ = cache.Close()
			<-done
			t.Error("Run did not return within 5s of cancel")
		}
	})
	waitFor(t, "the SUBSCRIBE", func() bool { return v.subscribes.Load() >= 1 })
	// Well inside the 5s the client waits for the confirmation: the
	// reloads do not wait for it to give up.
	waitWithin(t, 2*time.Second, "periodic reloads while the subscription is unconfirmed", func() bool {
		return obs.M.RulesyncReloads.Get("periodic", "ok")-before >= 3
	})
}

// flakyInvalidations fails its first subscriptions, then hands out ch;
// it records how many attempts ran at the same time.
type flakyInvalidations struct {
	mu                 sync.Mutex
	fails              int
	attempts, inFlight int
	maxInFlight        int
	ch                 chan string
	release            chan struct{} // nil: each attempt returns at once
}

func (f *flakyInvalidations) SubscribeInvalidations(ctx context.Context) (<-chan string, error) {
	f.mu.Lock()
	f.attempts++
	f.inFlight++
	f.maxInFlight = max(f.maxInFlight, f.inFlight)
	n, release := f.attempts, f.release
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()
	}()
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if n <= f.fails {
		return nil, errors.New("valkey unavailable")
	}
	return f.ch, nil
}

func (f *flakyInvalidations) stats() (attempts, maxInFlight int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts, f.maxInFlight
}

// TestRun_FailedSubscriptionIsRetriedOnALaterTick: a subscription that
// fails is tried again on a later periodic tick, and once one is
// confirmed its messages are applied.
func TestRun_FailedSubscriptionIsRetriedOnALaterTick(t *testing.T) {
	s, src := newTestSyncer()
	s.interval = 10 * time.Millisecond
	sub := &flakyInvalidations{fails: 2, ch: make(chan string)}
	s.invalidations = sub
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	defer func() { cancel(); <-done }()

	// The third attempt succeeds; its channel then carries a message.
	select {
	case sub.ch <- "acme:login":
	case <-time.After(5 * time.Second):
		t.Fatal("the syncer never subscribed again after two failures")
	}
	waitFor(t, "the partial reload", func() bool { _, p := src.calls(); return len(p) == 1 })
	attempts, _ := sub.stats()
	if attempts != 3 {
		t.Errorf("%d subscription attempts, want 3 (two failures, then one that holds)", attempts)
	}
}

// TestRun_OneSubscriptionAttemptAtATime: an attempt that does not return
// (Valkey slow to confirm) holds up neither the periodic reloads nor Run's
// return, and no second attempt starts beside it.
func TestRun_OneSubscriptionAttemptAtATime(t *testing.T) {
	s, src := newTestSyncer()
	s.interval = 5 * time.Millisecond
	sub := &flakyInvalidations{release: make(chan struct{}), ch: make(chan string)}
	s.invalidations = sub
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	waitFor(t, "ten periodic reloads", func() bool { full, _ := src.calls(); return full >= 11 })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after ctx was cancelled")
	}
	if attempts, most := sub.stats(); attempts != 1 || most != 1 {
		t.Errorf("%d attempts, at most %d at once, want one attempt", attempts, most)
	}
}

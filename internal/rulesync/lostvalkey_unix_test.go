//go:build unix

package rulesync

import (
	"context"
	"syscall"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/storage"
)

// processCPU is the CPU time this test process has used (user and system).
func processCPU(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatalf("getrusage: %v", err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// TestRuleCache_ALostValkeyIsNotABusyLoop: once the subscription is
// confirmed, a Valkey that goes away costs the server a bounded retry, not
// a busy loop, and the subscription comes back on its own:
//   - while Valkey drops every connection it is sent at most 20 connection
//     attempts a second;
//   - while it is down (a connect is refused, which go-redis's pool answers
//     at once after a few refusals) the subscriber spends at most a fifth
//     of a core; a receive loop that retries on every error spins one core;
//   - when it comes back on the same address, the client subscribes again
//     without a new call and the messages reach the channel again.
func TestRuleCache_ALostValkeyIsNotABusyLoop(t *testing.T) {
	v := startFakeValkey(t, true)
	cache, err := storage.NewRuleCache(v.addr, "", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cache.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ch, err := cache.SubscribeInvalidations(ctx)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	receive := func(want string) {
		t.Helper()
		select {
		case got, ok := <-ch:
			if !ok || got != want {
				t.Fatalf("received %q (open %v), want %q", got, ok, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no message %q within 5s", want)
		}
	}
	if err := v.publish(rule.InvalidationChannel, "acme:login"); err != nil {
		t.Fatal(err)
	}
	receive("acme:login")

	const window = 1500 * time.Millisecond

	// Valkey drops every connection.
	v.goAway()
	start := v.accepted.Load()
	time.Sleep(window)
	attempts := v.accepted.Load() - start
	rate := float64(attempts) / window.Seconds()
	t.Logf("%d connection attempts in %v while Valkey dropped every connection (%.1f per second)", attempts, window, rate)
	if rate > 20 {
		t.Errorf("%d connection attempts in %v while Valkey dropped every connection (%.0f per second), want at most 20 per second", attempts, window, rate)
	}

	// Valkey is down.
	v.down()
	cpu := processCPU(t)
	time.Sleep(window)
	spent := processCPU(t) - cpu
	share := spent.Seconds() / window.Seconds()
	t.Logf("%v of CPU in %v while Valkey was down (%.0f%% of a core)", spent.Round(time.Millisecond), window, 100*share)
	if share > 0.2 {
		t.Errorf("%v of CPU in %v while Valkey was down (%.0f%% of a core), want at most 20%%: the subscriber retries in a busy loop",
			spent.Round(time.Millisecond), window, 100*share)
	}

	// Valkey comes back.
	subscribes := v.subscribes.Load()
	v.comeBack()
	waitFor(t, "the subscription renewed after Valkey came back", func() bool { return v.subscribes.Load() > subscribes })
	// The renewed subscription is confirmed on its connection before the
	// message is written there.
	waitFor(t, "a subscribed connection", func() bool { return v.publish(rule.InvalidationChannel, "acme:signup") == nil })
	receive("acme:signup")
}

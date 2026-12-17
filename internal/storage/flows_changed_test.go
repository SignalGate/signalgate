package storage

import (
	"context"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/worker/store"
)

// TestFlowsChanged_ServerPublishReachesTheWorker: on a real Valkey, what the
// server's RuleCache publishes after a flow write arrives on the worker's
// flows_changed subscription (store.Notifier.SubscribeFlowsChanged) as
// "tenant:name", on the flowspec channel; messages that arrive while one is
// pending are coalesced into it, and the subscription channel closes once its
// context ends.
func TestFlowsChanged_ServerPublishReachesTheWorker(t *testing.T) {
	addr := valkeyAddr(t)
	ctx := t.Context()

	cache, err := NewRuleCache(addr, "", false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cache.Close() })

	notifier, err := store.NewNotifier(addr, "", false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = notifier.Close() })

	// A plain subscriber pins the channel name.
	raw := redis.NewClient(&redis.Options{Addr: addr})
	defer func() { _ = raw.Close() }()
	plain := raw.Subscribe(ctx, "flows_changed")
	defer func() { _ = plain.Close() }()
	_, err = plain.Receive(ctx)
	require.NoError(t, err)

	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	changes, err := notifier.SubscribeFlowsChanged(subCtx)
	require.NoError(t, err)

	key := flowspec.FlowKey{TenantID: "acme", Name: "signup"}
	require.NoError(t, cache.PublishFlowsChanged(ctx, key))
	select {
	case msg := <-changes:
		assert.Equal(t, "acme:signup", msg)
	case <-time.After(5 * time.Second):
		t.Fatal("the worker subscription received nothing")
	}
	plainMsg := receive(t, plain.Channel())
	assert.Equal(t, flowspec.FlowsChangedChannel, plainMsg.Channel)
	assert.Equal(t, "acme:signup", plainMsg.Payload)

	// A burst while nobody reads: one message stays pending, the rest are
	// coalesced into it (it already asks for a full reconcile).
	for _, name := range []string{"a", "b", "c"} {
		require.NoError(t, cache.PublishFlowsChanged(ctx, flowspec.FlowKey{TenantID: "acme", Name: name}))
	}
	require.Eventually(t, func() bool { return len(changes) == 1 }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	assert.Len(t, changes, 1, "at most one pending message")
	<-changes

	cancel()
	select {
	case _, ok := <-changes:
		assert.False(t, ok, "the channel closes once the subscription's context ends")
	case <-time.After(5 * time.Second):
		t.Fatal("the flows_changed channel stayed open after its context ended")
	}
}

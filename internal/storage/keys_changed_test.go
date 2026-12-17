package storage

import (
	"context"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// TestKeysChanged_OneServerReachesAnother: on a real Valkey, what one
// server's RuleCache publishes after a key write (PublishKeysChanged)
// arrives on another server's subscription (SubscribeKeysChanged) as the
// bare tenant id, on the channel api_keys_changed, apart from
// rule_invalidation: neither subscription receives the other channel's
// messages. The subscription's channel closes once its context has ended
// and its client is closed.
func TestKeysChanged_OneServerReachesAnother(t *testing.T) {
	addr := valkeyAddr(t)
	ctx := t.Context()

	publisher, err := NewRuleCache(addr, "", false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = publisher.Close() })
	subscriber, err := NewRuleCache(addr, "", false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = subscriber.Close() }) // a no-op after the Close below

	// A plain subscriber pins the channel name and the payload.
	raw := redis.NewClient(&redis.Options{Addr: addr})
	defer func() { _ = raw.Close() }()
	plain := raw.Subscribe(ctx, "api_keys_changed")
	defer func() { _ = plain.Close() }()
	_, err = plain.Receive(ctx)
	require.NoError(t, err)
	require.Equal(t, "api_keys_changed", tenant.KeysChangedChannel)

	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	changes, err := subscriber.SubscribeKeysChanged(subCtx)
	require.NoError(t, err)
	invalidations, err := subscriber.SubscribeInvalidations(subCtx)
	require.NoError(t, err)

	require.NoError(t, publisher.PublishKeysChanged(ctx, "acme"))
	select {
	case msg := <-changes:
		assert.Equal(t, "acme", msg)
	case <-time.After(5 * time.Second):
		t.Fatal("the other server's subscription received nothing")
	}
	plainMsg := receive(t, plain.Channel())
	assert.Equal(t, tenant.KeysChangedChannel, plainMsg.Channel)
	assert.Equal(t, "acme", plainMsg.Payload)

	// The two channels stay apart.
	require.NoError(t, publisher.PublishInvalidation(ctx, "acme", "login"))
	select {
	case msg := <-invalidations:
		assert.Equal(t, rule.FormatInvalidation("acme", "login"), msg)
	case <-time.After(5 * time.Second):
		t.Fatal("the rule invalidation was not delivered")
	}
	select {
	case msg := <-changes:
		t.Fatalf("a rule invalidation reached the key subscription: %q", msg)
	case <-time.After(100 * time.Millisecond):
	}
	require.NoError(t, publisher.PublishKeysChanged(ctx, "globex"))
	select {
	case msg := <-changes:
		assert.Equal(t, "globex", msg)
	case <-time.After(5 * time.Second):
		t.Fatal("the second key change was not delivered")
	}
	select {
	case msg := <-invalidations:
		t.Fatalf("a key change reached the rule subscription: %q", msg)
	case <-time.After(100 * time.Millisecond):
	}

	// The server's shutdown order: cancel, then close the client.
	cancel()
	require.NoError(t, subscriber.Close())
	select {
	case _, ok := <-changes:
		assert.False(t, ok, "the channel closes once ctx has ended and the client is closed")
	case <-time.After(5 * time.Second):
		t.Fatal("the api_keys_changed channel stayed open after shutdown")
	}
}

// TestNoPublisher_KeysChanged: without Valkey (dev mode) the publish
// succeeds and announces nothing.
func TestNoPublisher_KeysChanged(t *testing.T) {
	assert.NoError(t, NoPublisher{}.PublishKeysChanged(context.Background(), "acme"))
}

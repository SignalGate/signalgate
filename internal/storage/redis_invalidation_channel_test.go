package storage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// grammarFixture is the shared rule_invalidation grammar, owned by
// internal/core/rule.
var grammarFixture = filepath.Join("..", "core", "rule", "testdata", "rule-invalidation-grammar.v1.json")

type grammarCase struct {
	Message string `json:"message"`
	Kind    string `json:"kind"`
	Tenant  string `json:"tenant"`
	Method  string `json:"method"`
}

type grammar struct {
	Contract          string        `json:"contract"`
	Channel           string        `json:"channel"`
	FullReloadMessage string        `json:"full_reload_message"`
	Cases             []grammarCase `json:"cases"`
}

func loadGrammar(t *testing.T) grammar {
	t.Helper()
	b, err := os.ReadFile(grammarFixture)
	require.NoError(t, err)
	var fx grammar
	require.NoError(t, json.Unmarshal(b, &fx))
	require.Equal(t, "rule-invalidation-grammar", fx.Contract)
	require.NotEmpty(t, fx.Cases)
	return fx
}

func receive(t *testing.T, ch <-chan *redis.Message) *redis.Message {
	t.Helper()
	select {
	case msg := <-ch:
		return msg
	case <-time.After(5 * time.Second):
		t.Fatal("no message within 5s")
		return nil
	}
}

// TestInvalidationChannel_MatchesGrammarFixture: on a real Valkey, what the
// server's RuleCache publishes and what it subscribes to follow the shared
// grammar fixture, so the worker (publisher) and the server (subscriber)
// cannot drift onto different channels or message shapes:
//   - PublishFullInvalidation sends the fixture's full-reload message on the
//     fixture's channel;
//   - PublishInvalidation(tenant, method) sends each partial case's message;
//   - SubscribeInvalidations delivers every message published on that
//     channel, in order, and nothing from another channel, and closes its
//     channel on shutdown.
func TestInvalidationChannel_MatchesGrammarFixture(t *testing.T) {
	addr := valkeyAddr(t)
	fx := loadGrammar(t)
	ctx := t.Context()

	cache, err := NewRuleCache(addr, "", false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cache.Close() }) // a no-op after the Close below
	require.NoError(t, cache.Ping(ctx))

	raw := redis.NewClient(&redis.Options{Addr: addr})
	defer func() { _ = raw.Close() }()

	// Publisher side, observed by a plain subscriber on the fixture channel.
	sub := raw.Subscribe(ctx, fx.Channel)
	defer func() { _ = sub.Close() }()
	_, err = sub.Receive(ctx)
	require.NoError(t, err, "subscribe confirmation")
	msgs := sub.Channel()

	require.NoError(t, cache.PublishFullInvalidation(ctx))
	msg := receive(t, msgs)
	assert.Equal(t, fx.Channel, msg.Channel)
	assert.Equal(t, fx.FullReloadMessage, msg.Payload)

	partials := 0
	for _, tc := range fx.Cases {
		if tc.Kind != "partial" {
			continue
		}
		partials++
		require.NoError(t, cache.PublishInvalidation(ctx, tc.Tenant, tc.Method))
		msg := receive(t, msgs)
		assert.Equal(t, fx.Channel, msg.Channel)
		assert.Equal(t, tc.Message, msg.Payload, "partial (%q, %q)", tc.Tenant, tc.Method)
	}
	require.NotZero(t, partials, "fixture must carry partial cases")

	// Subscriber side: every fixture message published on the channel by
	// someone else (the worker) reaches the syncer's channel unchanged.
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	inv, err := cache.SubscribeInvalidations(subCtx)
	require.NoError(t, err)
	for _, tc := range fx.Cases {
		require.NoError(t, raw.Publish(ctx, fx.Channel, tc.Message).Err())
		select {
		case got := <-inv:
			assert.Equal(t, tc.Message, got)
		case <-time.After(5 * time.Second):
			t.Fatalf("message %q not delivered", tc.Message)
		}
	}
	// A message on another channel is not delivered.
	require.NoError(t, raw.Publish(ctx, fx.Channel+"_other", "acme:login").Err())
	select {
	case got := <-inv:
		t.Fatalf("delivered %q from another channel", got)
	case <-time.After(100 * time.Millisecond):
	}

	// Shutdown order of the server: cancel, then close the client, which
	// ends the pending read; the channel is then closed.
	cancel()
	require.NoError(t, cache.Close())
	select {
	case _, ok := <-inv:
		assert.False(t, ok, "the channel closes once ctx has ended and the client is closed")
	case <-time.After(5 * time.Second):
		t.Fatal("the invalidation channel stayed open after shutdown")
	}
}

// TestNewRuleCache_UnreachableFails: the constructor pings, so the server
// knows at startup that it runs without push invalidations.
func TestNewRuleCache_UnreachableFails(t *testing.T) {
	_, err := NewRuleCache("127.0.0.1:1", "", false)
	assert.Error(t, err)
}

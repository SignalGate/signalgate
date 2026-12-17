package storage

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"

	"github.com/redis/go-redis/v9"
)

// RuleCache is the server's Valkey client for propagation: it publishes and
// subscribes to rule_invalidation and api_keys_changed messages, publishes
// flows_changed and answers the health ping. It stores no rules and no keys;
// both are always read from Postgres.
type RuleCache struct {
	client *redis.Client
}

// NewRuleCache connects to Valkey (or Redis) and pings it.
// When useTLS is true, the connection uses TLS 1.2 or later, as managed
// services that only accept TLS connections require.
func NewRuleCache(addr, password string, useTLS bool) (*RuleCache, error) {
	opts := &redis.Options{
		Addr:     addr,
		Password: password,
		DB:       0,
	}
	if useTLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	client := redis.NewClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return &RuleCache{client: client}, nil
}

// PublishInvalidation publishes a partition-scoped rule invalidation,
// rule.FormatInvalidation(tenantID, method). For a full reload use
// PublishFullInvalidation: tenantID "*" here would publish "*:", which
// subscribers read as a partial reload of a tenant named "*".
func (c *RuleCache) PublishInvalidation(ctx context.Context, tenantID, method string) error {
	msg := rule.FormatInvalidation(tenantID, method)
	return c.client.Publish(ctx, rule.InvalidationChannel, msg).Err()
}

// PublishFullInvalidation publishes rule.FullReloadMessage ("*"), which makes
// every subscriber reload all partitions. Used after operations that may have
// touched an unknown number of partitions, such as cascade-deleting a flow's
// emitted rules (they may span many tenant×method partitions).
func (c *RuleCache) PublishFullInvalidation(ctx context.Context) error {
	return c.client.Publish(ctx, rule.InvalidationChannel, rule.FullReloadMessage).Err()
}

// PublishFlowsChanged publishes flowspec.FormatFlowsChanged(key) on
// flowspec.FlowsChangedChannel after a flow write, so the worker reconciles
// at once instead of at its next periodic pass.
func (c *RuleCache) PublishFlowsChanged(ctx context.Context, key flowspec.FlowKey) error {
	return c.client.Publish(ctx, flowspec.FlowsChangedChannel, flowspec.FormatFlowsChanged(key)).Err()
}

// PublishKeysChanged publishes tenantID on tenant.KeysChangedChannel after a
// write that changes what an API-key lookup reads (a key revoke, a tenant
// change, a tenant delete), so every other server drops the tenant's cached
// keys at once instead of within 30 s.
func (c *RuleCache) PublishKeysChanged(ctx context.Context, tenantID string) error {
	return c.client.Publish(ctx, tenant.KeysChangedChannel, tenantID).Err()
}

// SubscribeConfirmTimeout bounds the wait for Valkey to confirm the
// rule_invalidation and api_keys_changed subscriptions (the worker's
// flows_changed subscription waits as long).
const SubscribeConfirmTimeout = 5 * time.Second

// SubscribeInvalidations subscribes to the rule_invalidation channel and
// returns a channel that receives its message payloads: "tenant_id:method"
// or "*". It fails when Valkey does not confirm the subscription within
// SubscribeConfirmTimeout (go-redis reads the confirmation without a
// deadline of its own, so the wait is bounded here), when the
// confirmation is an error, or when ctx ends first; the caller then tries
// again later (the syncer, on its next periodic reload).
//
// Once confirmed, the messages come through go-redis's own receive loop
// (PubSub.Channel): between two failed reads it waits 100ms, it
// pings an idle connection every 3 seconds, and on a new connection it
// subscribes again, so a Valkey that goes away and comes back delivers
// messages again without a new call, and a Valkey that is down costs a
// reconnect attempt about every 100ms, not a busy loop. The returned
// channel is closed when ctx ends (the subscription is closed then) or when
// the client is closed.
func (c *RuleCache) SubscribeInvalidations(ctx context.Context) (<-chan string, error) {
	return c.subscribe(ctx, rule.InvalidationChannel)
}

// SubscribeKeysChanged subscribes to tenant.KeysChangedChannel and returns a
// channel that receives its message payloads, tenant ids. The subscription
// is SubscribeInvalidations' on another channel: it is confirmed within
// SubscribeConfirmTimeout or fails, go-redis reconnects a dropped
// connection on its own, and the channel is closed when ctx ends or the
// client is closed.
func (c *RuleCache) SubscribeKeysChanged(ctx context.Context) (<-chan string, error) {
	return c.subscribe(ctx, tenant.KeysChangedChannel)
}

// subscribe subscribes to channel and returns a channel of its message
// payloads, as SubscribeInvalidations describes.
func (c *RuleCache) subscribe(ctx context.Context, channel string) (<-chan string, error) {
	sub := c.client.Subscribe(ctx, channel)

	confirmed := make(chan error, 1)
	go func() {
		_, err := sub.Receive(ctx)
		confirmed <- err
	}()
	timer := time.NewTimer(SubscribeConfirmTimeout)
	defer timer.Stop()
	select {
	case err := <-confirmed:
		if err != nil {
			_ = sub.Close()
			return nil, fmt.Errorf("subscribe to %s: %w", channel, err)
		}
	case <-timer.C:
		// Closing the subscription ends the pending read.
		_ = sub.Close()
		<-confirmed
		return nil, fmt.Errorf("subscribe to %s: not confirmed within %s", channel, SubscribeConfirmTimeout)
	case <-ctx.Done():
		_ = sub.Close()
		<-confirmed
		return nil, ctx.Err()
	}

	in := sub.Channel()
	out := make(chan string, 100)
	go func() {
		defer close(out)
		defer func() { _ = sub.Close() }()
		for {
			select {
			case <-ctx.Done():
				return
			case msg, ok := <-in:
				if !ok {
					return // the client was closed
				}
				select {
				case out <- msg.Payload:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

// Ping checks Valkey connectivity.
func (c *RuleCache) Ping(ctx context.Context) error {
	return c.client.Ping(ctx).Err()
}

// Close closes the Valkey client.
func (c *RuleCache) Close() error {
	return c.client.Close()
}

// NoPublisher is the publisher of a server without Valkey (dev mode only;
// outside dev a Valkey failure at boot is fatal): the explicit no-op beside
// RuleCache, so the admin plane's publisher port is never nil. Every
// publish succeeds and announces nothing: rule changes reach the engine
// through the periodic full reload, flow changes reach the worker through
// its periodic reconcile, and key changes reach no other server.
type NoPublisher struct{}

// PublishInvalidation does nothing.
func (NoPublisher) PublishInvalidation(context.Context, string, string) error { return nil }

// PublishFullInvalidation does nothing.
func (NoPublisher) PublishFullInvalidation(context.Context) error { return nil }

// PublishFlowsChanged does nothing.
func (NoPublisher) PublishFlowsChanged(context.Context, flowspec.FlowKey) error { return nil }

// PublishKeysChanged does nothing: a server without Valkey runs alone (dev
// mode), and it drops its own cached keys before it answers the write.
func (NoPublisher) PublishKeysChanged(context.Context, string) error { return nil }

// NoInvalidations is the invalidation source of a server without Valkey
// (dev mode only): the explicit no-op beside RuleCache, so the syncer's
// invalidation port is never nil. Its subscription succeeds and never
// delivers a message: rule changes reach the engine through the periodic
// full reload.
type NoInvalidations struct{}

// SubscribeInvalidations returns a channel that never receives a message
// and is never closed.
func (NoInvalidations) SubscribeInvalidations(context.Context) (<-chan string, error) {
	return make(chan string), nil
}

package store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
)

// Notifier publishes one rule_invalidation message per successful flow
// run, on rule.InvalidationChannel in the grammar of internal/core/rule.
// Failures are logged + counted; never propagated. The server's periodic
// rule-sync reload (every 60 seconds) is the convergence safety net.
type Notifier struct {
	rdb *redis.Client
}

// NewNotifier opens a Valkey/Redis connection (verified by Ping) and returns
// the publisher. Returns nil + error if Ping fails: outside dev mode the
// worker then refuses to start; in dev mode it runs with NoPublisher
// (rules still land in PG, propagation relies on the server's periodic
// reload).
func NewNotifier(addr, password string, useTLS bool) (*Notifier, error) {
	opts := &redis.Options{
		Addr:     addr,
		Password: password,
		DB:       0,
	}
	if useTLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	client := redis.NewClient(opts)

	pingCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Ping(pingCtx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return &Notifier{rdb: client}, nil
}

// PublishInvalidation sends one message to the rule_invalidation channel.
// Best effort: failures are observed (metric + slog warn) but never returned.
//
// Caller MUST invoke this only AFTER UpsertAutoRules has committed —
// otherwise subscribers could read a not-yet-visible state.
func (n *Notifier) PublishInvalidation(ctx context.Context, tenantID, method string) {
	if n == nil || n.rdb == nil {
		return // no client: publishes nothing (the worker wires NoPublisher instead)
	}
	msg := rule.FormatInvalidation(tenantID, method)
	if err := n.rdb.Publish(ctx, rule.InvalidationChannel, msg).Err(); err != nil {
		slog.Warn("rule_invalidation publish failed",
			slog.String("msg", msg),
			slog.String("err", err.Error()),
		)
		obs.M.Invalidations.Inc(obs.ResultError)
		return
	}
	obs.M.Invalidations.Inc(obs.ResultOK)
	slog.Debug("rule_invalidation publish ok", slog.String("msg", msg))
}

// PublishFull publishes a full-reload signal to the rule_invalidation channel.
// This sends rule.FullReloadMessage ("*"), which the server's rule sync
// interprets as a full reload (all tenants, all rules).
//
// Use this instead of PublishInvalidation(ctx, "*", "") — that call would
// produce the wire message "*:" (tenantID + ":" + method), which the grammar
// reads as a partial reload of a tenant named "*", so nothing reloads.
//
// Best effort: failures are observed but never returned.
func (n *Notifier) PublishFull(ctx context.Context) {
	if n == nil || n.rdb == nil {
		return // no client: publishes nothing (the worker wires NoPublisher instead)
	}
	const msg = rule.FullReloadMessage
	if err := n.rdb.Publish(ctx, rule.InvalidationChannel, msg).Err(); err != nil {
		slog.Warn("rule_invalidation full-reload publish failed",
			slog.String("msg", msg),
			slog.String("err", err.Error()),
		)
		obs.M.Invalidations.Inc(obs.ResultError)
		return
	}
	obs.M.Invalidations.Inc(obs.ResultOK)
	slog.Debug("rule_invalidation full-reload publish ok")
}

// subscribeConfirmTimeout bounds the wait for Valkey to confirm a
// subscription.
const subscribeConfirmTimeout = 5 * time.Second

// SubscribeFlowsChanged subscribes to flowspec.FlowsChangedChannel, on which
// the server publishes after every flow write, and returns a channel that
// receives the message payloads ("tenant:name"). The channel holds one
// message: a message that arrives while one is still pending is dropped,
// because the pending one already asks for a reconcile that reads every flow.
// It closes when ctx ends (the subscription is closed then) or when the
// subscription ends; go-redis reconnects a dropped connection on its own.
//
// It fails when the notifier is disabled or Valkey does not confirm the
// subscription within five seconds; the caller then relies on the periodic
// reconcile.
func (n *Notifier) SubscribeFlowsChanged(ctx context.Context) (<-chan string, error) {
	if n == nil || n.rdb == nil {
		return nil, errors.New("flows_changed subscription: notifier disabled")
	}
	sub := n.rdb.Subscribe(ctx, flowspec.FlowsChangedChannel)

	// go-redis reads the confirmation without a deadline of its own, so the
	// wait is bounded here; closing the subscription ends the pending read.
	confirmed := make(chan error, 1)
	go func() {
		_, err := sub.Receive(ctx)
		confirmed <- err
	}()
	timer := time.NewTimer(subscribeConfirmTimeout)
	defer timer.Stop()
	select {
	case err := <-confirmed:
		if err != nil {
			_ = sub.Close()
			return nil, fmt.Errorf("subscribe to %s: %w", flowspec.FlowsChangedChannel, err)
		}
	case <-timer.C:
		_ = sub.Close()
		<-confirmed
		return nil, fmt.Errorf("subscribe to %s: not confirmed within %s", flowspec.FlowsChangedChannel, subscribeConfirmTimeout)
	case <-ctx.Done():
		_ = sub.Close()
		<-confirmed
		return nil, ctx.Err()
	}

	in := sub.Channel()
	out := make(chan string, 1)
	go func() {
		defer close(out)
		defer func() { _ = sub.Close() }()
		for {
			select {
			case <-ctx.Done():
				return
			case msg, ok := <-in:
				if !ok {
					return
				}
				select {
				case out <- msg.Payload:
				default: // a reconcile is already pending
				}
			}
		}
	}()
	return out, nil
}

// Close releases the Valkey connection.
func (n *Notifier) Close() error {
	if n == nil || n.rdb == nil {
		return nil
	}
	return n.rdb.Close()
}

// NoPublisher is the invalidation publisher of a worker without Valkey (dev
// mode only; outside dev a Valkey failure at boot is fatal): the explicit
// no-op beside Notifier, so the runners' publisher port is never nil. A
// publish does nothing and counts nothing (the boot WARN already says that
// Valkey is missing): rule changes reach the server's engine through its
// periodic full reload.
type NoPublisher struct{}

// PublishInvalidation does nothing.
func (NoPublisher) PublishInvalidation(context.Context, string, string) {}

// PublishFull does nothing.
func (NoPublisher) PublishFull(context.Context) {}

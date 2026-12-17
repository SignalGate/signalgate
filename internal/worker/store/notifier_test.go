package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
)

// TestNotifier_NilSafe: a Notifier without a client (a nil *Notifier, or
// one with no connection) publishes and closes without a panic. The
// worker never runs on one: without Valkey (dev mode) it wires
// NoPublisher, and the runners refuse a nil publisher. The checks below
// keep the methods themselves safe: PublishInvalidation and Close no-op
// without a client.
func TestNotifier_PublishInvalidationNilReceiver(t *testing.T) {
	var n *Notifier
	// Must not panic.
	assert.NotPanics(t, func() {
		n.PublishInvalidation(context.Background(), "acme", "login")
	})
}

func TestNotifier_PublishInvalidationNilClient(t *testing.T) {
	// Constructed Notifier with no client (e.g. partial state during a
	// future refactor). Same nil-safety contract.
	n := &Notifier{rdb: nil}
	assert.NotPanics(t, func() {
		n.PublishInvalidation(context.Background(), "acme", "login")
	})
}

func TestNotifier_CloseNilReceiver(t *testing.T) {
	var n *Notifier
	err := n.Close()
	assert.NoError(t, err)
}

func TestNotifier_CloseNilClient(t *testing.T) {
	n := &Notifier{rdb: nil}
	err := n.Close()
	assert.NoError(t, err)
}

// TestInvalidationChannel pins the channel name the notifier publishes on.
// The server's rule sync subscribes to this exact string; changing it would
// break propagation without any test failure on this side.
func TestInvalidationChannel(t *testing.T) {
	assert.Equal(t, "rule_invalidation", rule.InvalidationChannel,
		"channel name shared with the server's rule sync")
}

// TestNotifier_PublishFullNilSafe: the full-reload publish has the same
// nil-safety contract as PublishInvalidation.
func TestNotifier_PublishFullNilSafe(t *testing.T) {
	var n *Notifier
	assert.NotPanics(t, func() { n.PublishFull(context.Background()) })
	assert.NotPanics(t, func() { (&Notifier{}).PublishFull(context.Background()) })
}

// TestNotifier_SubscribeFlowsChangedNilSafe: without a Valkey client the
// subscription fails (the worker then reconciles every interval only); it
// never panics.
func TestNotifier_SubscribeFlowsChangedNilSafe(t *testing.T) {
	var n *Notifier
	ch, err := n.SubscribeFlowsChanged(context.Background())
	assert.Error(t, err)
	assert.Nil(t, ch)
	ch, err = (&Notifier{}).SubscribeFlowsChanged(context.Background())
	assert.Error(t, err)
	assert.Nil(t, ch)
}

// TestNoPublisher_PublishesNothing: the publisher of a worker without
// Valkey sends and counts nothing, and never panics.
func TestNoPublisher_PublishesNothing(t *testing.T) {
	ok, failed := obs.M.Invalidations.Get(obs.ResultOK), obs.M.Invalidations.Get(obs.ResultError)
	var p NoPublisher
	assert.NotPanics(t, func() {
		p.PublishInvalidation(context.Background(), "acme", "login")
		p.PublishFull(context.Background())
	})
	assert.Equal(t, ok, obs.M.Invalidations.Get(obs.ResultOK))
	assert.Equal(t, failed, obs.M.Invalidations.Get(obs.ResultError))
}

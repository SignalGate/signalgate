// Package rulesync keeps the server's rule engine equal to the enabled rules
// in Postgres. It reloads on three triggers: a full load at start, a message
// on the rule_invalidation channel (grammar in internal/core/rule), and a
// periodic full reload that bounds staleness when a message or the
// subscription is lost. Valkey carries only the signal; the rules themselves
// are always read from Postgres, each read under ReloadTimeout.
package rulesync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/obs"
)

// The label values of rulesync_reloads_total{trigger,outcome}.
const (
	TriggerInitial             = "initial"              // the full load at start
	TriggerPeriodic            = "periodic"             // the periodic full reload
	TriggerInvalidationFull    = "invalidation_full"    // a "*" message
	TriggerInvalidationPartial = "invalidation_partial" // a "tenant:method" message

	OutcomeOK    = "ok"
	OutcomeError = "error"
)

// ReloadTimeout bounds the Postgres read of one reload, full or partial. The
// triggers share one loop, so without it a read that Postgres never answers
// would hold every later reload, the periodic one included, until it
// returned. A read cut off at this deadline fails like any other: the
// engine keeps its rules, the reload counts as outcome=error, and the next
// trigger runs. It is under the 60 s periodic interval.
const ReloadTimeout = 30 * time.Second

// Triggers returns every trigger label of rulesync_reloads_total.
func Triggers() []string {
	return []string{TriggerInitial, TriggerPeriodic, TriggerInvalidationFull, TriggerInvalidationPartial}
}

// Outcomes returns every outcome label of rulesync_reloads_total.
func Outcomes() []string { return []string{OutcomeOK, OutcomeError} }

// RuleSource is the part of storage.RuleStore the syncer reads.
type RuleSource interface {
	FetchAllEnabled(ctx context.Context) ([]rule.Rule, error)
	FetchByPartition(ctx context.Context, tenantID, method string) ([]rule.Rule, error)
}

// InvalidationSource delivers rule_invalidation messages: storage.RuleCache
// on Valkey, storage.NoInvalidations for a server without it (dev mode).
// SubscribeInvalidations returns once the subscription is confirmed or has
// failed; it must not block for ever (RuleCache bounds the confirmation at
// storage.SubscribeConfirmTimeout).
type InvalidationSource interface {
	SubscribeInvalidations(ctx context.Context) (<-chan string, error)
}

// Syncer periodically loads rules from PostgreSQL and rebuilds the in-memory
// engine index, and reloads early when a rule_invalidation message arrives.
type Syncer struct {
	rules         RuleSource
	invalidations InvalidationSource
	engine        *engine.Engine
	interval      time.Duration
	// reloadTimeout bounds each rule read (ReloadTimeout; a seam for
	// tests).
	reloadTimeout time.Duration

	// synced is set by the first full reload that succeeds (the initial
	// one, or a periodic one after a failed start) and never cleared.
	synced atomic.Bool
}

// NewSyncer creates a new rule syncer. Every port is required: a server
// without Valkey (dev mode) passes storage.NoInvalidations. It panics on a
// nil port, a nil pointer inside an interface included.
func NewSyncer(rules RuleSource, invalidations InvalidationSource, eng *engine.Engine, interval time.Duration) *Syncer {
	if isNil(rules) || isNil(invalidations) || eng == nil {
		panic("rulesync.NewSyncer: every port is required (wire storage.NoInvalidations for a server without Valkey)")
	}
	return &Syncer{
		rules:         rules,
		invalidations: invalidations,
		engine:        eng,
		interval:      interval,
		reloadTimeout: ReloadTimeout,
	}
}

// isNil reports whether v is nil or an interface holding a nil pointer,
// map, channel or function.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Chan, reflect.Func, reflect.Interface, reflect.Slice:
		return rv.IsNil()
	}
	return false
}

// Synced reports whether a full reload has succeeded since the syncer was
// made: until then the engine may be missing rules, so the server is not
// ready (GET /readyz). A failed initial load is retried by the next periodic
// reload.
func (s *Syncer) Synced() bool { return s.synced.Load() }

// subscription is the outcome of one SubscribeInvalidations attempt.
type subscription struct {
	ch  <-chan string
	err error
}

// Run starts the background sync loop. It performs an initial full load,
// then listens for periodic ticks and rule_invalidation messages.
// Blocks until ctx is cancelled. Every reload's read ends within
// ReloadTimeout, so a Postgres that stops answering holds the loop no
// longer than that.
//
// The subscription never holds up the loop: each attempt runs in a
// goroutine of its own while the periodic reloads go on. An attempt that
// fails (Valkey refused it, or did not confirm it in time) and a
// subscription whose channel closed are tried again on a later periodic
// tick, one attempt at a time. Before Run returns it waits for an attempt
// still in flight, which ends with ctx.
func (s *Syncer) Run(ctx context.Context) {
	// Initial full load
	if err := s.fullReload(ctx); err != nil {
		slog.Error("initial rule load failed; the periodic reload retries", slog.String("err", err.Error()))
		obs.M.RulesyncReloads.Add(1, TriggerInitial, OutcomeError)
	} else {
		slog.Info("initial rule load complete",
			slog.Int("rules", s.engine.TotalRuleCount()),
			slog.Int("invalid_rules_dropped", s.engine.TotalInvalidRuleCount()))
		obs.M.RulesyncReloads.Add(1, TriggerInitial, OutcomeOK)
	}

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	// invalidations is nil until a subscription is confirmed; attempt is
	// non-nil while a subscription attempt is in flight.
	var (
		invalidations <-chan string
		attempt       <-chan subscription
	)
	attempt = s.subscribe(ctx)
	defer func() {
		if attempt != nil {
			<-attempt
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.fullReload(ctx); err != nil {
				slog.Error("periodic rule reload failed; the engine keeps its loaded rules", slog.String("err", err.Error()))
				obs.M.RulesyncReloads.Add(1, TriggerPeriodic, OutcomeError)
			} else {
				slog.Info("periodic rule reload complete",
					slog.Int("rules", s.engine.TotalRuleCount()),
					slog.Int("invalid_rules_dropped", s.engine.TotalInvalidRuleCount()))
				obs.M.RulesyncReloads.Add(1, TriggerPeriodic, OutcomeOK)
			}
			if invalidations == nil && attempt == nil {
				attempt = s.subscribe(ctx)
			}
		case sub := <-attempt:
			attempt = nil
			if sub.err != nil {
				if ctx.Err() == nil {
					slog.Warn("rule invalidation subscription failed; rules reload periodically, and the subscription is tried again on the next periodic reload",
						slog.String("err", sub.err.Error()))
				}
				continue
			}
			invalidations = sub.ch
			slog.Debug("rule invalidation subscription confirmed")
		case msg, ok := <-invalidations:
			if !ok {
				// The subscription ended (its client was closed): only
				// the periodic reload keeps the engine current until a
				// new subscription is confirmed.
				if ctx.Err() == nil {
					slog.Warn("rule invalidation channel closed; rules reload periodically, and the subscription is tried again on the next periodic reload")
				}
				invalidations = nil
				continue
			}
			s.handleInvalidation(ctx, msg)
		}
	}
}

// subscribe starts one subscription attempt and returns the channel that
// delivers its outcome (buffered, so the attempt never waits on Run).
func (s *Syncer) subscribe(ctx context.Context) <-chan subscription {
	out := make(chan subscription, 1)
	go func() {
		ch, err := s.invalidations.SubscribeInvalidations(ctx)
		out <- subscription{ch: ch, err: err}
	}()
	return out
}

// fetch runs one rule read under the reload deadline (reloadTimeout). A
// read the deadline cut off returns an error that says so; a read stopped
// because ctx ended returns its own error.
func (s *Syncer) fetch(ctx context.Context, read func(context.Context) ([]rule.Rule, error)) ([]rule.Rule, error) {
	readCtx, cancel := context.WithTimeout(ctx, s.reloadTimeout)
	defer cancel()
	rules, err := read(readCtx)
	if err != nil && ctx.Err() == nil && errors.Is(readCtx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("no answer from postgres within %s: %w", s.reloadTimeout, err)
	}
	return rules, err
}

// fullReload fetches all rules from PostgreSQL, groups them by partition key
// and rebuilds the entire engine index. On a fetch error, a fetch cut off at
// the reload deadline included, the engine keeps serving the rules it has.
func (s *Syncer) fullReload(ctx context.Context) error {
	rules, err := s.fetch(ctx, s.rules.FetchAllEnabled)
	if err != nil {
		return err
	}

	// Group by partition key
	grouped := make(map[string][]rule.Rule)
	for _, r := range rules {
		key := r.PartitionKey()
		grouped[key] = append(grouped[key], r)
	}

	// Rebuild entire engine index
	s.engine.ReloadAll(grouped)
	s.synced.Store(true)
	return nil
}

// partialReload fetches the rules of one partition from PostgreSQL and
// rebuilds just that RuleSet. On a fetch error, a fetch cut off at the
// reload deadline included, the partition keeps its rules.
func (s *Syncer) partialReload(ctx context.Context, tenantID, method string) error {
	rules, err := s.fetch(ctx, func(ctx context.Context) ([]rule.Rule, error) {
		return s.rules.FetchByPartition(ctx, tenantID, method)
	})
	if err != nil {
		return err
	}

	// Rebuild just this partition
	key := rule.PartitionKey(tenantID, method)
	s.engine.Reload(key, rules)
	slog.Info("partial rule reload complete", slog.String("partition", key), slog.Int("rules", len(rules)))
	return nil
}

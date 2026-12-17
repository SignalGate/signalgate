package flow

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// TestRemoveFlows_CancelsRunnersConcurrently (regression test) pins that a
// reconcile that removes several flows at once (a tenant's flows deleted,
// retention lowered below several windows) cancels their runners
// CONCURRENTLY, so the pass is bounded by the SLOWEST runner's shutdown, not
// the SUM, and cascades each flow only after every runner has returned.
//
// removeFlows runs synchronously inside reconcile(), the orchestrator's single
// control-loop goroutine, so a sequential cancel+wait would stall the
// reconciliation of every other flow for the whole duration.
//
// A sequential loop, `for _, h := range handles { h.cancel(); <-h.done }`,
// waits for handle[i] to exit before cancelling handle[i+1], so
// 3×60ms ≈ 180ms. Fanning cancel+wait out across goroutines bounded by a
// WaitGroup (as cancelAll() does) collapses it to ≈ max(60ms).
func TestRemoveFlows_CancelsRunnersConcurrently(t *testing.T) {
	// shutdownDelay begins ONLY when cancel() is invoked — this models "the
	// runner takes shutdownDelay to observe ctx.Done() and return AFTER being
	// told to cancel." A naive timer-at-construction would fire in the
	// background regardless of loop order and falsely look concurrent.
	exited := map[flowspec.FlowKey]chan struct{}{}
	mkHandle := func(key flowspec.FlowKey, shutdownDelay time.Duration) *runnerHandle {
		done := make(chan struct{})
		exited[key] = done
		return &runnerHandle{
			runner: nil,
			cancel: func() { time.AfterFunc(shutdownDelay, func() { close(done) }) },
			done:   done,
		}
	}

	const shutdown = 60 * time.Millisecond
	removed := map[flowspec.FlowKey]*runnerHandle{}
	for _, name := range []string{"one", "two", "three"} {
		key := flowspec.FlowKey{TenantID: "acme", Name: name}
		removed[key] = mkHandle(key, shutdown)
	}

	rules := &orderedRules{exited: exited}
	nf := &fakeNotifier{}
	o := &Orchestrator{rules: rules, notifier: nf}

	start := time.Now()
	o.removeFlows(context.Background(), removed, nil)
	elapsed := time.Since(start)
	t.Logf("removeFlows elapsed=%v (3 runners × %v shutdown each)", elapsed, shutdown)

	// Concurrent cancel+wait ⇒ ≈ max(60ms). Sequential ⇒ ≈ sum(180ms). The
	// 120ms threshold sits between the two bounds with comfortable margin.
	require.Lessf(t, elapsed, 120*time.Millisecond,
		"removeFlows took %v for 3 runners with %v shutdown each — want ~%v (concurrent "+
			"cancel+wait, matching cancelAll()); a sequential cancel+wait (~180ms) blocks the "+
			"whole reconcile loop for the SUM of the runners' shutdown latencies, not the max",
		elapsed, shutdown, shutdown)

	assert.Equal(t, []deleteCall{
		{tenantID: "acme", flowName: "one"},
		{tenantID: "acme", flowName: "three"},
		{tenantID: "acme", flowName: "two"},
	}, rules.deletes, "one tenant-scoped cascade per removed flow, in key order")
	assert.False(t, rules.early, "no cascade may start before every removed runner has exited")
	assert.Equal(t, []string{"*"}, nf.Messages(), "one full-reload publish for the whole pass")
}

// orderedRules is a RulesWriter that records the cascades and whether any
// started before every runner of the pass had exited.
type orderedRules struct {
	exited  map[flowspec.FlowKey]chan struct{}
	deletes []deleteCall
	early   bool
}

func (r *orderedRules) UpsertAutoRules(context.Context, flowspec.FlowSpec, []rule.Rule) error {
	return nil
}

func (r *orderedRules) ExtendAutoRules(context.Context, flowspec.FlowSpec, []rule.Rule) (int64, error) {
	return 0, nil
}

func (r *orderedRules) DeleteBySourceFlow(_ context.Context, tenantID, flowName string) (int64, error) {
	for _, done := range r.exited {
		select {
		case <-done:
		default:
			r.early = true
		}
	}
	r.deletes = append(r.deletes, deleteCall{tenantID: tenantID, flowName: flowName})
	return 1, nil
}

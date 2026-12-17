package flow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/obs"
)

// TestOrchestrator_HeartbeatMovesOnALoadedPass: the heartbeat starts at the
// orchestrator's construction, moves at the end of every pass whose flow
// load succeeded, and stays where it was after a pass whose load failed, so
// the worker's /healthz turns unhealthy while it cannot see its flows.
func TestOrchestrator_HeartbeatMovesOnALoadedPass(t *testing.T) {
	ctx := context.Background()
	loader := &fakeFlowLoader{}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	defer o.cancelAll()

	built := o.Heartbeat()
	require.False(t, built.IsZero(), "the heartbeat starts at construction")
	assert.WithinDuration(t, time.Now(), built, time.Minute)

	now := built.Add(time.Minute)
	o.now = func() time.Time { return now }
	o.pass(ctx)
	assert.True(t, o.Heartbeat().Equal(now), "a loaded pass moves the heartbeat: %v", o.Heartbeat())

	loader.setError(errors.New("postgres is down"))
	last := now
	now = now.Add(time.Minute)
	o.pass(ctx)
	assert.True(t, o.Heartbeat().Equal(last), "a failed load leaves the heartbeat: %v", o.Heartbeat())

	loader.setError(nil)
	now = now.Add(time.Minute)
	o.pass(ctx)
	assert.True(t, o.Heartbeat().Equal(now), "the next loaded pass moves it again")
}

// TestOrchestrator_RunBeatsEveryInterval: Run's passes keep the heartbeat
// fresh, so HeartbeatLiveness (the worker's /healthz) holds while the loop
// runs and fails once it has stopped for longer than the limit.
func TestOrchestrator_RunBeatsEveryInterval(t *testing.T) {
	o := NewOrchestrator(&fakeFlowLoader{}, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, 10*time.Millisecond)
	built := o.Heartbeat()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = o.Run(ctx); close(done) }()
	require.Eventually(t, func() bool { return o.Heartbeat().After(built.Add(20 * time.Millisecond)) },
		5*time.Second, 5*time.Millisecond, "Run's passes move the heartbeat")
	live := obs.HeartbeatLiveness(o.Heartbeat, 30*time.Millisecond, time.Now)
	require.Eventually(t, func() bool { return live() == nil }, 5*time.Second, 5*time.Millisecond)
	cancel()
	<-done

	stopped := o.Heartbeat()
	late := obs.HeartbeatLiveness(o.Heartbeat, 30*time.Millisecond, func() time.Time { return stopped.Add(31 * time.Millisecond) })
	err := late()
	require.Error(t, err, "a heartbeat older than the limit is unhealthy")
	assert.Contains(t, err.Error(), "more than 30ms")
}

// TestOrchestrator_ActiveFlowsAndRowsGauge: ActiveFlows counts the running
// runners (worker_active_flows), and removing a flow's runner drops the
// flow's worker_dataset_rows_loaded series.
func TestOrchestrator_ActiveFlowsAndRowsGauge(t *testing.T) {
	ctx := context.Background()
	a := validFlowSpec("gauge-a", flowspec.StrategyEclat)
	b := validFlowSpec("gauge-b", flowspec.StrategyEclat)
	loader := &fakeFlowLoader{specs: []flowspec.FlowSpec{a, b}}
	o := NewOrchestrator(loader, bothRegistry(&fakeStrategy{}), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	defer o.cancelAll()

	o.reconcile(ctx)
	assert.Equal(t, 2, o.ActiveFlows())

	obs.M.DatasetRowsLoaded.Set(42, a.TenantID, a.Name)
	obs.M.DatasetRowsLoaded.Set(7, b.TenantID, b.Name)
	loader.set([]flowspec.FlowSpec{b})
	o.reconcile(ctx)
	assert.Equal(t, 1, o.ActiveFlows())
	assert.Zero(t, obs.M.DatasetRowsLoaded.Get(a.TenantID, a.Name), "the removed flow's series is gone")
	assert.Equal(t, float64(7), obs.M.DatasetRowsLoaded.Get(b.TenantID, b.Name), "a running flow's series stays")
	obs.M.DatasetRowsLoaded.Delete(b.TenantID, b.Name)
}

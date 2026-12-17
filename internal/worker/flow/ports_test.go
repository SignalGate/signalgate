package flow

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/store"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// TestNewOrchestrator_RefusesNilPorts: every port of the orchestrator is
// required: a nil loader, rules writer, publisher or status writer (also a
// nil pointer inside the interface, such as a *store.Notifier that failed
// to connect) is refused at construction. A worker without Valkey wires
// store.NoPublisher.
func TestNewOrchestrator_RefusesNilPorts(t *testing.T) {
	loader, reg, rw, nf, sw := &fakeFlowLoader{}, strategy.Registry{}, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}
	var nilNotifier *store.Notifier
	var nilRules *store.Rules
	const want = "flow.NewOrchestrator: every port is required (wire store.NoPublisher for a worker without Valkey)"
	for name, build := range map[string]func(){
		"loader":        func() { NewOrchestrator(nil, reg, rw, nf, sw, time.Hour) },
		"rules":         func() { NewOrchestrator(loader, reg, nil, nf, sw, time.Hour) },
		"nil *Rules":    func() { NewOrchestrator(loader, reg, nilRules, nf, sw, time.Hour) },
		"publisher":     func() { NewOrchestrator(loader, reg, rw, nil, sw, time.Hour) },
		"nil *Notifier": func() { NewOrchestrator(loader, reg, rw, nilNotifier, sw, time.Hour) },
		"status writer": func() { NewOrchestrator(loader, reg, rw, nf, nil, time.Hour) },
	} {
		assert.PanicsWithValue(t, want, build, name)
	}
	assert.NotPanics(t, func() { NewOrchestrator(loader, reg, rw, store.NoPublisher{}, sw, time.Hour) })
}

// TestWithPreviews_RefusesANilStore: an orchestrator without previews is
// one made without the option, never one given a nil store (also a nil
// *store.Previews).
func TestWithPreviews_RefusesANilStore(t *testing.T) {
	const want = "flow.WithPreviews: the preview store is required (leave the option out for no previews)"
	var nilPreviews *store.Previews
	assert.PanicsWithValue(t, want, func() { WithPreviews(nil, previewLimits) })
	assert.PanicsWithValue(t, want, func() { WithPreviews(nilPreviews, previewLimits) })
	assert.NotPanics(t, func() { WithPreviews(&fakePreviewStore{}, previewLimits) })
}

// TestOrchestrator_WithoutPreviewsRunsNone: made without WithPreviews, the
// orchestrator's preview store is NoPreviews, so its passes start no
// preview job and mine nothing for one, while the reconcile still runs.
func TestOrchestrator_WithoutPreviewsRunsNone(t *testing.T) {
	strat := &fakeStrategy{}
	loader := &fakeFlowLoader{}
	o := NewOrchestrator(loader, bothRegistry(strat), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	require.Equal(t, PreviewStore(NoPreviews{}), o.previewStore)
	before := obs.M.Previews.Snapshot()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range 3 {
		o.pass(ctx)
	}
	assert.Empty(t, o.previewJobs, "no preview job")
	assert.Empty(t, strat.Calls(), "nothing mined")
	assert.GreaterOrEqual(t, loader.Loads(), 3, "the reconcile ran")
	assert.Equal(t, before, obs.M.Previews.Snapshot(), "worker_previews_total")
	o.cancelAll()

	landed, err := NoPreviews{}.FinishPreview(ctx, flowspec.FlowKey{TenantID: "acme", Name: "signup"}, time.Now(), "ok", nil, "")
	assert.False(t, landed)
	assert.NoError(t, err)
}

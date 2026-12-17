package flow

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// ───────────────────────────────────────────────────────────────────────────
// Metric taxonomy: the SpecsRejected counter is apart from the mining
// counters.
// ───────────────────────────────────────────────────────────────────────────

// TestInvalidSpec_CountsSpecsRejected_NotCandidatesPruned: a flow_specs row
// that fails decode/Validate ticks worker_specs_rejected_total{reason} with
// the first issue's code as the reason, not the CandidatesPruned mining
// counter. The missing target_method is reported with the shared codec's
// error text.
func TestInvalidSpec_CountsSpecsRejected_NotCandidatesPruned(t *testing.T) {
	_, err := decodeFlowSpec("acme", "bad-spec", []byte(`{"method": "login"}`), loaderLimits)
	require.Error(t, err, "a spec missing a required field must fail")
	assert.Contains(t, err.Error(), "target_method: is required",
		"the worker reports the shared codec's error text")
	reason := rejectReason(err)
	assert.Equal(t, "required", reason)

	before := obs.M.SpecsRejected.Get(reason)
	o := NewOrchestrator(&fakeFlowLoader{}, strategy.Registry{}, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	o.noteInvalid([]InvalidFlow{{
		Key: flowspec.FlowKey{TenantID: "acme", Name: "bad-spec"}, Reason: reason, Err: err,
	}})
	assert.Equal(t, before+1, obs.M.SpecsRejected.Get(reason))
	assert.Zero(t, obs.M.CandidatesPruned.Get("acme", "bad-spec", reason),
		"CandidatesPruned must not carry the rejected-spec reasons")
}

// TestNewTaxonomyCountersRegistered: the operational counters exist on the
// package singleton and count independently of CandidatesPruned.
func TestNewTaxonomyCountersRegistered(t *testing.T) {
	require.NotNil(t, obs.M.CHTransientRetries)
	require.NotNil(t, obs.M.SpecsRejected)

	obs.M.CHTransientRetries.Add(1, "registration_probe")
	assert.GreaterOrEqual(t, obs.M.CHTransientRetries.Get("registration_probe"), uint64(1))
}

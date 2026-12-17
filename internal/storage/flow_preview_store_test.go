package storage

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/worker/store"
)

// previewFlow stores a flow with the minimal spec and returns its stores.
func previewFlow(t *testing.T, pool *pgxpool.Pool, tenant, name string, enabled bool) (*FlowSpecStore, *FlowPreviewStore) {
	t.Helper()
	flows := NewFlowSpecStore(pool)
	key := flowspec.FlowKey{TenantID: tenant, Name: name}
	_, canonical, err := flowspec.DecodeAndValidate(key,
		[]byte(`{"method":"signup","target_method":"signup_verified"}`), flowspec.Limits{RetentionDays: 30})
	require.NoError(t, err)
	_, err = flows.Create(t.Context(), tenant, name, enabled, canonical)
	require.NoError(t, err)
	return flows, NewFlowPreviewStore(pool)
}

// previewBuilder is the handler's builder: the stored spec with the override
// applied and validated.
func previewBuilder(key flowspec.FlowKey, override string) PreviewBuilder {
	return func(stored []byte) ([]byte, []byte, error) {
		_, spec, ov, err := flowspec.PreviewSpec(key, stored, []byte(override), flowspec.Limits{RetentionDays: 30})
		return ov, spec, err
	}
}

// TestFlowPreviewStore_RequestAndGet: a request on an enabled or a paused
// flow stores a pending row with the override and the spec the pass runs;
// Get reads it back; a flow without a preview and a missing flow are told
// apart; a builder error writes nothing; a missing flow is ErrFlowNotFound.
func TestFlowPreviewStore_RequestAndGet(t *testing.T) {
	pool := freshPool(t, "acme")
	ctx := t.Context()
	_, previews := previewFlow(t, pool, "acme", "signup", true)
	previewFlow(t, pool, "acme", "paused", false)
	key := flowspec.FlowKey{TenantID: "acme", Name: "signup"}

	_, err := previews.Get(ctx, "acme", "signup")
	assert.ErrorIs(t, err, ErrPreviewNotFound)
	_, err = previews.Get(ctx, "acme", "nope")
	assert.ErrorIs(t, err, ErrFlowNotFound)
	_, err = previews.Get(ctx, "other", "signup")
	assert.ErrorIs(t, err, ErrFlowNotFound, "another tenant's flow of the same name is not found")

	row, err := previews.Request(ctx, "acme", "signup", previewBuilder(key, `{"conversion_threshold":0.01}`))
	require.NoError(t, err)
	assert.Equal(t, "pending", row.Status)
	assert.JSONEq(t, `{"conversion_threshold":0.01}`, string(row.Override))
	var spec map[string]any
	require.NoError(t, json.Unmarshal(row.Spec, &spec))
	assert.Equal(t, 0.01, spec["conversion_threshold"])
	assert.Equal(t, "signup", spec["method"])
	assert.Nil(t, row.Result)
	assert.Nil(t, row.Error)
	assert.Nil(t, row.RanAt)
	assert.WithinDuration(t, time.Now(), row.RequestedAt, time.Minute)

	got, err := previews.Get(ctx, "acme", "signup")
	require.NoError(t, err)
	assert.Equal(t, row.RequestedAt, got.RequestedAt)
	assert.Equal(t, "pending", got.Status)

	_, err = previews.Request(ctx, "acme", "paused",
		previewBuilder(flowspec.FlowKey{TenantID: "acme", Name: "paused"}, ``))
	assert.NoError(t, err, "a paused flow can be previewed")

	_, err = previews.Request(ctx, "acme", "nope", previewBuilder(key, ``))
	assert.ErrorIs(t, err, ErrFlowNotFound)

	_, err = previews.Request(ctx, "acme", "signup", previewBuilder(key, `{"conversion_threshold":2}`))
	_, isSpec := flowspec.AsValidationError(err)
	assert.True(t, isSpec, "the builder's error comes back as it is: %v", err)
	got, err = previews.Get(ctx, "acme", "signup")
	require.NoError(t, err)
	assert.Equal(t, row.RequestedAt, got.RequestedAt, "a refused request writes nothing")
	assert.JSONEq(t, `{"conversion_threshold":0.01}`, string(got.Override))

	boom := errors.New("boom")
	_, err = previews.Request(ctx, "acme", "signup", func([]byte) ([]byte, []byte, error) { return nil, nil, boom })
	assert.ErrorIs(t, err, boom)
}

// TestFlowPreviews_SupersedeGuard is the preview's supersede guard against
// real Postgres, through both sides: the server's request and read, the
// worker's pending read and outcome write. A newer request moves
// requested_at strictly forward (also for two requests in a row), resets the
// row to pending and clears the old outcome; the outcome of the old request
// then lands nowhere, and the new one's lands once only.
func TestFlowPreviews_SupersedeGuard(t *testing.T) {
	pool := freshPool(t, "acme")
	ctx := t.Context()
	_, previews := previewFlow(t, pool, "acme", "signup", true)
	worker := store.NewPreviews(pool)
	key := flowspec.FlowKey{TenantID: "acme", Name: "signup"}

	first, err := previews.Request(ctx, "acme", "signup", previewBuilder(key, `{"conversion_threshold":0.01}`))
	require.NoError(t, err)
	pending, err := worker.PendingPreviews(ctx)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	assert.Equal(t, "acme", pending[0].TenantID)
	assert.Equal(t, "signup", pending[0].Name)
	assert.True(t, first.RequestedAt.Equal(pending[0].RequestedAt))
	assert.JSONEq(t, string(first.Spec), string(pending[0].Spec))

	second, err := previews.Request(ctx, "acme", "signup", previewBuilder(key, `{"conversion_threshold":0.02}`))
	require.NoError(t, err)
	third, err := previews.Request(ctx, "acme", "signup", previewBuilder(key, `{"conversion_threshold":0.03}`))
	require.NoError(t, err)
	assert.True(t, second.RequestedAt.After(first.RequestedAt), "requested_at moves forward")
	assert.True(t, third.RequestedAt.After(second.RequestedAt), "even for requests in a row")

	res := &preview.Result{Metrics: runmetrics.RunMetrics{Strategy: "eclat", RulesMined: 1}, CandidatesTotal: 1,
		Candidates: []preview.Candidate{{Method: "signup", Support: 9,
			Predicates: map[string]rule.Predicate{"timezone": {Operator: rule.OpEqual, Value: "UTC"}}}}}
	landed, err := worker.FinishPreview(ctx, key, first.RequestedAt, preview.StatusOK, res, "")
	require.NoError(t, err)
	assert.False(t, landed, "the superseded request's outcome does not land")
	got, err := previews.Get(ctx, "acme", "signup")
	require.NoError(t, err)
	assert.Equal(t, "pending", got.Status)
	assert.Nil(t, got.Result)

	landed, err = worker.FinishPreview(ctx, key, third.RequestedAt, preview.StatusOK, res, "")
	require.NoError(t, err)
	assert.True(t, landed)
	got, err = previews.Get(ctx, "acme", "signup")
	require.NoError(t, err)
	assert.Equal(t, "ok", got.Status)
	require.NotNil(t, got.RanAt)
	var stored preview.Result
	require.NoError(t, json.Unmarshal(got.Result, &stored))
	assert.Equal(t, 1, stored.CandidatesTotal)
	assert.Equal(t, int64(9), stored.Candidates[0].Support)
	assert.Equal(t, []string{}, stored.Guard.Reasons, "arrays, never null")
	pending, err = worker.PendingPreviews(ctx)
	require.NoError(t, err)
	assert.Empty(t, pending, "a finished request is no longer pending")

	landed, err = worker.FinishPreview(ctx, key, third.RequestedAt, preview.StatusError, nil, "again")
	require.NoError(t, err)
	assert.False(t, landed, "an outcome is written once")

	// A new request clears the outcome.
	fourth, err := previews.Request(ctx, "acme", "signup", previewBuilder(key, ``))
	require.NoError(t, err)
	assert.Equal(t, "pending", fourth.Status)
	assert.Nil(t, fourth.Result)
	assert.Nil(t, fourth.RanAt)
	assert.JSONEq(t, `{}`, string(fourth.Override))

	// A failure: no result, the error text made storable and capped.
	long := "bad\x00" + string(make([]byte, 600))
	landed, err = worker.FinishPreview(ctx, key, fourth.RequestedAt, preview.StatusError, nil, long)
	require.NoError(t, err)
	assert.True(t, landed)
	got, err = previews.Get(ctx, "acme", "signup")
	require.NoError(t, err)
	assert.Equal(t, "error", got.Status)
	assert.Nil(t, got.Result)
	require.NotNil(t, got.Error)
	assert.LessOrEqual(t, len([]rune(*got.Error)), 500)

	_, err = worker.FinishPreview(ctx, key, fourth.RequestedAt, preview.StatusPending, nil, "")
	assert.Error(t, err, "pending is not an outcome")
}

// TestFlowPreviews_GoWithTheFlow: deleting a flow deletes its preview (the
// foreign key cascades), so a pass still running for it lands nowhere, and a
// flow re-created under the same name starts without a preview. The other
// tenant's preview of a flow of the same name stays.
func TestFlowPreviews_GoWithTheFlow(t *testing.T) {
	pool := freshPool(t, "acme", "beta")
	ctx := t.Context()
	flows, previews := previewFlow(t, pool, "acme", "signup", true)
	previewFlow(t, pool, "beta", "signup", true)
	worker := store.NewPreviews(pool)
	key := flowspec.FlowKey{TenantID: "acme", Name: "signup"}

	row, err := previews.Request(ctx, "acme", "signup", previewBuilder(key, ``))
	require.NoError(t, err)
	_, err = previews.Request(ctx, "beta", "signup", previewBuilder(flowspec.FlowKey{TenantID: "beta", Name: "signup"}, ``))
	require.NoError(t, err)

	existed, _, err := flows.Delete(ctx, "acme", "signup")
	require.NoError(t, err)
	require.True(t, existed)

	landed, err := worker.FinishPreview(ctx, key, row.RequestedAt, preview.StatusZeroRules, &preview.Result{}, "")
	require.NoError(t, err)
	assert.False(t, landed)

	previewFlow(t, pool, "acme", "signup", true)
	_, err = previews.Get(ctx, "acme", "signup")
	assert.ErrorIs(t, err, ErrPreviewNotFound)
	_, err = previews.Get(ctx, "beta", "signup")
	assert.NoError(t, err)

	pending, err := worker.PendingPreviews(ctx)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	assert.Equal(t, "beta", pending[0].TenantID)
}

// TestFlowPreviews_StatusCheck: the table refuses a status outside the
// preview vocabulary.
func TestFlowPreviews_StatusCheck(t *testing.T) {
	pool := freshPool(t, "acme")
	ctx := t.Context()
	_, previews := previewFlow(t, pool, "acme", "signup", true)
	_, err := previews.Request(ctx, "acme", "signup", previewBuilder(flowspec.FlowKey{TenantID: "acme", Name: "signup"}, ``))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE flow_previews SET status = 'running' WHERE tenant_id = 'acme'`)
	assert.ErrorContains(t, err, "flow_previews_status_check")
}

// TestFlowPreviews_FinishDropsUnstorableCandidates: a candidate whose
// predicate holds a NUL byte (which jsonb cannot store) is dropped from the
// stored result as the rules writer would drop the rule, so the outcome still
// lands; descriptions are made storable text.
func TestFlowPreviews_FinishDropsUnstorableCandidates(t *testing.T) {
	pool := freshPool(t, "acme")
	ctx := t.Context()
	_, previews := previewFlow(t, pool, "acme", "signup", true)
	worker := store.NewPreviews(pool)
	key := flowspec.FlowKey{TenantID: "acme", Name: "signup"}
	row, err := previews.Request(ctx, "acme", "signup", previewBuilder(key, ``))
	require.NoError(t, err)

	res := &preview.Result{CandidatesTotal: 2, Candidates: []preview.Candidate{
		{Method: "signup", Description: "nul\x00here",
			Predicates: map[string]rule.Predicate{"timezone": {Operator: rule.OpEqual, Value: "UTC"}}},
		{Method: "signup",
			Predicates: map[string]rule.Predicate{"timezone": {Operator: rule.OpEqual, Value: "bad\x00value"}}},
	}}
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	landed, err := worker.FinishPreview(writeCtx, key, row.RequestedAt, preview.StatusOK, res, "")
	require.NoError(t, err)
	require.True(t, landed)

	got, err := previews.Get(ctx, "acme", "signup")
	require.NoError(t, err)
	var stored preview.Result
	require.NoError(t, json.Unmarshal(got.Result, &stored))
	assert.Equal(t, 1, stored.CandidatesTotal)
	require.Len(t, stored.Candidates, 1)
	assert.Equal(t, "UTC", stored.Candidates[0].Predicates["timezone"].Value)
	assert.Equal(t, "nul�here", stored.Candidates[0].Description)
}

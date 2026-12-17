package app

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/worker/store"
)

// TestRunServe_FlowWrites: through the real server's admin listener,
// Postgres and Valkey, the minimal flow body creates a flow with every
// default stored, the analysis_window bound is the configured
// CH_RETENTION_DAYS, every write publishes flows_changed for its flow, and a
// PUT cannot change the method.
func TestRunServe_FlowWrites(t *testing.T) {
	dsn := serveEnv(t, map[string]string{"CH_RETENTION_DAYS": "3"})
	srv := launchServe(t)
	createTenants(t, dsn, "acme")
	ctx := t.Context()

	client := redis.NewClient(&redis.Options{Addr: testValkey.Addr})
	defer func() { _ = client.Close() }()
	sub := client.Subscribe(ctx, flowspec.FlowsChangedChannel)
	defer func() { _ = sub.Close() }()
	_, err := sub.Receive(ctx)
	require.NoError(t, err)
	msgs := sub.Channel()
	nextChange := func(what string) string {
		t.Helper()
		select {
		case m := <-msgs:
			return m.Payload
		case <-time.After(5 * time.Second):
			t.Fatalf("no flows_changed message after %s", what)
			return ""
		}
	}

	// The default 96h window exceeds CH_RETENTION_DAYS=3: refused, in
	// production mode with the real code, and nothing is published.
	status, resp := adminCall(t, srv, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"signup","method":"signup","target_method":"signup_verified"}`))
	require.Equal(t, http.StatusBadRequest, status, "%v", resp)
	assert.Equal(t, "VALIDATION_FAILED", resp.Error.Code)
	assert.Contains(t, resp.Error.Message, "analysis_window")

	status, resp = adminCall(t, srv, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"signup","method":"signup","target_method":"signup_verified","analysis_window":"72h"}`))
	require.Equal(t, http.StatusCreated, status, "%v", resp)
	var view struct {
		Enabled bool            `json:"enabled"`
		Spec    json.RawMessage `json:"spec"`
	}
	require.NoError(t, json.Unmarshal(resp.Data, &view))
	assert.True(t, view.Enabled)
	var spec map[string]any
	require.NoError(t, json.Unmarshal(view.Spec, &spec))
	assert.Equal(t, "eclat", spec["strategy"])
	assert.Equal(t, "20m0s", spec["schedule"])
	assert.Equal(t, "15m0s", spec["wall_clock_budget"])
	assert.Equal(t, "dry_run_block", spec["action"])
	assert.Len(t, spec["included_fields"], 14)
	assert.Equal(t, "acme:signup", nextChange("the create"))

	// method is fixed at create.
	status, resp = adminCall(t, srv, http.MethodPut, "/admin/v1/tenants/acme/flows/signup",
		[]byte(`{"name":"signup","enabled":true,"method":"login","target_method":"signup_verified","analysis_window":"72h"}`))
	require.Equal(t, http.StatusBadRequest, status, "%v", resp)
	assert.Equal(t, "VALIDATION_FAILED", resp.Error.Code)
	assert.Contains(t, resp.Error.Message, "method: cannot change after create")

	status, resp = adminCall(t, srv, http.MethodPut, "/admin/v1/tenants/acme/flows/signup",
		[]byte(`{"name":"signup","enabled":true,"method":"signup","target_method":"signup_verified","analysis_window":"48h"}`))
	require.Equal(t, http.StatusOK, status, "%v", resp)
	assert.Equal(t, "acme:signup", nextChange("the replace"))

	status, resp = adminCall(t, srv, http.MethodPatch, "/admin/v1/tenants/acme/flows/signup", []byte(`{"enabled":false}`))
	require.Equal(t, http.StatusOK, status, "%v", resp)
	assert.Equal(t, "acme:signup", nextChange("the pause"))

	status, _ = adminCall(t, srv, http.MethodDelete, "/admin/v1/tenants/acme/flows/signup", nil)
	require.Equal(t, http.StatusNoContent, status)
	assert.Equal(t, "acme:signup", nextChange("the delete"))
}

// TestNotifier_FlowsChangedNeedsAConfirmation: a Valkey that answers PING
// but never confirms SUBSCRIBE makes the worker's flows_changed subscription
// fail within its confirmation timeout (the worker then reconciles every
// flowReloadInterval only) instead of hanging the worker's start.
func TestNotifier_FlowsChangedNeedsAConfirmation(t *testing.T) {
	silent := startSilentValkey(t)
	n, err := store.NewNotifier(silent.addr, "", false)
	require.NoError(t, err, "the fake answers PING")
	defer func() { _ = n.Close() }()

	start := time.Now()
	ch, err := n.SubscribeFlowsChanged(t.Context())
	require.Error(t, err)
	assert.Nil(t, ch)
	assert.Contains(t, err.Error(), "not confirmed")
	assert.Less(t, time.Since(start), 15*time.Second)
}

// TestNewStrategyRegistry_HasEveryFlowSpecStrategy: the worker's registry
// holds exactly the strategy names a flow spec may carry, so RunWorker's
// Check passes and every valid spec finds its strategy.
func TestNewStrategyRegistry_HasEveryFlowSpecStrategy(t *testing.T) {
	r := newStrategyRegistry(nil, nil, "signalgate", "events")
	require.NoError(t, r.Check())
	assert.ElementsMatch(t, flowspec.Strategies(), r.Keys())
}

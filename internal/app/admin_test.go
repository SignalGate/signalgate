package app

// The admin listener end to end, against the Postgres and Valkey
// containers: its own address and token, no admin route on the data
// listener (and no data-plane route on the admin one), the tenant-level
// routes driven against real stores, tenant isolation of every by-id
// statement, the tenant delete's cascade and publishes, dev mode's
// ephemeral token, and the key-usage flush across a restart.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/storage"
)

// adminData decodes the data of a successful admin answer.
func adminData(t *testing.T, status int, resp apiResponse, want int, v any) {
	t.Helper()
	require.Equal(t, want, status, "%v", resp)
	require.True(t, resp.OK, "%v", resp)
	if v != nil {
		require.NoError(t, json.Unmarshal(resp.Data, v), "%s", resp.Data)
	}
}

// adminCode requires an admin error answer with status and code.
func adminCode(t *testing.T, status int, resp apiResponse, want int, code string) {
	t.Helper()
	require.Equal(t, want, status, "%v", resp)
	require.NotNil(t, resp.Error, "%v", resp)
	assert.Equal(t, code, resp.Error.Code, "%v", resp)
}

// TestRunServe_AdminListener: the admin plane listens on its own address
// (127.0.0.1:8081 by default) behind the admin token; the data listener
// answers every /admin/v1 path 404 NOT_FOUND even with the token, and the
// admin listener answers every data-plane path 404 NOT_FOUND; the tenant,
// API-key, collector-config, keyring, field-table and status routes work
// against the real stores, and a tenant's invalid_envelope_action changed
// through the admin plane is the data plane's next verdict.
func TestRunServe_AdminListener(t *testing.T) {
	serveEnv(t, nil)
	s := launchServe(t)
	assert.Equal(t, "127.0.0.1:8081", s.adminAddr, "the admin listener's default address")
	assert.Equal(t, ":8080", s.addr)
	token := testAdminToken(t)

	// No admin route on the data listener, with or without the token.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin/v1/tenants"}, {http.MethodPost, "/admin/v1/tenants"}, {http.MethodGet, "/admin/v1/status"},
		{http.MethodGet, "/admin/v1/keys"}, {http.MethodGet, "/admin/v1/tenants/acme/collector-config"},
	} {
		for _, bearer := range []string{token, ""} {
			status, resp := call(t, tc.method, s.base+tc.path, bearer, []byte(`{"id":"acme"}`))
			adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
		}
	}
	// No data-plane route on the admin listener.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/check"}, {http.MethodPost, "/v1/log"}, {http.MethodGet, "/healthz"}, {http.MethodGet, "/readyz"},
		{http.MethodGet, "/v1/collector.js"}, {http.MethodGet, "/v0/flows/acme"},
	} {
		status, resp := call(t, tc.method, s.admin+tc.path, token, []byte(`{}`))
		adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	}
	status, resp := call(t, http.MethodGet, s.admin+"/admin/v1/tenants", "", nil)
	adminCode(t, status, resp, http.StatusUnauthorized, "UNAUTHORIZED")

	// Tenants.
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants", []byte(`{"id":"acme","name":"Acme"}`))
	adminData(t, status, resp, http.StatusCreated, nil)
	var tn struct {
		ID                    string `json:"id"`
		Name                  string `json:"name"`
		CollectorID           string `json:"collector_id"`
		InvalidEnvelopeAction string `json:"invalid_envelope_action"`
	}
	require.NoError(t, json.Unmarshal(resp.Data, &tn))
	assert.Equal(t, "Acme", tn.Name)
	assert.Equal(t, "dry_run_block", tn.InvalidEnvelopeAction)
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants", []byte(`{"id":"acme"}`))
	adminCode(t, status, resp, http.StatusConflict, "CONFLICT")
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants", []byte(`{"id":"globex","bogus":1}`))
	adminCode(t, status, resp, http.StatusBadRequest, "VALIDATION_FAILED")
	ensureTenant(t, s, "globex")
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants?limit=1", nil)
	adminData(t, status, resp, http.StatusOK, &page)
	require.Len(t, page.Items, 1)
	assert.Equal(t, "acme", page.Items[0].ID)
	require.NotNil(t, page.NextCursor)
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants?limit=1&cursor="+*page.NextCursor, nil)
	adminData(t, status, resp, http.StatusOK, &page)
	require.Len(t, page.Items, 1)
	assert.Equal(t, "globex", page.Items[0].ID)
	assert.Nil(t, page.NextCursor)

	// A key, and the tenant's action reaching the data plane.
	key, _ := issueKey(t, s, "acme")
	now := time.Now()
	assert.Equal(t, "dry_run_block", verdict(t, s.base, key, requestBody(t, "u_admin", "", now)).Action)
	status, resp = adminCall(t, s, http.MethodPatch, "/admin/v1/tenants/acme", []byte(`{"invalid_envelope_action":"block"}`))
	adminData(t, status, resp, http.StatusOK, &tn)
	assert.Equal(t, "block", tn.InvalidEnvelopeAction)
	got := verdict(t, s.base, key, requestBody(t, "u_admin", "", now))
	assert.Equal(t, "block", got.Action, "the next check reads the changed tenant")
	assert.Equal(t, "ENVELOPE_MISSING", got.EnvelopeError)

	// The collector config names the deployment key and the tenant.
	var cc struct {
		Config      string `json:"config"`
		KID         string `json:"kid"`
		CollectorID string `json:"collector_id"`
		ScriptTag   string `json:"script_tag"`
		Warning     string `json:"warning"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/collector-config", nil)
	adminData(t, status, resp, http.StatusOK, &cc)
	cfg, err := collectorconfig.Decode(cc.Config)
	require.NoError(t, err)
	deployment, err := envelope.NewRing(envelopetest.DeploymentKey(t))
	require.NoError(t, err)
	assert.Equal(t, deployment.Newest().KID, cfg.KID)
	assert.Equal(t, tn.CollectorID, cfg.CollectorID)
	assert.True(t, cc.ScriptTag != "" || cc.Warning != "", "a tag or a warning: %+v", cc)
	// An envelope sealed with the served config opens.
	sealer, err := envelope.NewSealer(cc.Config)
	require.NoError(t, err)
	env, err := sealer.Seal(testFP, envelope.SealOptions{})
	require.NoError(t, err)
	got = verdict(t, s.base, key, requestBody(t, "u_admin", env, time.Now()))
	assert.Equal(t, "", got.EnvelopeError, "an envelope sealed with the served collector config opens")

	// The keyring and its use since boot.
	var keys struct {
		Items []struct {
			KID             string     `json:"kid"`
			CreatedAt       *time.Time `json:"created_at"`
			Newest          bool       `json:"newest"`
			Retired         bool       `json:"retired"`
			LastOpenedAt    *time.Time `json:"last_opened_at"`
			OpenedSinceBoot uint64     `json:"opened_since_boot"`
		} `json:"items"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/keys", nil)
	adminData(t, status, resp, http.StatusOK, &keys)
	require.Len(t, keys.Items, 1)
	k := keys.Items[0]
	assert.Equal(t, cfg.KID.String(), k.KID)
	assert.True(t, k.Newest)
	assert.False(t, k.Retired)
	assert.NotNil(t, k.CreatedAt)
	assert.GreaterOrEqual(t, k.OpenedSinceBoot, uint64(1))
	require.NotNil(t, k.LastOpenedAt)
	assert.WithinDuration(t, time.Now(), *k.LastOpenedAt, time.Minute)

	// The field table.
	var fieldsData struct {
		Fields []struct {
			Name    string `json:"name"`
			Minable bool   `json:"minable"`
		} `json:"fields"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/schema/fields", nil)
	adminData(t, status, resp, http.StatusOK, &fieldsData)
	assert.NotEmpty(t, fieldsData.Fields)

	// The status of this process.
	var st struct {
		Version string `json:"version"`
		Ready   bool   `json:"ready"`
		Checks  struct {
			PG                bool  `json:"pg"`
			Valkey            bool  `json:"valkey"`
			ClickHouse        *bool `json:"clickhouse"`
			MigrationsApplied bool  `json:"migrations_applied"`
			FirstRuleSync     bool  `json:"first_rule_sync"`
		} `json:"checks"`
		Schema struct {
			PGVersion *uint `json:"pg_version"`
			CHVersion *uint `json:"ch_version"`
		} `json:"schema"`
		ReplayFailOpen bool `json:"replay_fail_open"`
		Engine         struct {
			Loaded bool `json:"loaded"`
		} `json:"engine"`
		Tenants []struct {
			ID     string   `json:"id"`
			Share  *float64 `json:"invalid_envelope_share_1h"`
			Checks uint64   `json:"checks"`
			Window string   `json:"window"`
		} `json:"tenants"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/status", nil)
	adminData(t, status, resp, http.StatusOK, &st)
	assert.Equal(t, "v-test", st.Version)
	assert.True(t, st.Ready)
	assert.True(t, st.Checks.PG)
	assert.True(t, st.Checks.Valkey)
	assert.Nil(t, st.Checks.ClickHouse, "EVENT_SINK=none: ClickHouse is not used")
	assert.True(t, st.Checks.MigrationsApplied)
	assert.True(t, st.Checks.FirstRuleSync)
	require.NotNil(t, st.Schema.PGVersion)
	assert.EqualValues(t, 1, *st.Schema.PGVersion)
	assert.Nil(t, st.Schema.CHVersion)
	assert.False(t, st.ReplayFailOpen)
	assert.True(t, st.Engine.Loaded)
	require.Len(t, st.Tenants, 1)
	assert.Equal(t, "acme", st.Tenants[0].ID)
	assert.EqualValues(t, 3, st.Tenants[0].Checks)
	require.NotNil(t, st.Tenants[0].Share)
	assert.InDelta(t, 2.0/3, *st.Tenants[0].Share, 1e-5)
	assert.Equal(t, "1h, since boot", st.Tenants[0].Window)
}

// TestRunServe_AdminTenantIsolation: every by-id admin statement carries the
// path's tenant. acme's key revoked under globex's path is 404 and keeps
// working, acme's key list holds only acme's keys (and globex's only
// globex's); acme's flow, its preview and acme's manual rule are 404 under
// globex's path for every read and write and stay as they were; a patch
// and a delete of acme leave globex as it was (its key, its flow, its rule,
// its collector config), and each tenant's collector config carries its own
// collector id.
func TestRunServe_AdminTenantIsolation(t *testing.T) {
	serveEnv(t, nil)
	s := launchServe(t)
	acmeKey, acmeID := issueKey(t, s, "acme")
	globexKey, globexID := issueKey(t, s, "globex")
	works := func(key string) bool {
		t.Helper()
		status, _ := call(t, http.MethodPost, s.base+"/v1/check", key, checkBody(t, key, "u_iso"))
		return status == http.StatusOK
	}
	listIDs := func(tenantID string) []string {
		t.Helper()
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		status, resp := adminCall(t, s, http.MethodGet, "/admin/v1/tenants/"+tenantID+"/api-keys", nil)
		adminData(t, status, resp, http.StatusOK, &page)
		var ids []string
		for _, it := range page.Items {
			ids = append(ids, it.ID)
		}
		return ids
	}
	assert.Equal(t, []string{acmeID}, listIDs("acme"))
	assert.Equal(t, []string{globexID}, listIDs("globex"))

	status, resp := adminCall(t, s, http.MethodDelete, "/admin/v1/tenants/globex/api-keys/"+acmeID, nil)
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	status, resp = adminCall(t, s, http.MethodDelete, "/admin/v1/tenants/acme/api-keys/"+globexID, nil)
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	assert.True(t, works(acmeKey), "acme's key after a revoke under globex")
	assert.True(t, works(globexKey), "globex's key after a revoke under acme")

	var acmeCC, globexCC struct {
		Config string `json:"config"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/collector-config", nil)
	adminData(t, status, resp, http.StatusOK, &acmeCC)
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/globex/collector-config", nil)
	adminData(t, status, resp, http.StatusOK, &globexCC)
	ac, err := collectorconfig.Decode(acmeCC.Config)
	require.NoError(t, err)
	gc, err := collectorconfig.Decode(globexCC.Config)
	require.NoError(t, err)
	assert.Equal(t, keyCID(t, acmeKey), ac.CollectorID)
	assert.Equal(t, keyCID(t, globexKey), gc.CollectorID)

	// Flows, previews and rules: acme's are not reachable under globex's
	// path, by any route.
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/globex/flows",
		[]byte(`{"name":"signup","method":"signup","target_method":"signup_verified"}`))
	adminData(t, status, resp, http.StatusCreated, nil)
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"login-acme","method":"login","target_method":"login_ok"}`))
	adminData(t, status, resp, http.StatusCreated, nil)
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/flows/login-acme/preview", nil)
	adminData(t, status, resp, http.StatusCreated, nil)
	var acmeRule, globexRule struct {
		ID string `json:"id"`
	}
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/rules",
		[]byte(`{"method":"login","predicates":{"user_id":{"operator":"equal","value":"u_acme"}},"action":"block","description":"acme"}`))
	adminData(t, status, resp, http.StatusCreated, &acmeRule)
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/globex/rules",
		[]byte(`{"method":"login","predicates":{"user_id":{"operator":"equal","value":"u_globex"}},"action":"block","description":"globex"}`))
	adminData(t, status, resp, http.StatusCreated, &globexRule)
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/admin/v1/tenants/globex/flows/login-acme", ""},
		{http.MethodPut, "/admin/v1/tenants/globex/flows/login-acme", `{"enabled":false,"method":"login","target_method":"login_ok"}`},
		{http.MethodPatch, "/admin/v1/tenants/globex/flows/login-acme", `{"enabled":false}`},
		{http.MethodPatch, "/admin/v1/tenants/globex/flows/login-acme", `{"action":"block"}`},
		{http.MethodDelete, "/admin/v1/tenants/globex/flows/login-acme", ""},
		{http.MethodPost, "/admin/v1/tenants/globex/flows/login-acme/preview", ""},
		{http.MethodGet, "/admin/v1/tenants/globex/flows/login-acme/preview", ""},
		{http.MethodGet, "/admin/v1/tenants/globex/rules/" + acmeRule.ID, ""},
		{http.MethodPatch, "/admin/v1/tenants/globex/rules/" + acmeRule.ID, `{"enabled":false}`},
		{http.MethodDelete, "/admin/v1/tenants/globex/rules/" + acmeRule.ID, ""},
		{http.MethodGet, "/admin/v1/tenants/acme/rules/" + globexRule.ID, ""},
		{http.MethodDelete, "/admin/v1/tenants/acme/rules/" + globexRule.ID, ""},
	} {
		var body []byte
		if tc.body != "" {
			body = []byte(tc.body)
		}
		status, resp = adminCall(t, s, tc.method, tc.path, body)
		adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	}
	ruleIDs := func(tenantID string) []string {
		t.Helper()
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		status, resp := adminCall(t, s, http.MethodGet, "/admin/v1/tenants/"+tenantID+"/rules", nil)
		adminData(t, status, resp, http.StatusOK, &page)
		var ids []string
		for _, it := range page.Items {
			ids = append(ids, it.ID)
		}
		return ids
	}
	assert.Equal(t, []string{acmeRule.ID}, ruleIDs("acme"))
	assert.Equal(t, []string{globexRule.ID}, ruleIDs("globex"))
	var acmeFlow struct {
		Enabled bool `json:"enabled"`
		Spec    struct {
			Action string `json:"action"`
		} `json:"spec"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/flows/login-acme", nil)
	adminData(t, status, resp, http.StatusOK, &acmeFlow)
	assert.True(t, acmeFlow.Enabled, "acme's flow after writes under globex")
	assert.Equal(t, "dry_run_block", acmeFlow.Spec.Action)
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/flows/login-acme/preview", nil)
	adminData(t, status, resp, http.StatusOK, nil)
	var acmeRuleNow struct {
		Enabled bool `json:"enabled"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/rules/"+acmeRule.ID, nil)
	adminData(t, status, resp, http.StatusOK, &acmeRuleNow)
	assert.True(t, acmeRuleNow.Enabled, "acme's rule after writes under globex")

	status, resp = adminCall(t, s, http.MethodPatch, "/admin/v1/tenants/acme", []byte(`{"name":"renamed","invalid_envelope_action":"block"}`))
	adminData(t, status, resp, http.StatusOK, nil)
	var globex struct {
		Name                  string `json:"name"`
		InvalidEnvelopeAction string `json:"invalid_envelope_action"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/globex", nil)
	adminData(t, status, resp, http.StatusOK, &globex)
	assert.Equal(t, "globex", globex.Name)
	assert.Equal(t, "dry_run_block", globex.InvalidEnvelopeAction)

	status, _ = adminCall(t, s, http.MethodDelete, "/admin/v1/tenants/acme", nil)
	require.Equal(t, http.StatusNoContent, status)
	assert.False(t, works(acmeKey), "a deleted tenant's key")
	assert.True(t, works(globexKey), "globex's key after acme's delete")
	assert.Equal(t, []string{globexID}, listIDs("globex"))
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/globex/flows/signup", nil)
	assert.Equal(t, http.StatusOK, status, "globex's flow after acme's delete: %v", resp)
	assert.Equal(t, []string{globexRule.ID}, ruleIDs("globex"), "globex's rule after acme's delete")
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/globex/collector-config", nil)
	adminData(t, status, resp, http.StatusOK, &globexCC)
	gc2, err := collectorconfig.Decode(globexCC.Config)
	require.NoError(t, err)
	assert.Equal(t, gc.CollectorID, gc2.CollectorID)
}

// TestRunServe_TenantDeleteCascades: deleting a tenant through the admin
// plane revokes its keys (the data plane refuses them), removes its flows
// (the flow routes answer 404), soft-deletes its rules (the engine drops
// its partitions at once through the "*" publish), publishes flows_changed
// for the tenant, and its id is never created again (409); a flow or a rule
// for a tenant that does not exist is 404.
func TestRunServe_TenantDeleteCascades(t *testing.T) {
	dsn := serveEnv(t, nil)
	s := launchServe(t)

	status, resp := adminCall(t, s, http.MethodPost, "/admin/v1/tenants/nobody/flows",
		[]byte(`{"name":"signup","method":"signup","target_method":"signup_verified"}`))
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/nobody/rules",
		[]byte(`{"method":"login","predicates":{"user_id":{"operator":"equal","value":"u_blocked"}},"action":"block","description":"x"}`))
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")

	key, _ := issueKey(t, s, "acme")
	second, _ := issueKey(t, s, "acme")
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/flows",
		[]byte(`{"name":"signup","method":"signup","target_method":"signup_verified"}`))
	require.Equal(t, http.StatusCreated, status, "%v", resp)
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/rules",
		[]byte(`{"method":"login","predicates":{"user_id":{"operator":"equal","value":"u_blocked"}},"action":"block","description":"blocked user"}`))
	require.Equal(t, http.StatusCreated, status, "%v", resp)

	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	partitions := func() []string {
		t.Helper()
		var st struct {
			Engine struct {
				Partitions []struct {
					Key string `json:"key"`
				} `json:"partitions"`
			} `json:"engine"`
		}
		status, resp := adminCall(t, s, http.MethodGet, "/admin/v1/status?tenant=acme", nil)
		adminData(t, status, resp, http.StatusOK, &st)
		var keys []string
		for _, p := range st.Engine.Partitions {
			keys = append(keys, p.Key)
		}
		return keys
	}
	publisher, err := storage.NewRuleCache(testValkey.Addr, "", false)
	require.NoError(t, err)
	defer func() { _ = publisher.Close() }()
	eventually(t, func() bool {
		_ = publisher.PublishInvalidation(ctx, "acme", "login")
		return len(partitions()) == 1
	}, "the manual rule reaches the engine")

	sub := redis.NewClient(&redis.Options{Addr: testValkey.Addr})
	defer func() { _ = sub.Close() }()
	ps := sub.Subscribe(ctx, rule.InvalidationChannel, flowspec.FlowsChangedChannel)
	defer func() { _ = ps.Close() }()
	_, err = ps.Receive(ctx)
	require.NoError(t, err)
	_, err = ps.Receive(ctx) // both subscriptions confirmed
	require.NoError(t, err)

	status, resp = adminCall(t, s, http.MethodDelete, "/admin/v1/tenants/acme", nil)
	require.Equal(t, http.StatusNoContent, status, "%v", resp)

	got := map[string][]string{}
	deadline := time.After(10 * time.Second)
	for len(got[flowspec.FlowsChangedChannel]) == 0 || len(got[rule.InvalidationChannel]) == 0 {
		select {
		case msg := <-ps.Channel():
			got[msg.Channel] = append(got[msg.Channel], msg.Payload)
		case <-deadline:
			t.Fatalf("the delete's publishes did not arrive: %v", got)
		}
	}
	assert.Contains(t, got[rule.InvalidationChannel], rule.FullReloadMessage)
	assert.Contains(t, got[flowspec.FlowsChangedChannel], "acme:*")
	eventually(t, func() bool { return len(partitions()) == 0 }, "the deleted tenant's rules leave the engine")

	for _, k := range []string{key, second} {
		status, resp = call(t, http.MethodPost, s.base+"/v1/check", k, checkBody(t, k, "u_blocked"))
		assert.Equal(t, http.StatusUnauthorized, status, "a deleted tenant's key: %v", resp)
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/flows/signup", nil)
	assert.Equal(t, http.StatusNotFound, status, "the deleted tenant's flow: %v", resp)
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/flows", nil)
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/rules", nil)
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	var live int
	require.NoError(t, conn.QueryRow(ctx, `SELECT count(*) FROM rules WHERE tenant_id = 'acme' AND deleted_at IS NULL`).Scan(&live))
	assert.Zero(t, live, "the deleted tenant's rules are soft-deleted")

	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants", []byte(`{"id":"acme"}`))
	adminCode(t, status, resp, http.StatusConflict, "CONFLICT")
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/api-keys", []byte(`{"name":"again"}`))
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme", nil)
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	status, resp = adminCall(t, s, http.MethodDelete, "/admin/v1/tenants/acme", nil)
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
}

// eventually polls cond every 50 ms for 15 s.
func eventually(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 15s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// lockedBuffer is a bytes.Buffer safe for the concurrent writes of a
// running role.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRunServe_DevModeAdminToken: in dev mode without SIGNALGATE_ADMIN_TOKEN
// serve prints one ephemeral admin token to stderr with a dev-only warning,
// never through the logger, and accepts that token (and no other) on the
// admin listener; outside dev mode the same configuration does not start.
func TestRunServe_DevModeAdminToken(t *testing.T) {
	serveEnv(t, map[string]string{"SIGNALGATE_ENV": "dev", "SIGNALGATE_ADMIN_TOKEN": ""})
	var stderr, logs lockedBuffer
	prevOut, prevLogger, prevDefault := devTokenOut, setupLogger, slog.Default()
	devTokenOut = &stderr
	setupLogger = func(string, string, string, string) {}
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { devTokenOut, setupLogger = prevOut, prevLogger; slog.SetDefault(prevDefault) })

	s := launchServe(t)
	printed := stderr.String()
	require.Contains(t, printed, "dev only")
	var tok string
	for _, line := range strings.Split(printed, "\n") {
		if strings.HasPrefix(line, credential.AdminTokenPrefix) {
			tok = line
		}
	}
	require.NoError(t, credential.Check(credential.AdminToken, tok), "the printed line is an admin token")
	assert.Equal(t, 1, strings.Count(printed, tok), "printed once")
	assert.NotContains(t, logs.String(), tok, "the token never passes through the logger")
	assert.Contains(t, logs.String(), "ephemeral admin token", "the logger says a token was drawn")

	status, resp := call(t, http.MethodGet, s.admin+"/admin/v1/tenants", tok, nil)
	adminData(t, status, resp, http.StatusOK, nil)
	other, err := credential.New(credential.AdminToken)
	require.NoError(t, err)
	status, resp = call(t, http.MethodGet, s.admin+"/admin/v1/tenants", other, nil)
	adminCode(t, status, resp, http.StatusUnauthorized, "UNAUTHORIZED")
	assert.Equal(t, "127.0.0.1:8081", s.adminAddr)

	t.Run("outside dev mode", func(t *testing.T) {
		serveEnv(t, map[string]string{"SIGNALGATE_ADMIN_TOKEN": ""})
		noListen(t)
		err := RunServe(context.Background(), "v-test")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "security config: SIGNALGATE_ADMIN_TOKEN (or SIGNALGATE_ADMIN_TOKEN_FILE) is not set")
	})
	t.Run("a supplied example is refused in dev mode too", func(t *testing.T) {
		serveEnv(t, map[string]string{"SIGNALGATE_ENV": "dev", "SIGNALGATE_ADMIN_TOKEN": credential.Example(credential.AdminToken)})
		noListen(t)
		err := RunServe(context.Background(), "v-test")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "documented example")
	})
}

// TestRunServe_AdminAddress: SIGNALGATE_ADMIN_ADDR is the admin listener's
// address; a non-loopback one starts only with
// SIGNALGATE_ADMIN_ALLOW_REMOTE=true (refused before any listener otherwise,
// and in dev mode even with the flag); a bad public URL stops serve before
// it listens; an admin listener that cannot be opened stops serve and
// closes the data listener again.
func TestRunServe_AdminAddress(t *testing.T) {
	serveEnv(t, map[string]string{"SIGNALGATE_ADMIN_ADDR": "0.0.0.0:9081", "SIGNALGATE_ADMIN_ALLOW_REMOTE": "true"})
	s := launchServe(t)
	assert.Equal(t, "0.0.0.0:9081", s.adminAddr)

	for name, env := range map[string]map[string]string{
		"remote without the flag":   {"SIGNALGATE_ADMIN_ADDR": ":9081"},
		"remote in dev mode":        {"SIGNALGATE_ADMIN_ADDR": ":9081", "SIGNALGATE_ADMIN_ALLOW_REMOTE": "true", "SIGNALGATE_ENV": "dev"},
		"a bad public URL":          {"SIGNALGATE_PUBLIC_URL": "ftp://fraud.example.test"},
		"a public URL with a query": {"SIGNALGATE_PUBLIC_URL": "https://fraud.example.test/?x=1"},
	} {
		t.Run(name, func(t *testing.T) {
			serveEnv(t, env)
			noListen(t)
			err := RunServe(context.Background(), "v-test")
			require.Error(t, err)
			assert.True(t, strings.HasPrefix(err.Error(), "config: "), err.Error())
		})
	}

	t.Run("the admin listener cannot be opened", func(t *testing.T) {
		serveEnv(t, nil)
		var dataLn net.Listener
		prev := listen
		listen = func(name, _ string) (net.Listener, error) {
			if name == listenerAdmin {
				return nil, errors.New("address already in use")
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			dataLn = ln
			return ln, err
		}
		t.Cleanup(func() { listen = prev })
		err := RunServe(context.Background(), "v-test")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "listen (admin): address already in use")
		require.NotNil(t, dataLn)
		_, err = net.DialTimeout("tcp", dataLn.Addr().String(), time.Second)
		assert.Error(t, err, "the data listener is closed again")
	})
}

// TestRunServe_KeyUsageFlushed: the opener's per-key last use reaches
// key_usage at the periodic flush and at shutdown, and survives a restart:
// the next process lists the key with that last_opened_at and
// opened_since_boot 0.
func TestRunServe_KeyUsageFlushed(t *testing.T) {
	dsn := serveEnv(t, nil)
	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	stored := func() (string, time.Time, bool) {
		t.Helper()
		var kid string
		var at time.Time
		err := conn.QueryRow(t.Context(), `SELECT kid, last_opened_at FROM key_usage`).Scan(&kid, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", time.Time{}, false
		}
		require.NoError(t, err)
		return kid, at, true
	}
	type keyRow struct {
		KID             string     `json:"kid"`
		LastOpenedAt    *time.Time `json:"last_opened_at"`
		OpenedSinceBoot uint64     `json:"opened_since_boot"`
	}
	listKeys := func(s *servedRole) []keyRow {
		t.Helper()
		var keys struct {
			Items []keyRow `json:"items"`
		}
		status, resp := adminCall(t, s, http.MethodGet, "/admin/v1/keys", nil)
		adminData(t, status, resp, http.StatusOK, &keys)
		return keys.Items
	}

	t.Run("periodic", func(t *testing.T) {
		prev := keyUsageFlushInterval
		keyUsageFlushInterval = 100 * time.Millisecond
		t.Cleanup(func() { keyUsageFlushInterval = prev })
		s := launchServe(t)
		key, _ := issueKey(t, s, "acme")
		require.Equal(t, "", verdict(t, s.base, key, checkBody(t, key, "u_usage")).EnvelopeError)
		eventually(t, func() bool { _, _, ok := stored(); return ok }, "the periodic flush writes key_usage")
	})
	kid, first, ok := stored()
	require.True(t, ok)

	var lastOpened time.Time
	t.Run("shutdown", func(t *testing.T) {
		prev := keyUsageFlushInterval
		keyUsageFlushInterval = time.Hour
		t.Cleanup(func() { keyUsageFlushInterval = prev })
		s := launchServe(t)
		keys := listKeys(s)
		require.Len(t, keys, 1)
		assert.Equal(t, kid, keys[0].KID)
		assert.Zero(t, keys[0].OpenedSinceBoot, "a new process has opened nothing yet")
		require.NotNil(t, keys[0].LastOpenedAt, "the last use survives the restart")
		assert.True(t, keys[0].LastOpenedAt.Equal(first), "%s, want the stored %s", keys[0].LastOpenedAt, first)

		key, _ := issueKey(t, s, "acme")
		time.Sleep(5 * time.Millisecond)
		require.Equal(t, "", verdict(t, s.base, key, checkBody(t, key, "u_usage")).EnvelopeError)
		keys = listKeys(s)
		require.Len(t, keys, 1)
		assert.EqualValues(t, 1, keys[0].OpenedSinceBoot)
		require.NotNil(t, keys[0].LastOpenedAt)
		lastOpened = *keys[0].LastOpenedAt
		assert.True(t, lastOpened.After(first), "this process's use is newer than the stored one")
		_, at, _ := stored()
		assert.True(t, at.Equal(first), "nothing flushed before the shutdown (interval 1h)")
	})
	_, at, _ := stored()
	assert.True(t, at.Equal(lastOpened.Truncate(time.Microsecond)) || at.Sub(lastOpened).Abs() < time.Millisecond,
		"the shutdown flush wrote %s, want %s", at, lastOpened)
}

// TestKeyUsageFlusher: a flush writes the keys whose last use moved since
// the last successful flush, and only those; a failed flush writes again at
// the next one; keys that never opened an envelope are not written.
func TestKeyUsageFlusher(t *testing.T) {
	var usage []envelope.KeyUsage
	store := &recordingUsage{}
	f := newKeyUsageFlusher(func() []envelope.KeyUsage { return usage }, store)
	a, b := envelope.KID{1}, envelope.KID{2}
	t1 := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	n, err := f.Flush(context.Background())
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Empty(t, store.batches, "nothing to write")

	usage = []envelope.KeyUsage{{KID: a, Opened: 2, LastOpened: t1}, {KID: b, Opened: 0}}
	n, err = f.Flush(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	require.Len(t, store.batches, 1)
	assert.Equal(t, []storage.KeyUsage{{KID: a.String(), LastOpenedAt: t1}}, store.batches[0])

	n, _ = f.Flush(context.Background())
	assert.Zero(t, n, "an unchanged key is not written again")

	usage = []envelope.KeyUsage{{KID: a, Opened: 3, LastOpened: t1.Add(time.Second)}, {KID: b, Opened: 1, LastOpened: t1}}
	store.err = errors.New("postgres down")
	_, err = f.Flush(context.Background())
	require.Error(t, err)
	store.err = nil
	n, err = f.Flush(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, n, "the failed flush's keys are written at the next one")
	assert.Len(t, store.batches, 3)

	usage = append(usage, envelope.KeyUsage{KID: envelope.KID{3}, Opened: 1, LastOpened: t1})
	f.Close(context.Background())
	assert.Len(t, store.batches, 4, "Close flushes")
	assert.Equal(t, fmt.Sprint([]storage.KeyUsage{{KID: envelope.KID{3}.String(), LastOpenedAt: t1}}), fmt.Sprint(store.batches[3]))
}

// recordingUsage records every batch written to key_usage.
type recordingUsage struct {
	batches [][]storage.KeyUsage
	err     error
}

func (r *recordingUsage) Record(_ context.Context, u []storage.KeyUsage) error {
	r.batches = append(r.batches, u)
	return r.err
}

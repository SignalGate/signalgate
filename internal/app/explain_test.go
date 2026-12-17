package app

// Explain, evaluate, export and the manual-rule writes end to end: the real
// server's two listeners, Postgres, Valkey and ClickHouse (the checks table
// explain reads back).

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/storage"
)

// explainAnswer is the data of explain.
type explainAnswer struct {
	CheckID string `json:"check_id"`
	Verdict string `json:"verdict"`
	UserID  string `json:"user_id"`
	IP      string `json:"ip"`
	Matched []struct {
		RuleID string `json:"rule_id"`
		Rule   *struct {
			ID        string     `json:"id"`
			DeletedAt *time.Time `json:"deleted_at"`
		} `json:"rule"`
		Values map[string]*string `json:"values"`
	} `json:"matched"`
}

// oldCheckID is a UUIDv7 whose time is an hour ago.
func oldCheckID(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7FromReader(bytes.NewReader(make([]byte, 64)))
	require.NoError(t, err)
	ms := time.Now().Add(-time.Hour).UnixMilli()
	for i := 5; i >= 0; i-- {
		id[i] = byte(ms)
		ms >>= 8
	}
	return id.String()
}

// TestRunServe_ExplainEvaluateExport: a manual rule created through the
// admin plane reaches the engine (its tenant:method publish) and blocks a
// /v1/check; explain reads that check back from ClickHouse with its verdict,
// the rule's definition and the values it matched (the sealed fingerprint
// and the request ip), and still shows the rule, with deleted_at, after it
// was deleted; another tenant's path does not see the check; a check_id an
// hour old with no row is NOT_FOUND. evaluate gives the same verdict for the
// same plaintext fields and stores no check; the export holds the rule while
// it is live.
func TestRunServe_ExplainEvaluateExport(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	serveEnv(t, withClickHouse(chDB, map[string]string{"EVENT_SINK": "clickhouse"}))
	setVar(t, &sinkFlush, 20*time.Millisecond)
	require.NoError(t, RunMigrate(ctx, "v-test"))
	s := launchServe(t)
	key, _ := issueKey(t, s, "acme")
	ensureTenant(t, s, "globex")

	var created struct {
		ID         string                     `json:"id"`
		Predicates map[string]json.RawMessage `json:"predicates"`
	}
	status, resp := adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/rules", []byte(`{"method":"login","action":"block",
		"description":"the boot test's device","predicates":{"ip":{"operator":"equal","value":"::ffff:198.51.100.7"},
		"gpu_renderer":{"operator":"prefix","value":"ANGLE (boot"}}}`))
	adminData(t, status, resp, http.StatusCreated, &created)
	assert.JSONEq(t, `{"operator":"equal","value":"198.51.100.7"}`, string(created.Predicates["ip"]), "the ip is canonical")

	publisher, err := storage.NewRuleCache(testValkey.Addr, "", false)
	require.NoError(t, err)
	defer func() { _ = publisher.Close() }()
	var checkID string
	eventually(t, func() bool {
		// The create published already; publish again in case it came
		// before the rule sync subscribed.
		_ = publisher.PublishInvalidation(ctx, "acme", "login")
		v := verdict(t, s.base, key, checkBody(t, key, "u_explain"))
		checkID = v.CheckID
		return v.Action == "block"
	}, "the manual rule blocks")

	explainPath := "/admin/v1/tenants/acme/checks/" + checkID
	var e explainAnswer
	eventually(t, func() bool {
		status, resp := adminCall(t, s, http.MethodGet, explainPath, nil)
		if status == http.StatusNotFound && resp.Error != nil && resp.Error.Code == "NOT_YET_VISIBLE" {
			return false
		}
		adminData(t, status, resp, http.StatusOK, &e)
		return true
	}, "the check is visible")
	assert.Equal(t, checkID, e.CheckID)
	assert.Equal(t, "block", e.Verdict)
	assert.Equal(t, "u_explain", e.UserID)
	require.Len(t, e.Matched, 1)
	m := e.Matched[0]
	assert.Equal(t, created.ID, m.RuleID)
	require.NotNil(t, m.Rule)
	assert.Nil(t, m.Rule.DeletedAt)
	require.NotNil(t, m.Values["ip"])
	require.NotNil(t, m.Values["gpu_renderer"])
	assert.Equal(t, "198.51.100.7", *m.Values["ip"])
	assert.Equal(t, "ANGLE (boot test)", *m.Values["gpu_renderer"])

	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/globex/checks/"+checkID, nil)
	assert.Equal(t, http.StatusNotFound, status, "another tenant's check: %v", resp)
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/checks/"+oldCheckID(t), nil)
	adminCode(t, status, resp, http.StatusNotFound, "NOT_FOUND")
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/checks/"+uuid.NewString(), nil)
	adminCode(t, status, resp, http.StatusBadRequest, "VALIDATION_FAILED")

	var ev struct {
		Action  string `json:"action"`
		Matched []struct {
			RuleID string `json:"rule_id"`
			Action string `json:"action"`
		} `json:"matched"`
	}
	evalBody := []byte(`{"method":"login","ip":"198.51.100.7","user_id":"u_eval","fields":{"gpu_renderer":"ANGLE (boot test)","screen_width":1280}}`)
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/evaluate", evalBody)
	adminData(t, status, resp, http.StatusOK, &ev)
	assert.Equal(t, "block", ev.Action)
	require.Len(t, ev.Matched, 1)
	assert.Equal(t, created.ID, ev.Matched[0].RuleID)
	status, resp = adminCall(t, s, http.MethodPost, "/admin/v1/tenants/globex/evaluate", evalBody)
	adminData(t, status, resp, http.StatusOK, &ev)
	assert.Equal(t, "allow", ev.Action, "globex has no rule")

	var doc struct {
		Format string `json:"format"`
		Rules  []struct {
			ID string `json:"id"`
		} `json:"rules"`
	}
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/export", nil)
	adminData(t, status, resp, http.StatusOK, &doc)
	assert.Equal(t, "signalgate-export/v1", doc.Format)
	require.Len(t, doc.Rules, 1)
	assert.Equal(t, created.ID, doc.Rules[0].ID)
	assert.NotContains(t, string(resp.Data), key, "the export holds no key")

	// The rule deleted: explain still shows it, with deleted_at; the
	// verdict and evaluate go back to allow.
	status, _ = adminCall(t, s, http.MethodDelete, "/admin/v1/tenants/acme/rules/"+created.ID, nil)
	require.Equal(t, http.StatusNoContent, status)
	status, resp = adminCall(t, s, http.MethodGet, explainPath, nil)
	adminData(t, status, resp, http.StatusOK, &e)
	require.Len(t, e.Matched, 1)
	require.NotNil(t, e.Matched[0].Rule)
	assert.NotNil(t, e.Matched[0].Rule.DeletedAt, "a rule deleted after the check")
	eventually(t, func() bool {
		_ = publisher.PublishInvalidation(ctx, "acme", "login")
		status, resp := adminCall(t, s, http.MethodPost, "/admin/v1/tenants/acme/evaluate", evalBody)
		adminData(t, status, resp, http.StatusOK, &ev)
		return ev.Action == "allow"
	}, "the deleted rule leaves the engine")
	status, resp = adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/export", nil)
	adminData(t, status, resp, http.StatusOK, &doc)
	assert.Empty(t, doc.Rules, "a deleted rule is not exported")

	// evaluate stored nothing: the checks table holds the /v1/check rows
	// only.
	conn, err := testCH.Open(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	var evaluated uint64
	require.NoError(t, conn.QueryRow(ctx, `SELECT count() FROM `+chDB+`.checks WHERE user_id = 'u_eval'`).Scan(&evaluated))
	assert.Zero(t, evaluated, "evaluate persists nothing")
}

// TestRunServe_ExplainWithoutClickHouse: with EVENT_SINK=none no check is
// stored, and explain says so: 500 INTERNAL_ERROR naming EVENT_SINK=none.
func TestRunServe_ExplainWithoutClickHouse(t *testing.T) {
	serveEnv(t, nil)
	s := launchServe(t)
	key, _ := issueKey(t, s, "acme")
	v := verdict(t, s.base, key, checkBody(t, key, "u_none"))
	status, resp := adminCall(t, s, http.MethodGet, "/admin/v1/tenants/acme/checks/"+v.CheckID, nil)
	adminCode(t, status, resp, http.StatusInternalServerError, "INTERNAL_ERROR")
	assert.True(t, strings.Contains(resp.Error.Message, "EVENT_SINK=none"), "%v", resp)
}

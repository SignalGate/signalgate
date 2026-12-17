package flow

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// validJSONB is a complete JSONB value as stored in flow_specs.spec. Each
// test permutes one field to exercise a specific decode path.
const validJSONB = `{
    "tenant_id": "acme",
    "method": "login",
    "target_method": "signup_verified",
    "analysis_window": "168h",
    "included_fields": ["gpu_renderer", "user_agent_platform"],
    "min_num_el_in_group": 50,
    "max_itemset_size": 4,
    "max_divisions_per_field": 100,
    "max_num_rules_flow": 200,
    "inner_pool_size": 8,
    "conversion_threshold": 0.01,
    "wall_clock_budget": "5m",
    "schedule": "1h",
    "rule_lifespan": "48h",
    "action": "dry_run_block",
    "priority": 50,
    "strategy": "eclat"
}`

// loaderLimits are the validation settings of the decode tests: the default
// CH_RETENTION_DAYS (30).
var loaderLimits = flowspec.Limits{RetentionDays: 30}

// jsonbWith returns validJSONB with the keys of set replaced (or added) and
// the keys of drop removed.
func jsonbWith(t *testing.T, set map[string]any, drop ...string) string {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(validJSONB), &m))
	for k, v := range set {
		m[k] = v
	}
	for _, k := range drop {
		delete(m, k)
	}
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return string(b)
}

// TestDecodeFlowSpec_HappyPath: a fully-specified JSONB blob decodes
// into a valid FlowSpec, with the row's name as canonical.
func TestDecodeFlowSpec_HappyPath(t *testing.T) {
	spec, err := decodeFlowSpec("acme", "acme-login", []byte(validJSONB), loaderLimits)
	require.NoError(t, err)
	assert.Equal(t, "acme-login", spec.Name, "name from row, not JSONB")
	assert.Equal(t, "acme", spec.TenantID)
	assert.Equal(t, "login", spec.Method)
	assert.Equal(t, "signup_verified", spec.TargetMethod)
	assert.Equal(t, 168*time.Hour, spec.AnalysisWindow)
	assert.Equal(t, []string{"gpu_renderer", "user_agent_platform"}, spec.IncludedFields)
	assert.Equal(t, 50, spec.MinNumElInGroup)
	assert.Equal(t, 4, spec.MaxItemsetSize)
	assert.Equal(t, 100, spec.MaxDivisionsPerField)
	assert.Equal(t, 200, spec.MaxNumRulesFlow)
	assert.Equal(t, 8, spec.InnerPoolSize)
	assert.InDelta(t, 0.01, spec.ConversionThreshold, 1e-9)
	assert.Equal(t, 5*time.Minute, spec.WallClockBudget)
	assert.Equal(t, time.Hour, spec.Schedule)
	assert.Equal(t, 48*time.Hour, spec.RuleLifespan)
	assert.Equal(t, rule.ActionDryRunBlock, spec.Action)
	assert.Equal(t, 50, spec.Priority)
	assert.Equal(t, flowspec.StrategyEclat, spec.Strategy)
}

// TestDecodeFlowSpec_NameFromRowOverridesJSONB: the canonical name comes
// from the SQL row's PRIMARY KEY, never the JSONB. If an operator
// accidentally puts a `name` field in the JSONB, it's silently ignored.
func TestDecodeFlowSpec_NameFromRowOverridesJSONB(t *testing.T) {
	jsonb := jsonbWith(t, map[string]any{"name": "WRONG"})
	spec, err := decodeFlowSpec("acme", "ROW_NAME", []byte(jsonb), loaderLimits)
	require.NoError(t, err)
	assert.Equal(t, "ROW_NAME", spec.Name, "row name wins")
}

// TestDecodeFlowSpec_TenantIDFromRowOverridesJSONB: the canonical tenant_id
// comes from the SQL row's column, not the JSONB. If the JSONB carries a
// different tenant_id the loader logs a warn and trusts the column.
func TestDecodeFlowSpec_TenantIDFromRowOverridesJSONB(t *testing.T) {
	jsonb := jsonbWith(t, map[string]any{"tenant_id": "wrong_tenant"})
	spec, err := decodeFlowSpec("real_tenant", "login-conversion", []byte(jsonb), loaderLimits)
	require.NoError(t, err)
	assert.Equal(t, "real_tenant", spec.TenantID, "row tenant_id wins over JSONB")
	assert.Equal(t, "login-conversion", spec.Name)
}

// TestDecodeFlowSpec_MissingRuleLifespanIsDefaulted: a stored spec without
// rule_lifespan gets the derived default, 1.5 × schedule clamped to
// [1h, 30d], on the shared decode path; the runner then mines with it.
func TestDecodeFlowSpec_MissingRuleLifespanIsDefaulted(t *testing.T) {
	jsonb := jsonbWith(t, map[string]any{"schedule": "2h", "wall_clock_budget": "1h"}, "rule_lifespan")
	spec, err := decodeFlowSpec("acme", "defaults", []byte(jsonb), loaderLimits)
	require.NoError(t, err)
	assert.Equal(t, 3*time.Hour, spec.RuleLifespan, "1.5 × the stored 2h schedule")
}

// TestDecodeFlowSpec_MissingStrategyIsDefaulted: a stored spec without a
// strategy (or with null) mines with the default, eclat.
func TestDecodeFlowSpec_MissingStrategyIsDefaulted(t *testing.T) {
	for name, jsonb := range map[string]string{
		"absent": jsonbWith(t, nil, "strategy"),
		"null":   jsonbWith(t, map[string]any{"strategy": nil}),
	} {
		spec, err := decodeFlowSpec("acme", "strat-default", []byte(jsonb), loaderLimits)
		require.NoError(t, err, name)
		assert.Equal(t, flowspec.StrategyEclat, spec.Strategy, name)
	}
}

// TestDecodeFlowSpec_RejectsMalformedJSON: a syntactically broken blob
// returns an error (reason malformed); loader reports the row invalid.
func TestDecodeFlowSpec_RejectsMalformedJSON(t *testing.T) {
	_, err := decodeFlowSpec("acme", "malformed", []byte(`{not json`), loaderLimits)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must be a JSON object")
	assert.Equal(t, flowspec.IssueMalformed, rejectReason(err))
}

// TestDecodeFlowSpec_RejectsBadDuration: an invalid Go-format duration
// surfaces a clear error so operators can see what to fix. The text is the
// shared codec's, the same the admin API returns.
func TestDecodeFlowSpec_RejectsBadDuration(t *testing.T) {
	jsonb := jsonbWith(t, map[string]any{"analysis_window": "one week"})
	_, err := decodeFlowSpec("acme", "bad_dur", []byte(jsonb), loaderLimits)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `analysis_window: invalid duration "one week"`)
	assert.Equal(t, flowspec.IssueInvalid, rejectReason(err))
}

// TestDecodeFlowSpec_RejectsValidationFailure: a syntactically valid blob that
// fails FlowSpec.Validate surfaces the validation error verbatim, with the
// first issue's code as the rejected-spec reason.
func TestDecodeFlowSpec_RejectsValidationFailure(t *testing.T) {
	jsonb := jsonbWith(t, map[string]any{"conversion_threshold": -0.1})
	_, err := decodeFlowSpec("acme", "bad_threshold", []byte(jsonb), loaderLimits)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "conversion_threshold")
	assert.Equal(t, flowspec.IssueOutOfRange, rejectReason(err))
}

// TestDecodeFlowSpec_RetentionBoundsTheWindow: the loader validates with its
// Limits, so a stored window that fits a 30-day retention is invalid once
// CH_RETENTION_DAYS is lowered to 7 (validJSONB stores 168h = 7 days), and
// valid again at 0 (90 days).
func TestDecodeFlowSpec_RetentionBoundsTheWindow(t *testing.T) {
	jsonb := jsonbWith(t, map[string]any{"analysis_window": "192h"})
	for days, valid := range map[int]bool{30: true, 7: false, 8: true, 0: true} {
		_, err := decodeFlowSpec("acme", "window", []byte(jsonb), flowspec.Limits{RetentionDays: days})
		if valid {
			assert.NoError(t, err, "CH_RETENTION_DAYS=%d", days)
			continue
		}
		require.Error(t, err, "CH_RETENTION_DAYS=%d", days)
		assert.Contains(t, err.Error(), "analysis_window")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Full workflow config logged on load.
//
// When a flow spec is decoded on the load path, EXACTLY ONE log record must
// carry the FULL resolved config (name, tenant_id, method, target_method,
// analysis_window, min_num_el_in_group, conversion_threshold, schedule,
// action, included_fields), in addition to the aggregate counts
// (rows_seen / decoded / invalid) the loader logs at Debug.
//
// The test installs a buffer-backed JSON slog handler as the default logger,
// runs the decode of validJSONB, restores the previous default, then parses
// the captured JSON records and asserts a single one carries the full config
// with concrete expected values drawn from the input spec.
// ─────────────────────────────────────────────────────────────────────────────

// hasFullConfigFields reports whether a parsed log record carries every field
// of the full-config record. A record missing any one of them does not count
// as "the full config" record.
func hasFullConfigFields(rec map[string]any) bool {
	for _, k := range []string{
		"name",
		"tenant_id",
		"method",
		"target_method",
		"analysis_window",
		"min_num_el_in_group",
		"conversion_threshold",
		"schedule",
		"action",
		"included_fields",
	} {
		if _, ok := rec[k]; !ok {
			return false
		}
	}
	return true
}

func TestDecodeFlowSpec_LogsFullConfigOnLoad(t *testing.T) {
	// Capture all slog output to a buffer via a JSON handler at the lowest
	// level so even Debug/Info records are recorded.
	var buf bytes.Buffer
	handler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	defer slog.SetDefault(prev)

	// Run the load/decode path for a valid spec.
	spec, err := decodeFlowSpec("acme", "acme-login", []byte(validJSONB), loaderLimits)
	require.NoError(t, err)
	require.Equal(t, "login", spec.Method, "sanity: decode produced the expected spec")

	// Restore the default logger before parsing so a parse failure can't be
	// masked by later log output.
	slog.SetDefault(prev)

	// Parse each newline-delimited JSON record from the buffer.
	var fullConfigRecords []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec), "log line must be valid JSON: %s", line)
		if hasFullConfigFields(rec) {
			fullConfigRecords = append(fullConfigRecords, rec)
		}
	}

	// EXACTLY ONE record carries the full config.
	require.Len(t, fullConfigRecords, 1,
		"expected exactly one log record carrying the full workflow config; got %d",
		len(fullConfigRecords))

	rec := fullConfigRecords[0]

	// Concrete expected values drawn from validJSONB / the row identity.
	assert.Equal(t, "acme-login", rec["name"])
	assert.Equal(t, "acme", rec["tenant_id"])
	assert.Equal(t, "login", rec["method"])
	assert.Equal(t, "signup_verified", rec["target_method"])
	// analysis_window — accept either the Go-duration string ("168h0m0s")
	// or the numeric nanoseconds slog may emit for a time.Duration; either
	// way it must be present and reflect 168h, not zero/empty.
	switch aw := rec["analysis_window"].(type) {
	case string:
		assert.Contains(t, aw, "168h")
	case float64:
		assert.Equal(t, float64(168*time.Hour), aw)
	default:
		t.Fatalf("analysis_window has unexpected type %T (value %v)", aw, aw)
	}
	// min_num_el_in_group == 50 (JSON numbers decode to float64).
	assert.Equal(t, float64(50), rec["min_num_el_in_group"])
	// conversion_threshold == 0.01.
	assert.InDelta(t, 0.01, rec["conversion_threshold"], 1e-9)
	// schedule reflects 1h.
	switch sc := rec["schedule"].(type) {
	case string:
		assert.Contains(t, sc, "1h")
	case float64:
		assert.Equal(t, float64(time.Hour), sc)
	default:
		t.Fatalf("schedule has unexpected type %T (value %v)", sc, sc)
	}
	assert.Equal(t, "dry_run_block", rec["action"])
	// included_fields must be a non-empty list.
	fields, ok := rec["included_fields"].([]any)
	require.True(t, ok, "included_fields must be a JSON list, got %T", rec["included_fields"])
	assert.NotEmpty(t, fields, "included_fields must be non-empty")
}

// TestDecodeFlowSpec_NoConfigLogOnReject: the full-config log record sits AFTER
// Validate() in decodeFlowSpec, so a spec that fails validation (here:
// conversion_threshold < 0) must error out BEFORE the config log is ever emitted. This
// proves the config log never leaks a rejected spec's config — only the
// warn-level "skipping invalid spec" record (emitted by the callers, not the
// decoder) describes a rejected row.
func TestDecodeFlowSpec_NoConfigLogOnReject(t *testing.T) {
	// Same buffer-backed JSON slog handler at the lowest level as the
	// full-config test, so a Debug-level config record would still be captured
	// if it were emitted.
	var buf bytes.Buffer
	handler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	defer slog.SetDefault(prev)

	// A syntactically valid blob that fails FlowSpec.Validate
	// (conversion_threshold < 0).
	jsonb := jsonbWith(t, map[string]any{"conversion_threshold": -0.1})
	_, err := decodeFlowSpec("acme", "bad_threshold", []byte(jsonb), loaderLimits)
	require.Error(t, err, "a spec with conversion_threshold < 0 must be rejected")

	// Restore the default logger before parsing so a parse failure can't be
	// masked by later log output.
	slog.SetDefault(prev)

	// ZERO records may carry the full workflow config — the config log sits after
	// Validate(), so a rejected spec never reaches it.
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec), "log line must be valid JSON: %s", line)
		assert.False(t, hasFullConfigFields(rec),
			"no full-config log record may be emitted for a rejected spec; got %v", rec)
	}
}

// TestDecodeFlowSpec_TenantMismatchIsLogged: a JSONB tenant_id that disagrees
// with the row's column is reported at WARN (and the column wins); a matching
// or absent one is not.
func TestDecodeFlowSpec_TenantMismatchIsLogged(t *testing.T) {
	capture := func(t *testing.T, column, jsonb string) []map[string]any {
		t.Helper()
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		spec, err := decodeFlowSpec(column, "tenant-check", []byte(jsonb), loaderLimits)
		slog.SetDefault(prev)
		require.NoError(t, err)
		assert.Equal(t, column, spec.TenantID, "the row column wins")

		var recs []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var rec map[string]any
			require.NoError(t, json.Unmarshal([]byte(line), &rec))
			recs = append(recs, rec)
		}
		return recs
	}

	recs := capture(t, "real_tenant", validJSONB) // validJSONB carries tenant_id "acme"
	require.Len(t, recs, 1, "one warning for the disagreeing tenant_id")
	assert.Equal(t, "WARN", recs[0]["level"])
	assert.Equal(t, "real_tenant", recs[0]["column_tenant"])
	assert.Equal(t, "acme", recs[0]["jsonb_tenant"])

	assert.Empty(t, capture(t, "acme", validJSONB), "a matching tenant_id is not reported")
	noTenant := strings.Replace(validJSONB, `"tenant_id": "acme",`, "", 1)
	require.NotEqual(t, validJSONB, noTenant)
	assert.Empty(t, capture(t, "acme", noTenant), "an absent tenant_id is not reported")
}

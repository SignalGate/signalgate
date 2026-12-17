package postgres

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// TestFS_HoldsTheBaselineOnly: the embedded set is the one baseline file.
// golang-migrate reads every file of the FS, so a stray file here would be
// applied (or rejected) by `signalgate migrate`.
func TestFS_HoldsTheBaselineOnly(t *testing.T) {
	entries, err := fs.ReadDir(FS, ".")
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{"000001_baseline.up.sql"}, names)
}

// TestBaseline_ExactlyTheStoreTables: the baseline creates exactly the six
// tables the stores use, and no functions or sequences.
// internal/migrate's TestBaseline_Schema pins every column.
func TestBaseline_ExactlyTheStoreTables(t *testing.T) {
	raw, err := fs.ReadFile(FS, "000001_baseline.up.sql")
	require.NoError(t, err)
	sql := strings.ToLower(string(raw))

	for _, table := range []string{"tenants", "api_keys", "flow_specs", "flow_previews", "rules", "key_usage"} {
		assert.Contains(t, sql, "create table "+table+" (", "table %s", table)
	}
	assert.Equal(t, 6, strings.Count(sql, "create table "), "exactly six tables")
	for _, kind := range []string{"create function", "create or replace function", "create sequence"} {
		assert.NotContains(t, sql, kind)
	}
}

// TestBaseline_RuleActionCheckIsTheVocabulary: the rules CHECK on action
// allows exactly the three rule actions of internal/core/rule, so no other
// action (an unknown one the engine would refuse) can be stored.
func TestBaseline_RuleActionCheckIsTheVocabulary(t *testing.T) {
	raw, err := fs.ReadFile(FS, "000001_baseline.up.sql")
	require.NoError(t, err)
	sql := string(raw)

	m := regexp.MustCompile(`rules_action_check CHECK \(action IN \(([^)]*)\)\)`).FindStringSubmatch(sql)
	require.Len(t, m, 2, "the rules action CHECK constraint")
	var got []string
	for _, v := range strings.Split(m[1], ",") {
		got = append(got, strings.Trim(strings.TrimSpace(v), "'"))
	}
	var want []string
	for _, a := range rule.Actions() {
		want = append(want, string(a))
	}
	assert.ElementsMatch(t, want, got)
	assert.Equal(t, 1, strings.Count(sql, "rules_action_check"), "one action CHECK")
}

// TestBaseline_RuleTypeCheckIsTheVocabulary: the rules CHECK on rule_type
// allows exactly the rule types of internal/core/rule, and the column has no
// default, so a writer that forgets the type is refused instead of storing a
// rule of no type.
func TestBaseline_RuleTypeCheckIsTheVocabulary(t *testing.T) {
	raw, err := fs.ReadFile(FS, "000001_baseline.up.sql")
	require.NoError(t, err)
	sql := string(raw)

	m := regexp.MustCompile(`rules_rule_type_check CHECK \(rule_type IN \(([^)]*)\)\)`).FindStringSubmatch(sql)
	require.Len(t, m, 2, "the rules rule_type CHECK constraint")
	var got []string
	for _, v := range strings.Split(m[1], ",") {
		got = append(got, strings.Trim(strings.TrimSpace(v), "'"))
	}
	assert.ElementsMatch(t, rule.RuleTypes(), got)
	assert.Regexp(t, `(?m)^\s+rule_type\s+TEXT\s+NOT NULL,$`, sql, "rule_type has no default")
}

// TestBaseline_KeyUsage: the key_usage table holds one row per kid (16
// lower-case hex characters) with the time it last opened an envelope, and
// nothing else: no key material, no tenant.
func TestBaseline_KeyUsage(t *testing.T) {
	raw, err := fs.ReadFile(FS, "000001_baseline.up.sql")
	require.NoError(t, err)
	sql := string(raw)

	m := regexp.MustCompile(`(?s)CREATE TABLE key_usage \((.*?)\n\);`).FindStringSubmatch(sql)
	require.Len(t, m, 2, "the key_usage table")
	var cols []string
	for _, line := range strings.Split(m[1], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "CONSTRAINT") {
			continue
		}
		cols = append(cols, strings.Fields(line)[0])
	}
	assert.Equal(t, []string{"kid", "last_opened_at"}, cols)
	assert.Contains(t, m[1], "CONSTRAINT key_usage_pkey PRIMARY KEY (kid)")
	assert.Contains(t, m[1], "CONSTRAINT key_usage_kid_check CHECK (kid ~ '^[0-9a-f]{16}$')")
}

// TestBaseline_RunStatusCheckIsTheVocabulary: the flow_specs CHECK on
// last_run_status allows exactly the run statuses of internal/core/runmetrics,
// and the table has the enabled_at column the worker's fast first tick reads.
func TestBaseline_RunStatusCheckIsTheVocabulary(t *testing.T) {
	raw, err := fs.ReadFile(FS, "000001_baseline.up.sql")
	require.NoError(t, err)
	sql := string(raw)

	m := regexp.MustCompile(`(?s)flow_specs_last_run_status_check CHECK \(last_run_status IN\s*\(([^)]*)\)\)`).FindStringSubmatch(sql)
	require.Len(t, m, 2, "the last_run_status CHECK constraint")
	var got []string
	for _, v := range strings.Split(m[1], ",") {
		got = append(got, strings.Trim(strings.TrimSpace(v), "'"))
	}
	var want []string
	for _, s := range runmetrics.Statuses() {
		want = append(want, s.String())
	}
	assert.ElementsMatch(t, want, got)

	assert.Regexp(t, `enabled_at\s+TIMESTAMPTZ NOT NULL DEFAULT now\(\)`, sql)
}

// TestBaseline_FlowPreviews: the flow_previews table is keyed by the flow,
// goes with its flow (ON DELETE CASCADE) and its status CHECK allows exactly
// the preview statuses of internal/core/preview.
func TestBaseline_FlowPreviews(t *testing.T) {
	raw, err := fs.ReadFile(FS, "000001_baseline.up.sql")
	require.NoError(t, err)
	sql := string(raw)

	assert.Regexp(t, `flow_previews_pkey PRIMARY KEY \(tenant_id, name\)`, sql)
	assert.Regexp(t, `(?s)flow_previews_flow_fkey FOREIGN KEY \(tenant_id, name\)\s+REFERENCES flow_specs \(tenant_id, name\) ON DELETE CASCADE`, sql)
	for _, col := range []string{"requested_at", "override", "spec", "status", "result", "error", "ran_at"} {
		assert.Regexp(t, `(?m)^\s+`+col+`\s+(TIMESTAMPTZ|JSONB|TEXT)`, sql, "column %s", col)
	}

	m := regexp.MustCompile(`(?s)flow_previews_status_check CHECK \(status IN\s*\(([^)]*)\)\)`).FindStringSubmatch(sql)
	require.Len(t, m, 2, "the flow_previews status CHECK constraint")
	var got []string
	for _, v := range strings.Split(m[1], ",") {
		got = append(got, strings.Trim(strings.TrimSpace(v), "'"))
	}
	var want []string
	for _, s := range preview.Statuses() {
		want = append(want, s.String())
	}
	assert.ElementsMatch(t, want, got)
}

// TestBaseline_TenantsMatchCore: the tenants CHECK constraints are the
// formats of internal/core/tenant (the id and collector id patterns verbatim,
// the invalid-envelope actions as a set, dry_run_block the default), and
// api_keys, flow_specs and rules reference tenants.
func TestBaseline_TenantsMatchCore(t *testing.T) {
	raw, err := fs.ReadFile(FS, "000001_baseline.up.sql")
	require.NoError(t, err)
	sql := string(raw)

	assert.Contains(t, sql, "tenants_id_check CHECK (id ~ '"+tenant.IDPattern+"')")
	assert.Contains(t, sql, "tenants_collector_id_check CHECK (collector_id ~ '"+tenant.CollectorIDPattern+"')")
	assert.Contains(t, sql, "tenants_collector_id_key UNIQUE (collector_id)")
	assert.Regexp(t, `invalid_envelope_action TEXT\s+NOT NULL DEFAULT '`+string(tenant.DefaultInvalidEnvelopeAction)+`'`, sql)

	m := regexp.MustCompile(`tenants_invalid_envelope_action_check CHECK \(invalid_envelope_action IN \(([^)]*)\)\)`).FindStringSubmatch(sql)
	require.Len(t, m, 2, "the invalid_envelope_action CHECK constraint")
	var got []string
	for _, v := range strings.Split(m[1], ",") {
		got = append(got, strings.Trim(strings.TrimSpace(v), "'"))
	}
	var want []string
	for _, a := range tenant.InvalidEnvelopeActions() {
		want = append(want, string(a))
	}
	assert.ElementsMatch(t, want, got)

	for _, table := range []string{"api_keys", "flow_specs", "rules"} {
		assert.Contains(t, sql, table+"_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants (id)", table)
	}
}

package storage

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
)

// TestRuleStore_ReadsOnlyLiveRules: the rule sync reads rules that are
// enabled, not soft-deleted and not expired, either all of them or one
// (tenant, method) partition, with every column of rule.Rule filled in.
func TestRuleStore_ReadsOnlyLiveRules(t *testing.T) {
	dsn := freshDSN(t, "acme", "globex")
	pool := openPool(t, dsn)
	ctx := t.Context()

	live := insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ruleType: "auto", sourceFlow: "login-guard", ip: "203.0.113.1"})
	future := insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ip: "203.0.113.2", action: "dry_run_block", expiresIn: time.Hour})
	otherPartition := insertRule(t, pool, ruleRow{tenant: "acme", method: "checkout", ip: "203.0.113.3", action: "allow"})
	otherTenant := insertRule(t, pool, ruleRow{tenant: "globex", method: "login", ip: "203.0.113.4"})
	insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ip: "203.0.113.5", disabled: true})
	insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ip: "203.0.113.6", deleted: true})
	insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ip: "203.0.113.7", expiresIn: -time.Minute})

	s, err := NewRuleStore(ctx, dsn)
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Ping(ctx))
	assert.NotNil(t, s.Pool())

	all, err := s.FetchAllEnabled(ctx)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{live, future, otherPartition, otherTenant}, ids(all))
	for i := 1; i < len(all); i++ {
		prev, cur := all[i-1], all[i]
		assert.LessOrEqual(t, prev.TenantID+"\x00"+prev.Method, cur.TenantID+"\x00"+cur.Method, "ordered by tenant, method")
	}

	part, err := s.FetchByPartition(ctx, "acme", "login")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{live, future}, ids(part))

	byID := map[string]rule.Rule{}
	for _, r := range part {
		byID[r.ID] = r
	}
	got := byID[live]
	assert.Equal(t, "auto", got.RuleType)
	assert.Equal(t, "login-guard", got.SourceFlow)
	assert.Equal(t, "acme", got.TenantID)
	assert.Equal(t, "login", got.Method)
	assert.Equal(t, rule.ActionBlock, got.Action)
	assert.Equal(t, 10, got.Priority)
	assert.True(t, got.Enabled)
	assert.Nil(t, got.ExpirationTime)
	assert.Equal(t, map[string]rule.Predicate{"ip": {Operator: rule.OpEqual, Value: "203.0.113.1"}}, got.Predicates)
	assert.Equal(t, rule.PartitionKey("acme", "login"), got.PartitionKey())

	exp := byID[future]
	assert.Equal(t, rule.ActionDryRunBlock, exp.Action)
	require.NotNil(t, exp.ExpirationTime)
	assert.True(t, exp.ExpirationTime.After(time.Now()))

	none, err := s.FetchByPartition(ctx, "acme", "signup")
	require.NoError(t, err)
	assert.Empty(t, none)
}

// TestRuleStore_MalformedPredicatesRowIsSkipped: a row whose predicates
// column is valid JSONB but not a map of {operator, value} objects is
// skipped and counted once per read in rules_invalid_total{malformed}; the
// other rules of the reload are returned (one bad row used to fail the
// whole load).
func TestRuleStore_MalformedPredicatesRowIsSkipped(t *testing.T) {
	dsn := freshDSN(t, "acme", "globex")
	pool := openPool(t, dsn)
	ctx := t.Context()

	good := insertRule(t, pool, ruleRow{tenant: "acme", method: "login", ip: "203.0.113.1"})
	for _, preds := range []string{`{"ip": "203.0.113.9"}`, `{"hardware_concurrency": {"operator": "gt", "value": 4}}`, `[]`} {
		_, err := pool.Exec(ctx,
			`INSERT INTO rules (tenant_id, method, rule_type, predicates, action, priority)
			 VALUES ('acme', 'login', 'manual', $1::jsonb, 'block', 10)`, preds)
		require.NoError(t, err)
	}

	s, err := NewRuleStore(ctx, dsn)
	require.NoError(t, err)
	defer s.Close()

	before := obs.M.RulesInvalid.Get(string(rule.ReasonMalformed))
	all, err := s.FetchAllEnabled(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{good}, ids(all))
	assert.Equal(t, before+3, obs.M.RulesInvalid.Get(string(rule.ReasonMalformed)))

	part, err := s.FetchByPartition(ctx, "acme", "login")
	require.NoError(t, err)
	assert.Equal(t, []string{good}, ids(part))
	assert.Equal(t, before+6, obs.M.RulesInvalid.Get(string(rule.ReasonMalformed)))
}

// TestNewRuleStore_UnreachableFails: the constructor pings, so a bad DSN
// fails at startup rather than on the first reload.
func TestNewRuleStore_UnreachableFails(t *testing.T) {
	_, err := NewRuleStore(t.Context(), "postgres://test:test@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
	assert.Error(t, err)
}

func ids(rules []rule.Rule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.ID)
	}
	return out
}

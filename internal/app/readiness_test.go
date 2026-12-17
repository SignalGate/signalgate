package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/rulesync"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
)

// TestReadinessFacts_State: the /readyz decision from its facts. A server
// whose first full rule sync has not succeeded is not ready whatever the
// other facts say (it would answer verdicts from an empty engine), as is
// one whose Postgres is unreachable or not at the build's schema; with all
// three, a failing-open replay guard or a Valkey that does not answer makes
// it degraded, and otherwise it is ready.
func TestReadinessFacts_State(t *testing.T) {
	pgOK := postgresHealth{reachable: true, version: 1, migrated: true}
	for _, tc := range []struct {
		name  string
		facts readinessFacts
		want  dataplane.ReadyState
	}{
		{"everything answers", readinessFacts{postgres: pgOK, valkey: true, synced: true}, dataplane.Ready},
		{"not synced", readinessFacts{postgres: pgOK, valkey: true}, dataplane.NotReady},
		{"not synced, replay failing open", readinessFacts{postgres: pgOK, valkey: true, failOpen: true}, dataplane.NotReady},
		{"not synced, valkey down", readinessFacts{postgres: pgOK}, dataplane.NotReady},
		{"not synced, valkey down, failing open", readinessFacts{postgres: pgOK, failOpen: true}, dataplane.NotReady},
		{"not synced, postgres not migrated", readinessFacts{postgres: postgresHealth{reachable: true}, valkey: true}, dataplane.NotReady},
		{"postgres unreachable", readinessFacts{valkey: true, synced: true}, dataplane.NotReady},
		{"postgres not migrated", readinessFacts{postgres: postgresHealth{reachable: true, version: 1}, valkey: true, synced: true}, dataplane.NotReady},
		{"replay failing open", readinessFacts{postgres: pgOK, valkey: true, synced: true, failOpen: true}, dataplane.Degraded},
		{"valkey down", readinessFacts{postgres: pgOK, synced: true}, dataplane.Degraded},
		{"valkey down, failing open", readinessFacts{postgres: pgOK, synced: true, failOpen: true}, dataplane.Degraded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.facts.state())
		})
	}
}

// restrictedServeUser makes a Postgres role on the shared server that may
// use every table of the database at dsn but cannot SELECT rules, and
// returns its name and its password (drawn here, never printed). grant
// gives it that SELECT. Cleanup drops the role after the test's other
// cleanups (the server's stop among them) have run.
func restrictedServeUser(t *testing.T, dsn string) (user, password string, grant func()) {
	t.Helper()
	ctx := t.Context()
	suffix := make([]byte, 6)
	_, err := rand.Read(suffix)
	require.NoError(t, err)
	user = "sg_serve_" + hex.EncodeToString(suffix)
	pw := make([]byte, 24)
	_, err = rand.Read(pw)
	require.NoError(t, err)
	password = hex.EncodeToString(pw)

	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	db := pgx.Identifier{strings.TrimPrefix(u.Path, "/")}.Sanitize()
	role := pgx.Identifier{user}.Sanitize()
	for _, stmt := range []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'",
		"GRANT CONNECT ON DATABASE " + db + " TO " + role,
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + role,
		"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO " + role,
		"REVOKE SELECT ON rules FROM " + role,
	} {
		_, err := conn.Exec(ctx, stmt)
		require.NoError(t, err, "set up the restricted role (%s)", strings.SplitN(stmt, " ", 3)[:2])
	}
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Errorf("drop the restricted role: %v", err)
			return
		}
		defer func() { _ = conn.Close(ctx) }()
		for _, stmt := range []string{"DROP OWNED BY " + role, "DROP ROLE " + role} {
			if _, err := conn.Exec(ctx, stmt); err != nil {
				t.Errorf("drop the restricted role: %v", err)
			}
		}
	})
	grant = func() {
		conn, err := pgx.Connect(ctx, dsn)
		require.NoError(t, err)
		defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
		_, err = conn.Exec(ctx, "GRANT SELECT ON rules TO "+role)
		require.NoError(t, err)
	}
	return user, password, grant
}

// TestRunServe_NotReadyUntilTheFirstRuleLoad: a serve whose initial full
// rule load fails (its Postgres user may not SELECT rules, while the schema
// check and every other table work) opens its listeners but answers
// /readyz 503 not_ready, and the status says first_rule_sync false, for as
// long as the periodic reloads keep failing: the initial load counts one
// error, the periodic ones more. Once the user may read rules, the next
// periodic reload succeeds and /readyz answers 200 ok within two reload
// intervals (shortened to a second).
func TestRunServe_NotReadyUntilTheFirstRuleLoad(t *testing.T) {
	const interval = time.Second
	dsn := serveEnv(t, nil)
	setVar(t, &ruleSyncInterval, interval)
	user, password, grant := restrictedServeUser(t, dsn)
	t.Setenv("DB_USER", user)
	t.Setenv("DB_PASSWORD", password)

	initialErrors := obs.M.RulesyncReloads.Get(rulesync.TriggerInitial, rulesync.OutcomeError)
	initialOK := obs.M.RulesyncReloads.Get(rulesync.TriggerInitial, rulesync.OutcomeOK)
	periodicErrors := obs.M.RulesyncReloads.Get(rulesync.TriggerPeriodic, rulesync.OutcomeError)
	periodicOK := obs.M.RulesyncReloads.Get(rulesync.TriggerPeriodic, rulesync.OutcomeOK)

	s := bootServe(t)
	firstRuleSync := func() bool {
		status, resp := adminCall(t, s, http.MethodGet, "/admin/v1/status", nil)
		require.Equal(t, http.StatusOK, status, "%s", resp)
		var body statusBody
		require.NoError(t, json.Unmarshal(resp.Data, &body), "%s", resp.Data)
		assert.True(t, body.Checks.PG, "Postgres answers the restricted user")
		assert.True(t, body.Checks.MigrationsApplied, "the schema check reads schema_migrations")
		return body.Checks.FirstRuleSync
	}

	// Three intervals with the rules table unreadable: the initial load
	// and at least two periodic reloads fail, and every poll says so.
	deadline := time.Now().Add(3 * interval)
	polls := 0
	for time.Now().Before(deadline) {
		status, state := readyz(t, s.base)
		require.Equal(t, http.StatusServiceUnavailable, status, "/readyz before any rule load succeeded")
		require.Equal(t, string(dataplane.NotReady), state)
		require.False(t, firstRuleSync(), "status checks.first_rule_sync before any rule load succeeded")
		polls++
		time.Sleep(100 * time.Millisecond)
	}
	require.Equal(t, uint64(1), obs.M.RulesyncReloads.Get(rulesync.TriggerInitial, rulesync.OutcomeError)-initialErrors,
		"the initial load failed once")
	require.Equal(t, initialOK, obs.M.RulesyncReloads.Get(rulesync.TriggerInitial, rulesync.OutcomeOK))
	require.GreaterOrEqual(t, obs.M.RulesyncReloads.Get(rulesync.TriggerPeriodic, rulesync.OutcomeError)-periodicErrors, uint64(2),
		"the periodic reloads kept failing")
	require.Equal(t, periodicOK, obs.M.RulesyncReloads.Get(rulesync.TriggerPeriodic, rulesync.OutcomeOK))

	grant()
	granted := time.Now()
	for {
		status, state := readyz(t, s.base)
		if status == http.StatusOK {
			assert.Equal(t, string(dataplane.Ready), state)
			break
		}
		require.Equal(t, http.StatusServiceUnavailable, status)
		require.Equal(t, string(dataplane.NotReady), state)
		require.Less(t, time.Since(granted), 2*interval, "/readyz is ready within two intervals of the grant")
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("not ready over %d polls; ready %v after the grant", polls, time.Since(granted).Round(time.Millisecond))
	assert.True(t, firstRuleSync(), "status checks.first_rule_sync once a periodic reload succeeded")
	assert.GreaterOrEqual(t, obs.M.RulesyncReloads.Get(rulesync.TriggerPeriodic, rulesync.OutcomeOK)-periodicOK, uint64(1))
	assert.Equal(t, uint64(1), obs.M.RulesyncReloads.Get(rulesync.TriggerInitial, rulesync.OutcomeError)-initialErrors,
		"the initial load is not retried as such")
}

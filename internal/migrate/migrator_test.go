package migrate_test

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/testinfra"
	"github.com/SignalGate/signalgate/migrations/postgres"
)

// pg and ch are the Postgres and ClickHouse containers shared by the tests
// of this package. Each test creates its own databases on them, so every
// test starts from an empty schema.
var (
	pg *testinfra.Postgres
	ch *testinfra.ClickHouse
)

// TestMain boots one Postgres and one ClickHouse container for the package.
// Where Docker is not reachable (testinfra.ProbeDocker) it starts none and
// the tests that need one skip (freshDB, chDatabase); CI's skip budget fails
// a run in which they skip, so they stay part of the green build. `go test
// -short` skips them without starting a container.
func TestMain(m *testing.M) {
	testing.Init()
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	if err := testinfra.ProbeDocker(); err != nil {
		log.Printf("migrate tests: %v (%s)", err, testinfra.NoDockerReason)
		os.Exit(m.Run())
	}
	os.Exit(runWithServices(m))
}

func runWithServices(m *testing.M) int {
	ctx := context.Background()
	var err error
	pg, err = testinfra.StartPostgres(ctx)
	if err != nil {
		log.Printf("migrate tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := pg.Terminate(ctx); err != nil {
			log.Printf("migrate tests: terminate postgres: %v", err)
		}
	}()
	ch, err = testinfra.StartClickHouse(ctx)
	if err != nil {
		log.Printf("migrate tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := ch.Terminate(ctx); err != nil {
			log.Printf("migrate tests: terminate clickhouse: %v", err)
		}
	}()
	return m.Run()
}

// freshDB returns a DSN for a new, empty Postgres database named after the
// test. It skips the test under -short and where Docker is not reachable.
func freshDB(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	dsn, err := pg.NewDatabase(t.Context(), testDatabaseName(t))
	require.NoError(t, err)
	return dsn
}

// testDatabaseName is a database name for the test that is unique on its
// server (testinfra.UniqueDatabaseName), valid for Postgres and ClickHouse.
func testDatabaseName(t *testing.T) string {
	t.Helper()
	return testinfra.UniqueDatabaseName(t.Name())
}

func connect(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(t.Context())) })
	return conn
}

// TestApply_Twice applies the embedded migrations to an empty database, then
// applies them again: the second run is a no-op, not an error, and the
// schema stays at the baseline version, clean.
func TestApply_Twice(t *testing.T) {
	dsn := freshDB(t)
	ctx := t.Context()

	require.NoError(t, migrate.Apply(ctx, dsn, postgres.FS), "first apply")
	conn := connect(t, dsn)
	before := schemaSnapshot(t, conn)

	require.NoError(t, migrate.Apply(ctx, dsn, postgres.FS), "second apply must be a no-op")

	var version int64
	var dirty bool
	require.NoError(t, conn.QueryRow(ctx,
		`SELECT version, dirty FROM schema_migrations`).Scan(&version, &dirty))
	assert.Equal(t, int64(1), version, "schema version after the baseline")
	assert.False(t, dirty, "a clean apply leaves the version clean")
	assert.Equal(t, before, schemaSnapshot(t, conn), "the second apply changes nothing")
}

// schemaSnapshot lists every column (with its default or generation
// expression), constraint, index and function of the public schema, one line
// each, sorted.
func schemaSnapshot(t *testing.T, conn *pgx.Conn) []string {
	t.Helper()
	rows, err := conn.Query(t.Context(), `
SELECT 'column ' || table_name || '.' || column_name || ' ' || data_type
       || CASE WHEN is_nullable = 'NO' THEN ' not null' ELSE '' END
       || COALESCE(' default ' || column_default, '')
       || COALESCE(' generated ' || generation_expression, '')
  FROM information_schema.columns WHERE table_schema = 'public'
UNION ALL
SELECT 'constraint ' || conrelid::regclass::text || '.' || conname || ' ' || pg_get_constraintdef(oid)
  FROM pg_constraint WHERE connamespace = 'public'::regnamespace
UNION ALL
SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'public'
UNION ALL
SELECT 'function ' || proname FROM pg_proc WHERE pronamespace = 'public'::regnamespace
ORDER BY 1`)
	require.NoError(t, err)
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return lines
}

// TestBaseline_Schema pins the schema the baseline creates: exactly the
// tenants, api_keys, flow_specs, flow_previews, rules and key_usage tables (plus
// golang-migrate's own version table), with these columns, constraints and
// indexes, and no functions. It is the golden information_schema test of the
// stores: every column a store reads or writes is listed here.
// A change to 000001_baseline.up.sql must update this list on purpose.
func TestBaseline_Schema(t *testing.T) {
	dsn := freshDB(t)
	require.NoError(t, migrate.Apply(t.Context(), dsn, postgres.FS))
	conn := connect(t, dsn)

	want := []string{
		"column api_keys.created_at timestamp with time zone not null default now()",
		"column api_keys.expires_at timestamp with time zone",
		"column api_keys.id uuid not null default gen_random_uuid()",
		"column api_keys.key_hash text not null",
		"column api_keys.name text not null default ''::text",
		"column api_keys.prefix text not null",
		"column api_keys.revoked_at timestamp with time zone",
		"column api_keys.status text not null default 'active'::text",
		"column api_keys.tenant_id text not null",
		"column flow_previews.error text",
		"column flow_previews.name text not null",
		"column flow_previews.override jsonb not null default '{}'::jsonb",
		"column flow_previews.ran_at timestamp with time zone",
		"column flow_previews.requested_at timestamp with time zone not null",
		"column flow_previews.result jsonb",
		"column flow_previews.spec jsonb not null",
		"column flow_previews.status text not null default 'pending'::text",
		"column flow_previews.tenant_id text not null",
		"column flow_specs.created_at timestamp with time zone not null default now()",
		"column flow_specs.enabled boolean not null default true",
		"column flow_specs.enabled_at timestamp with time zone not null default now()",
		"column flow_specs.last_error text",
		"column flow_specs.last_run_at timestamp with time zone",
		"column flow_specs.last_run_metrics jsonb",
		"column flow_specs.last_run_status text",
		"column flow_specs.name text not null",
		"column flow_specs.spec jsonb not null",
		"column flow_specs.tenant_id text not null",
		"column flow_specs.updated_at timestamp with time zone not null default now()",
		"column key_usage.kid text not null",
		"column key_usage.last_opened_at timestamp with time zone not null",
		"column rules.action text not null",
		"column rules.created_at timestamp with time zone not null default now()",
		"column rules.deleted_at timestamp with time zone",
		"column rules.description text not null default ''::text",
		"column rules.enabled boolean not null default true",
		"column rules.expiration_time timestamp with time zone",
		"column rules.id uuid not null default gen_random_uuid()",
		"column rules.method text not null",
		"column rules.predicates jsonb not null default '{}'::jsonb",
		"column rules.predicates_digest bytea not null generated sha256(decode(replace((predicates)::text, '\\'::text, '\\\\'::text), 'escape'::text))",
		"column rules.priority integer not null default 0",
		"column rules.rule_type text not null",
		"column rules.source_flow text not null default ''::text",
		"column rules.tenant_id text not null",
		"column rules.updated_at timestamp with time zone not null default now()",
		"column schema_migrations.dirty boolean not null",
		"column schema_migrations.version bigint not null",
		"column tenants.collector_id text not null",
		"column tenants.created_at timestamp with time zone not null default now()",
		"column tenants.deleted_at timestamp with time zone",
		"column tenants.id text not null",
		"column tenants.invalid_envelope_action text not null default 'dry_run_block'::text",
		"column tenants.name text not null default ''::text",
		"constraint api_keys.api_keys_key_hash_check CHECK ((key_hash ~ '^[0-9a-f]{64}$'::text))",
		"constraint api_keys.api_keys_pkey PRIMARY KEY (id)",
		"constraint api_keys.api_keys_status_check CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text])))",
		"constraint api_keys.api_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(id)",
		"constraint flow_previews.flow_previews_flow_fkey FOREIGN KEY (tenant_id, name) REFERENCES flow_specs(tenant_id, name) ON DELETE CASCADE",
		"constraint flow_previews.flow_previews_pkey PRIMARY KEY (tenant_id, name)",
		"constraint flow_previews.flow_previews_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'ok'::text, 'zero_rules'::text, 'guard_tripped'::text, 'timeout'::text, 'error'::text, 'invalid'::text])))",
		"constraint flow_specs.flow_specs_last_run_status_check CHECK ((last_run_status = ANY (ARRAY['ok'::text, 'zero_rules'::text, 'error'::text, 'timeout'::text, 'guard_tripped'::text, 'invalid'::text])))",
		"constraint flow_specs.flow_specs_pkey PRIMARY KEY (tenant_id, name)",
		"constraint flow_specs.flow_specs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(id)",
		"constraint key_usage.key_usage_kid_check CHECK ((kid ~ '^[0-9a-f]{16}$'::text))",
		"constraint key_usage.key_usage_pkey PRIMARY KEY (kid)",
		"constraint rules.rules_action_check CHECK ((action = ANY (ARRAY['allow'::text, 'dry_run_block'::text, 'block'::text])))",
		"constraint rules.rules_pkey PRIMARY KEY (id)",
		"constraint rules.rules_rule_type_check CHECK ((rule_type = ANY (ARRAY['auto'::text, 'manual'::text])))",
		"constraint rules.rules_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(id)",
		"constraint schema_migrations.schema_migrations_pkey PRIMARY KEY (version)",
		"constraint tenants.tenants_collector_id_check CHECK ((collector_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'::text))",
		"constraint tenants.tenants_collector_id_key UNIQUE (collector_id)",
		"constraint tenants.tenants_id_check CHECK ((id ~ '^[a-zA-Z0-9_-]{1,64}$'::text))",
		"constraint tenants.tenants_invalid_envelope_action_check CHECK ((invalid_envelope_action = ANY (ARRAY['dry_run_block'::text, 'block'::text])))",
		"constraint tenants.tenants_pkey PRIMARY KEY (id)",
		"index CREATE INDEX idx_api_keys_tenant_created ON public.api_keys USING btree (tenant_id, created_at, id)",
		"index CREATE INDEX idx_flow_previews_pending ON public.flow_previews USING btree (requested_at) WHERE (status = 'pending'::text)",
		"index CREATE INDEX idx_flow_specs_enabled ON public.flow_specs USING btree (tenant_id, name) WHERE (enabled = true)",
		"index CREATE INDEX idx_rules_auto_tenant_source_flow ON public.rules USING btree (tenant_id, source_flow) WHERE ((rule_type = 'auto'::text) AND (deleted_at IS NULL))",
		"index CREATE INDEX idx_rules_deleted_at ON public.rules USING btree (deleted_at) WHERE (deleted_at IS NOT NULL)",
		"index CREATE INDEX idx_rules_tenant_created ON public.rules USING btree (tenant_id, created_at, id) WHERE (deleted_at IS NULL)",
		"index CREATE INDEX idx_rules_tenant_method ON public.rules USING btree (tenant_id, method) WHERE ((enabled = true) AND (deleted_at IS NULL))",
		"index CREATE INDEX rules_auto_expiration ON public.rules USING btree (expiration_time) WHERE ((rule_type = 'auto'::text) AND (expiration_time IS NOT NULL) AND (deleted_at IS NULL))",
		"index CREATE UNIQUE INDEX api_keys_pkey ON public.api_keys USING btree (id)",
		"index CREATE UNIQUE INDEX flow_previews_pkey ON public.flow_previews USING btree (tenant_id, name)",
		"index CREATE UNIQUE INDEX flow_specs_pkey ON public.flow_specs USING btree (tenant_id, name)",
		"index CREATE UNIQUE INDEX idx_api_keys_key_hash ON public.api_keys USING btree (key_hash)",
		"index CREATE UNIQUE INDEX key_usage_pkey ON public.key_usage USING btree (kid)",
		"index CREATE UNIQUE INDEX rules_auto_unique ON public.rules USING btree (rule_type, tenant_id, method, predicates_digest, source_flow) WHERE (rule_type = 'auto'::text)",
		"index CREATE UNIQUE INDEX rules_pkey ON public.rules USING btree (id)",
		"index CREATE UNIQUE INDEX schema_migrations_pkey ON public.schema_migrations USING btree (version)",
		"index CREATE UNIQUE INDEX tenants_collector_id_key ON public.tenants USING btree (collector_id)",
		"index CREATE UNIQUE INDEX tenants_pkey ON public.tenants USING btree (id)",
	}
	assert.Equal(t, want, schemaSnapshot(t, conn))
}

// TestBaseline_RuleActions: the rules table stores exactly the three rule
// actions; any other action is a check violation.
func TestBaseline_RuleActions(t *testing.T) {
	dsn := freshDB(t)
	require.NoError(t, migrate.Apply(t.Context(), dsn, postgres.FS))
	conn := connect(t, dsn)
	insertTenant(t, conn, "t1")

	insert := func(action string) error {
		_, err := conn.Exec(t.Context(),
			`INSERT INTO rules (tenant_id, method, rule_type, action) VALUES ('t1', 'login', 'manual', $1)`, action)
		return err
	}
	for _, action := range []string{"allow", "dry_run_block", "block"} {
		assert.NoError(t, insert(action), "action %q must be accepted", action)
	}
	for _, action := range []string{"notify", "score", "", "BLOCK"} {
		err := insert(action)
		var pgErr *pgconn.PgError
		if assert.True(t, errors.As(err, &pgErr), "action %q must be rejected, got %v", action, err) {
			assert.Equal(t, "23514", pgErr.Code, "check_violation for action %q", action)
			assert.Equal(t, "rules_action_check", pgErr.ConstraintName, fmt.Sprintf("constraint for action %q", action))
		}
	}
}

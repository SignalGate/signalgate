package migrate_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/migrations/postgres"
)

// baselineConn applies the baseline to a fresh database and connects to it.
func baselineConn(t *testing.T) *pgx.Conn {
	t.Helper()
	dsn := freshDB(t)
	require.NoError(t, migrate.Apply(t.Context(), dsn, postgres.FS))
	return connect(t, dsn)
}

// insertTenant inserts a live tenant with a fresh collector id.
func insertTenant(t *testing.T, conn *pgx.Conn, id string) {
	t.Helper()
	cid, err := tenant.NewCollectorID()
	require.NoError(t, err)
	_, err = conn.Exec(t.Context(), `INSERT INTO tenants (id, name, collector_id) VALUES ($1, $1, $2)`, id, cid)
	require.NoError(t, err, "insert tenant %s", id)
}

// requirePgError asserts err is a Postgres error with the SQLSTATE and the
// constraint name.
func requirePgError(t *testing.T, err error, code, constraint, msg string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if assert.True(t, errors.As(err, &pgErr), "%s: want SQLSTATE %s, got %v", msg, code, err) {
		assert.Equal(t, code, pgErr.Code, msg)
		assert.Equal(t, constraint, pgErr.ConstraintName, msg)
	}
}

// TestBaseline_TenantsConstraints: the tenants table holds only well-formed
// ids and collector ids, the two invalid-envelope actions with
// dry_run_block as the default, and never two rows with one id or one
// collector id, a deleted row included.
func TestBaseline_TenantsConstraints(t *testing.T) {
	conn := baselineConn(t)
	ctx := t.Context()
	insert := func(id, cid string) error {
		_, err := conn.Exec(ctx, `INSERT INTO tenants (id, collector_id) VALUES ($1, $2)`, id, cid)
		return err
	}
	const cidA, cidB, cidC = "AAAAAAAAAAAAAAAAAAAAAA", "abcdefghijklmnopqrstuQ", "0123456789-_ABCDEFGHIg"

	require.NoError(t, insert("acme", cidA))
	var action, name string
	require.NoError(t, conn.QueryRow(ctx,
		`SELECT invalid_envelope_action, name FROM tenants WHERE id = 'acme'`).Scan(&action, &name))
	assert.Equal(t, string(tenant.DefaultInvalidEnvelopeAction), action)
	assert.Equal(t, "", name)

	for _, id := range []string{"", strings.Repeat("x", 65), "acme:login", "a b", "a.b", "ä", "acme\n"} {
		requirePgError(t, insert(id, cidB), "23514", "tenants_id_check", "id "+id)
	}
	for _, cid := range []string{"", "AAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAB", "AAAAAAAAAAAAAAAAAAAA+A", "AAAAAAAAAAAAAAAAAAAAAA=="} {
		requirePgError(t, insert("globex", cid), "23514", "tenants_collector_id_check", "collector_id "+cid)
	}
	requirePgError(t, insert("acme", cidB), "23505", "tenants_pkey", "a second row with the id")
	requirePgError(t, insert("globex", cidA), "23505", "tenants_collector_id_key", "a second row with the collector id")

	_, err := conn.Exec(ctx, `UPDATE tenants SET deleted_at = now() WHERE id = 'acme'`)
	require.NoError(t, err)
	requirePgError(t, insert("acme", cidC), "23505", "tenants_pkey", "a deleted id is never re-created")
	requirePgError(t, insert("globex", cidA), "23505", "tenants_collector_id_key", "a deleted collector id is never reused")

	for _, a := range tenant.InvalidEnvelopeActions() {
		_, err := conn.Exec(ctx, `UPDATE tenants SET invalid_envelope_action = $1 WHERE id = 'acme'`, string(a))
		assert.NoError(t, err, "action %s", a)
	}
	for _, a := range []string{"allow", "", "BLOCK", "score"} {
		_, err := conn.Exec(ctx, `UPDATE tenants SET invalid_envelope_action = $1 WHERE id = 'acme'`, a)
		requirePgError(t, err, "23514", "tenants_invalid_envelope_action_check", "action "+a)
	}
}

// TestBaseline_TenantForeignKeys: an API key, a flow or a rule names an
// existing tenant row; flow_previews follows its flow.
func TestBaseline_TenantForeignKeys(t *testing.T) {
	conn := baselineConn(t)
	ctx := t.Context()
	insertTenant(t, conn, "acme")
	hash := strings.Repeat("ab", 32)

	_, err := conn.Exec(ctx, `INSERT INTO api_keys (tenant_id, prefix, key_hash) VALUES ('ghost', 'sgk_aaaaaaaa', $1)`, hash)
	requirePgError(t, err, "23503", "api_keys_tenant_id_fkey", "api key of an unknown tenant")
	_, err = conn.Exec(ctx, `INSERT INTO flow_specs (tenant_id, name, spec) VALUES ('ghost', 'guard', '{}')`)
	requirePgError(t, err, "23503", "flow_specs_tenant_id_fkey", "flow of an unknown tenant")
	_, err = conn.Exec(ctx, `INSERT INTO rules (tenant_id, method, rule_type, action) VALUES ('ghost', 'login', 'manual', 'block')`)
	requirePgError(t, err, "23503", "rules_tenant_id_fkey", "rule of an unknown tenant")
	_, err = conn.Exec(ctx, `INSERT INTO flow_previews (tenant_id, name, requested_at, spec) VALUES ('acme', 'guard', now(), '{}')`)
	requirePgError(t, err, "23503", "flow_previews_flow_fkey", "preview of an unknown flow")

	_, err = conn.Exec(ctx, `INSERT INTO api_keys (tenant_id, prefix, key_hash) VALUES ('acme', 'sgk_aaaaaaaa', $1)`, hash)
	require.NoError(t, err)
	_, err = conn.Exec(ctx, `INSERT INTO flow_specs (tenant_id, name, spec) VALUES ('acme', 'guard', '{}')`)
	require.NoError(t, err)
	_, err = conn.Exec(ctx, `INSERT INTO rules (tenant_id, method, rule_type, action) VALUES ('acme', 'login', 'manual', 'block')`)
	require.NoError(t, err)

	_, err = conn.Exec(ctx, `DELETE FROM tenants WHERE id = 'acme'`)
	requirePgError(t, err, "23503", "api_keys_tenant_id_fkey", "a referenced tenant row cannot be removed")
}

// TestBaseline_APIKeyHashIsSHA256Hex: key_hash holds a lower-case hex
// SHA-256 and nothing else, so a raw key can never be stored in its place.
func TestBaseline_APIKeyHashIsSHA256Hex(t *testing.T) {
	conn := baselineConn(t)
	insertTenant(t, conn, "acme")
	insert := func(hash string) error {
		_, err := conn.Exec(t.Context(),
			`INSERT INTO api_keys (tenant_id, prefix, key_hash) VALUES ('acme', 'sgk_aaaaaaaa', $1)`, hash)
		return err
	}
	sum := sha256.Sum256([]byte("a key"))
	require.NoError(t, insert(hex.EncodeToString(sum[:])))
	for _, bad := range []string{
		"sgk_" + strings.Repeat("A", 48), // a raw key
		strings.Repeat("AB", 32),         // upper case
		strings.Repeat("ab", 31),         // 62 characters
		strings.Repeat("ab", 33),
		"",
	} {
		requirePgError(t, insert(bad), "23514", "api_keys_key_hash_check", "hash "+bad)
	}
}

// TestBaseline_AutoRuleIdentityIsAPredicateDigest: the rules_auto_unique
// identity compares predicate sets through predicates_digest, the SHA-256
// of their canonical jsonb text (its UTF-8 bytes). Equal sets in another key
// order collide, different sets do not, and a predicate far beyond the old
// B-tree entry limit (2704 bytes) is stored, re-mined in place and kept
// apart from a set that differs in its last byte.
func TestBaseline_AutoRuleIdentityIsAPredicateDigest(t *testing.T) {
	conn := baselineConn(t)
	ctx := t.Context()
	insertTenant(t, conn, "acme")

	insertAuto := func(preds string) error {
		_, err := conn.Exec(ctx,
			`INSERT INTO rules (rule_type, tenant_id, method, source_flow, predicates, action)
			 VALUES ('auto', 'acme', 'login', 'guard', $1::jsonb, 'block')`, preds)
		return err
	}
	require.NoError(t, insertAuto(`{"ip":{"operator":"equal","value":"203.0.113.7"},"gpu_renderer":{"operator":"in","value":"[\"a\",\"b\"]"}}`))
	requirePgError(t, insertAuto(`{"gpu_renderer":{"value":"[\"a\",\"b\"]","operator":"in"},  "ip":{"value":"203.0.113.7","operator":"equal"}}`),
		"23505", "rules_auto_unique", "the same predicates in another key order and spacing")
	require.NoError(t, insertAuto(`{"ip":{"operator":"equal","value":"203.0.113.8"},"gpu_renderer":{"operator":"in","value":"[\"a\",\"b\"]"}}`))

	// Values with backslashes, quotes, non-ASCII and escapes: the digest is
	// exactly the SHA-256 of the jsonb text's UTF-8 bytes.
	odd := map[string]map[string]string{
		"user_agent":   {"operator": "equal", "value": `C:\path\to "x" \\ \u0041 é ✓ 𝄞`},
		"gpu_renderer": {"operator": "regex", "value": `^ANGLE \(.*\)$`},
		"languages":    {"operator": "missing"},
	}
	raw, err := json.Marshal(odd)
	require.NoError(t, err)
	require.NoError(t, insertAuto(string(raw)))

	big := strings.Repeat("x", 1<<20)
	bigPreds := func(last string) string {
		b, err := json.Marshal(map[string]map[string]string{"user_agent": {"operator": "equal", "value": big + last}})
		require.NoError(t, err)
		return string(b)
	}
	require.NoError(t, insertAuto(bigPreds("a")), "a 1 MiB predicate is stored")
	requirePgError(t, insertAuto(bigPreds("a")), "23505", "rules_auto_unique", "and is the same identity the next time")
	require.NoError(t, insertAuto(bigPreds("b")), "a set that differs in its last byte is another identity")

	rows, err := conn.Query(ctx, `SELECT predicates::text, predicates_digest FROM rules`)
	require.NoError(t, err)
	type row struct {
		text   string
		digest []byte
	}
	got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var v row
		return v, r.Scan(&v.text, &v.digest)
	})
	require.NoError(t, err)
	require.Len(t, got, 5)
	for _, r := range got {
		want := sha256.Sum256([]byte(r.text))
		assert.Equal(t, want[:], r.digest, "digest of %.80s", r.text)
	}

	_, err = conn.Exec(ctx, `UPDATE rules SET predicates_digest = '\x00'`)
	assert.Error(t, err, "the digest is generated, never written")
}

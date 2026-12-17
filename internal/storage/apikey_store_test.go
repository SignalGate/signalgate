package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
)

// keyHash is a stored key hash for a label: the hex SHA-256 the table
// requires (api_keys_key_hash_check). The store treats it as opaque.
func keyHash(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])
}

// TestAPIKeyStore_Lifecycle: create, look up by hash, list a tenant's page,
// revoke. The store keeps only the hash and the display prefix.
func TestAPIKeyStore_Lifecycle(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewAPIKeyStore(pool)

	// Hash values are opaque to the store; any distinct hashes will do.
	first, err := s.Create(ctx, "acme", "backend", keyHash("hash-acme-1"), "sgk_aaaaaaaa", nil)
	require.NoError(t, err)
	assert.NotEmpty(t, first.ID)
	assert.Equal(t, "acme", first.TenantID)
	assert.Equal(t, "backend", first.Name)
	assert.Equal(t, "sgk_aaaaaaaa", first.Prefix)
	assert.Equal(t, "active", first.Status)
	assert.Nil(t, first.ExpiresAt, "no expiry unless one is given")
	assert.Empty(t, first.KeyHash, "the hash is never read back")

	time.Sleep(5 * time.Millisecond) // distinct created_at for the list order
	second, err := s.Create(ctx, "acme", "batch", keyHash("hash-acme-2"), "sgk_bbbbbbbb", nil)
	require.NoError(t, err)
	_, err = s.Create(ctx, "globex", "backend", keyHash("hash-globex-1"), "sgk_cccccccc", nil)
	require.NoError(t, err)

	_, err = s.Create(ctx, "globex", "dup", keyHash("hash-acme-1"), "sgk_dddddddd", nil)
	assert.Error(t, err, "a key hash is unique across tenants")

	found, err := s.FindByHash(ctx, keyHash("hash-acme-1"))
	require.NoError(t, err)
	assert.Equal(t, first.ID, found.ID)
	assert.Equal(t, "acme", found.TenantID)
	assert.Nil(t, found.RevokedAt)
	assert.Nil(t, found.ExpiresAt)

	_, err = s.FindByHash(ctx, keyHash("hash-unknown"))
	assert.ErrorIs(t, err, ErrAPIKeyNotFound)

	keys, err := s.ListPage(ctx, "acme", nil, 50)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	assert.Equal(t, first.ID, keys[0].ID, "oldest first: (created_at, id) order")
	assert.Equal(t, second.ID, keys[1].ID)
	assert.Equal(t, "sgk_bbbbbbbb", keys[1].Prefix)

	require.NoError(t, s.Revoke(ctx, "acme", first.ID))
	revoked, err := s.FindByHash(ctx, keyHash("hash-acme-1"))
	require.NoError(t, err)
	assert.Equal(t, "revoked", revoked.Status)
	assert.NotNil(t, revoked.RevokedAt)
	assert.ErrorIs(t, s.Revoke(ctx, "acme", first.ID), ErrAPIKeyNotFound, "a revoked key cannot be revoked again")

	still, err := s.FindByHash(ctx, keyHash("hash-acme-2"))
	require.NoError(t, err)
	assert.Equal(t, "active", still.Status, "revoke touches one key only")
}

// TestAPIKeyStore_RevokeIsTenantScoped: a tenant cannot revoke another
// tenant's key. The attempt is ErrAPIKeyNotFound, the same as for an id that
// does not exist or is not a UUID, and the other tenant's row stays active
// and usable. A database failure is an error of its own, never
// ErrAPIKeyNotFound.
func TestAPIKeyStore_RevokeIsTenantScoped(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewAPIKeyStore(pool)

	acme, err := s.Create(ctx, "acme", "backend", keyHash("hash-scope-acme"), "sgk_scopeaaa", nil)
	require.NoError(t, err)
	globex, err := s.Create(ctx, "globex", "backend", keyHash("hash-scope-globex"), "sgk_scopeggg", nil)
	require.NoError(t, err)

	for name, tenant := range map[string]string{
		"another tenant":         "globex",
		"tenant in another case": "ACME",
		"empty tenant":           "",
		"tenant with a wildcard": "%",
		"tenant with padding":    "acme ",
	} {
		assert.ErrorIs(t, s.Revoke(ctx, tenant, acme.ID), ErrAPIKeyNotFound, name)
	}
	row, err := s.FindByHash(ctx, keyHash("hash-scope-acme"))
	require.NoError(t, err)
	assert.Equal(t, "active", row.Status, "a cross-tenant revoke changes nothing")
	assert.Nil(t, row.RevokedAt)

	for name, id := range map[string]string{
		"unknown id":       uuid.NewString(),
		"not a uuid":       "not-a-uuid",
		"sql in the id":    "' OR '1'='1",
		"empty id":         "",
		"the other key id": globex.ID,
	} {
		assert.ErrorIs(t, s.Revoke(ctx, "acme", id), ErrAPIKeyNotFound, name)
	}
	other, err := s.FindByHash(ctx, keyHash("hash-scope-globex"))
	require.NoError(t, err)
	assert.Equal(t, "active", other.Status, "acme cannot revoke globex's key by its id")

	// Upper-case and brace forms of the same UUID name the same key.
	require.NoError(t, s.Revoke(ctx, "acme", "{"+strings.ToUpper(acme.ID)+"}"))
	row, err = s.FindByHash(ctx, keyHash("hash-scope-acme"))
	require.NoError(t, err)
	assert.Equal(t, "revoked", row.Status)
	require.NoError(t, s.Revoke(ctx, "globex", globex.ID))

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	err = s.Revoke(cancelled, "acme", uuid.NewString())
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrAPIKeyNotFound), "a store failure is not a missing key: %v", err)
}

// TestAPIKeyStore_ExpiresAt: an optional expiry is stored and read back by
// Create, FindByHash and ListPage (microsecond precision); nil stays nil.
func TestAPIKeyStore_ExpiresAt(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewAPIKeyStore(pool)

	at := time.Date(2031, 7, 4, 10, 30, 15, 123456789, time.UTC)
	created, err := s.Create(ctx, "acme", "expiring", keyHash("hash-exp-1"), "sgk_expiring", &at)
	require.NoError(t, err)
	want := at.Truncate(time.Microsecond)
	require.NotNil(t, created.ExpiresAt)
	assert.True(t, created.ExpiresAt.Equal(want), "Create returns %s, want %s", created.ExpiresAt, want)

	found, err := s.FindByHash(ctx, keyHash("hash-exp-1"))
	require.NoError(t, err)
	require.NotNil(t, found.ExpiresAt)
	assert.True(t, found.ExpiresAt.Equal(want), "FindByHash returns %s, want %s", found.ExpiresAt, want)

	_, err = s.Create(ctx, "acme", "forever", keyHash("hash-exp-2"), "sgk_foreverr", nil)
	require.NoError(t, err)
	keys, err := s.ListPage(ctx, "acme", nil, 50)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	byName := map[string]*time.Time{}
	for _, k := range keys {
		byName[k.Name] = k.ExpiresAt
	}
	require.NotNil(t, byName["expiring"])
	assert.True(t, byName["expiring"].Equal(want))
	assert.Nil(t, byName["forever"])
}

// TestAPIKeyStore_ListPage: pages of a tenant's keys, revoked ones
// included, follow (created_at, id) order without a gap or a repeat, also
// when several keys share created_at; another tenant's keys never appear; a
// page after the last key is empty; a position whose id is not a key id and
// a limit below 1 are refused.
func TestAPIKeyStore_ListPage(t *testing.T) {
	pool := freshPool(t, "acme", "globex")
	ctx := t.Context()
	s := NewAPIKeyStore(pool)

	var ids []string
	for i := 0; i < 5; i++ {
		k, err := s.Create(ctx, "acme", fmt.Sprintf("k%d", i), keyHash(fmt.Sprintf("page-acme-%d", i)), "sgk_pageaaaa", nil)
		require.NoError(t, err)
		ids = append(ids, k.ID)
		_, err = s.Create(ctx, "globex", fmt.Sprintf("g%d", i), keyHash(fmt.Sprintf("page-globex-%d", i)), "sgk_pageggggg", nil)
		require.NoError(t, err)
	}
	require.NoError(t, s.Revoke(ctx, "acme", ids[2]))

	walk := func(limit int) []model.APIKey {
		t.Helper()
		var all []model.APIKey
		var after *Position
		for pages := 0; ; pages++ {
			require.Less(t, pages, 20, "the walk does not end")
			page, err := s.ListPage(ctx, "acme", after, limit)
			require.NoError(t, err)
			require.LessOrEqual(t, len(page), limit)
			all = append(all, page...)
			if len(page) < limit {
				return all
			}
			last := page[len(page)-1]
			after = &Position{CreatedAt: last.CreatedAt, ID: last.ID}
		}
	}
	sorted := func(keys []model.APIKey) bool {
		return sort.SliceIsSorted(keys, func(i, j int) bool {
			if !keys[i].CreatedAt.Equal(keys[j].CreatedAt) {
				return keys[i].CreatedAt.Before(keys[j].CreatedAt)
			}
			return keys[i].ID < keys[j].ID
		})
	}
	for _, limit := range []int{1, 2, 5, 50} {
		got := walk(limit)
		require.Len(t, got, 5, "limit %d", limit)
		assert.True(t, sorted(got), "limit %d: (created_at, id) order", limit)
		seen := map[string]bool{}
		for _, k := range got {
			assert.Equal(t, "acme", k.TenantID)
			assert.False(t, seen[k.ID], "limit %d: key %s twice", limit, k.ID)
			seen[k.ID] = true
		}
		for _, id := range ids {
			assert.True(t, seen[id], "limit %d: key %s missing", limit, id)
		}
	}
	revoked := walk(50)
	for _, k := range revoked {
		if k.ID == ids[2] {
			assert.Equal(t, "revoked", k.Status, "a revoked key is listed with its status")
			assert.NotNil(t, k.RevokedAt)
		}
	}

	// Ties on created_at are ordered by id.
	_, err := pool.Exec(ctx, `UPDATE api_keys SET created_at = '2030-01-01T00:00:00Z' WHERE tenant_id = 'acme'`)
	require.NoError(t, err)
	for _, limit := range []int{1, 2, 3} {
		got := walk(limit)
		require.Len(t, got, 5, "tied created_at, limit %d", limit)
		assert.True(t, sorted(got), "tied created_at, limit %d", limit)
	}

	last := walk(50)[4]
	page, err := s.ListPage(ctx, "acme", &Position{CreatedAt: last.CreatedAt, ID: last.ID}, 10)
	require.NoError(t, err)
	assert.Empty(t, page, "nothing after the last key")
	page, err = s.ListPage(ctx, "nobody", nil, 10)
	require.NoError(t, err)
	assert.Empty(t, page)

	_, err = s.ListPage(ctx, "acme", &Position{CreatedAt: last.CreatedAt, ID: "acme"}, 10)
	assert.Error(t, err, "a position id that is not a key id")
	_, err = s.ListPage(ctx, "acme", nil, 0)
	assert.Error(t, err, "a limit below 1")
}

// sqlLiteral matches the raw-string SQL literals of the store sources.
// byIDClause matches every form of a by-id comparison the stores may write:
// `id = $N`, `id = ANY($N)` (an array of ids) and `id IN (…)` (a list or a
// subquery).
var (
	sqlLiteral  = regexp.MustCompile("(?s)`([^`]*)`")
	byIDClause  = regexp.MustCompile(`(?i)\bid\s*(?:=\s*(?:ANY\s*\(\s*)?\$\d|IN\s*\()`)
	tenantGuard = regexp.MustCompile(`(?i)\btenant_id\s*=\s*\$\d`)
	tableRef    = regexp.MustCompile(`(?i)\b(?:from|update|into|join)\s+([a-z_][a-z0-9_]*)`)
)

// missingTenant reports whether stmt selects rows by id without a tenant
// predicate: a by-id statement (byIDClause) that names a table other than
// tenants and has no `tenant_id = $N`. The second result reports whether
// stmt is a by-id statement at all.
func missingTenant(stmt string) (missing, byID bool) {
	if !byIDClause.MatchString(stmt) {
		return false, false
	}
	if onlyTenantsTable(stmt) {
		return false, true
	}
	return !tenantGuard.MatchString(stmt), true
}

// onlyTenantsTable reports whether every table stmt names is tenants: there
// the id is the tenant id itself, so a by-id statement is tenant-scoped.
func onlyTenantsTable(stmt string) bool {
	refs := tableRef.FindAllStringSubmatch(stmt, -1)
	for _, r := range refs {
		if !strings.EqualFold(r[1], "tenants") {
			return false
		}
	}
	return len(refs) > 0
}

// TestByIDStatements_CarryTenant is a drift guard for the tenant predicate:
// every SQL statement of the server's stores and the worker's store that
// selects rows by id also filters on tenant_id. The tenant store's
// statements on the tenants table pass by their id, which is the tenant.
func TestByIDStatements_CarryTenant(t *testing.T) {
	var files []string
	for _, dir := range []string{".", filepath.Join("..", "worker", "store")} {
		matches, err := filepath.Glob(filepath.Join(dir, "*.go"))
		require.NoError(t, err)
		for _, m := range matches {
			if !strings.HasSuffix(m, "_test.go") {
				files = append(files, m)
			}
		}
	}
	require.NotEmpty(t, files)
	byID, byTenantID := 0, 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, m := range sqlLiteral.FindAllStringSubmatch(string(src), -1) {
			stmt := m[1]
			missing, isByID := missingTenant(stmt)
			switch {
			case !isByID:
				continue
			case onlyTenantsTable(stmt):
				byTenantID++
				continue
			}
			byID++
			assert.False(t, missing, "%s: a by-id statement without a tenant predicate:\n%s", f, stmt)
		}
	}
	assert.Positive(t, byID, "the guard found no by-id statement; the pattern no longer matches the stores")
	assert.Positive(t, byTenantID, "the guard found no statement on the tenants table by its id")

	assert.True(t, onlyTenantsTable("UPDATE tenants SET name = $2 WHERE id = $1"))
	assert.False(t, onlyTenantsTable("UPDATE api_keys SET status = 'revoked' WHERE id = $1"))
	assert.False(t, onlyTenantsTable("SELECT 1 FROM tenants JOIN api_keys ON true WHERE id = $1"))
	assert.False(t, onlyTenantsTable("WHERE id = $1"), "a fragment naming no table is not exempt")

	// The guard itself: every form of a by-id comparison is a by-id
	// statement, and is refused without a tenant predicate.
	for _, stmt := range []string{
		"SELECT 1 FROM rules WHERE id = $1",
		"SELECT 1 FROM rules WHERE id=$1::uuid",
		"SELECT 1 FROM rules WHERE id = ANY($1)",
		"SELECT 1 FROM rules WHERE id = any ( $2::uuid[] )",
		"SELECT 1 FROM rules WHERE id IN ($1, $2)",
		"DELETE FROM rules WHERE r.id IN (SELECT id FROM rules WHERE deleted_at IS NOT NULL)",
	} {
		missing, isByID := missingTenant(stmt)
		assert.True(t, isByID, "a by-id statement: %s", stmt)
		assert.True(t, missing, "refused without a tenant predicate: %s", stmt)
		missing, _ = missingTenant(stmt + " AND tenant_id = $9")
		assert.False(t, missing, "passes with a tenant predicate: %s", stmt)
	}
	for _, stmt := range []string{
		"SELECT 1 FROM rules WHERE tenant_id = $1",
		"SELECT 1 FROM checks WHERE check_id = $1",
		"SELECT id FROM rules WHERE tenant_id = $1 ORDER BY id",
		"SELECT 1 FROM rules WHERE identity = $1",
	} {
		_, isByID := missingTenant(stmt)
		assert.False(t, isByID, "not a by-id statement: %s", stmt)
	}
}

// TestAPIKeyStore_FindWithTenant: the data plane's one lookup returns the
// key and its tenant's collector_id, invalid_envelope_action and deletion
// state (a deleted tenant's key is still found, revoked, with deleted_at
// set, so the caller refuses it); an unknown hash is ErrAPIKeyNotFound.
func TestAPIKeyStore_FindWithTenant(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	tenants := NewTenantStore(pool)
	keys := NewAPIKeyStore(pool)
	block := rule.ActionBlock
	acme, err := tenants.Create(ctx, TenantCreate{ID: "acme", Name: "Acme", InvalidEnvelopeAction: block})
	require.NoError(t, err)
	globex, err := tenants.Create(ctx, TenantCreate{ID: "globex"})
	require.NoError(t, err)
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	a, err := keys.Create(ctx, "acme", "backend", keyHash("kt-acme"), "sgk_kt_acme0", &expires)
	require.NoError(t, err)
	_, err = keys.Create(ctx, "globex", "backend", keyHash("kt-globex"), "sgk_kt_globe", nil)
	require.NoError(t, err)

	got, err := keys.FindWithTenant(ctx, keyHash("kt-acme"))
	require.NoError(t, err)
	assert.Equal(t, a.ID, got.Key.ID)
	assert.Equal(t, "acme", got.Key.TenantID)
	assert.Equal(t, "active", got.Key.Status)
	assert.Nil(t, got.Key.RevokedAt)
	require.NotNil(t, got.Key.ExpiresAt)
	assert.True(t, got.Key.ExpiresAt.Equal(expires))
	assert.Equal(t, "acme", got.Tenant.ID)
	assert.Equal(t, "Acme", got.Tenant.Name)
	assert.Equal(t, acme.CollectorID, got.Tenant.CollectorID)
	assert.Equal(t, rule.ActionBlock, got.Tenant.InvalidEnvelopeAction)
	assert.Nil(t, got.Tenant.DeletedAt)

	other, err := keys.FindWithTenant(ctx, keyHash("kt-globex"))
	require.NoError(t, err)
	assert.Equal(t, globex.CollectorID, other.Tenant.CollectorID)
	assert.Equal(t, rule.ActionDryRunBlock, other.Tenant.InvalidEnvelopeAction, "the default action")

	_, err = keys.FindWithTenant(ctx, keyHash("kt-unknown"))
	assert.ErrorIs(t, err, ErrAPIKeyNotFound)

	_, err = tenants.Delete(ctx, "acme")
	require.NoError(t, err)
	gone, err := keys.FindWithTenant(ctx, keyHash("kt-acme"))
	require.NoError(t, err)
	assert.NotNil(t, gone.Tenant.DeletedAt, "a deleted tenant's key comes with deleted_at")
	assert.Equal(t, "revoked", gone.Key.Status)
}

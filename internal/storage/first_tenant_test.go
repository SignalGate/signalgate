package storage

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// firstTenant is a valid CreateFirst input for tenant id.
func firstTenant(t *testing.T, id string) FirstTenant {
	t.Helper()
	cid, err := tenant.NewCollectorID()
	require.NoError(t, err)
	return FirstTenant{
		Tenant: TenantCreate{ID: id}, CollectorID: cid,
		KeyName: "bootstrap", KeyHash: keyHash("first-" + id), KeyPrefix: "sgk_first-ke",
	}
}

// countRows counts the rows of a table (tenants or api_keys).
func countRows(t *testing.T, s *TenantStore, table string) int {
	t.Helper()
	var n int
	require.NoError(t, s.pool.QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&n))
	return n
}

// TestTenantStore_CreateFirst: on an empty table one call creates the
// tenant with the given collector id, its defaults, and one active API key
// the data plane finds by its hash; the table is then not empty, and a
// second call (another id, another key) writes nothing and says so.
func TestTenantStore_CreateFirst(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewTenantStore(pool)

	empty, err := s.Empty(ctx)
	require.NoError(t, err)
	assert.True(t, empty)

	in := firstTenant(t, "default")
	tn, key, err := s.CreateFirst(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, "default", tn.ID)
	assert.Equal(t, "default", tn.Name, "the name defaults to the id")
	assert.Equal(t, in.CollectorID, tn.CollectorID)
	assert.Equal(t, tenant.DefaultInvalidEnvelopeAction, tn.InvalidEnvelopeAction)
	assert.Equal(t, "default", key.TenantID)
	assert.Equal(t, "bootstrap", key.Name)
	assert.Equal(t, "sgk_first-ke", key.Prefix)
	assert.Equal(t, "active", key.Status)
	assert.Nil(t, key.ExpiresAt)

	found, err := NewAPIKeyStore(pool).FindWithTenant(ctx, in.KeyHash)
	require.NoError(t, err)
	assert.Equal(t, key.ID, found.Key.ID)
	assert.Equal(t, in.CollectorID, found.Tenant.CollectorID)

	empty, err = s.Empty(ctx)
	require.NoError(t, err)
	assert.False(t, empty)

	_, _, err = s.CreateFirst(ctx, firstTenant(t, "other"))
	assert.ErrorIs(t, err, ErrAlreadyInitialised)
	assert.Equal(t, 1, countRows(t, s, "tenants"))
	assert.Equal(t, 1, countRows(t, s, "api_keys"))
}

// TestTenantStore_CreateFirst_DeletedTenantCounts: a deployment whose only
// tenant was deleted is not empty (the row stays), so nothing is created.
func TestTenantStore_CreateFirst_DeletedTenantCounts(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewTenantStore(pool)
	_, err := s.Create(ctx, TenantCreate{ID: "gone"})
	require.NoError(t, err)
	_, err = s.Delete(ctx, "gone")
	require.NoError(t, err)

	empty, err := s.Empty(ctx)
	require.NoError(t, err)
	assert.False(t, empty, "a deleted tenant's row counts")
	_, _, err = s.CreateFirst(ctx, firstTenant(t, "default"))
	assert.ErrorIs(t, err, ErrAlreadyInitialised)
	assert.Equal(t, 1, countRows(t, s, "tenants"))
	assert.Equal(t, 0, countRows(t, s, "api_keys"))
}

// TestTenantStore_CreateFirst_OneTransaction: when the key cannot be
// inserted (a hash the table refuses) the tenant is not created either; a
// refused input writes nothing.
func TestTenantStore_CreateFirst_OneTransaction(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewTenantStore(pool)

	in := firstTenant(t, "default")
	in.KeyHash = "NOT-A-HEX-SHA-256"
	_, _, err := s.CreateFirst(ctx, in)
	require.Error(t, err)
	assert.Equal(t, 0, countRows(t, s, "tenants"), "the tenant row was rolled back with the key")

	for name, mutate := range map[string]func(*FirstTenant){
		"tenant id":      func(f *FirstTenant) { f.Tenant.ID = "no spaces" },
		"tenant action":  func(f *FirstTenant) { f.Tenant.InvalidEnvelopeAction = rule.ActionAllow },
		"collector id":   func(f *FirstTenant) { f.CollectorID = "short" },
		"key name":       func(f *FirstTenant) { f.KeyName = "" },
		"key hash":       func(f *FirstTenant) { f.KeyHash = "" },
		"key prefix":     func(f *FirstTenant) { f.KeyPrefix = "" },
		"tenant name":    func(f *FirstTenant) { f.Tenant.Name = "bad\x00name" },
		"collector pads": func(f *FirstTenant) { f.CollectorID = f.CollectorID[:21] + "=" },
	} {
		in := firstTenant(t, "default")
		mutate(&in)
		_, _, err := s.CreateFirst(ctx, in)
		assert.ErrorIs(t, err, ErrInvalidTenant, name)
	}
	assert.Equal(t, 0, countRows(t, s, "tenants"))
	assert.Equal(t, 0, countRows(t, s, "api_keys"))

	_, _, err = s.CreateFirst(ctx, firstTenant(t, "default"))
	require.NoError(t, err, "a refused input left the table empty")
}

// TestTenantStore_CreateFirst_Races: of several CreateFirst calls at once
// exactly one creates its tenant; every other one gets
// ErrAlreadyInitialised, and the table holds one tenant and one key.
func TestTenantStore_CreateFirst_Races(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewTenantStore(pool)

	const n = 6
	var wg sync.WaitGroup
	errs := make([]error, n)
	ins := make([]FirstTenant, n)
	for i := range n {
		ins[i] = firstTenant(t, "tenant-"+string(rune('a'+i)))
	}
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, errs[i] = s.CreateFirst(context.WithoutCancel(ctx), ins[i])
		}()
	}
	wg.Wait()
	created := 0
	for i, err := range errs {
		switch {
		case err == nil:
			created++
		case errors.Is(err, ErrAlreadyInitialised):
		default:
			t.Errorf("call %d: %v", i, err)
		}
	}
	assert.Equal(t, 1, created)
	assert.Equal(t, 1, countRows(t, s, "tenants"))
	assert.Equal(t, 1, countRows(t, s, "api_keys"))
}

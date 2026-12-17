package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/model"
)

// ErrAlreadyInitialised is CreateFirst's answer when the tenants table has
// a row, live or deleted: the deployment is initialised already, and
// nothing was written.
var ErrAlreadyInitialised = errors.New("the deployment has a tenant already (live or deleted)")

// FirstTenant is the input of CreateFirst: the tenant (Name and
// InvalidEnvelopeAction default as in Create), its collector id (drawn by
// the caller, who writes it into the credentials before the commit) and its
// one API key, of which only the hash and the display prefix are stored.
type FirstTenant struct {
	Tenant      TenantCreate
	CollectorID string

	KeyName   string
	KeyHash   string
	KeyPrefix string
}

// Empty reports whether the tenants table has no row at all: a deleted
// tenant keeps its row, so a deployment that deleted every tenant is not
// empty.
func (s *TenantStore) Empty(ctx context.Context) (bool, error) {
	var empty bool
	if err := s.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM tenants)`).Scan(&empty); err != nil {
		return false, fmt.Errorf("count tenants: %w", err)
	}
	return empty, nil
}

// CreateFirst is bootstrap init's first-run unit: in one transaction it
// creates the deployment's first tenant and its first API key, or writes
// nothing at all. The transaction locks the tenants table against writers
// (SHARE ROW EXCLUSIVE, which also conflicts with itself) and then requires
// it to be empty, so two inits that race, or an init that races a tenant
// create, never leave two first tenants: the second sees the first's row
// and gets ErrAlreadyInitialised. Input that is not a tenant, a collector id
// or a key is ErrInvalidTenant (the key hash must be the lower-case hex
// SHA-256, which the table also checks).
func (s *TenantStore) CreateFirst(ctx context.Context, in FirstTenant) (*model.Tenant, *model.APIKey, error) {
	if !tenant.ValidID(in.Tenant.ID) {
		return nil, nil, fmt.Errorf("%w: id must match %s (got %q)", ErrInvalidTenant, tenant.IDPattern, in.Tenant.ID)
	}
	name, err := validateTenantName(in.Tenant.ID, in.Tenant.Name)
	if err != nil {
		return nil, nil, err
	}
	action := in.Tenant.InvalidEnvelopeAction
	if action == "" {
		action = tenant.DefaultInvalidEnvelopeAction
	}
	if err := validateEnvelopeAction(action); err != nil {
		return nil, nil, err
	}
	if !tenant.ValidCollectorID(in.CollectorID) {
		return nil, nil, fmt.Errorf("%w: collector_id is malformed", ErrInvalidTenant)
	}
	if in.KeyName == "" || in.KeyHash == "" || in.KeyPrefix == "" {
		return nil, nil, fmt.Errorf("%w: the first API key needs a name, a hash and a prefix", ErrInvalidTenant)
	}

	var (
		t *model.Tenant
		k *model.APIKey
	)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE tenants IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock tenants: %w", err)
		}
		var empty bool
		if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM tenants)`).Scan(&empty); err != nil {
			return fmt.Errorf("count tenants: %w", err)
		}
		if !empty {
			return ErrAlreadyInitialised
		}
		var err error
		t, err = scanTenant(tx.QueryRow(ctx,
			`INSERT INTO tenants (id, name, collector_id, invalid_envelope_action)
			 VALUES ($1, $2, $3, $4)
			 RETURNING `+tenantColumns,
			in.Tenant.ID, name, in.CollectorID, string(action)))
		if err != nil {
			return fmt.Errorf("insert tenant: %w", err)
		}
		k, err = insertAPIKey(ctx, tx, t.ID, in.KeyName, in.KeyHash, in.KeyPrefix, nil)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return t, k, nil
}

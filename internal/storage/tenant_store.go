package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/model"
)

// Tenant store errors.
var (
	// ErrTenantNotFound: no live tenant has the id (it never existed or it
	// was deleted). Returned by Get, Update and Delete, and by the stores
	// that write a tenant's API keys and flows (they refuse a tenant that is
	// not live).
	ErrTenantNotFound = errors.New("tenant not found")
	// ErrTenantExists: Create found a row with the id, live or deleted. A
	// deleted tenant keeps its row, so its id is never created again (the
	// admin plane answers 409 CONFLICT).
	ErrTenantExists = errors.New("tenant id already exists or was deleted")
	// ErrInvalidTenant wraps a refused tenant input (id format, name,
	// invalid_envelope_action, an empty patch); the text names the field.
	ErrInvalidTenant = errors.New("invalid tenant")
)

// TenantCreate is the input of TenantStore.Create. Name defaults to the id
// and InvalidEnvelopeAction to tenant.DefaultInvalidEnvelopeAction.
type TenantCreate struct {
	ID                    string
	Name                  string
	InvalidEnvelopeAction rule.Action
}

// TenantPatch changes the given fields of a live tenant; at least one is
// set. An empty Name means the id, as at create.
type TenantPatch struct {
	Name                  *string
	InvalidEnvelopeAction *rule.Action
}

// TenantDeletion is what TenantStore.Delete did, in one transaction.
type TenantDeletion struct {
	// Tenant is the row after the delete (DeletedAt set).
	Tenant *model.Tenant
	// KeysRevoked is the number of the tenant's active API keys revoked.
	KeysRevoked int64
	// FlowsDeleted is the number of flows removed (their previews go with
	// them through the foreign key).
	FlowsDeleted int64
	// RulesDeleted is the number of live rules soft-deleted, auto and
	// manual.
	RulesDeleted int64
}

// collectorIDAttempts bounds Create's retries when a fresh collector id is
// already taken. With 128 random bits that never happens by chance; the
// bound only keeps a broken random source from looping.
const collectorIDAttempts = 3

// TenantStore is the PostgreSQL repository for tenants.
//
// A tenant is never removed: Delete sets deleted_at (and revokes its keys,
// removes its flows and soft-deletes its rules in the same transaction), so
// the primary key and the collector_id unique constraint keep a deleted id
// and its collector id from being handed out again.
//
// The stores that add rows under a tenant (API keys, flows) first lock the
// tenant row FOR SHARE in their own transaction and refuse a tenant that is
// not live (lockLiveTenant). Delete updates the tenant row first, so the
// two serialise: a create that locked first commits before the delete
// removes what it added, and a create that comes second waits, sees the
// tenant deleted and writes nothing.
type TenantStore struct {
	pool *pgxpool.Pool
	// newCollectorID makes the collector id of a new tenant; a test seam
	// for the collision retry (tenant.NewCollectorID in production).
	newCollectorID func() (string, error)
}

// NewTenantStore wraps the given pool (share it with the other server
// stores: RuleStore.Pool()).
func NewTenantStore(pool *pgxpool.Pool) *TenantStore {
	return &TenantStore{pool: pool, newCollectorID: tenant.NewCollectorID}
}

const tenantColumns = `id, name, collector_id, invalid_envelope_action, created_at, deleted_at`

func scanTenant(row pgx.Row) (*model.Tenant, error) {
	var t model.Tenant
	var action string
	if err := row.Scan(&t.ID, &t.Name, &t.CollectorID, &action, &t.CreatedAt, &t.DeletedAt); err != nil {
		return nil, err
	}
	t.InvalidEnvelopeAction = rule.Action(action)
	return &t, nil
}

// validateTenantName checks a name and returns the name to store: the id
// when it is empty.
func validateTenantName(id, name string) (string, error) {
	if err := tenant.ValidateName(name); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidTenant, err)
	}
	if name == "" {
		return id, nil
	}
	return name, nil
}

func validateEnvelopeAction(a rule.Action) error {
	if !tenant.ValidInvalidEnvelopeAction(a) {
		return fmt.Errorf("%w: invalid_envelope_action must be one of dry_run_block|block (got %q)", ErrInvalidTenant, a)
	}
	return nil
}

// Create inserts a live tenant with a fresh collector id. The id must match
// tenant.IDPattern. An id that exists, live or deleted, is ErrTenantExists;
// a collector id that is already taken (by any row, deleted ones included)
// is replaced by another fresh one.
func (s *TenantStore) Create(ctx context.Context, in TenantCreate) (*model.Tenant, error) {
	if !tenant.ValidID(in.ID) {
		return nil, fmt.Errorf("%w: id must match %s (got %q)", ErrInvalidTenant, tenant.IDPattern, in.ID)
	}
	name, err := validateTenantName(in.ID, in.Name)
	if err != nil {
		return nil, err
	}
	action := in.InvalidEnvelopeAction
	if action == "" {
		action = tenant.DefaultInvalidEnvelopeAction
	}
	if err := validateEnvelopeAction(action); err != nil {
		return nil, err
	}

	for attempt := 1; ; attempt++ {
		cid, err := s.newCollectorID()
		if err != nil {
			return nil, err
		}
		if !tenant.ValidCollectorID(cid) {
			return nil, fmt.Errorf("generated collector_id %q is malformed", cid)
		}
		t, err := scanTenant(s.pool.QueryRow(ctx,
			`INSERT INTO tenants (id, name, collector_id, invalid_envelope_action)
			 VALUES ($1, $2, $3, $4)
			 RETURNING `+tenantColumns,
			in.ID, name, cid, string(action)))
		var pgErr *pgconn.PgError
		switch {
		case err == nil:
			return t, nil
		case errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation && pgErr.ConstraintName == "tenants_pkey":
			return nil, ErrTenantExists
		case errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation &&
			pgErr.ConstraintName == "tenants_collector_id_key" && attempt < collectorIDAttempts:
			continue
		default:
			return nil, fmt.Errorf("insert tenant: %w", err)
		}
	}
}

// Get returns the live tenant id, or ErrTenantNotFound (also for a deleted
// one).
func (s *TenantStore) Get(ctx context.Context, id string) (*model.Tenant, error) {
	t, err := scanTenant(s.pool.QueryRow(ctx,
		`SELECT `+tenantColumns+`
		   FROM tenants
		  WHERE id = $1 AND deleted_at IS NULL`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTenantNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select tenant: %w", err)
	}
	return t, nil
}

// List returns every live tenant, ordered by id byte by byte (collation
// "C", whatever the database's locale), or nil when there is none.
func (s *TenantStore) List(ctx context.Context) ([]model.Tenant, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+tenantColumns+`
		   FROM tenants
		  WHERE deleted_at IS NULL
		  ORDER BY id COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	var out []model.Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, fmt.Errorf("scan tenant: %w", err)
		}
		out = append(out, *t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	return out, nil
}

// ListPage returns up to limit live tenants in (created_at, id) order, the
// id compared byte by byte (collation "C"), starting after the position
// after (nil: from the first). A page shorter than limit is the last one.
// It returns nil when there is none.
func (s *TenantStore) ListPage(ctx context.Context, after *Position, limit int) ([]model.Tenant, error) {
	if limit < 1 {
		return nil, fmt.Errorf("list tenants: limit must be at least 1 (got %d)", limit)
	}
	var (
		rows pgx.Rows
		err  error
	)
	if after == nil {
		rows, err = s.pool.Query(ctx,
			`SELECT `+tenantColumns+`
			   FROM tenants
			  WHERE deleted_at IS NULL
			  ORDER BY created_at, id COLLATE "C"
			  LIMIT $1`, limit)
	} else {
		rows, err = s.pool.Query(ctx,
			`SELECT `+tenantColumns+`
			   FROM tenants
			  WHERE deleted_at IS NULL
			    AND (created_at > $1 OR (created_at = $1 AND id COLLATE "C" > $2 COLLATE "C"))
			  ORDER BY created_at, id COLLATE "C"
			  LIMIT $3`, after.CreatedAt, after.ID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	var out []model.Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, fmt.Errorf("scan tenant: %w", err)
		}
		out = append(out, *t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	return out, nil
}

// Update changes the name and/or the invalid_envelope_action of the live
// tenant id and returns the row. ErrTenantNotFound for an unknown or deleted
// id; ErrInvalidTenant for an empty patch or a refused value.
func (s *TenantStore) Update(ctx context.Context, id string, p TenantPatch) (*model.Tenant, error) {
	if p.Name == nil && p.InvalidEnvelopeAction == nil {
		return nil, fmt.Errorf("%w: nothing to change", ErrInvalidTenant)
	}
	var name, action *string
	if p.Name != nil {
		n, err := validateTenantName(id, *p.Name)
		if err != nil {
			return nil, err
		}
		name = &n
	}
	if p.InvalidEnvelopeAction != nil {
		if err := validateEnvelopeAction(*p.InvalidEnvelopeAction); err != nil {
			return nil, err
		}
		a := string(*p.InvalidEnvelopeAction)
		action = &a
	}
	t, err := scanTenant(s.pool.QueryRow(ctx,
		`UPDATE tenants
		    SET name = COALESCE($2, name),
		        invalid_envelope_action = COALESCE($3, invalid_envelope_action)
		  WHERE id = $1 AND deleted_at IS NULL
		  RETURNING `+tenantColumns,
		id, name, action))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTenantNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("update tenant: %w", err)
	}
	return t, nil
}

// Delete deletes the live tenant id in one transaction: it marks the row
// deleted (first, so a concurrent API-key or flow create either commits
// before this transaction goes on or sees the tenant deleted), revokes
// every active API key, removes every flow (their previews go with them)
// and soft-deletes every live rule, auto and manual. The auto rules are
// soft-deleted here too, rather than left to the worker's cascade, so a
// deleted tenant has no live rule even when no worker runs; the worker's
// cascade then finds none, and a run still writing waits for this
// transaction and writes nothing (its flow row is gone). The caller
// publishes the full rule reload and flows_changed after the commit.
// ErrTenantNotFound for an unknown or already deleted id.
func (s *TenantStore) Delete(ctx context.Context, id string) (*TenantDeletion, error) {
	var out TenantDeletion
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t, err := scanTenant(tx.QueryRow(ctx,
			`UPDATE tenants SET deleted_at = now()
			  WHERE id = $1 AND deleted_at IS NULL
			  RETURNING `+tenantColumns, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrTenantNotFound
		}
		if err != nil {
			return fmt.Errorf("mark tenant deleted: %w", err)
		}
		out.Tenant = t

		tag, err := tx.Exec(ctx,
			`UPDATE api_keys SET status = 'revoked', revoked_at = now()
			  WHERE tenant_id = $1 AND status = 'active'`, id)
		if err != nil {
			return fmt.Errorf("revoke the tenant's api keys: %w", err)
		}
		out.KeysRevoked = tag.RowsAffected()

		tag, err = tx.Exec(ctx, `DELETE FROM flow_specs WHERE tenant_id = $1`, id)
		if err != nil {
			return fmt.Errorf("delete the tenant's flows: %w", err)
		}
		out.FlowsDeleted = tag.RowsAffected()

		tag, err = tx.Exec(ctx,
			`UPDATE rules SET deleted_at = now(), updated_at = now()
			  WHERE tenant_id = $1 AND deleted_at IS NULL`, id)
		if err != nil {
			return fmt.Errorf("soft-delete the tenant's rules: %w", err)
		}
		out.RulesDeleted = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// lockLiveTenantSQL takes the tenant row FOR SHARE, only while it is live.
// FOR SHARE conflicts with the row lock of Delete's first UPDATE, so a
// child insert and a tenant delete serialise; under READ COMMITTED a lock
// that waited re-checks deleted_at on the committed row. (The foreign keys'
// own check takes only FOR KEY SHARE, which a deleted_at update does not
// block, and a deleted row still satisfies them.)
const lockLiveTenantSQL = `
SELECT id
  FROM tenants
 WHERE id = $1
   AND deleted_at IS NULL
   FOR SHARE`

// lockLiveTenant locks the live tenant row inside tx, or returns
// ErrTenantNotFound. Every store that adds rows under a tenant calls it
// first in the same transaction.
func lockLiveTenant(ctx context.Context, tx pgx.Tx, tenantID string) error {
	var id string
	err := tx.QueryRow(ctx, lockLiveTenantSQL, tenantID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrTenantNotFound
	}
	if err != nil {
		return fmt.Errorf("lock tenant %q: %w", tenantID, err)
	}
	return nil
}

package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/SignalGate/signalgate/internal/model"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrAPIKeyNotFound is returned by FindByHash and FindWithTenant when no row
// matches the provided hash, and by Revoke when no active key of the tenant
// has the id (the admin plane answers all of them with one 404).
var ErrAPIKeyNotFound = errors.New("api key not found")

// APIKeyStore is the PostgreSQL repository for API keys.
type APIKeyStore struct {
	pool *pgxpool.Pool
}

// NewAPIKeyStore creates a new APIKeyStore using an existing connection pool.
func NewAPIKeyStore(pool *pgxpool.Pool) *APIKeyStore {
	return &APIKeyStore{pool: pool}
}

// Create inserts a new API key for the live tenant tenantID and returns the
// created record. keyHash is the lower-case hex SHA-256 of the raw key (the
// table refuses anything else) and keyPrefix its display prefix. expiresAt
// is optional (nil: the key does not expire); it is stored as given, at the
// database's microsecond precision. A tenant that does not exist or was
// deleted is ErrTenantNotFound: the tenant row is locked first, so a key
// cannot be added to a tenant being deleted.
func (s *APIKeyStore) Create(ctx context.Context, tenantID, name, keyHash, keyPrefix string, expiresAt *time.Time) (*model.APIKey, error) {
	var k *model.APIKey
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockLiveTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		var err error
		k, err = insertAPIKey(ctx, tx, tenantID, name, keyHash, keyPrefix, expiresAt)
		return err
	})
	if err != nil {
		return nil, err
	}
	return k, nil
}

// insertAPIKey inserts one API key row in tx and returns it. The caller has
// made sure the tenant is live (lockLiveTenant, or the tenant row created
// in the same transaction).
func insertAPIKey(ctx context.Context, tx pgx.Tx, tenantID, name, keyHash, keyPrefix string, expiresAt *time.Time) (*model.APIKey, error) {
	var k model.APIKey
	err := tx.QueryRow(ctx,
		`INSERT INTO api_keys (tenant_id, name, key_hash, prefix, expires_at)
		 VALUES ($1, $2, $3, $4, $5)
		 RETURNING id, tenant_id, name, prefix, status, created_at, expires_at`,
		tenantID, name, keyHash, keyPrefix, expiresAt,
	).Scan(&k.ID, &k.TenantID, &k.Name, &k.Prefix, &k.Status, &k.CreatedAt, &k.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("insert api_key: %w", err)
	}
	return &k, nil
}

// ListPage returns up to limit API keys of the tenant, revoked ones
// included, in (created_at, id) order, starting after the position after
// (nil: from the first; its ID must be a key id, a UUID). A page shorter
// than limit is the last one. It returns nil when there is none. Every
// statement is scoped by tenant, so another tenant's keys never appear.
func (s *APIKeyStore) ListPage(ctx context.Context, tenantID string, after *Position, limit int) ([]model.APIKey, error) {
	if limit < 1 {
		return nil, fmt.Errorf("list api_keys: limit must be at least 1 (got %d)", limit)
	}
	var (
		rows pgx.Rows
		err  error
	)
	if after == nil {
		rows, err = s.pool.Query(ctx,
			`SELECT id, tenant_id, name, prefix, status, created_at, revoked_at, expires_at
			   FROM api_keys
			  WHERE tenant_id = $1
			  ORDER BY created_at, id
			  LIMIT $2`, tenantID, limit)
	} else {
		afterID, perr := uuid.Parse(after.ID)
		if perr != nil {
			return nil, fmt.Errorf("list api_keys: the position's id is not a key id: %w", perr)
		}
		rows, err = s.pool.Query(ctx,
			`SELECT id, tenant_id, name, prefix, status, created_at, revoked_at, expires_at
			   FROM api_keys
			  WHERE tenant_id = $1
			    AND (created_at > $2 OR (created_at = $2 AND id > $3))
			  ORDER BY created_at, id
			  LIMIT $4`, tenantID, after.CreatedAt, afterID.String(), limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list api_keys: %w", err)
	}
	defer rows.Close()

	var keys []model.APIKey
	for rows.Next() {
		var k model.APIKey
		if err := rows.Scan(&k.ID, &k.TenantID, &k.Name, &k.Prefix, &k.Status, &k.CreatedAt, &k.RevokedAt, &k.ExpiresAt); err != nil {
			return nil, fmt.Errorf("scan api_key: %w", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list api_keys: %w", err)
	}
	return keys, nil
}

// FindByHash looks up an API key by its SHA-256 hex hash. Returns
// ErrAPIKeyNotFound if no row matches; callers must still check Status and
// ExpiresAt for validity (middleware does this).
func (s *APIKeyStore) FindByHash(ctx context.Context, keyHash string) (*model.APIKey, error) {
	var k model.APIKey
	err := s.pool.QueryRow(ctx,
		`SELECT id, tenant_id, name, prefix, status, created_at, revoked_at, expires_at
		 FROM api_keys
		 WHERE key_hash = $1`, keyHash,
	).Scan(&k.ID, &k.TenantID, &k.Name, &k.Prefix, &k.Status, &k.CreatedAt, &k.RevokedAt, &k.ExpiresAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAPIKeyNotFound
		}
		return nil, fmt.Errorf("find api_key by hash: %w", err)
	}
	return &k, nil
}

// KeyTenant is an API key with its tenant: what the data plane reads for
// each call (FindWithTenant).
type KeyTenant struct {
	Key    model.APIKey
	Tenant model.Tenant
}

// FindWithTenant looks up an API key by its SHA-256 hex hash together with
// its tenant (collector_id, invalid_envelope_action, deleted_at) in one
// query: the data plane's lookup, behind the server's key cache
// (middleware.KeyCache), which calls it for a key it has not cached and for
// a cached key older than 30 s. It runs under a 1 s deadline
// (middleware.KeyLookupTimeout): when ctx ends, pgx stops waiting, whether
// for a pooled connection, a new one or the query's answer, and the error
// then wraps the context's. A new connection the pool had started to open
// goes on in the background, bounded by the DSN's connect_timeout. It
// returns ErrAPIKeyNotFound when no row matches; the caller checks the
// key's status and expiry and the tenant's deletion.
func (s *APIKeyStore) FindWithTenant(ctx context.Context, keyHash string) (*KeyTenant, error) {
	var kt KeyTenant
	k, t := &kt.Key, &kt.Tenant
	err := s.pool.QueryRow(ctx,
		`SELECT k.id, k.tenant_id, k.name, k.prefix, k.status, k.created_at, k.revoked_at, k.expires_at,
		        t.id, t.name, t.collector_id, t.invalid_envelope_action, t.created_at, t.deleted_at
		 FROM api_keys k JOIN tenants t ON t.id = k.tenant_id
		 WHERE k.key_hash = $1`, keyHash,
	).Scan(&k.ID, &k.TenantID, &k.Name, &k.Prefix, &k.Status, &k.CreatedAt, &k.RevokedAt, &k.ExpiresAt,
		&t.ID, &t.Name, &t.CollectorID, &t.InvalidEnvelopeAction, &t.CreatedAt, &t.DeletedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAPIKeyNotFound
		}
		return nil, fmt.Errorf("find api_key with its tenant: %w", err)
	}
	return &kt, nil
}

// Revoke marks the tenant's active API key id as revoked. The statement is
// scoped by tenant: a key that exists under another tenant is left as it is
// and reported as ErrAPIKeyNotFound, the same answer as an unknown id, an id
// that is not a UUID or a key already revoked. Any other error is a store
// failure.
func (s *APIKeyStore) Revoke(ctx context.Context, tenantID, id string) error {
	keyID, err := uuid.Parse(id)
	if err != nil {
		// No key has this id; do not let Postgres refuse the cast.
		return ErrAPIKeyNotFound
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE api_keys SET status = 'revoked', revoked_at = now()
		 WHERE id = $1 AND tenant_id = $2 AND status = 'active'`, keyID.String(), tenantID,
	)
	if err != nil {
		return fmt.Errorf("revoke api_key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrAPIKeyNotFound
	}
	return nil
}

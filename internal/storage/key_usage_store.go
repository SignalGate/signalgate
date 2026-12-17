package storage

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// KeyUsage is one row of the key_usage table: when the keyring key kid (16
// lower-case hex characters) last opened an envelope, as far as a server
// process has flushed it.
type KeyUsage struct {
	KID          string
	LastOpenedAt time.Time
}

// kidPattern is the table's CHECK on kid.
var kidPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// KeyUsageStore is the PostgreSQL repository of key_usage. The table
// belongs to the deployment (a keyring key opens every tenant's envelopes),
// so its statements carry no tenant; they read and write kids only, never
// key material.
type KeyUsageStore struct {
	pool *pgxpool.Pool
}

// NewKeyUsageStore wraps the given pool (share it with the other server
// stores).
func NewKeyUsageStore(pool *pgxpool.Pool) *KeyUsageStore {
	return &KeyUsageStore{pool: pool}
}

// Record writes each kid's time in one transaction. A kid's stored time
// only moves forward: a time older than the stored one (a second process,
// or a clock step back) leaves the row as it is. A malformed kid is refused
// before anything is written.
func (s *KeyUsageStore) Record(ctx context.Context, usage []KeyUsage) error {
	if len(usage) == 0 {
		return nil
	}
	for _, u := range usage {
		if !kidPattern.MatchString(u.KID) {
			return fmt.Errorf("key usage: kid %q is not 16 lower-case hex characters", u.KID)
		}
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, u := range usage {
			if _, err := tx.Exec(ctx,
				`INSERT INTO key_usage (kid, last_opened_at) VALUES ($1, $2)
				 ON CONFLICT (kid) DO UPDATE
				   SET last_opened_at = GREATEST(key_usage.last_opened_at, EXCLUDED.last_opened_at)`,
				u.KID, u.LastOpenedAt); err != nil {
				return fmt.Errorf("record key usage: %w", err)
			}
		}
		return nil
	})
}

// List returns every row, ordered by kid, or nil when there is none.
func (s *KeyUsageStore) List(ctx context.Context) ([]KeyUsage, error) {
	rows, err := s.pool.Query(ctx, `SELECT kid, last_opened_at FROM key_usage ORDER BY kid`)
	if err != nil {
		return nil, fmt.Errorf("list key usage: %w", err)
	}
	defer rows.Close()
	var out []KeyUsage
	for rows.Next() {
		var u KeyUsage
		if err := rows.Scan(&u.KID, &u.LastOpenedAt); err != nil {
			return nil, fmt.Errorf("scan key usage: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list key usage: %w", err)
	}
	return out, nil
}

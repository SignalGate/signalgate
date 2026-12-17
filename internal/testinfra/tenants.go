package testinfra

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// Execer runs one SQL statement: *pgxpool.Pool, *pgx.Conn and pgx.Tx have
// this method.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// EnsureTenants inserts a live tenant (named after its id, with a fresh
// collector id and the default invalid_envelope_action) for every id that
// has no tenants row yet; an existing row, live or deleted, is left as it
// is. API keys, flows and rules reference tenants, so a test that writes
// them directly creates their tenants first with this. Every id must be a
// tenant id (internal/core/tenant).
func EnsureTenants(ctx context.Context, db Execer, ids ...string) error {
	for _, id := range ids {
		cid, err := tenant.NewCollectorID()
		if err != nil {
			return err
		}
		if _, err := db.Exec(ctx,
			`INSERT INTO tenants (id, name, collector_id) VALUES ($1, $1, $2)
			 ON CONFLICT (id) DO NOTHING`, id, cid); err != nil {
			return fmt.Errorf("ensure tenant %q: %w", id, err)
		}
	}
	return nil
}

// Package store is the worker's side of Postgres and Valkey: a Postgres pool
// used to UPSERT each flow's auto rules and write its run status, and a
// Valkey (Redis protocol) client that publishes a one-line rule_invalidation
// message after each commit, so the server reloads the changed partition.
package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// NewPGPool opens a pgxpool, pings, and returns a ready pool.
func NewPGPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("create pg pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping pg: %w", err)
	}
	return pool, nil
}

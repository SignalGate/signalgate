package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/SignalGate/signalgate/internal/core/preview"
	"github.com/SignalGate/signalgate/internal/model"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrPreviewNotFound is returned by FlowPreviewStore.Get when the flow exists
// but has no preview. The admin plane answers 404 NOT_FOUND.
var ErrPreviewNotFound = errors.New("flow preview not found")

// FlowPreviewStore is the server's side of `flow_previews`: it stores a
// preview request and reads the latest one back. The worker
// (internal/worker/store) reads the pending requests and writes their
// outcome; the server never writes an outcome and the worker never writes a
// request.
//
// One row per flow, keyed and scoped like the flow by (tenant_id, name): a
// new request replaces the row, and deleting the flow deletes its preview
// (foreign key, ON DELETE CASCADE).
type FlowPreviewStore struct {
	pool *pgxpool.Pool
}

// NewFlowPreviewStore wraps the given pgxpool (RuleStore.Pool(), shared with
// the other server stores).
func NewFlowPreviewStore(pool *pgxpool.Pool) *FlowPreviewStore {
	return &FlowPreviewStore{pool: pool}
}

// PreviewBuilder turns the flow's stored spec JSON into the request to store:
// the canonical override and the canonical spec the pass runs. An error is
// returned to the caller of Request as it is, and nothing is written.
type PreviewBuilder func(storedSpec []byte) (override, spec []byte, err error)

// Request stores a new preview request for one flow, enabled or paused, and
// returns the stored row (status pending). In one transaction it reads the
// flow's spec (FOR SHARE, so a concurrent replace or delete waits for it),
// calls build with it, and inserts or replaces the flow's flow_previews row:
// requested_at moves strictly forward (to the transaction's clock, or one
// microsecond past the previous request when the clock has not moved), and
// the previous request's outcome is cleared. The worker's final write is
// guarded by requested_at, so the new request supersedes a pass of the old
// one that is still running. ErrFlowNotFound when the flow does not exist.
func (s *FlowPreviewStore) Request(ctx context.Context, tenantID, name string, build PreviewBuilder) (*model.FlowPreviewRow, error) {
	var row model.FlowPreviewRow
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var stored []byte
		err := tx.QueryRow(ctx,
			`SELECT spec FROM flow_specs
			  WHERE tenant_id = $1 AND name = $2
			  FOR SHARE`,
			tenantID, name,
		).Scan(&stored)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrFlowNotFound
		}
		if err != nil {
			return fmt.Errorf("select flow_spec for preview: %w", err)
		}
		override, spec, err := build(stored)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx,
			`INSERT INTO flow_previews AS p (tenant_id, name, requested_at, override, spec, status)
			 VALUES ($1, $2, clock_timestamp(), $3::jsonb, $4::jsonb, $5)
			 ON CONFLICT (tenant_id, name) DO UPDATE
			    SET requested_at = GREATEST(clock_timestamp(), p.requested_at + interval '1 microsecond'),
			        override     = EXCLUDED.override,
			        spec         = EXCLUDED.spec,
			        status       = EXCLUDED.status,
			        result       = NULL,
			        error        = NULL,
			        ran_at       = NULL
			 RETURNING tenant_id, name, requested_at, override, spec, status, result, error, ran_at`,
			tenantID, name, string(override), string(spec), preview.StatusPending.String(),
		).Scan(&row.TenantID, &row.Name, &row.RequestedAt, &row.Override, &row.Spec,
			&row.Status, &row.Result, &row.Error, &row.RanAt)
		if err != nil {
			return fmt.Errorf("upsert flow_preview: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// Get returns the latest preview of one flow: ErrFlowNotFound when the flow
// does not exist, ErrPreviewNotFound when it has no preview.
func (s *FlowPreviewStore) Get(ctx context.Context, tenantID, name string) (*model.FlowPreviewRow, error) {
	var (
		row         model.FlowPreviewRow
		requestedAt *time.Time
		status      *string
	)
	err := s.pool.QueryRow(ctx,
		`SELECT f.tenant_id, f.name, p.requested_at, p.override, p.spec, p.status, p.result, p.error, p.ran_at
		   FROM flow_specs f
		   LEFT JOIN flow_previews p ON p.tenant_id = f.tenant_id AND p.name = f.name
		  WHERE f.tenant_id = $1 AND f.name = $2`,
		tenantID, name,
	).Scan(&row.TenantID, &row.Name, &requestedAt, &row.Override, &row.Spec,
		&status, &row.Result, &row.Error, &row.RanAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrFlowNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select flow_preview: %w", err)
	}
	if requestedAt == nil || status == nil {
		return nil, ErrPreviewNotFound
	}
	row.RequestedAt, row.Status = *requestedAt, *status
	return &row, nil
}

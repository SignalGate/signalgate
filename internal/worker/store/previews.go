package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/preview"
)

// Previews is the worker's side of `flow_previews`: it reads the pending
// preview requests and writes each one's outcome once. It writes nothing
// else: no rule, no invalidation, no flow_specs column. The server
// (internal/storage) writes the requests.
type Previews struct {
	pool *pgxpool.Pool
}

// NewPreviews wraps the worker's Postgres pool.
func NewPreviews(pool *pgxpool.Pool) *Previews {
	return &Previews{pool: pool}
}

// maxPreviewErrLen caps a stored preview error, like a run's last_error.
const maxPreviewErrLen = 500

// PendingPreviews returns every request that has no outcome yet, oldest
// first: the flow, the requested_at the outcome write is guarded by, and the
// canonical spec to run.
func (p *Previews) PendingPreviews(ctx context.Context) ([]preview.Request, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT tenant_id, name, requested_at, spec
		   FROM flow_previews
		  WHERE status = 'pending'
		  ORDER BY requested_at, tenant_id, name`)
	if err != nil {
		return nil, fmt.Errorf("select pending flow_previews: %w", err)
	}
	defer rows.Close()
	var out []preview.Request
	for rows.Next() {
		var r preview.Request
		if err := rows.Scan(&r.TenantID, &r.Name, &r.RequestedAt, &r.Spec); err != nil {
			return nil, fmt.Errorf("scan pending flow_preview: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pending flow_previews: %w", err)
	}
	return out, nil
}

// FinishPreview writes the outcome of one request: its final status, the
// result (nil for a failure) and the error text (empty for none; made
// storable and capped at 500 characters), with ran_at now. The write lands
// only while the row is still that request, pending: same flow, requested_at
// equal to the value PendingPreviews read. A newer request (a later
// requested_at), a deleted flow (the row went with it) or an outcome already
// written match no row; landed reports whether a row was written, and a miss
// is not an error.
//
// A candidate rule Postgres cannot store as mined (a NUL byte or invalid
// UTF-8 in a predicate, the rules writer's own check) is dropped from the
// result and from its candidates_total, as the rules writer would drop it;
// descriptions are made storable text.
func (p *Previews) FinishPreview(ctx context.Context, key flowspec.FlowKey, requestedAt time.Time,
	status preview.Status, result *preview.Result, errMsg string) (landed bool, err error) {
	if !status.Done() {
		return false, fmt.Errorf("finish flow_preview %s: status %q is not final", key, status)
	}
	var resultArg, errArg any
	if result != nil {
		b, err := json.Marshal(storableResult(*result))
		if err != nil {
			return false, fmt.Errorf("finish flow_preview %s: marshal result: %w", key, err)
		}
		resultArg = string(b)
	}
	if errMsg != "" {
		errArg = truncateErrMsg(storableText(errMsg), maxPreviewErrLen)
	}
	tag, err := p.pool.Exec(ctx,
		`UPDATE flow_previews
		    SET status = $4,
		        result = $5::jsonb,
		        error  = $6,
		        ran_at = now()
		  WHERE tenant_id = $1 AND name = $2
		    AND requested_at = $3
		    AND status = 'pending'`,
		key.TenantID, key.Name, requestedAt, status.String(), resultArg, errArg,
	)
	if err != nil {
		return false, fmt.Errorf("finish flow_preview %s: %w", key, err)
	}
	return tag.RowsAffected() > 0, nil
}

// storableResult returns r without the candidates Postgres cannot store as
// mined (storablePredicates) and with storable descriptions. Nil slices
// become empty ones, so the JSON always carries arrays.
func storableResult(r preview.Result) preview.Result {
	kept := make([]preview.Candidate, 0, len(r.Candidates))
	for _, c := range r.Candidates {
		if storablePredicates(c.Predicates) != nil {
			r.CandidatesTotal--
			continue
		}
		c.Description = storableText(c.Description)
		kept = append(kept, c)
	}
	r.Candidates = kept
	if r.Guard.Reasons == nil {
		r.Guard.Reasons = []string{}
	}
	r.Guard.Message = storableText(r.Guard.Message)
	return r
}

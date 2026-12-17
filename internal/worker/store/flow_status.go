package store

import (
	"context"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
)

// FlowStatus is the worker's write side of the run-status columns of
// flow_specs (last_run_at, last_run_status, last_error, last_run_metrics).
// It is the worker's only write to flow_specs; everything else there is
// written by the server's admin API.
//
// Design: every write here is fire-and-forget from the caller's perspective.
// Any error is logged by the caller and the tick loop continues — a status
// write failure must never break the mining cycle.
type FlowStatus struct {
	pool *pgxpool.Pool
}

// NewFlowStatus wraps an already-open pgxpool. Shares the same pool as
// store.Rules — passed in by the worker's startup wiring.
func NewFlowStatus(pool *pgxpool.Pool) *FlowStatus {
	return &FlowStatus{pool: pool}
}

// truncateErrMsg caps errMsg at maxErrLen runes, always returning a valid
// UTF-8 string. A plain byte-slice cap (errMsg[:maxErrLen]) is unsafe when
// the error originates from ClickHouse or other sources that produce
// multi-byte runes: cutting mid-rune yields invalid UTF-8 that Postgres
// TEXT rejects, causing the UPDATE to fail silently and leaving last_error
// NULL exactly when there is a real error.
func truncateErrMsg(errMsg string, maxErrLen int) string {
	if utf8.RuneCountInString(errMsg) <= maxErrLen {
		return errMsg
	}
	runes := []rune(errMsg)
	return string(runes[:maxErrLen])
}

// UpdateRunStatusWithMetrics writes the run outcome for one (tenantID, name)
// flow — last_run_at / last_run_status / last_error PLUS the run's metrics
// JSONB (flow_specs.last_run_metrics). It is called after each run that is not
// discarded, from the runner's tick() method.
//
// Parameters:
//   - tenantID, name: composite PK of the flow_specs row.
//   - status: a runmetrics.RunStatus value (ok, zero_rules, timeout, error,
//     guard_tripped); the table's CHECK constraint refuses anything else.
//   - errMsg: the error string (capped at 500 runes); empty when status="ok".
//
// The UPDATE is a no-op if the row doesn't exist (the flow was deleted between
// the tick start and now) — that's intentional. Any query error is returned;
// the caller logs and swallows it.
//
// metricsJSON semantics:
//   - non-nil → last_run_metrics = metricsJSON::jsonb (ok, zero_rules and
//     guard_tripped overwrite it with the fresh snapshot).
//   - nil     → last_run_metrics is left UNCHANGED (error and timeout keep
//     the prior metrics, NULL or stale). We do NOT clobber a good prior
//     snapshot with NULL on a failed run.
//
// Fire-and-forget contract: an error is RETURNED for the caller to log +
// swallow — it must never break the tick loop.
func (fs *FlowStatus) UpdateRunStatusWithMetrics(
	ctx context.Context,
	tenantID, name, status, errMsg string,
	metricsJSON []byte,
) error {
	const maxErrLen = 500
	errMsg = truncateErrMsg(errMsg, maxErrLen)
	now := time.Now().UTC()

	var err error
	if metricsJSON == nil {
		// Failure / no-metrics branch: do NOT touch last_run_metrics.
		_, err = fs.pool.Exec(ctx,
			`UPDATE flow_specs
			    SET last_run_at     = $1,
			        last_run_status = $2,
			        last_error      = $3
			  WHERE tenant_id = $4 AND name = $5`,
			now, status, errMsg, tenantID, name,
		)
	} else {
		_, err = fs.pool.Exec(ctx,
			`UPDATE flow_specs
			    SET last_run_at      = $1,
			        last_run_status  = $2,
			        last_error       = $3,
			        last_run_metrics = $6::jsonb
			  WHERE tenant_id = $4 AND name = $5`,
			now, status, errMsg, tenantID, name, string(metricsJSON),
		)
	}
	if err != nil {
		return fmt.Errorf("update run status for %s/%s: %w", tenantID, name, err)
	}
	return nil
}

// MarkInvalid records that the stored spec of one flow no longer validates:
// last_run_status 'invalid', last_error the validation message (capped like
// a run's error), last_run_at now; last_run_metrics is left as it was. The
// orchestrator calls it once per stored version of an invalid flow (and
// again only until it lands), not on every reconcile, and only after the
// flow's runner has exited.
//
// The write lands only while the row is still the one the loader read
// (updated_at = specUpdatedAt) and still enabled: an operator who fixed or
// paused the flow in the meantime is never overwritten with a stale verdict.
// A zero specUpdatedAt skips that guard. marked reports whether a row was
// written; a row that matches nothing (edited, paused or deleted since the
// load) is not an error, and the caller tries again after its next load.
func (fs *FlowStatus) MarkInvalid(ctx context.Context, tenantID, name, errMsg string, specUpdatedAt time.Time) (marked bool, err error) {
	const maxErrLen = 500
	errMsg = truncateErrMsg(errMsg, maxErrLen)
	tag, err := fs.pool.Exec(ctx,
		`UPDATE flow_specs
		    SET last_run_at     = now(),
		        last_run_status = 'invalid',
		        last_error      = $1
		  WHERE tenant_id = $2 AND name = $3
		    AND enabled
		    AND ($4::timestamptz IS NULL OR updated_at = $4)`,
		errMsg, tenantID, name, nullTime(specUpdatedAt),
	)
	if err != nil {
		return false, fmt.Errorf("mark flow %s/%s invalid: %w", tenantID, name, err)
	}
	return tag.RowsAffected() > 0, nil
}

// nullTime maps the zero time to SQL NULL.
func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

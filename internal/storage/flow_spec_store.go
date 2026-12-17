// Package storage holds the server's PostgreSQL stores (tenants, API keys,
// flow specs, flow previews, rules) and its Valkey client for rule
// invalidations.
//
// FlowSpecStore is the repository for the flow_specs table. This store is
// the WRITE side: the admin plane's flow routes (internal/server/admin,
// /admin/v1/tenants/{tenant}/flows). The worker never goes through it; its
// loader (internal/worker/flow) SELECTs from the same table on its reconcile
// loop.
//
// The primary key is `(tenant_id, name)`, so every per-row method below takes
// `tenant_id` as its primary scoping arg. Two tenants can both have a flow
// named e.g. "checkout-fraud-detector" without colliding.
//
// An action change (Patch with an action, or an Update whose spec changes
// the action) is applied to the flow's live auto rules in the same
// transaction: the flow row is locked FOR UPDATE and rewritten first, the
// rules second. The worker's rules UPSERT reads the action from the flow row
// FOR SHARE in its own transaction (internal/worker/store), the same lock
// order, so a run that mined before the change cannot write the old action
// back. While the flow's last run tripped the blast-radius guard, a change
// to block is refused (*GuardTrippedError) unless forced.
//
// Delete is transactional and includes the cascade-delete of auto-rules
// tagged with `(source_flow, tenant_id) = ($name, $tenant_id)`. The
// tenant_id filter is mandatory for correctness: two tenants may have rules
// tagged with the same source_flow name, and the cascade must only touch the
// deleted flow's tenant. The worker's cascade on a removed flow
// (Rules.DeleteBySourceFlow in internal/worker/store) is scoped the same way.
package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/model"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrFlowNotFound is returned by Get / Update / Patch / Delete when no row
// matches the queried (tenant_id, name). The admin plane answers 404 NOT_FOUND.
var ErrFlowNotFound = errors.New("flow_spec not found")

// ErrFlowNameTaken is returned by Create when the (tenant_id, name) PK
// already exists. The admin plane answers 409 CONFLICT. It is a within-tenant
// collision only; two tenants may have flows of the same name.
var ErrFlowNameTaken = errors.New("flow_spec name already taken")

// ErrFlowMethodImmutable is returned (wrapped in a *MethodChangedError) by
// Update when the new spec's method differs from the stored one. Handlers
// surface it as 400 VALIDATION_FAILED with issue `immutable`.
var ErrFlowMethodImmutable = errors.New("flow_spec method is immutable")

// MethodChangedError carries the stored and requested methods of a refused
// Update. errors.Is(err, ErrFlowMethodImmutable) holds for it.
type MethodChangedError struct {
	Stored, Requested string
}

func (e *MethodChangedError) Error() string {
	return fmt.Sprintf("%v: stored %q, requested %q", ErrFlowMethodImmutable, e.Stored, e.Requested)
}

// Unwrap returns ErrFlowMethodImmutable.
func (e *MethodChangedError) Unwrap() error { return ErrFlowMethodImmutable }

// ErrGuardTripped is returned (wrapped in a *GuardTrippedError) by Patch and
// Update when the write would switch the flow's action to block while its
// last run ended guard_tripped, and the caller did not force it. Handlers
// surface it as 409 GUARD_TRIPPED. Nothing is written.
var ErrGuardTripped = errors.New("the flow's last run tripped the blast-radius guard")

// GuardTrippedError carries the stored last_error (the guard's reason) of a
// refused go-live. errors.Is(err, ErrGuardTripped) holds for it.
type GuardTrippedError struct {
	LastError string
}

func (e *GuardTrippedError) Error() string {
	if e.LastError == "" {
		return ErrGuardTripped.Error()
	}
	return ErrGuardTripped.Error() + ": " + e.LastError
}

// Unwrap returns ErrGuardTripped.
func (e *GuardTrippedError) Unwrap() error { return ErrGuardTripped }

// FlowPatch is a partial update of one flow: either field may be nil (left
// as it is), but not both. Force lets an action change to block through
// while the last run is guard_tripped.
type FlowPatch struct {
	Enabled *bool
	Action  *rule.Action
	Force   bool
}

// FlowWrite is the outcome of Update or Patch.
type FlowWrite struct {
	// Row is the flow row after the write.
	Row *model.FlowSpecRow
	// ActionChanged reports whether the write changed the stored action.
	ActionChanged bool
	// RulesUpdated is the number of live auto rules of the flow whose action
	// the write rewrote (0 when the action did not change, or every live
	// rule had it already).
	RulesUpdated int64
	// Methods are the distinct methods of those rules, sorted: the
	// tenant:method partitions the caller invalidates after the commit.
	Methods []string
}

// pgUniqueViolation is the Postgres SQLSTATE for unique_violation; checked
// against the underlying *pgconn.PgError so we can translate to ErrFlowNameTaken.
const pgUniqueViolation = "23505"

// FlowSpecStore is the PostgreSQL repository for flow_specs.
type FlowSpecStore struct {
	pool *pgxpool.Pool
}

// NewFlowSpecStore wraps the given pgxpool. Use RuleStore.Pool() to share
// the same pool as the other server stores.
func NewFlowSpecStore(pool *pgxpool.Pool) *FlowSpecStore {
	return &FlowSpecStore{pool: pool}
}

// ListFilter narrows List. Both members are optional: Enabled nil means no
// filter on the enabled state, TenantID "" every tenant. The admin plane's
// list route pages with ListPage instead; List serves the tenant export.
type ListFilter struct {
	// Enabled filters by the enabled column. nil → no filter.
	Enabled *bool
	// TenantID filters by the tenant_id column (indexed). Empty → no filter.
	TenantID string
}

// Create inserts a new flow_specs row for the live tenant tenantID. Returns
// the persisted row (with PG-generated timestamps; `enabled_at` defaults to
// now, the worker's fast first tick). Returns ErrFlowNameTaken on PK
// collision, which is a within-tenant collision only, and ErrTenantNotFound
// when the tenant does not exist or was deleted (the tenant row is locked
// first, so a flow cannot be added to a tenant being deleted).
func (s *FlowSpecStore) Create(ctx context.Context, tenantID, name string, enabled bool, specJSON []byte) (*model.FlowSpecRow, error) {
	var row model.FlowSpecRow
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockLiveTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx,
			`INSERT INTO flow_specs (tenant_id, name, enabled, spec)
			 VALUES ($1, $2, $3, $4)
			 RETURNING tenant_id, name, enabled, spec, created_at, updated_at,
			           last_run_at, last_run_status, last_error, last_run_metrics`,
			tenantID, name, enabled, specJSON,
		).Scan(&row.TenantID, &row.Name, &row.Enabled, &row.Spec, &row.CreatedAt, &row.UpdatedAt,
			&row.LastRunAt, &row.LastRunStatus, &row.LastError, &row.LastRunMetrics)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation {
				return ErrFlowNameTaken
			}
			return fmt.Errorf("insert flow_spec: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// Get returns one row by (tenant_id, name). Returns ErrFlowNotFound when absent.
func (s *FlowSpecStore) Get(ctx context.Context, tenantID, name string) (*model.FlowSpecRow, error) {
	var row model.FlowSpecRow
	err := s.pool.QueryRow(ctx,
		`SELECT tenant_id, name, enabled, spec, created_at, updated_at,
		       last_run_at, last_run_status, last_error, last_run_metrics
		   FROM flow_specs
		  WHERE tenant_id = $1 AND name = $2`,
		tenantID, name,
	).Scan(&row.TenantID, &row.Name, &row.Enabled, &row.Spec, &row.CreatedAt, &row.UpdatedAt,
		&row.LastRunAt, &row.LastRunStatus, &row.LastError, &row.LastRunMetrics)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrFlowNotFound
		}
		return nil, fmt.Errorf("select flow_spec: %w", err)
	}
	return &row, nil
}

// List returns rows matching the filter, ordered by (tenant_id, name). No
// pagination yet (the flow count is operator-driven, expected < 1000 across
// all tenants). The filter combines fields with AND; the `tenant_id` filter
// is an indexed column scan.
func (s *FlowSpecStore) List(ctx context.Context, filter ListFilter) ([]model.FlowSpecRow, error) {
	// Build the WHERE clause dynamically so we don't pay for empty filters.
	where := ""
	args := []any{}
	addClause := func(clause string, arg any) {
		args = append(args, arg)
		placeholder := fmt.Sprintf("$%d", len(args))
		c := clause + placeholder
		if where == "" {
			where = " WHERE " + c
		} else {
			where = where + " AND " + c
		}
	}
	if filter.Enabled != nil {
		addClause("enabled = ", *filter.Enabled)
	}
	if filter.TenantID != "" {
		addClause("tenant_id = ", filter.TenantID)
	}

	query := `SELECT tenant_id, name, enabled, spec, created_at, updated_at,
	                 last_run_at, last_run_status, last_error, last_run_metrics
	            FROM flow_specs` + where + `
	           ORDER BY tenant_id ASC, name ASC`
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list flow_specs: %w", err)
	}
	defer rows.Close()

	var out []model.FlowSpecRow
	for rows.Next() {
		var r model.FlowSpecRow
		if err := rows.Scan(&r.TenantID, &r.Name, &r.Enabled, &r.Spec, &r.CreatedAt, &r.UpdatedAt,
			&r.LastRunAt, &r.LastRunStatus, &r.LastError, &r.LastRunMetrics); err != nil {
			return nil, fmt.Errorf("scan flow_spec: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListPage returns up to limit flows of the tenant in (created_at, name)
// order, the name compared byte for byte (COLLATE "C"), strictly after the
// position when one is given (its ID is the flow name). The admin plane's
// flow list pages through it.
func (s *FlowSpecStore) ListPage(ctx context.Context, tenantID string, after *Position, limit int) ([]model.FlowSpecRow, error) {
	if limit < 1 {
		return nil, fmt.Errorf("list flow_specs: limit must be at least 1 (got %d)", limit)
	}
	var (
		rows pgx.Rows
		err  error
	)
	if after == nil {
		rows, err = s.pool.Query(ctx,
			`SELECT tenant_id, name, enabled, spec, created_at, updated_at,
			        last_run_at, last_run_status, last_error, last_run_metrics
			   FROM flow_specs
			  WHERE tenant_id = $1
			  ORDER BY created_at, name COLLATE "C"
			  LIMIT $2`, tenantID, limit)
	} else {
		rows, err = s.pool.Query(ctx,
			`SELECT tenant_id, name, enabled, spec, created_at, updated_at,
			        last_run_at, last_run_status, last_error, last_run_metrics
			   FROM flow_specs
			  WHERE tenant_id = $1
			    AND (created_at > $2 OR (created_at = $2 AND name COLLATE "C" > $3))
			  ORDER BY created_at, name COLLATE "C"
			  LIMIT $4`, tenantID, after.CreatedAt, after.ID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list flow_specs: %w", err)
	}
	defer rows.Close()
	var out []model.FlowSpecRow
	for rows.Next() {
		var r model.FlowSpecRow
		if err := scanFlowRow(rows, &r); err != nil {
			return nil, fmt.Errorf("scan flow_spec: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// lockedFlow is the part of a flow row a write reads under FOR UPDATE before
// it changes the row.
type lockedFlow struct {
	method, action string
	lastRunStatus  *string
	lastError      *string
}

// lockFlow reads the stored method, action and last run outcome of one flow
// FOR UPDATE inside tx: until the transaction ends, no other write of the
// row and no worker UPSERT (which reads the row FOR SHARE) can run. A
// missing row is ErrFlowNotFound.
func lockFlow(ctx context.Context, tx pgx.Tx, tenantID, name string) (lockedFlow, error) {
	var f lockedFlow
	err := tx.QueryRow(ctx,
		`SELECT COALESCE(spec->>'method', ''), COALESCE(spec->>'action', ''),
		        last_run_status, last_error
		   FROM flow_specs
		  WHERE tenant_id = $1 AND name = $2
		  FOR UPDATE`,
		tenantID, name,
	).Scan(&f.method, &f.action, &f.lastRunStatus, &f.lastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, ErrFlowNotFound
	}
	if err != nil {
		return f, fmt.Errorf("lock flow_spec: %w", err)
	}
	return f, nil
}

// guardGoLive refuses a change of the action to block while the flow's last
// run ended guard_tripped, unless forced.
func (f lockedFlow) guardGoLive(next rule.Action, force bool) error {
	if force || next != rule.ActionBlock || f.lastRunStatus == nil ||
		*f.lastRunStatus != string(runmetrics.RunStatusGuardTripped) {
		return nil
	}
	e := &GuardTrippedError{}
	if f.lastError != nil {
		e.LastError = *f.lastError
	}
	return e
}

// setRulesAction rewrites the action of the flow's live auto rules (same
// tenant and source_flow, not soft-deleted) inside tx, after the flow row:
// the lock order the worker's UPSERT follows too. Rules that already have
// the action are left alone, so the count and the methods are those of the
// rules that changed.
func setRulesAction(ctx context.Context, tx pgx.Tx, tenantID, name string, action rule.Action) (int64, []string, error) {
	rows, err := tx.Query(ctx,
		`UPDATE rules
		    SET action = $1, updated_at = now()
		  WHERE rule_type   = 'auto'
		    AND tenant_id   = $2
		    AND source_flow = $3
		    AND deleted_at IS NULL
		    AND action <> $1
		  RETURNING method`,
		string(action), tenantID, name,
	)
	if err != nil {
		return 0, nil, fmt.Errorf("update the flow's rules: %w", err)
	}
	defer rows.Close()
	var n int64
	seen := map[string]bool{}
	var methods []string
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return 0, nil, fmt.Errorf("update the flow's rules: %w", err)
		}
		n++
		if !seen[m] {
			seen[m] = true
			methods = append(methods, m)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("update the flow's rules: %w", err)
	}
	sort.Strings(methods)
	return n, methods, nil
}

// scanFlowRow scans the RETURNING list every flow write uses.
func scanFlowRow(r pgx.Row, row *model.FlowSpecRow) error {
	return r.Scan(&row.TenantID, &row.Name, &row.Enabled, &row.Spec, &row.CreatedAt, &row.UpdatedAt,
		&row.LastRunAt, &row.LastRunStatus, &row.LastError, &row.LastRunMetrics)
}

// Update replaces the spec + enabled of an existing row (strict UPDATE; PUT
// semantics, not UPSERT — returns ErrFlowNotFound if the row is absent).
// `updated_at` is bumped server-side, and `enabled_at` moves to now when the
// row goes from paused to enabled.
//
// method is fixed at create: in the same transaction the stored spec's method
// is read under FOR UPDATE and compared with specJSON's, and a difference is a
// *MethodChangedError (errors.Is ErrFlowMethodImmutable) with nothing written.
// specJSON is the canonical spec (flowspec.Canonical), so both sides are
// trimmed alike.
//
// When specJSON's action differs from the stored one, Update takes the
// immediate action path of Patch in the same transaction: a change to block
// while the last run is guard_tripped is a *GuardTrippedError unless force,
// and otherwise the flow's live auto rules get the new action right after
// the row. Any other field, priority included, reaches the rules at the
// worker's next UPSERT.
func (s *FlowSpecStore) Update(ctx context.Context, tenantID, name string, enabled bool, specJSON []byte, force bool) (*FlowWrite, error) {
	var next struct {
		Method string      `json:"method"`
		Action rule.Action `json:"action"`
	}
	if err := json.Unmarshal(specJSON, &next); err != nil {
		return nil, fmt.Errorf("update flow_spec: spec is not a JSON object: %w", err)
	}

	w := &FlowWrite{Row: &model.FlowSpecRow{}}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		stored, err := lockFlow(ctx, tx, tenantID, name)
		if err != nil {
			return err
		}
		if stored.method != next.Method {
			return &MethodChangedError{Stored: stored.method, Requested: next.Method}
		}
		w.ActionChanged = stored.action != string(next.Action)
		if w.ActionChanged {
			if err := stored.guardGoLive(next.Action, force); err != nil {
				return err
			}
		}
		if err := scanFlowRow(tx.QueryRow(ctx,
			`UPDATE flow_specs
			    SET enabled = $1, spec = $2::jsonb, updated_at = now(),
			        enabled_at = CASE WHEN $1 AND NOT enabled THEN now() ELSE enabled_at END
			  WHERE tenant_id = $3 AND name = $4
			  RETURNING tenant_id, name, enabled, spec, created_at, updated_at,
			            last_run_at, last_run_status, last_error, last_run_metrics`,
			enabled, specJSON, tenantID, name,
		), w.Row); err != nil {
			return err
		}
		if w.ActionChanged {
			w.RulesUpdated, w.Methods, err = setRulesAction(ctx, tx, tenantID, name, next.Action)
		}
		return err
	})
	if err != nil {
		if errors.Is(err, ErrFlowNotFound) || errors.Is(err, ErrFlowMethodImmutable) || errors.Is(err, ErrGuardTripped) {
			return nil, err
		}
		return nil, fmt.Errorf("update flow_spec: %w", err)
	}
	return w, nil
}

// Patch changes `enabled`, `action` or both: the partial updates the admin
// API allows. `updated_at` is bumped server-side, and `enabled_at` moves to
// now when the row goes from paused to enabled (the worker's fast first
// tick). Returns ErrFlowNotFound on miss.
//
// An action takes effect at once: in one transaction the flow row is locked
// FOR UPDATE, `spec.action` is rewritten, and then the action of the flow's
// live auto rules (rule_type 'auto', same tenant and source_flow, not
// soft-deleted), whether the flow is enabled or paused. The caller publishes
// the returned Methods as tenant:method invalidations after the commit.
// Setting block while the last run is guard_tripped is a *GuardTrippedError
// (errors.Is ErrGuardTripped) with nothing written, unless p.Force; this
// holds even when the stored action is block already (the request is a
// go-live). An action other than block|dry_run_block is refused before any
// statement.
func (s *FlowSpecStore) Patch(ctx context.Context, tenantID, name string, p FlowPatch) (*FlowWrite, error) {
	if p.Enabled == nil && p.Action == nil {
		return nil, errors.New("patch flow_spec: nothing to change")
	}
	var action *string
	if p.Action != nil {
		if err := flowspec.ValidateAction(*p.Action); err != nil {
			return nil, fmt.Errorf("patch flow_spec: %w", err)
		}
		a := string(*p.Action)
		action = &a
	}

	w := &FlowWrite{Row: &model.FlowSpecRow{}}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		stored, err := lockFlow(ctx, tx, tenantID, name)
		if err != nil {
			return err
		}
		if p.Action != nil {
			if err := stored.guardGoLive(*p.Action, p.Force); err != nil {
				return err
			}
			w.ActionChanged = stored.action != *action
		}
		if err := scanFlowRow(tx.QueryRow(ctx,
			`UPDATE flow_specs
			    SET enabled    = COALESCE($1::boolean, enabled),
			        spec       = CASE WHEN $2::text IS NULL THEN spec
			                          ELSE jsonb_set(spec, '{action}', to_jsonb($2::text)) END,
			        updated_at = now(),
			        enabled_at = CASE WHEN COALESCE($1::boolean, enabled) AND NOT enabled
			                          THEN now() ELSE enabled_at END
			  WHERE tenant_id = $3 AND name = $4
			  RETURNING tenant_id, name, enabled, spec, created_at, updated_at,
			            last_run_at, last_run_status, last_error, last_run_metrics`,
			p.Enabled, action, tenantID, name,
		), w.Row); err != nil {
			return err
		}
		if p.Action != nil {
			w.RulesUpdated, w.Methods, err = setRulesAction(ctx, tx, tenantID, name, *p.Action)
		}
		return err
	})
	if err != nil {
		if errors.Is(err, ErrFlowNotFound) || errors.Is(err, ErrGuardTripped) {
			return nil, err
		}
		return nil, fmt.Errorf("patch flow_spec: %w", err)
	}
	return w, nil
}

// Delete is the transactional cascade: the flow's auto-rules (rows
// with `rule_type='auto' AND source_flow=$name AND tenant_id=$tenant_id`)
// are SOFT-DELETED FIRST (UPDATE deleted_at = now()), then the flow_specs
// row itself is hard-deleted. The cascade UPDATE runs regardless of whether
// the flow_specs row exists at the start of the txn — so orphan rules left
// over from a prior worker tick get tombstoned too. The engine read path
// (FetchAllEnabled + FetchByPartition) filters `AND deleted_at IS NULL`,
// so a soft-deleted rule stops affecting verdicts at the next syncer reload.
//
// **Why soft-delete here.** The `rules.deleted_at` column lets
// cascade-deleted auto-rules keep their predicates + source_flow
// attribution for analytics and disputed-verdict forensics. flow_specs
// rows themselves still hard-DELETE — the spec genuinely goes away; only
// the emitted rules become history.
//
// **Cascade scope.** The `AND tenant_id = $2` filter is mandatory: two tenants
// may legally have rules tagged with the same source_flow name, and
// soft-deleting tenant A's flow must NOT touch tenant B's auto-rules. The
// `source_flow` column is plain TEXT with no FK to flow_specs; it does NOT
// inherit the composite-PK semantics. Manual rules are never touched (the
// `rule_type = 'auto'` filter). The `AND deleted_at IS NULL` filter
// prevents double-counting on re-runs (and keeps idempotency: a second
// cascade for the same flow is a no-op).
//
// Returns:
//   - existed: whether a flow_specs row WAS present at the start of the txn.
//     Handler maps existed=false → 404 NOT_FOUND.
//   - autoDeleted: number of `rules` rows soft-deleted by the cascade
//     (UPDATE RowsAffected — counts rows whose deleted_at transitioned
//     from NULL to now()). Useful for logging + the publish-invalidation
//     decision.
//   - err: non-nil only on PG errors.
//
// Caller (handler) is responsible for publishing rule_invalidation AFTER
// this returns — see RuleCache.PublishFullInvalidation.
func (s *FlowSpecStore) Delete(ctx context.Context, tenantID, name string) (existed bool, autoDeleted int64, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Probe with SELECT … FOR UPDATE so concurrent deletes serialise.
		var probeName string
		probeErr := tx.QueryRow(ctx,
			`SELECT name FROM flow_specs
			  WHERE tenant_id = $1 AND name = $2
			  FOR UPDATE`,
			tenantID, name,
		).Scan(&probeName)
		switch {
		case errors.Is(probeErr, pgx.ErrNoRows):
			existed = false
		case probeErr != nil:
			return fmt.Errorf("probe flow_spec: %w", probeErr)
		default:
			existed = true
		}

		// Always cascade. Idempotent — zero rows if nothing matches, or if
		// the cascade ran already (deleted_at IS NULL guard).
		// MUST include tenant_id filter — see method docstring.
		tag, dErr := tx.Exec(ctx,
			`UPDATE rules
			   SET deleted_at = now(),
			       updated_at = now()
			 WHERE rule_type = 'auto'
			   AND source_flow = $1
			   AND tenant_id = $2
			   AND deleted_at IS NULL`,
			name, tenantID,
		)
		if dErr != nil {
			return fmt.Errorf("cascade soft-delete rules: %w", dErr)
		}
		autoDeleted = tag.RowsAffected()

		if existed {
			if _, dErr := tx.Exec(ctx,
				`DELETE FROM flow_specs WHERE tenant_id = $1 AND name = $2`,
				tenantID, name,
			); dErr != nil {
				return fmt.Errorf("delete flow_spec: %w", dErr)
			}
		}
		return nil
	})
	return
}

// Ping is a thin connectivity helper, kept for symmetry with other stores.
// (Currently unused; future health-endpoint extension could call it.)
func (s *FlowSpecStore) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.pool.Ping(ctx)
}

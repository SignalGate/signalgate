package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
)

// Rule store errors.
var (
	// ErrRuleNotFound: no live rule of the tenant has the id (an unknown id,
	// another tenant's rule, a soft-deleted rule and an id that is not a
	// UUID give the same error).
	ErrRuleNotFound = errors.New("rule not found")
	// ErrRuleAutoReadonly: the rule was mined by a flow (rule_type 'auto').
	// The admin plane changes and deletes manual rules only: the flow's next
	// run would overwrite the change.
	ErrRuleAutoReadonly = errors.New("the rule was mined by a flow and is read-only")
	// ErrInvalidRule wraps a manual rule the rule validation refuses (the
	// admin plane checks the same rules first; this is the store's
	// backstop).
	ErrInvalidRule = errors.New("invalid rule")
)

// StoredRule is one row of the rules table as the admin plane reads it: the
// rule and, for a soft-deleted one, when it was deleted.
type StoredRule struct {
	rule.Rule
	DeletedAt *time.Time
}

// ManualRule is the input of RuleAdminStore.Create: an operator's rule.
// Predicates are stored as given (the caller canonicalises them).
type ManualRule struct {
	Method      string
	Predicates  map[string]rule.Predicate
	Action      rule.Action
	Priority    int
	Enabled     bool
	ExpiresAt   *time.Time
	Description string
}

// RulePatch changes the given fields of a live manual rule; at least one is
// set. SetExpiresAt with a nil ExpiresAt removes the expiry.
type RulePatch struct {
	Enabled      *bool
	Priority     *int
	Action       *rule.Action
	SetExpiresAt bool
	ExpiresAt    *time.Time
	Description  *string
}

func (p RulePatch) empty() bool {
	return p.Enabled == nil && p.Priority == nil && p.Action == nil && !p.SetExpiresAt && p.Description == nil
}

// RuleFilter narrows RuleAdminStore.ListPage. Every member is optional; the
// members combine with AND.
type RuleFilter struct {
	// Type is rule.RuleTypeAuto or rule.RuleTypeManual ("" for both).
	Type string
	// Flow is the source flow of auto rules ("" for any).
	Flow string
	// Method is the rule's method ("" for any).
	Method string
	// Active, when set, keeps the rules the engine loads (true: enabled and
	// not expired) or the others (false: paused or expired).
	Active *bool
}

// RuleAdminStore is the admin plane's view of the rules table: it lists a
// tenant's live rules, auto and manual, reads their definitions (soft-deleted
// ones included, for explain), and creates, changes and soft-deletes manual
// rules. Every statement carries the tenant. Auto rules are written only by
// the worker (internal/worker/store).
type RuleAdminStore struct {
	pool *pgxpool.Pool
}

// NewRuleAdminStore wraps the given pgxpool (RuleStore.Pool(), shared with
// the other server stores).
func NewRuleAdminStore(pool *pgxpool.Pool) *RuleAdminStore {
	return &RuleAdminStore{pool: pool}
}

// ruleColumns is the column list every read of the store scans with
// scanStoredRule.
const ruleColumns = `id, rule_type, description, created_at, tenant_id, method,
	       predicates, action, priority, enabled, expiration_time, updated_at,
	       source_flow, deleted_at`

// scanStoredRule scans one row of ruleColumns.
func scanStoredRule(row pgx.Row) (StoredRule, error) {
	var (
		r     StoredRule
		preds []byte
	)
	if err := row.Scan(&r.ID, &r.RuleType, &r.Description, &r.CreatedAt, &r.TenantID, &r.Method,
		&preds, &r.Action, &r.Priority, &r.Enabled, &r.ExpirationTime, &r.UpdatedAt,
		&r.SourceFlow, &r.DeletedAt); err != nil {
		return StoredRule{}, err
	}
	p, err := rule.DecodePredicates(preds)
	if err != nil {
		// The engine drops such a rule at load; the admin plane still shows
		// it, with no predicates, so it can be found and deleted.
		p = map[string]rule.Predicate{}
	}
	r.Predicates = p
	return r, nil
}

// collect scans every row of rows.
func collect(rows pgx.Rows, what string) ([]StoredRule, error) {
	defer rows.Close()
	var out []StoredRule
	for rows.Next() {
		r, err := scanStoredRule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan %s: %w", what, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return out, nil
}

// ruleID returns id in canonical form, false when it is not a UUID (no rule
// has such an id).
func ruleID(id string) (string, bool) {
	u, err := uuid.Parse(id)
	if err != nil || u.String() != id {
		return "", false
	}
	return id, true
}

// Create inserts a manual rule for the live tenant tenantID and returns the
// stored row. The tenant row is locked first (lockLiveTenant), so a rule
// cannot be added to a tenant being deleted: ErrTenantNotFound when the
// tenant does not exist or was deleted. The rule passes the rule validation
// (rule.ValidateRule with the field table's predicate set) or nothing is
// written (ErrInvalidRule).
func (s *RuleAdminStore) Create(ctx context.Context, tenantID string, in ManualRule) (*StoredRule, error) {
	r := rule.Rule{RuleType: rule.RuleTypeManual, TenantID: tenantID, Method: in.Method,
		Predicates: in.Predicates, Action: in.Action, Priority: in.Priority}
	if err := rule.ValidateRule(&r, fields.IsPredicateField); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRule, err)
	}
	preds, err := json.Marshal(in.Predicates)
	if err != nil {
		return nil, fmt.Errorf("%w: predicates: %v", ErrInvalidRule, err)
	}
	var out StoredRule
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockLiveTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		out, err = scanStoredRule(tx.QueryRow(ctx,
			`INSERT INTO rules (tenant_id, method, rule_type, source_flow, description,
			                    predicates, action, priority, enabled, expiration_time)
			 VALUES ($1, $2, 'manual', '', $3, $4::jsonb, $5, $6, $7, $8)
			 RETURNING `+ruleColumns,
			tenantID, in.Method, in.Description, string(preds), string(in.Action), in.Priority, in.Enabled, in.ExpiresAt))
		if err != nil {
			return fmt.Errorf("insert rule: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Get returns one live rule (auto or manual) of the tenant. ErrRuleNotFound
// for an unknown id, another tenant's rule, a soft-deleted rule and an id
// that is not a UUID.
func (s *RuleAdminStore) Get(ctx context.Context, tenantID, id string) (*StoredRule, error) {
	id, ok := ruleID(id)
	if !ok {
		return nil, ErrRuleNotFound
	}
	r, err := scanStoredRule(s.pool.QueryRow(ctx,
		`SELECT `+ruleColumns+`
		   FROM rules
		  WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL`, id, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRuleNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select rule: %w", err)
	}
	return &r, nil
}

// ListPage returns up to limit live rules of the tenant that match f, in
// (created_at, id) order, strictly after the position when one is given.
// Soft-deleted rules are never listed.
func (s *RuleAdminStore) ListPage(ctx context.Context, tenantID string, f RuleFilter, after *Position, limit int) ([]StoredRule, error) {
	if limit < 1 {
		return nil, fmt.Errorf("list rules: limit must be at least 1 (got %d)", limit)
	}
	where := []string{"tenant_id = $1", "deleted_at IS NULL"}
	args := []any{tenantID}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if f.Type != "" {
		where = append(where, "rule_type = "+arg(f.Type))
	}
	if f.Flow != "" {
		where = append(where, "source_flow = "+arg(f.Flow))
	}
	if f.Method != "" {
		where = append(where, "method = "+arg(f.Method))
	}
	if f.Active != nil {
		active := "(enabled AND (expiration_time IS NULL OR expiration_time > now()))"
		if *f.Active {
			where = append(where, active)
		} else {
			where = append(where, "NOT "+active)
		}
	}
	if after != nil {
		afterID, ok := ruleID(after.ID)
		if !ok {
			return nil, fmt.Errorf("list rules: the position's id is not a rule id")
		}
		at := arg(after.CreatedAt)
		where = append(where, "(created_at > "+at+" OR (created_at = "+at+" AND id > "+arg(afterID)+"))")
	}
	query := `SELECT ` + ruleColumns + `
	            FROM rules
	           WHERE ` + strings.Join(where, " AND ") + `
	           ORDER BY created_at, id
	           LIMIT ` + arg(limit)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	return collect(rows, "list rules")
}

// lockManualRule reads the type of one live rule of the tenant FOR UPDATE
// inside tx: ErrRuleNotFound when there is none, ErrRuleAutoReadonly for an
// auto rule.
func lockManualRule(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	var ruleType string
	err := tx.QueryRow(ctx,
		`SELECT rule_type
		   FROM rules
		  WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL
		  FOR UPDATE`, id, tenantID).Scan(&ruleType)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrRuleNotFound
	case err != nil:
		return fmt.Errorf("lock rule: %w", err)
	case ruleType != rule.RuleTypeManual:
		return ErrRuleAutoReadonly
	}
	return nil
}

// Update changes the fields of a live manual rule the patch sets and returns
// the row after the change (updated_at moves to now). ErrRuleNotFound as for
// Get; ErrRuleAutoReadonly for an auto rule, with nothing written. An action
// other than allow, dry_run_block or block is ErrInvalidRule.
func (s *RuleAdminStore) Update(ctx context.Context, tenantID, id string, p RulePatch) (*StoredRule, error) {
	if p.empty() {
		return nil, fmt.Errorf("%w: nothing to change", ErrInvalidRule)
	}
	if p.Action != nil && !p.Action.Valid() {
		return nil, fmt.Errorf("%w: action %q is not one of allow, dry_run_block, block", ErrInvalidRule, *p.Action)
	}
	id, ok := ruleID(id)
	if !ok {
		return nil, ErrRuleNotFound
	}
	var action *string
	if p.Action != nil {
		a := string(*p.Action)
		action = &a
	}
	var out StoredRule
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockManualRule(ctx, tx, tenantID, id); err != nil {
			return err
		}
		var err error
		out, err = scanStoredRule(tx.QueryRow(ctx,
			`UPDATE rules
			    SET enabled         = COALESCE($3::boolean, enabled),
			        priority        = COALESCE($4::integer, priority),
			        action          = COALESCE($5::text, action),
			        expiration_time = CASE WHEN $6::boolean THEN $7::timestamptz ELSE expiration_time END,
			        description     = COALESCE($8::text, description),
			        updated_at      = now()
			  WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL
			  RETURNING `+ruleColumns,
			id, tenantID, p.Enabled, p.Priority, action, p.SetExpiresAt, p.ExpiresAt, p.Description))
		if err != nil {
			return fmt.Errorf("update rule: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete soft-deletes a live manual rule (deleted_at = now) and returns the
// row after the delete. ErrRuleNotFound as for Get; ErrRuleAutoReadonly for
// an auto rule, with nothing written.
func (s *RuleAdminStore) Delete(ctx context.Context, tenantID, id string) (*StoredRule, error) {
	id, ok := ruleID(id)
	if !ok {
		return nil, ErrRuleNotFound
	}
	var out StoredRule
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockManualRule(ctx, tx, tenantID, id); err != nil {
			return err
		}
		var err error
		out, err = scanStoredRule(tx.QueryRow(ctx,
			`UPDATE rules
			    SET deleted_at = now(), updated_at = now()
			  WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL
			  RETURNING `+ruleColumns, id, tenantID))
		if err != nil {
			return fmt.Errorf("soft-delete rule: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Definitions returns the tenant's rules with the given ids, soft-deleted
// ones included (with DeletedAt), in the order of ids; an id that is not a
// UUID, or that no rule of the tenant has, is left out. Explain and evaluate
// use it to show the rules a verdict matched.
func (s *RuleAdminStore) Definitions(ctx context.Context, tenantID string, ids []string) ([]StoredRule, error) {
	var valid []string
	for _, id := range ids {
		if v, ok := ruleID(id); ok {
			valid = append(valid, v)
		}
	}
	if len(valid) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+ruleColumns+`
		   FROM rules
		  WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, tenantID, valid)
	if err != nil {
		return nil, fmt.Errorf("read rule definitions: %w", err)
	}
	found, err := collect(rows, "read rule definitions")
	if err != nil {
		return nil, err
	}
	byID := make(map[string]StoredRule, len(found))
	for _, r := range found {
		byID[r.ID] = r
	}
	out := make([]StoredRule, 0, len(found))
	for _, id := range valid {
		if r, ok := byID[id]; ok {
			out = append(out, r)
			delete(byID, id)
		}
	}
	return out, nil
}

// ListManual returns every live manual rule of the tenant, in (created_at,
// id) order: the rules of a tenant export.
func (s *RuleAdminStore) ListManual(ctx context.Context, tenantID string) ([]StoredRule, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+ruleColumns+`
		   FROM rules
		  WHERE tenant_id = $1 AND rule_type = 'manual' AND deleted_at IS NULL
		  ORDER BY created_at, id`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list manual rules: %w", err)
	}
	return collect(rows, "list manual rules")
}

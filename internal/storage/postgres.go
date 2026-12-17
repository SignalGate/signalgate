package storage

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RuleStore is the PostgreSQL repository for rules.
type RuleStore struct {
	pool *pgxpool.Pool
}

// NewRuleStore creates a new RuleStore and verifies connectivity.
func NewRuleStore(ctx context.Context, dsn string) (*RuleStore, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("create pg pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping pg: %w", err)
	}
	return &RuleStore{pool: pool}, nil
}

// FetchAllEnabled returns all active, non-expired rules: enabled, not
// soft-deleted, and with no expiration time or one in the future.
//
// The column list mirrors rule.Rule field-for-field, including source_flow
// (the flow that emitted the rule; the worker stamps it on every auto-rule).
func (s *RuleStore) FetchAllEnabled(ctx context.Context) ([]rule.Rule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, rule_type, description, created_at, tenant_id, method,
		       predicates, action, priority, enabled, expiration_time, updated_at,
		       source_flow
		FROM rules
		WHERE enabled = true
		  AND deleted_at IS NULL
		  AND (expiration_time IS NULL OR expiration_time > now())
		ORDER BY tenant_id, method
	`)
	if err != nil {
		return nil, fmt.Errorf("query rules: %w", err)
	}
	defer rows.Close()

	return scanRules(rows)
}

// FetchByPartition returns enabled rules for a specific tenant_id and method.
// Column list kept in lockstep with FetchAllEnabled (incl. source_flow).
func (s *RuleStore) FetchByPartition(ctx context.Context, tenantID, method string) ([]rule.Rule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, rule_type, description, created_at, tenant_id, method,
		       predicates, action, priority, enabled, expiration_time, updated_at,
		       source_flow
		FROM rules
		WHERE enabled = true
		  AND deleted_at IS NULL
		  AND tenant_id = $1
		  AND method = $2
		  AND (expiration_time IS NULL OR expiration_time > now())
	`, tenantID, method)
	if err != nil {
		return nil, fmt.Errorf("query rules for %s:%s: %w", tenantID, method, err)
	}
	defer rows.Close()

	return scanRules(rows)
}

// Ping checks PostgreSQL connectivity.
func (s *RuleStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Pool returns the underlying connection pool for sharing with other stores.
func (s *RuleStore) Pool() *pgxpool.Pool {
	return s.pool
}

// Close closes the connection pool.
func (s *RuleStore) Close() {
	s.pool.Close()
}

// scanRules reads the rows of a FetchAllEnabled or FetchByPartition query. A
// row whose predicates column does not decode (rule.DecodePredicates) is
// skipped, logged at WARN and counted in rules_invalid_total{malformed}: one
// unreadable rule must not fail the whole reload and leave the engine on
// stale rules (or none). Everything else about a rule is checked by the
// engine when it builds the partition.
func scanRules(rows pgx.Rows) ([]rule.Rule, error) {
	var rules []rule.Rule
	for rows.Next() {
		var r rule.Rule
		var predicatesJSON []byte
		var expirationTime *time.Time

		err := rows.Scan(
			&r.ID, &r.RuleType, &r.Description, &r.CreatedAt,
			&r.TenantID, &r.Method, &predicatesJSON,
			&r.Action, &r.Priority, &r.Enabled, &expirationTime, &r.UpdatedAt,
			&r.SourceFlow,
		)
		if err != nil {
			return nil, fmt.Errorf("scan rule: %w", err)
		}

		preds, err := rule.DecodePredicates(predicatesJSON)
		if err != nil {
			obs.M.RulesInvalid.Inc(string(rule.ReasonOf(err)))
			slog.Warn("rule dropped at load: its predicates do not decode",
				slog.String("rule_id", r.ID),
				slog.String("tenant_id", r.TenantID),
				slog.String("method", r.Method),
				slog.String("reason", string(rule.ReasonOf(err))),
				slog.String("err", err.Error()),
			)
			continue
		}
		r.Predicates = preds
		r.ExpirationTime = expirationTime
		rules = append(rules, r)
	}

	return rules, rows.Err()
}

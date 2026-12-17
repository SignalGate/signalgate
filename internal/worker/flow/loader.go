package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// FlowLoader is the seam the Orchestrator uses to discover the desired
// set of flows on each reconcile tick.
//
// Production implementation is *PGFlowLoader; tests substitute a fake
// returning a pre-built LoadResult.
type FlowLoader interface {
	Load(ctx context.Context) (LoadResult, error)
}

// LoadResult is one load of the enabled flows: those whose stored spec
// decodes and validates (Specs, defaults applied), and those whose stored
// spec no longer does (Invalid). A flow is in at most one of the two.
type LoadResult struct {
	Specs   []flowspec.FlowSpec
	Invalid []InvalidFlow
}

// InvalidFlow is an enabled flow whose stored spec fails flowspec.Decode or
// Validate, for example because CH_RETENTION_DAYS was lowered below its
// analysis_window. The orchestrator drops it from the desired set (a running
// one is cascaded like a pause), counts it once in
// worker_specs_rejected_total{reason} and marks the row `invalid`.
type InvalidFlow struct {
	Key flowspec.FlowKey
	// Reason is the issue code of the first problem (flowspec.IssueCodes),
	// the `reason` label of the rejected-spec counter.
	Reason string
	Err    error
	// UpdatedAt is the row's updated_at: the status write lands only while
	// the row is unchanged.
	UpdatedAt time.Time
}

// PGFlowLoader reads flow_specs from the shared Postgres instance.
//
// SQL shape:
//
//	SELECT tenant_id, name, spec, updated_at, enabled_at FROM flow_specs WHERE enabled = true ORDER BY tenant_id, name
//
// Each row's `spec` JSONB is decoded through the shared codec (flowspec.Decode,
// which applies the defaults, then Validate with the loader's Limits): the
// server's admin writes run the same two calls with the same Limits, so a spec
// the server stored is loaded unless a deployment setting changed. The row's
// `tenant_id` and `name` columns override whatever may be in the JSONB, so the
// SQL primary key remains the canonical identifier; `updated_at` and
// `enabled_at` are copied into the spec's row metadata. A row that fails is
// returned in LoadResult.Invalid, never the cause of a failed reconcile: one
// bad row must not knock the rest of the flows offline.
type PGFlowLoader struct {
	pool   *pgxpool.Pool
	limits flowspec.Limits
}

// NewPGFlowLoader wires an already-open pgxpool into the loader. The pool
// is shared with store.Rules and store.FlowStatus: same instance, same
// connection budget. limits are the deployment settings of the validation
// (config.Common.FlowLimits()), the same the server's admin writes use.
func NewPGFlowLoader(pool *pgxpool.Pool, limits flowspec.Limits) *PGFlowLoader {
	return &PGFlowLoader{pool: pool, limits: limits}
}

// Load executes the SELECT and returns the decoded, defaulted and validated
// specs of the enabled rows, plus the enabled rows that fail. Paused rows
// (enabled = false) are not returned at all, so the orchestrator cascades
// their runners away.
//
// A query or scan failure is the function's error: the caller
// (Orchestrator.reconcile) treats it as a transient blip and keeps the
// existing runners running.
func (l *PGFlowLoader) Load(ctx context.Context) (LoadResult, error) {
	// flow_specs has PRIMARY KEY (tenant_id, name). Both columns are
	// canonical: the JSONB spec.tenant_id / spec.name are overridden by the
	// row's columns in decodeFlowSpec.
	const q = `
SELECT tenant_id, name, spec, updated_at, enabled_at
  FROM flow_specs
 WHERE enabled = true
 ORDER BY tenant_id, name
`
	loadStart := time.Now()
	rows, err := l.pool.Query(ctx, q)
	if err != nil {
		return LoadResult{}, fmt.Errorf("flow_specs query: %w", err)
	}
	defer rows.Close()

	var out LoadResult
	rowsSeen := 0
	for rows.Next() {
		var (
			tenantID  string
			name      string
			specRaw   []byte
			updatedAt time.Time
			enabledAt time.Time
		)
		if err := rows.Scan(&tenantID, &name, &specRaw, &updatedAt, &enabledAt); err != nil {
			return LoadResult{}, fmt.Errorf("flow_specs scan: %w", err)
		}
		rowsSeen++

		spec, err := decodeFlowSpec(tenantID, name, specRaw, l.limits)
		if err != nil {
			out.Invalid = append(out.Invalid, InvalidFlow{
				Key:       flowspec.FlowKey{TenantID: tenantID, Name: name},
				Reason:    rejectReason(err),
				Err:       err,
				UpdatedAt: updatedAt,
			})
			continue
		}
		// Row metadata, set after decode + Validate (never from the JSONB).
		spec.UpdatedAt = updatedAt
		spec.EnabledAt = enabledAt
		out.Specs = append(out.Specs, spec)
	}
	if err := rows.Err(); err != nil {
		return LoadResult{}, fmt.Errorf("flow_specs rows iter: %w", err)
	}

	slog.Debug("flow.loader: load complete",
		slog.Int("rows_seen", rowsSeen),
		slog.Int("decoded", len(out.Specs)),
		slog.Int("invalid", len(out.Invalid)),
		slog.Int64("duration_ms", time.Since(loadStart).Milliseconds()),
	)
	return out, nil
}

// rejectReason is the rejected-spec counter label of a decode or validation
// error: the first issue's code.
func rejectReason(err error) string {
	if ve, ok := flowspec.AsValidationError(err); ok {
		return ve.Reason()
	}
	return flowspec.IssueInvalid
}

// decodeFlowSpec parses one stored `flow_specs.spec` JSONB blob through the
// shared codec (flowspec.Decode with its defaults, then Validate under
// limits), so the worker accepts exactly the specs the server's admin write
// path accepts.
//
// The row's tenant_id and name columns are canonical: Decode takes them from
// the key and ignores the JSONB's own `name` and `tenant_id`. If the JSONB
// carries a tenant_id that disagrees with the column, a warning is logged and
// the column is trusted. The error texts are the shared codec's (for example
// `analysis_window: must be in (0, 720h0m0s] …`).
//
// On success one DEBUG record carries the full decoded configuration.
func decodeFlowSpec(tenantID, name string, raw []byte, limits flowspec.Limits) (flowspec.FlowSpec, error) {
	spec, err := flowspec.Decode(flowspec.FlowKey{TenantID: tenantID, Name: name}, raw)
	if err != nil {
		return flowspec.FlowSpec{}, err
	}

	// Decode succeeded, so the blob is a JSON object; read its own tenant_id
	// only to report a disagreement with the row's column.
	var embedded struct {
		TenantID string `json:"tenant_id"`
	}
	if json.Unmarshal(raw, &embedded) == nil && embedded.TenantID != "" && embedded.TenantID != tenantID {
		slog.Warn("flow loader: JSONB tenant_id disagrees with row column; trusting column",
			slog.String("column_tenant", tenantID),
			slog.String("jsonb_tenant", embedded.TenantID),
			slog.String("flow", name),
		)
	}

	if err := spec.Validate(limits); err != nil {
		return flowspec.FlowSpec{}, fmt.Errorf("validate: %w", err)
	}

	// Exactly one structured record with the full decoded workflow config of
	// the spec (every field of flowspec.FlowSpec): the per-spec load-time
	// config log used for debugging, distinct from the aggregate
	// rows_seen/decoded/invalid counts the caller emits. It is emitted only
	// after Validate, so a rejected spec's config is never logged.
	slog.Debug("flow.loader: decoded workflow config",
		slog.String("name", spec.Name),
		slog.String("tenant_id", spec.TenantID),
		slog.String("method", spec.Method),
		slog.String("target_method", spec.TargetMethod),
		slog.String("strategy", string(spec.Strategy)),
		slog.Duration("schedule", spec.Schedule),
		slog.Duration("wall_clock_budget", spec.WallClockBudget),
		slog.Any("included_fields", spec.IncludedFields),
		slog.Duration("rule_lifespan", spec.RuleLifespan),
		slog.Duration("analysis_window", spec.AnalysisWindow),
		slog.Float64("conversion_threshold", spec.ConversionThreshold),
		slog.Int("min_num_el_in_group", spec.MinNumElInGroup),
		slog.Int("max_itemset_size", spec.MaxItemsetSize),
		slog.Int("max_divisions_per_field", spec.MaxDivisionsPerField),
		slog.Int("inner_pool_size", spec.InnerPoolSize),
		slog.Int("max_num_rules_flow", spec.MaxNumRulesFlow),
		slog.Float64("max_blocked_fraction", spec.MaxBlockedFraction),
		slog.String("action", string(spec.Action)),
		slog.Int("priority", spec.Priority),
	)
	return spec, nil
}

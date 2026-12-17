package model

import "time"

// FlowSpecRow is a persisted flow_specs row (what FlowSpecStore returns).
// The flow spec itself (FlowSpec, Validate, Decode, Canonical) lives in
// internal/core/flowspec, shared with the worker; the admin plane
// (internal/server/admin) shows the row through its own view. TenantID is
// the primary-key column, not the tenant_id inside Spec.
type FlowSpecRow struct {
	TenantID  string
	Name      string
	Enabled   bool
	Spec      []byte // JSONB bytes: the canonical spec
	CreatedAt time.Time
	UpdatedAt time.Time
	// Run-status fields (nullable), written by the worker after each run.
	// Nil when never run.
	LastRunAt     *time.Time
	LastRunStatus *string
	LastError     *string
	// LastRunMetrics is the opaque `last_run_metrics` JSONB blob (its shape
	// is runmetrics.RunMetrics). Nil when the flow has never had a run that
	// writes metrics.
	LastRunMetrics []byte // JSONB; nil ⇔ NULL
}

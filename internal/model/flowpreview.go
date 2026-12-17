package model

import "time"

// FlowPreviewRow is a `flow_previews` row (FlowPreviewStore.Request and Get):
// the latest preview request of one flow and, once the worker ran it, its
// outcome. The admin plane (internal/server/admin) shows it through its own
// view.
type FlowPreviewRow struct {
	TenantID    string
	Name        string
	RequestedAt time.Time
	Override    []byte // JSONB: the request's partial spec, canonical
	Spec        []byte // JSONB: the canonical spec the pass runs
	Status      string // a preview.Status value
	Result      []byte // JSONB; nil ⇔ NULL (pending or failed)
	Error       *string
	RanAt       *time.Time
}

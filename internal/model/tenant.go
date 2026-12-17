package model

import (
	"time"

	"github.com/SignalGate/signalgate/internal/core/rule"
)

// Tenant is one row of the tenants table (internal/storage TenantStore):
// the namespace of API keys, flows, rules and events. The formats of ID and
// CollectorID are in internal/core/tenant. CollectorID is public: it goes
// into the tenant's collector config. DeletedAt is set once the tenant is
// deleted; a deleted tenant's id and collector id are never handed out
// again.
type Tenant struct {
	ID                    string      `json:"id"`
	Name                  string      `json:"name"`
	CollectorID           string      `json:"collector_id"`
	InvalidEnvelopeAction rule.Action `json:"invalid_envelope_action"`
	CreatedAt             time.Time   `json:"created_at"`
	DeletedAt             *time.Time  `json:"deleted_at,omitempty"`
}

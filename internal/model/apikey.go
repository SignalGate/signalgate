package model

import "time"

// APIKey is one row of the api_keys table: a tenant's data-plane key,
// stored as the SHA-256 hash of the raw key plus a display prefix (its
// first 12 characters). The raw key is never stored; the admin plane shows
// it once, in the answer to the create.
type APIKey struct {
	ID        string     `json:"id"`
	TenantID  string     `json:"tenant_id"`
	Name      string     `json:"name"`
	KeyHash   string     `json:"-"` // never serialised
	Prefix    string     `json:"prefix"`
	Status    string     `json:"status"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

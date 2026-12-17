package dataplane

import (
	"sort"
	"sync"
	"time"
)

// The window of the invalid-envelope share: twelve 5-minute buckets, a
// sliding hour.
const (
	ShareBuckets      = 12
	ShareBucketLength = 5 * time.Minute
	// ShareWindow names the window in the admin status: the counts live in
	// this process's memory, so they start over at every restart.
	ShareWindow = "1h, since boot"
)

// TenantShare is one tenant's /v1/check calls over the window: Total calls,
// Invalid of them with an envelope_error.
type TenantShare struct {
	TenantID string
	Invalid  uint64
	Total    uint64
}

// Share is Invalid / Total, 0 without a call.
func (s TenantShare) Share() float64 {
	if s.Total == 0 {
		return 0
	}
	return float64(s.Invalid) / float64(s.Total)
}

type shareBucket struct {
	slot           int64 // which 5-minute slot since the epoch the counts are of
	invalid, total uint64
}

// EnvelopeShares counts, per tenant, the /v1/check calls with and without
// an envelope_error over a sliding hour, in memory: server-local and reset
// on restart (the admin status says so). It is safe for concurrent use.
type EnvelopeShares struct {
	mu      sync.Mutex
	tenants map[string]*[ShareBuckets]shareBucket
	now     func() time.Time
}

// NewEnvelopeShares returns empty counts on the real clock.
func NewEnvelopeShares() *EnvelopeShares { return newEnvelopeShares(time.Now) }

func newEnvelopeShares(now func() time.Time) *EnvelopeShares {
	return &EnvelopeShares{tenants: map[string]*[ShareBuckets]shareBucket{}, now: now}
}

func slotOf(t time.Time) int64 { return t.Unix() / int64(ShareBucketLength/time.Second) }

// Record counts one /v1/check call of tenant; invalid is true when its
// envelope was missing or did not open.
func (s *EnvelopeShares) Record(tenant string, invalid bool) {
	slot := slotOf(s.now())
	s.mu.Lock()
	defer s.mu.Unlock()
	buckets, ok := s.tenants[tenant]
	if !ok {
		buckets = new([ShareBuckets]shareBucket)
		s.tenants[tenant] = buckets
	}
	b := &buckets[slot%ShareBuckets]
	if b.slot != slot {
		*b = shareBucket{slot: slot}
	}
	b.total++
	if invalid {
		b.invalid++
	}
}

// Of returns one tenant's counts over the window.
func (s *EnvelopeShares) Of(tenant string) TenantShare {
	now := slotOf(s.now())
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sum(tenant, now)
}

// All returns the counts of every tenant with a call in the window, by
// tenant id.
func (s *EnvelopeShares) All() []TenantShare {
	now := slotOf(s.now())
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []TenantShare
	for tenant := range s.tenants {
		if ts := s.sum(tenant, now); ts.Total > 0 {
			out = append(out, ts)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TenantID < out[j].TenantID })
	return out
}

func (s *EnvelopeShares) sum(tenant string, now int64) TenantShare {
	ts := TenantShare{TenantID: tenant}
	buckets, ok := s.tenants[tenant]
	if !ok {
		return ts
	}
	for _, b := range buckets {
		if b.total > 0 && b.slot > now-ShareBuckets && b.slot <= now {
			ts.Invalid += b.invalid
			ts.Total += b.total
		}
	}
	return ts
}

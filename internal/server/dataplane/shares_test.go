package dataplane

import (
	"sync"
	"testing"
	"time"
)

// TestEnvelopeShares_SlidingHour: the counts cover the twelve 5-minute
// buckets up to now: a bucket older than an hour drops out, a reused bucket
// starts from zero, tenants are apart, and a tenant without a call in the
// window is not listed.
func TestEnvelopeShares_SlidingHour(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	s := newEnvelopeShares(clock)
	s.Record("acme", true)
	s.Record("acme", false)
	s.Record("globex", false)
	if got := s.Of("acme"); got.Invalid != 1 || got.Total != 2 || got.Share() != 0.5 {
		t.Fatalf("acme %+v share %v", got, got.Share())
	}
	if got := s.Of("nobody"); got.Total != 0 || got.Share() != 0 {
		t.Errorf("an unknown tenant: %+v", got)
	}

	now = now.Add(55 * time.Minute) // the first bucket is still in the hour
	s.Record("acme", true)
	if got := s.Of("acme"); got.Invalid != 2 || got.Total != 3 {
		t.Errorf("55 minutes later: %+v, want 2 of 3", got)
	}
	now = now.Add(5 * time.Minute) // an hour after the first calls: their bucket is out and reused
	if got := s.Of("acme"); got.Invalid != 1 || got.Total != 1 {
		t.Errorf("an hour later: %+v, want the last call only", got)
	}
	s.Record("acme", false) // the same bucket index as the first calls: starts over
	if got := s.Of("acme"); got.Invalid != 1 || got.Total != 2 {
		t.Errorf("after reuse: %+v, want 1 of 2", got)
	}
	all := s.All()
	if len(all) != 1 || all[0].TenantID != "acme" {
		t.Errorf("All = %+v, want acme only (globex has no call in the hour)", all)
	}
	now = now.Add(2 * time.Hour)
	if all := s.All(); len(all) != 0 {
		t.Errorf("All after two idle hours = %+v", all)
	}
}

// TestEnvelopeShares_Concurrent: Record and the reads are safe together.
func TestEnvelopeShares_Concurrent(t *testing.T) {
	s := NewEnvelopeShares()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				s.Record("t", j%2 == 0)
				_ = s.Of("t")
				_ = s.All()
			}
		}(i)
	}
	wg.Wait()
	if got := s.Of("t"); got.Total != 4000 || got.Invalid != 2000 {
		t.Errorf("%+v, want 2000 of 4000", got)
	}
}

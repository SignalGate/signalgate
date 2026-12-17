package dataplane

import (
	"maps"
	"sync"
	"testing"
	"time"
)

// TestCollectorRequests_SlidingDay: the counts cover the 24 one-hour
// buckets up to now: a request from 23 hours ago counts and one from 25
// hours ago does not; a reused bucket starts from zero; labels are apart,
// and a label without a request in the window is not listed.
func TestCollectorRequests_SlidingDay(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 30, 0, 0, time.UTC)
	at := now
	c := newCollectorRequests(func() time.Time { return at })

	at = now.Add(-25 * time.Hour)
	c.Record("0.1.0")
	at = now.Add(-23 * time.Hour)
	c.Record("0.1.0")
	c.Record("0.0.9")
	at = now
	c.Record("latest")
	c.Record("0.1.0")
	want := map[string]uint64{"0.1.0": 2, "0.0.9": 1, "latest": 1}
	if got := c.Last24h(); !maps.Equal(got, want) {
		t.Fatalf("Last24h = %v, want %v (the request from 25h ago left out, the one from 23h ago in)", got, want)
	}

	// An hour and a minute later the 23-hour-old bucket is out of the day.
	at = now.Add(61 * time.Minute)
	if got := c.Last24h(); !maps.Equal(got, map[string]uint64{"0.1.0": 1, "latest": 1}) {
		t.Errorf("an hour later: %v", got)
	}
	// The bucket index of the 25-hour-old request is reused from zero.
	at = now.Add(-25 * time.Hour).Add(24 * time.Hour)
	c.Record("latest")
	at = now
	if got := c.Last24h(); !maps.Equal(got, map[string]uint64{"0.1.0": 2, "0.0.9": 1, "latest": 2}) {
		t.Errorf("after reuse: %v, want the old request's bucket started over", got)
	}
	at = now.Add(48 * time.Hour)
	if got := c.Last24h(); len(got) != 0 {
		t.Errorf("after two idle days: %v", got)
	}
}

// TestCollectorRequests_Concurrent: Record and Last24h are safe together.
func TestCollectorRequests_Concurrent(t *testing.T) {
	c := NewCollectorRequests()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				c.Record("0.1.0")
				_ = c.Last24h()
			}
		}()
	}
	wg.Wait()
	if got := c.Last24h()["0.1.0"]; got != 4000 {
		t.Errorf("0.1.0 = %d, want 4000", got)
	}
}

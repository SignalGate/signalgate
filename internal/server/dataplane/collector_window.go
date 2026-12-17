package dataplane

import (
	"sync"
	"time"
)

// The window of the collector requests: twenty-four 1-hour buckets, a
// sliding day.
const (
	CollectorBuckets      = 24
	CollectorBucketLength = time.Hour
	// CollectorWindow names the window in the admin status: the counts
	// live in this process's memory, so they start over at every restart.
	CollectorWindow = "24h, since boot"
	// LatestLabel is the version label of the unversioned alias
	// (/v1/collector.js).
	LatestLabel = "latest"
)

type collectorBucket struct {
	slot   int64 // which hour since the epoch the counts are of
	counts map[string]uint64
}

// CollectorRequests counts the collector scripts the data plane served
// over a sliding day, by the version label collector_requests_total uses
// (the build's release version, the previous-minor slot's version, or
// "latest" for the unversioned alias), in memory: server-local and reset
// on restart (the admin status says so). The label set is bounded by what
// the binary carries, as the counter's is. It is safe for concurrent use.
type CollectorRequests struct {
	mu      sync.Mutex
	buckets [CollectorBuckets]collectorBucket
	now     func() time.Time
}

// NewCollectorRequests returns empty counts on the real clock.
func NewCollectorRequests() *CollectorRequests { return newCollectorRequests(time.Now) }

func newCollectorRequests(now func() time.Time) *CollectorRequests {
	return &CollectorRequests{now: now}
}

func hourOf(t time.Time) int64 { return t.Unix() / int64(CollectorBucketLength/time.Second) }

// Record counts one served script of the version label.
func (c *CollectorRequests) Record(label string) {
	slot := hourOf(c.now())
	c.mu.Lock()
	defer c.mu.Unlock()
	b := &c.buckets[slot%CollectorBuckets]
	if b.slot != slot || b.counts == nil {
		*b = collectorBucket{slot: slot, counts: map[string]uint64{}}
	}
	b.counts[label]++
}

// Last24h returns the scripts served per version label over the window:
// the current hour and the 23 before it. A label without a request in the
// window is not listed.
func (c *CollectorRequests) Last24h() map[string]uint64 {
	now := hourOf(c.now())
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]uint64{}
	for _, b := range c.buckets {
		if b.slot > now-CollectorBuckets && b.slot <= now {
			for label, n := range b.counts {
				out[label] += n
			}
		}
	}
	return out
}

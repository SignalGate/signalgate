package flow

import (
	"context"
	"sync"
)

// DefaultMaxConcurrentMines is the number of mine slots of an Orchestrator
// built without WithMineSlots (the MAX_CONCURRENT_MINES default).
const DefaultMaxConcurrentMines = 2

// MineSlots is the process-wide bound on mining runs in flight
// (MAX_CONCURRENT_MINES). Every runner of an Orchestrator shares one
// MineSlots, and so will the preview jobs: a run takes a slot before its
// strategy starts and gives it back as soon as the strategy returns, before
// it saves anything.
//
// Without it every flow's runners mine at once, all of them on the one
// ClickHouse pool and in the one heap, which is how a burst of runs
// exhausts both. With it, the ECLAT row cap (MAX_DATASET_ROWS) bounds the
// worker's mining memory: at most MAX_CONCURRENT_MINES loads are resident
// at a time.
//
// A run that finds every slot taken waits for one, in arrival order (the
// channel's queue of blocked senders is first in, first out). The wait does
// not count against the run's wall_clock_budget: the budget starts when the
// slot is taken, so a cheap run queued behind a long one still gets its
// whole budget. A runner whose context ends while it waits returns without
// mining.
type MineSlots struct {
	sem chan struct{}
}

// NewMineSlots returns n slots (at least 1).
func NewMineSlots(n int) *MineSlots {
	if n < 1 {
		n = 1
	}
	return &MineSlots{sem: make(chan struct{}, n)}
}

// Acquire takes a slot, waiting until one is free or ctx ends. It returns
// the function that gives the slot back (safe to call more than once), or
// ctx's error when ctx ended first; a ctx that has already ended never takes
// a slot.
func (s *MineSlots) Acquire(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var once sync.Once
	return func() { once.Do(func() { <-s.sem }) }, nil
}

// InFlight returns the number of slots taken now (the in-flight mines
// gauge).
func (s *MineSlots) InFlight() int { return len(s.sem) }

// Capacity returns the number of slots.
func (s *MineSlots) Capacity() int { return cap(s.sem) }

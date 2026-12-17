package eclat

import (
	"context"
	"log/slog"
	"runtime"
	"sync"
	"time"

	"github.com/RoaringBitmap/roaring"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// pool drives the inner-pool worker fan-out (the second level of
// parallelism, inside one flow's run). A pool services exactly one
// Miner.Run.
//
// Concurrency model
// -----------------
// The candidate set is an unbounded slice protected by a Mutex + Cond,
// used as a LIFO stack (push to tail, pop from tail) for depth-first
// search. We deliberately do NOT use a buffered channel here — workers
// push child candidates back onto the stack, and a bounded channel would
// deadlock the moment all workers try to push at once with no consumer
// slack.
//
// The pop-or-finish decision is made under the lock: if the stack is
// empty AND no worker is currently processing, the pool is done. Workers
// woken by the broadcast see `stopped=true` and return.
//
// Push-side gating
// ----------------
// `push` checks `c.TIDs.GetCardinality() ≥ MinNumElInGroup` before
// taking the lock. Below-threshold candidates never enter the stack and
// never reach `process()`. The seed loop in miner.go and the child loop
// in `process()` both call `push`, so seeds and children are filtered
// uniformly: a group smaller than min_num_el_in_group is never evaluated, so
// it can neither emit a rule nor be extended.
type pool struct {
	mu       sync.Mutex
	cond     *sync.Cond
	stack    []*Candidate // LIFO — depth-first exploration
	inflight int          // popped but not yet processed
	stopped  bool         // set by ctx cancel, max-rules hit, or natural drain

	rulesMu       sync.Mutex
	rules         []rule.Rule
	stats         []strategy.RuleStats // cluster size and conversion of every appended rule, parallel to rules (the preview's candidate stats)
	emittedItems  [][]Item             // itemsets of every genuinely-appended rule, parallel to rules — supports the emit-time superset guard
	blockedTIDs   *roaring.Bitmap      // OR-union of every emitted candidate's TIDs (the exact "matched by ≥1 emitted rule" set)
	invalidLogged bool                 // the first unbuildable candidate of the run was logged (under rulesMu)

	spec       flowspec.FlowSpec
	idx        *invertedIndex
	converters *roaring.Bitmap
	fields     []string  // kept fields, sorted ascending
	now        time.Time // captured at run start; basis for every rule's ExpirationTime
}

func newPool(spec flowspec.FlowSpec, idx *invertedIndex, converters *roaring.Bitmap, fields []string, now time.Time) *pool {
	p := &pool{
		spec:        spec,
		idx:         idx,
		converters:  converters,
		fields:      fields,
		now:         now,
		blockedTIDs: roaring.New(),
	}
	p.cond = sync.NewCond(&p.mu)
	return p
}

// pushResult disambiguates the three reasons a push can decline:
// accepted, rejected because the candidate is too small, or rejected
// because the pool has been stopped (cap hit / ctx cancelled). The seed
// loop in miner.go uses this to decide whether to continue iterating
// (`tooSmall` → keep seeding) or break out entirely (`poolStopped`).
type pushResult int

const (
	pushAccepted            pushResult = iota
	pushRejectedTooSmall               // candidate's |TIDs| < MinNumElInGroup
	pushRejectedPoolStopped            // pool has been stopped
)

// push checks the candidate's TID list cardinality against
// MinNumElInGroup and either pushes it onto the stack, rejects it (too
// small), or rejects it (pool already stopped). Non-blocking.
func (p *pool) push(c *Candidate) pushResult {
	if c.TIDs.GetCardinality() < uint64(p.spec.MinNumElInGroup) {
		obs.M.CandidatesPruned.Add(1, p.spec.TenantID, p.spec.Name, "below_min_at_enqueue")
		return pushRejectedTooSmall
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return pushRejectedPoolStopped
	}
	p.stack = append(p.stack, c)
	p.cond.Signal()
	return pushAccepted
}

// pop blocks until a candidate is available, the pool drains naturally
// (stack empty AND no inflight work), or stop is called.
//
// On a successful pop, inflight is incremented; the caller MUST call
// doneProcessing exactly once.
func (p *pool) pop() (*Candidate, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		if p.stopped {
			return nil, false
		}
		if n := len(p.stack); n > 0 {
			// LIFO: depth-first exploration. Saves memory because
			// long descendant chains finish before siblings start.
			c := p.stack[n-1]
			p.stack = p.stack[:n-1]
			p.inflight++
			return c, true
		}
		if p.inflight == 0 {
			// Natural completion: no work left, no work in progress.
			p.stopped = true
			p.cond.Broadcast()
			return nil, false
		}
		p.cond.Wait()
	}
}

// doneProcessing must be called after every successful pop (paired).
func (p *pool) doneProcessing() {
	p.mu.Lock()
	p.inflight--
	if p.inflight == 0 && len(p.stack) == 0 {
		p.cond.Broadcast()
	}
	p.mu.Unlock()
}

// stop unblocks all waiters and prevents future pushes. Idempotent.
func (p *pool) stop() {
	p.mu.Lock()
	if !p.stopped {
		p.stopped = true
		p.cond.Broadcast()
	}
	p.mu.Unlock()
}

// emitResult disambiguates the four outcomes of an emit attempt:
// genuinely appended, rejected because the itemset is a set-superset of an
// already-emitted rule's itemset, rejected because MaxNumRulesFlow was
// reached, or rejected because no valid rule can be built from it. process()
// maps each to different control flow — critically, a superset reject is
// NOT a cap-stop: the pool keeps running and the reject does not consume
// cap budget (see the cross-branch superset tests in superset_prune_test.go).
type emitResult int

const (
	emitAccepted         emitResult = iota
	emitRejectedSuperset            // itemset ⊇ an already-emitted rule's itemset; not appended, cap untouched, pool NOT stopped
	emitRejectedCapped              // MaxNumRulesFlow reached; not appended, pool stopped
	emitRejectedInvalid             // candidateToRule failed (an `in` value FormatInValues refuses); not appended, cap untouched, pool NOT stopped
)

// emit attempts to append a rule for candidate c. The superset check and
// the cap check + append all happen under the SAME rulesMu critical
// section — atomic check+append, no race window between two workers
// racing a subset/superset pair.
//
// Order: superset check runs BEFORE the cap check, so a superset reject
// never consumes a cap slot — this is what keeps redundant supersets from
// starving the cap (superset_prune_test.go).
func (p *pool) emit(c *Candidate) emitResult {
	p.rulesMu.Lock()
	defer p.rulesMu.Unlock()

	if p.isSupersetOfEmittedLocked(c.Items) {
		// Cost note: O(emitted × itemset-size) merge-walk per emit attempt.
		// Bounded by MaxNumRulesFlow × MaxItemsetSize — fine for the
		// low-thousands cap this guards.
		obs.M.CandidatesPruned.Add(1, p.spec.TenantID, p.spec.Name, "superset_of_emitted")
		return emitRejectedSuperset
	}

	if len(p.rules) >= p.spec.MaxNumRulesFlow {
		// Cap reached. Stop the pool so other workers exit promptly.
		go p.stop()
		obs.M.CandidatesPruned.Add(1, p.spec.TenantID, p.spec.Name, "max_rules_hit")
		// INFO not WARN: hitting the cap is a configuration signal, not a
		// failure. Operator may want to raise max_num_rules_flow; in-flight
		// workers will finish current candidate, so we may emit a few more
		// than the cap (bounded by InnerPoolSize - 1).
		slog.Info("eclat.pool: max_num_rules_flow cap hit, stopping search",
			slog.String("tenant_id", p.spec.TenantID),
			slog.String("flow", p.spec.Name),
			slog.Int("cap", p.spec.MaxNumRulesFlow),
			slog.Int("emitted_so_far", len(p.rules)),
		)
		return emitRejectedCapped
	}
	rl, err := candidateToRule(c, p.idx, p.spec, p.now)
	if err != nil {
		// Only a raw value that is not valid UTF-8 gets here (the server
		// never stores one, so no event could match it). Dropping the
		// candidate whole keeps the rule from matching on fewer fields;
		// its TIDs are not counted as blocked. Logged once per run.
		obs.M.CandidatesPruned.Add(1, p.spec.TenantID, p.spec.Name, "invalid_predicate")
		if !p.invalidLogged {
			p.invalidLogged = true
			slog.Warn("eclat.pool: dropping a candidate with no valid rule",
				slog.String("tenant_id", p.spec.TenantID),
				slog.String("flow", p.spec.Name),
				slog.String("candidate", c.Key()),
				slog.String("err", err.Error()),
			)
		}
		return emitRejectedInvalid
	}
	p.rules = append(p.rules, rl)
	p.stats = append(p.stats, strategy.NewRuleStats(
		int64(c.TIDs.GetCardinality()), int64(c.TIDs.AndCardinality(p.converters))))
	p.emittedItems = append(p.emittedItems, c.Items)
	// Accumulate the exact "matched by ≥1 emitted rule" set. We OR
	// here — on the APPENDED (non-capped, non-superset-rejected) path,
	// under the rulesMu lock already held — so blockedTIDs stays in
	// lockstep with p.rules. Every genuinely-emitted candidate's subtree is
	// pruned by subsumption pruning (see process), AND every cross-branch
	// set-superset of an already-emitted candidate is rejected by the guard
	// above before it can reach this line — so this union equals the union
	// over the final (post-dedup) rule set. Compute survivor conversion
	// from blockedTIDs directly, do NOT recompute from the deduped slice.
	p.blockedTIDs.Or(c.TIDs)
	obs.M.RulesEmitted.Add(1, p.spec.TenantID, p.spec.Name)
	return emitAccepted
}

// isSupersetOfEmittedLocked reports whether items is a set-superset
// (proper or improper) of any already-emitted rule's itemset. MUST be
// called with rulesMu held.
//
// Both items and each entry in p.emittedItems are sorted ascending by
// (Field, Operator, Value) — the Candidate.Items invariant (model/candidate.go)
// — so the subset check is a single O(n+m) merge-walk per comparison
// rather than an O(n*m) nested scan.
func (p *pool) isSupersetOfEmittedLocked(items []Item) bool {
	for _, emitted := range p.emittedItems {
		if len(emitted) > len(items) {
			continue // emitted can't be a subset of a shorter itemset
		}
		if itemsSubsetOf(emitted, items) {
			return true
		}
	}
	return false
}

// itemsSubsetOf reports whether every item in `small` also appears in
// `big`, given both are sorted ascending by (Field, Operator, Value).
// Merge-walk: O(len(small)+len(big)).
func itemsSubsetOf(small, big []Item) bool {
	i, j := 0, 0
	for i < len(small) && j < len(big) {
		switch {
		case small[i] == big[j]:
			i++
			j++
		case big[j].LessThan(small[i]):
			j++
		default:
			// big[j] is lex-greater than small[i] → small[i] can never be
			// found later in big (both sorted ascending).
			return false
		}
	}
	return i == len(small)
}

// run spawns min(InnerPoolSize, GOMAXPROCS) workers and a context-watchdog.
// Blocks until every worker has returned (stack drained, max-rules hit, or
// ctx cancelled).
func (p *pool) run(ctx context.Context) {
	// Watchdog: ctx.Done unblocks all waiters via stop().
	watchdogDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			p.stop()
		case <-watchdogDone:
		}
	}()
	defer close(watchdogDone)

	// Clamp the fan-out to the CPUs actually available. The search is
	// CPU-bound (bitmap intersections) — on a 1-vCPU container an
	// InnerPoolSize of 16 buys zero extra parallelism and costs a 16-wide
	// LIFO frontier (16 in-flight candidates each holding child bitmaps)
	// plus scheduler churn, which raises peak memory. Since Go 1.25 the
	// runtime sets GOMAXPROCS from the cgroup CPU limit, so the clamp is a
	// no-op on adequately-sized hosts and only bites where the extra workers
	// were pure overhead.
	workers := p.spec.InnerPoolSize
	if n := runtime.GOMAXPROCS(0); workers > n {
		workers = n
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.workerLoop()
		}()
	}
	wg.Wait()
}

func (p *pool) workerLoop() {
	// DEBUG worker lifecycle only — internal process() runs at MHz so it
	// must NOT log per-candidate. Worker-level enter/exit is bounded by
	// InnerPoolSize (default 8) so log volume stays tiny.
	slog.Debug("eclat.pool: worker started",
		slog.String("tenant_id", p.spec.TenantID),
		slog.String("flow", p.spec.Name),
	)
	processed := 0
	for {
		c, ok := p.pop()
		if !ok {
			slog.Debug("eclat.pool: worker stopped",
				slog.String("tenant_id", p.spec.TenantID),
				slog.String("flow", p.spec.Name),
				slog.Int("processed", processed),
			)
			return
		}
		p.process(c)
		p.doneProcessing()
		processed++
	}
}

// process is the per-candidate evaluation: compute conversion → maybe
// emit rule → maybe extend.
//
// Subsumption pruning
// -------------------
// When conversion falls below the threshold we've found a fraud cluster
// — its users get blocked by the rule we emit. Descendants of this
// candidate have TIDs ⊂ this.TIDs, so they cover only subsets of users
// we already block. Drilling deeper into the subtree just produces
// strict-superset rules with zero added enforcement value. So we stop.
// (Load-bearing assumption: action is constant per FlowSpec, so a
// descendant's rule would carry the same action as this one.)
//
// Subsumption pruning alone only prunes a candidate's CANONICAL subtree —
// supersets formed by appending lex-LATER items. A set-superset that
// interleaves a lex-EARLIER field is reached via a sibling branch and is
// neither pruned nor rejected by subsumption pruning alone. emit()'s
// superset guard closes that gap: a candidate whose itemset is a
// set-superset of an already-emitted rule is rejected (not appended, cap
// budget untouched, pool NOT stopped) and — same rationale as subsumption
// pruning — its subtree is stopped here too, since every descendant is
// itself a superset-of-emitted and would add zero enforcement value.
//
// Min-size gating happens at push — any candidate that reached
// process() is already above the MinNumElInGroup threshold.
func (p *pool) process(c *Candidate) {
	obs.M.CandidatesProcessed.Add(1, p.spec.TenantID, p.spec.Name)

	numElInGroup := c.TIDs.GetCardinality()
	if numElInGroup == 0 {
		return // defensive; with the push-side gate this should be unreachable
	}

	// (a) Always evaluate conversion. AndCardinality computes |A ∩ B|
	//     without materialising the intersection bitmap.
	convCount := c.TIDs.AndCardinality(p.converters)
	conv := float64(convCount) / (float64(numElInGroup) - float64(convCount))
	if conv < p.spec.ConversionThreshold {
		switch p.emit(c) {
		case emitAccepted:
			obs.M.CandidatesPruned.Add(1, p.spec.TenantID, p.spec.Name, "subsumed_by_parent")
			return // subsumption pruning: don't explore subtree
		case emitRejectedSuperset:
			// Not appended, cap untouched, pool NOT stopped (counter already
			// incremented inside emit()). Still stop this subtree: every
			// descendant is itself a superset-of-emitted, so drilling deeper
			// can't recover a minimal rule.
			return
		case emitRejectedCapped:
			return // max_num_rules_flow reached → pool stopped
		case emitRejectedInvalid:
			// Every descendant keeps the item that has no valid rule, so
			// none can emit either.
			return
		}
		return
	}

	// (b) No rule emitted at this candidate. Decide whether to extend.
	//     Only the depth cap remains here; min-size is enforced upstream
	//     at push time.
	if c.Size() >= p.spec.MaxItemsetSize {
		obs.M.CandidatesPruned.Add(1, p.spec.TenantID, p.spec.Name, "max_itemset_size")
		return
	}

	p.generateChildren(c)
}

// generateChildren walks every kept (field, bucket-label) and, for each
// pair that is strictly greater than the candidate's last predicate (lex
// order on Field, Operator, Value), forms the child candidate and tries
// to push it. The child's TID list is the intersection of the parent's
// with the (field, bucket-label) bitmap; empty intersections are skipped
// at the bitmap level (no push).
//
// The strictly-greater rule guarantees every itemset has exactly one
// canonical generation path → no duplicate exploration.
func (p *pool) generateChildren(c *Candidate) {
	last, hasLast := c.LastPredicate()
	for _, f := range p.fields {
		for _, vb := range p.idx.values(f) {
			candidateItem := itemFor(f, vb.value)
			if hasLast && !last.LessThan(candidateItem) {
				continue
			}
			childTIDs := roaring.And(c.TIDs, vb.bitmap)
			if childTIDs.IsEmpty() {
				continue
			}
			items := make([]Item, len(c.Items)+1)
			copy(items, c.Items)
			items[len(c.Items)] = candidateItem
			child := &Candidate{Items: items, TIDs: childTIDs}
			res := p.push(child)
			if res == pushRejectedPoolStopped {
				return
			}
			// pushRejectedTooSmall is silent here — counter incremented
			// inside push. We just keep iterating siblings.
		}
	}
}

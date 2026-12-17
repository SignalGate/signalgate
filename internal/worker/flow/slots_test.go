package flow

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// TestMineSlots_AcquireAndRelease: n slots can be taken at once, the next
// Acquire waits until one is given back, and giving a slot back twice frees
// it only once.
func TestMineSlots_AcquireAndRelease(t *testing.T) {
	s := NewMineSlots(2)
	require.Equal(t, 2, s.Capacity())

	r1, err := s.Acquire(context.Background())
	require.NoError(t, err)
	r2, err := s.Acquire(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, s.InFlight())

	got := make(chan func(), 1)
	go func() {
		r3, err := s.Acquire(context.Background())
		if err == nil {
			got <- r3
		}
	}()
	select {
	case <-got:
		t.Fatal("a third Acquire must wait while both slots are taken")
	case <-time.After(50 * time.Millisecond):
	}

	r1()
	r1() // a second call must not free a second slot
	var r3 func()
	select {
	case r3 = <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("the waiting Acquire must get the slot given back")
	}
	assert.Equal(t, 2, s.InFlight(), "r1 freed one slot once, r3 took it")

	r2()
	r3()
	assert.Equal(t, 0, s.InFlight())
}

// TestMineSlots_AcquireStopsWhenContextEnds: a wait ends with the context's
// error, and a context that has already ended never takes a slot, even a
// free one.
func TestMineSlots_AcquireStopsWhenContextEnds(t *testing.T) {
	s := NewMineSlots(1)
	held, err := s.Acquire(context.Background())
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err = s.Acquire(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, 1, s.InFlight())

	held()
	done, cancelDone := context.WithCancel(context.Background())
	cancelDone()
	_, err = s.Acquire(done)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 0, s.InFlight(), "an ended context takes no slot")
}

// TestNewMineSlots_AtLeastOne: a non-positive count still gives one slot, so
// a bad value can never stop every run.
func TestNewMineSlots_AtLeastOne(t *testing.T) {
	assert.Equal(t, 1, NewMineSlots(0).Capacity())
	assert.Equal(t, 1, NewMineSlots(-3).Capacity())
	assert.Equal(t, 5, NewMineSlots(5).Capacity())
}

// deadlineStrategy records the deadline of each Run's context and how many
// mine slots were taken while it ran.
type deadlineStrategy struct {
	slots *MineSlots
	mu    sync.Mutex
	runs  []deadlineRun
}

type deadlineRun struct {
	deadline time.Time
	inFlight int
}

func (d *deadlineStrategy) Run(ctx context.Context, _ flowspec.FlowSpec) (strategy.RunResult, error) {
	dl, _ := ctx.Deadline()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.runs = append(d.runs, deadlineRun{deadline: dl, inFlight: d.slots.InFlight()})
	return strategy.RunResult{Rules: []rule.Rule{{TenantID: "acme", Method: "login", RuleType: "auto"}}}, nil
}

func (d *deadlineStrategy) Runs() []deadlineRun {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]deadlineRun(nil), d.runs...)
}

// slotProbeRules records how many mine slots were taken when the runner
// saved its rules.
type slotProbeRules struct {
	fakeRules
	slots    *MineSlots
	mu       sync.Mutex
	inFlight []int
}

func (p *slotProbeRules) UpsertAutoRules(ctx context.Context, spec flowspec.FlowSpec, rules []rule.Rule) error {
	p.mu.Lock()
	p.inFlight = append(p.inFlight, p.slots.InFlight())
	p.mu.Unlock()
	return p.fakeRules.UpsertAutoRules(ctx, spec, rules)
}

func (p *slotProbeRules) InFlightAtSave() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]int(nil), p.inFlight...)
}

// TestRunner_WaitsForAMineSlot: a tick that finds every slot taken waits
// without mining; once a slot is free it mines holding that slot, its
// wall_clock_budget starts only then (the wait does not count against it),
// and it gives the slot back before it saves.
func TestRunner_WaitsForAMineSlot(t *testing.T) {
	slots := NewMineSlots(1)
	strat := &deadlineStrategy{slots: slots}
	rw := &slotProbeRules{slots: slots}
	spec := validFlowSpec("waits_for_slot", flowspec.StrategyEclat) // 1s budget
	r := NewRunner(spec, strat, rw, &fakeNotifier{}, &fakeStatusWriter{})
	r.slots = slots

	held, err := slots.Acquire(context.Background())
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.tick(context.Background(), discardLogger())
	}()

	time.Sleep(300 * time.Millisecond)
	require.Empty(t, strat.Runs(), "no mining while every slot is taken")

	releasedAt := time.Now()
	held()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tick must run once the slot is free")
	}

	runs := strat.Runs()
	require.Len(t, runs, 1)
	assert.Equal(t, 1, runs[0].inFlight, "the strategy runs holding the slot")
	assert.False(t, runs[0].deadline.Before(releasedAt.Add(spec.WallClockBudget-100*time.Millisecond)),
		"the budget starts when the slot is taken: deadline %s, slot taken after %s",
		runs[0].deadline.Format(time.StampMilli), releasedAt.Format(time.StampMilli))
	assert.Equal(t, []int{0}, rw.InFlightAtSave(), "the slot is given back before the save")
	assert.Equal(t, 0, slots.InFlight())
}

// TestRunner_StoppedWhileWaitingIsDiscarded: a runner whose context ends
// while it waits for a slot returns without mining, saving or writing a
// status, and counts the run as discarded.
func TestRunner_StoppedWhileWaitingIsDiscarded(t *testing.T) {
	slots := NewMineSlots(1)
	held, err := slots.Acquire(context.Background())
	require.NoError(t, err)
	defer held()

	strat := &fakeStrategy{}
	rw := &fakeRules{}
	sw := &fakeStatusWriter{}
	spec := validFlowSpec("stopped_while_waiting", flowspec.StrategyEclat)
	r := NewRunner(spec, strat, rw, &fakeNotifier{}, sw)
	r.slots = slots
	before := obs.M.FlowRuns.Get(spec.TenantID, spec.Name, "discarded")

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r.tick(ctx, discardLogger())

	assert.Empty(t, strat.Calls(), "no mining")
	assert.Empty(t, rw.Calls(), "no save")
	assert.Empty(t, sw.Calls(), "no status write")
	assert.Equal(t, before+1, obs.M.FlowRuns.Get(spec.TenantID, spec.Name, "discarded"))
	assert.Equal(t, 1, slots.InFlight(), "only the test's own slot is taken")
}

// TestRunner_PanicGivesTheSlotBack: a strategy that panics does not keep its
// slot.
func TestRunner_PanicGivesTheSlotBack(t *testing.T) {
	slots := NewMineSlots(1)
	r := NewRunner(validFlowSpec("panics", flowspec.StrategyEclat), panicStrategy{}, &fakeRules{}, &fakeNotifier{}, &fakeStatusWriter{})
	r.slots = slots

	r.tick(context.Background(), discardLogger())
	assert.Equal(t, 0, slots.InFlight())
}

// TestRunner_StrategyErrorGivesTheSlotBack: a failed mine gives its slot back
// too.
func TestRunner_StrategyErrorGivesTheSlotBack(t *testing.T) {
	slots := NewMineSlots(1)
	strat := &fakeStrategy{err: errors.New("clickhouse down")}
	r := NewRunner(validFlowSpec("mine_fails", flowspec.StrategyEclat), strat, &fakeRules{}, &fakeNotifier{}, &fakeStatusWriter{})
	r.slots = slots

	r.tick(context.Background(), discardLogger())
	require.Len(t, strat.Calls(), 1)
	assert.Equal(t, 0, slots.InFlight())
}

// concurrencyStrategy holds each Run for a moment and records the most Runs
// in flight at once and which runners ran.
type concurrencyStrategy struct {
	hold time.Duration
	mu   sync.Mutex
	cur  int
	max  int
	ran  map[string]bool
}

func (c *concurrencyStrategy) Run(_ context.Context, spec flowspec.FlowSpec) (strategy.RunResult, error) {
	c.mu.Lock()
	c.cur++
	if c.cur > c.max {
		c.max = c.cur
	}
	c.ran[spec.Name+"/"+spec.Schedule.String()] = true
	c.mu.Unlock()

	time.Sleep(c.hold)

	c.mu.Lock()
	c.cur--
	c.mu.Unlock()
	return strategy.RunResult{}, nil
}

func (c *concurrencyStrategy) snapshot() (maxInFlight, runners int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.max, len(c.ran)
}

// TestOrchestrator_BoundsConcurrentMines: however many runners are due at
// once, no more than MAX_CONCURRENT_MINES of them mine at the same time, and
// every waiting runner still gets its turn.
func TestOrchestrator_BoundsConcurrentMines(t *testing.T) {
	for _, n := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("slots=%d", n), func(t *testing.T) {
			strat := &concurrencyStrategy{hold: 30 * time.Millisecond, ran: map[string]bool{}}
			registry := strategy.Registry{flowspec.StrategyEclat: strat, flowspec.StrategyCube: strat}
			loader := &fakeFlowLoader{}
			loader.set([]flowspec.FlowSpec{
				validFlowSpec("flow_a", flowspec.StrategyEclat),
				validFlowSpec("flow_b", flowspec.StrategyEclat),
				validFlowSpec("flow_c", flowspec.StrategyEclat),
			})
			o := NewOrchestrator(loader, registry, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour,
				WithMineSlots(NewMineSlots(n)))
			noJitter(o)

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { _ = o.Run(ctx); close(done) }()
			stopped := false
			stop := func() {
				if !stopped {
					stopped = true
					cancel()
					<-done
				}
			}
			defer stop()

			// 3 flows = 3 runners, each due at once.
			require.Eventually(t, func() bool {
				_, runners := strat.snapshot()
				return runners == 3
			}, 10*time.Second, 10*time.Millisecond, "every runner must get a slot in turn")
			maxInFlight, _ := strat.snapshot()
			assert.LessOrEqual(t, maxInFlight, n, "at most %d mines at once", n)
			assert.Equal(t, n, maxInFlight, "the slots are used: %d mines ran together", n)

			stop()
			assert.Equal(t, 0, o.MineSlots().InFlight(), "every slot is given back once the runners stop")
		})
	}
}

// TestNewOrchestrator_MineSlots: without WithMineSlots the runners share
// DefaultMaxConcurrentMines slots; WithMineSlots(nil) keeps them; otherwise
// every spawned runner takes its slots from the given MineSlots.
func TestNewOrchestrator_MineSlots(t *testing.T) {
	o := NewOrchestrator(&fakeFlowLoader{}, strategy.Registry{}, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour)
	require.NotNil(t, o.MineSlots())
	assert.Equal(t, DefaultMaxConcurrentMines, o.MineSlots().Capacity())
	assert.Equal(t, 2, DefaultMaxConcurrentMines, "the MAX_CONCURRENT_MINES default")

	o = NewOrchestrator(&fakeFlowLoader{}, strategy.Registry{}, &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour, WithMineSlots(nil))
	assert.Equal(t, DefaultMaxConcurrentMines, o.MineSlots().Capacity())

	slots := NewMineSlots(5)
	loader := &fakeFlowLoader{}
	loader.set([]flowspec.FlowSpec{validFlowSpec("flow_a", flowspec.StrategyEclat)})
	strat := &fakeStrategy{}
	o = NewOrchestrator(loader, bothRegistry(strat), &fakeRulesWriter{}, &fakeNotifier{}, &fakeStatusWriter{}, time.Hour, WithMineSlots(slots))
	require.Same(t, slots, o.MineSlots())
	o.reconcile(context.Background())
	defer o.cancelAll()
	handles := runnerHandles(o)
	require.Len(t, handles, 1)
	for k, h := range handles {
		assert.Samef(t, slots, h.runner.slots, "runner %v shares the orchestrator's slots", k)
	}
}

package app

import (
	"log/slog"
	"time"
)

// stopStep is one step of a role's shutdown. The steps run in the order of
// their constants, whatever order the boot registered them in, so the
// shutdown order is stated once, here, and not by the order of deferred
// calls: the listeners stop first (no request handler can send to the sink
// after that), then the loops and the sink drain, then the pools.
type stopStep int

const (
	// stopListeners shuts the HTTP servers down: serve's data, admin and
	// ops listeners, the worker's ops listener (after its runners have
	// stopped).
	stopListeners stopStep = iota
	// stopRuleSync stops serve's rule sync and the key cache's
	// api_keys_changed subscription: the run context is cancelled, the
	// subscriptions' Valkey client closed, then both loops awaited.
	stopRuleSync
	// stopSink drains and closes serve's event sink (within
	// sinkDrainTimeout; what is left is dropped and counted).
	stopSink
	// stopCheckReader closes explain's ClickHouse reader.
	stopCheckReader
	// stopKeyUsage stops the key-usage flusher and writes its last flush.
	stopKeyUsage
	// stopValkey closes the Valkey clients that are still open.
	stopValkey
	// stopClickHouse closes the worker's ClickHouse pool.
	stopClickHouse
	// stopPostgres closes the Postgres pool.
	stopPostgres
	// stopMetrics detaches the scrape-time gauges from the objects they
	// read.
	stopMetrics

	numStopSteps
)

// stopStepNames name the steps in logs and in shutdownRan.
var stopStepNames = [numStopSteps]string{
	stopListeners:   "listeners",
	stopRuleSync:    "rule sync",
	stopSink:        "event sink",
	stopCheckReader: "check reader",
	stopKeyUsage:    "key usage",
	stopValkey:      "valkey",
	stopClickHouse:  "clickhouse",
	stopPostgres:    "postgres",
	stopMetrics:     "metrics",
}

func (s stopStep) String() string { return stopStepNames[s] }

// shutdownRan receives, once per role run, the steps the role's shutdown
// ran, in order (a test seam; nil in production).
var shutdownRan func(role string, steps []string)

// shutdownPlan is a role's ordered shutdown: the boot registers what to
// close under its step as each resource opens, and run closes everything
// registered, step by step. A role defers run right after it starts, so a
// boot that fails halfway closes what it opened, in the same order as a
// graceful stop. Not safe for concurrent use: only the role's goroutine
// touches it.
type shutdownPlan struct {
	role  string
	steps [numStopSteps][]func()
	ran   bool
}

func newShutdownPlan(role string) *shutdownPlan { return &shutdownPlan{role: role} }

// add registers fn under step. Several functions of one step run in the
// order they were added.
func (p *shutdownPlan) add(step stopStep, fn func()) {
	p.steps[step] = append(p.steps[step], fn)
}

// run runs every registered step in order, once; later calls do nothing.
// Each step's duration is logged at DEBUG.
func (p *shutdownPlan) run() {
	if p.ran {
		return
	}
	p.ran = true
	var ran []string
	for step, fns := range p.steps {
		if len(fns) == 0 {
			continue
		}
		start := time.Now()
		for _, fn := range fns {
			fn()
		}
		name := stopStep(step).String()
		ran = append(ran, name)
		slog.Debug("shutdown step done", slog.String("step", name), slog.Duration("took", time.Since(start)))
	}
	if shutdownRan != nil {
		shutdownRan(p.role, ran)
	}
}

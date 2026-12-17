package app

import (
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/rulesync"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/flow"
)

// The zero series of the labeled counters.
//
// A labeled counter exports a series only once something incremented it,
// so a rate() query or an alert on a reason that has not happened yet sees
// no data rather than 0. Each role therefore creates, at boot, the series
// of every value of its counters' fixed enum labels (verdicts, reasons,
// triggers and outcomes, results, operations) at 0: obs.Counter.Init.
// Labels that name a tenant, a flow, a kid or a collector version are
// never pre-registered: their values are the deployment's data, not an
// enum (worker_flow_runs_total, envelopes_opened_total,
// collector_requests_total and the other per-flow worker counters).
// Histograms and gauges are not touched: an unlabeled one is always
// exported, and worker_flow_run_duration_seconds{step} appears with its
// first observation.

// enumSeries is one counter and the label tuples its role pre-registers.
type enumSeries struct {
	counter *obs.Counter
	values  [][]string
}

// enumSeriesOf returns the counters of p with fixed enum labels and every
// value tuple of each, from the lists their owning packages export.
func enumSeriesOf(p obs.Process) []enumSeries {
	switch p {
	case obs.ProcessServe:
		var verdicts []string
		for _, a := range rule.Actions() {
			verdicts = append(verdicts, string(a))
		}
		var invalid []string
		for _, r := range rule.Reasons() {
			invalid = append(invalid, string(r))
		}
		return []enumSeries{
			{obs.M.CheckRequests, single(verdicts)},
			{obs.M.EnvelopesRejected, single(envelope.Reasons())},
			{obs.M.EnvelopeFieldsDropped, single(envelope.DropReasons())},
			{obs.M.EventsDropped, single(sink.DropReasons())},
			{obs.M.RulesyncReloads, product(rulesync.Triggers(), rulesync.Outcomes())},
			{obs.M.RulesInvalid, single(invalid)},
			{obs.M.APIKeyLookups, single(middleware.LookupResults())},
		}
	case obs.ProcessWorker:
		return []enumSeries{
			{obs.M.CHTransientRetries, single(dataset.RetryOperations())},
			{obs.M.SpecsRejected, single(flowspec.IssueCodes())},
			{obs.M.Invalidations, single([]string{obs.ResultOK, obs.ResultError})},
			{obs.M.Previews, single(flow.PreviewOutcomes())},
		}
	}
	return nil
}

// preRegisterSeries creates every enum series of p at 0 (an existing one
// keeps its value). Both roles call it right after their logger is set up,
// before anything can count.
func preRegisterSeries(p obs.Process) {
	for _, s := range enumSeriesOf(p) {
		for _, v := range s.values {
			s.counter.Init(v...)
		}
	}
}

// single is one-label tuples of values.
func single(values []string) [][]string {
	out := make([][]string, len(values))
	for i, v := range values {
		out[i] = []string{v}
	}
	return out
}

// product is every (a, b) pair of two labels' values.
func product(as, bs []string) [][]string {
	var out [][]string
	for _, a := range as {
		for _, b := range bs {
			out = append(out, []string{a, b})
		}
	}
	return out
}

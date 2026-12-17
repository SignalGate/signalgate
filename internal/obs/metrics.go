// Package obs holds the process-global observability state of both
// processes: the slog setup (log.go), a registry of counters, gauges and
// histograms with fixed label sets (registry.go), its Prometheus text
// encoder (exposition.go, no client library) and the ops listener's
// handler (ops.go): /metrics for serve and worker, /healthz for the worker.
//
// Every metric is a field of M, registered under its exported name and its
// process when the package loads. The self-hosting guide's Metrics tables
// are the one list of the names; Registered(p) returns them, and the
// registration test pins every name, type and label set. Labels are limited to tenants, flows, kids,
// versions and fixed enums, so the number of series stays bounded.
//
// Usage:
//
//	obs.M.CheckRequests.Inc("block")
//	obs.M.FlowRuns.Inc("acme", "login-conversion", "success")
//	obs.M.FlowRunDuration.ObserveDuration(d, "mine")
package obs

// Metrics are the process-global metrics of both roles. Each process
// exports only its own set (ProcessServe, ProcessWorker); the other set
// stays at zero in it.
//
// Worker label convention: a per-flow metric takes (tenant, flow, ...), two
// labels rather than one "tenant:flow" string, because two tenants may
// share a flow name.
type Metrics struct {
	// ---- serve ----

	// CheckRequests counts /v1/check verdicts by action (an envelope
	// failure's invalid_envelope_action included).
	CheckRequests *Counter // check_requests_total{verdict}
	// CheckLatency is the server time of each /v1/check answer in seconds
	// (the processing_time_us of the answer).
	CheckLatency *Histogram // check_latency_seconds
	// EnvelopesRejected counts sgo1 envelopes the opener refused, by the
	// reason of internal/envelope (envelope.Reasons(): missing,
	// foreign_format, tenant_mismatch, key_unknown, decrypt, replay,
	// invalid).
	EnvelopesRejected *Counter // envelopes_rejected_total{reason}
	// EnvelopesOpened counts envelopes a keyring key decrypted, by the
	// key's kid (16 hex characters), whatever the later steps decided: a
	// kid that opens envelopes is in use.
	EnvelopesOpened *Counter // envelopes_opened_total{kid}
	// EnvelopeFieldsDropped counts fp members of opened envelopes that were
	// dropped, by reason (envelope.DropReasons(): unknown, server_set).
	EnvelopeFieldsDropped *Counter // envelope_fields_dropped_total{reason}
	// ReplayFailOpen counts requests whose nonce check failed open (Valkey
	// unavailable or erroring; availability wins by design).
	ReplayFailOpen *Counter // replay_fail_open_total
	// EventsDropped counts rows the event sink lost, by the reason of
	// internal/sink (sink.DropReasons(): buffer_full, insert_failed,
	// invalid_row, shutdown, closed).
	EventsDropped *Counter // events_dropped_total{reason}
	// SinkQueueDepth is the rows waiting in the event sink's queues (read
	// from the sink at scrape time).
	SinkQueueDepth *Gauge // sink_queue_depth
	// RulesyncReloads counts rule-sync reload attempts, trigger ∈ {initial,
	// periodic, invalidation_full, invalidation_partial}, outcome ∈ {ok,
	// error}.
	RulesyncReloads *Counter // rulesync_reloads_total{trigger,outcome}
	// RulesLoaded is the valid rules of the engine's loaded index, and
	// RulesPartitions its tenant:method partitions (read from the engine at
	// scrape time).
	RulesLoaded     *Gauge // rules_loaded
	RulesPartitions *Gauge // rules_partitions
	// RulesInvalid counts stored rules the engine rejected while building a
	// partition, once per rule per build, by the reasons of
	// internal/core/rule (rule.Reasons()), or malformed for a row whose
	// predicates column the rule store could not decode.
	RulesInvalid *Counter // rules_invalid_total{reason}
	// CollectorRequests counts the collector scripts the data listener
	// served (200 or 304), by the version of the build served: the binary's
	// release version, the previous-minor slot's version, or "latest" for
	// the unversioned alias.
	CollectorRequests *Counter // collector_requests_total{version}
	// APIKeyLookups counts the data plane's API-key lookups through the key
	// cache, by result (middleware.LookupResults(): hit, miss, refresh,
	// stale, error, busy). stale is a key answered from the cache because
	// Postgres did not answer its refresh.
	APIKeyLookups *Counter // api_key_lookups_total{result}

	// ---- worker ----

	// FlowRuns counts runs by outcome: success (status ok or zero_rules),
	// partial (cut by the budget after it found rules), timeout,
	// guard_tripped, error, discarded or panic.
	FlowRuns *Counter // worker_flow_runs_total{tenant,flow,outcome}
	// FlowRunDuration times the steps of runs and previews in seconds:
	// slot_wait, mine, write, notify, preview_slot_wait, preview_mine.
	FlowRunDuration *Histogram // worker_flow_run_duration_seconds{step}
	// RulesEmitted counts rules the ECLAT search emitted.
	RulesEmitted *Counter // worker_rules_emitted_total{tenant,flow}
	// DatasetRowsLoaded is the row count of the flow's last ECLAT load (a
	// run or a preview); removed when the flow's runner is removed.
	DatasetRowsLoaded *Gauge // worker_dataset_rows_loaded{tenant,flow}
	// DatasetRowCap is the worker's ECLAT row cap (MAX_DATASET_ROWS, or the
	// cap derived from the memory limit), set at boot with where it came
	// from: source RowCapSourceSetting or RowCapSourceDerived, one series.
	DatasetRowCap *Gauge // worker_dataset_row_cap{source}
	// MemoryLimit is the worker's Go memory limit (GOMEMLIMIT), in bytes; 0
	// when none is set. A derived row cap comes from it (from an assumed
	// limit when it is 0); a MAX_DATASET_ROWS cap does not. Set at boot.
	MemoryLimit *Gauge // worker_memory_limit_bytes
	// DatasetRowsSampled counts the rows of loads that were over
	// MAX_DATASET_ROWS and sampled by user.
	DatasetRowsSampled *Counter // worker_dataset_rows_sampled_total{tenant,flow}
	// CHTransientRetries counts transient ClickHouse retries by operation;
	// a rising count is a ClickHouse health signal.
	CHTransientRetries *Counter // worker_ch_transient_retries_total{operation}
	// SpecsRejected counts stored flow specs the loader skipped (decode or
	// validate failure), once per stored version, by the first issue code.
	SpecsRejected *Counter // worker_specs_rejected_total{reason}
	// Invalidations counts rule_invalidation publishes, result ∈ {ok,
	// error}.
	Invalidations *Counter // worker_invalidations_total{result}
	// Previews counts preview jobs by outcome: the preview status written
	// (ok, zero_rules, guard_tripped, timeout, error, invalid), or
	// superseded, discarded, write_error, panic.
	Previews *Counter // worker_previews_total{outcome}
	// GuardTripped counts runs the blast-radius guard stopped before any
	// write, by the first condition that held: base_conversion or
	// blocked_fraction.
	GuardTripped *Counter // worker_guard_tripped_total{tenant,flow,reason}
	// GuardExtensions counts the writes of runs the guard stopped on
	// blocked_fraction alone, which extend the expiry of the flow's live
	// rules the run mined again, by result: ok (whether or not a rule
	// changed) or error (the run stays guard_tripped, and the next run tries
	// again). A write that found the flow paused or deleted, or that the
	// worker's stop cut short, extends nothing and is not counted.
	GuardExtensions *Counter // worker_guard_extensions_total{tenant,flow,result}
	// ActiveFlows is the number of running flow runners, and MinesInFlight
	// the MAX_CONCURRENT_MINES slots taken now (read from the orchestrator
	// at scrape time).
	ActiveFlows   *Gauge // worker_active_flows
	MinesInFlight *Gauge // worker_mines_in_flight

	// The ECLAT search and the store's refusals, the last rows of the self-hosting
	// guide's worker table.

	// CandidatesProcessed counts the ECLAT search nodes processed.
	CandidatesProcessed *Counter // worker_candidates_processed_total{tenant,flow}
	// CandidatesPruned counts the ECLAT search prunes by reason; only
	// mining reasons, never an operational signal.
	CandidatesPruned *Counter // worker_candidates_pruned_total{tenant,flow,reason}
	// RulesRejected counts mined rules the store refused before the UPSERT,
	// or before the extension of a guard trip (a rule.Reason, unstorable or
	// duplicate).
	RulesRejected *Counter // worker_rules_rejected_total{tenant,flow,reason}
}

// Buckets of the latency histograms, in seconds.
var (
	// CheckLatencyBuckets spans the /v1/check budget (about 1 to 3 ms on a
	// warm process) up to a stalled request.
	CheckLatencyBuckets = []float64{0.0005, 0.001, 0.002, 0.003, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5}
	// FlowRunDurationBuckets spans a quick notify up to the longest
	// wall_clock_budget (2h).
	FlowRunDurationBuckets = []float64{0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200}
)

// M is the package-level singleton, registered once on import.
var M = &Metrics{
	CheckRequests: newCounter(ProcessServe, "check_requests_total",
		"/v1/check verdicts answered, by action.", "verdict"),
	CheckLatency: newHistogram(ProcessServe, "check_latency_seconds",
		"Server time of each /v1/check answer, in seconds.", CheckLatencyBuckets),
	EnvelopesRejected: newCounter(ProcessServe, "envelopes_rejected_total",
		"Envelopes the server refused, by reason.", "reason"),
	EnvelopesOpened: newCounter(ProcessServe, "envelopes_opened_total",
		"Envelopes a keyring key decrypted, by key id.", "kid"),
	EnvelopeFieldsDropped: newCounter(ProcessServe, "envelope_fields_dropped_total",
		"Fingerprint fields dropped from opened envelopes, by reason.", "reason"),
	ReplayFailOpen: newCounter(ProcessServe, "replay_fail_open_total",
		"Requests whose nonce check failed open because Valkey did not answer."),
	EventsDropped: newCounter(ProcessServe, "events_dropped_total",
		"Rows the event sink dropped, by reason.", "reason"),
	SinkQueueDepth: newGauge(ProcessServe, "sink_queue_depth",
		"Rows waiting in the event sink's queues."),
	RulesyncReloads: newCounter(ProcessServe, "rulesync_reloads_total",
		"Rule reloads from Postgres, by trigger and outcome.", "trigger", "outcome"),
	RulesLoaded: newGauge(ProcessServe, "rules_loaded",
		"Valid rules in the engine's loaded index."),
	RulesPartitions: newGauge(ProcessServe, "rules_partitions",
		"tenant:method partitions in the engine's loaded index."),
	RulesInvalid: newCounter(ProcessServe, "rules_invalid_total",
		"Stored rules the engine rejected at load, by reason.", "reason"),
	CollectorRequests: newCounter(ProcessServe, "collector_requests_total",
		"Collector scripts served, by build version.", "version"),
	APIKeyLookups: newCounter(ProcessServe, "api_key_lookups_total",
		"Data-plane API-key lookups, by result: from the cache, from Postgres, or failed.", "result"),

	FlowRuns: newCounter(ProcessWorker, "worker_flow_runs_total",
		"Flow runs, by outcome.", "tenant", "flow", "outcome"),
	FlowRunDuration: newHistogram(ProcessWorker, "worker_flow_run_duration_seconds",
		"Duration of the steps of flow runs and previews, in seconds.", FlowRunDurationBuckets, "step"),
	RulesEmitted: newCounter(ProcessWorker, "worker_rules_emitted_total",
		"Rules the ECLAT search emitted.", "tenant", "flow"),
	DatasetRowsLoaded: newGauge(ProcessWorker, "worker_dataset_rows_loaded",
		"Rows of the flow's last ECLAT load.", "tenant", "flow"),
	DatasetRowCap: newGauge(ProcessWorker, "worker_dataset_row_cap",
		"The row cap of one ECLAT load, by source: max_dataset_rows (the setting) or derived (from the memory limit).", "source"),
	MemoryLimit: newGauge(ProcessWorker, "worker_memory_limit_bytes",
		"The worker's Go memory limit (GOMEMLIMIT) in bytes; 0 when none is set."),
	DatasetRowsSampled: newCounter(ProcessWorker, "worker_dataset_rows_sampled_total",
		"Rows of ECLAT loads that were over MAX_DATASET_ROWS and sampled by user.", "tenant", "flow"),
	CHTransientRetries: newCounter(ProcessWorker, "worker_ch_transient_retries_total",
		"Transient ClickHouse errors retried, by operation.", "operation"),
	SpecsRejected: newCounter(ProcessWorker, "worker_specs_rejected_total",
		"Stored flow specs the worker skipped as invalid, by issue.", "reason"),
	Invalidations: newCounter(ProcessWorker, "worker_invalidations_total",
		"Rule invalidations published to Valkey, by result.", "result"),
	Previews: newCounter(ProcessWorker, "worker_previews_total",
		"Preview jobs, by outcome.", "outcome"),
	GuardTripped: newCounter(ProcessWorker, "worker_guard_tripped_total",
		"Runs the blast-radius guard stopped before any write, by reason.", "tenant", "flow", "reason"),
	GuardExtensions: newCounter(ProcessWorker, "worker_guard_extensions_total",
		"Extensions of the rules a run mined again after a guard trip on blocked_fraction alone, by result.", "tenant", "flow", "result"),
	ActiveFlows: newGauge(ProcessWorker, "worker_active_flows",
		"Running flow runners."),
	MinesInFlight: newGauge(ProcessWorker, "worker_mines_in_flight",
		"Mining runs and previews holding a MAX_CONCURRENT_MINES slot."),

	CandidatesProcessed: newCounter(ProcessWorker, "worker_candidates_processed_total",
		"ECLAT search nodes processed.", "tenant", "flow"),
	CandidatesPruned: newCounter(ProcessWorker, "worker_candidates_pruned_total",
		"ECLAT search prunes, by reason.", "tenant", "flow", "reason"),
	RulesRejected: newCounter(ProcessWorker, "worker_rules_rejected_total",
		"Mined rules the worker refused to store, by reason.", "tenant", "flow", "reason"),
}

// The result labels of worker_invalidations_total and
// worker_guard_extensions_total.
const (
	ResultOK    = "ok"
	ResultError = "error"
)

// The source labels of worker_dataset_row_cap: the MAX_DATASET_ROWS
// setting, or a cap derived from the memory limit (GOMEMLIMIT, or an
// assumed limit when it is not set).
const (
	RowCapSourceSetting = "max_dataset_rows"
	RowCapSourceDerived = "derived"
)

// RowCapSources returns the source labels of worker_dataset_row_cap.
func RowCapSources() []string { return []string{RowCapSourceSetting, RowCapSourceDerived} }

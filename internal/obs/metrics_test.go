package obs

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pinned is one registered metric as the registration test pins it.
type pinned struct {
	name   string
	kind   Kind
	labels []string
}

// TestRegistered_PinsEveryNameAndLabelSet: each process exports exactly the
// metrics of the self-hosting guide's tables (and, beyond that list, three worker metrics
// of the ECLAT search and the two worker gauges `signalgate doctor` reads:
// the row cap and the memory limit), with these types and label sets. A rename, a new or dropped
// metric, or a changed label set fails here, not silently in a deployment.
func TestRegistered_PinsEveryNameAndLabelSet(t *testing.T) {
	want := map[Process][]pinned{
		ProcessServe: {
			{"api_key_lookups_total", KindCounter, []string{"result"}},
			{"check_latency_seconds", KindHistogram, nil},
			{"check_requests_total", KindCounter, []string{"verdict"}},
			{"collector_requests_total", KindCounter, []string{"version"}},
			{"envelope_fields_dropped_total", KindCounter, []string{"reason"}},
			{"envelopes_opened_total", KindCounter, []string{"kid"}},
			{"envelopes_rejected_total", KindCounter, []string{"reason"}},
			{"events_dropped_total", KindCounter, []string{"reason"}},
			{"replay_fail_open_total", KindCounter, nil},
			{"rules_invalid_total", KindCounter, []string{"reason"}},
			{"rules_loaded", KindGauge, nil},
			{"rules_partitions", KindGauge, nil},
			{"rulesync_reloads_total", KindCounter, []string{"trigger", "outcome"}},
			{"sink_queue_depth", KindGauge, nil},
		},
		ProcessWorker: {
			{"worker_active_flows", KindGauge, nil},
			{"worker_candidates_processed_total", KindCounter, []string{"tenant", "flow"}},
			{"worker_candidates_pruned_total", KindCounter, []string{"tenant", "flow", "reason"}},
			{"worker_ch_transient_retries_total", KindCounter, []string{"operation"}},
			{"worker_dataset_row_cap", KindGauge, []string{"source"}},
			{"worker_dataset_rows_loaded", KindGauge, []string{"tenant", "flow"}},
			{"worker_dataset_rows_sampled_total", KindCounter, []string{"tenant", "flow"}},
			{"worker_flow_run_duration_seconds", KindHistogram, []string{"step"}},
			{"worker_flow_runs_total", KindCounter, []string{"tenant", "flow", "outcome"}},
			{"worker_guard_extensions_total", KindCounter, []string{"tenant", "flow", "result"}},
			{"worker_guard_tripped_total", KindCounter, []string{"tenant", "flow", "reason"}},
			{"worker_invalidations_total", KindCounter, []string{"result"}},
			{"worker_memory_limit_bytes", KindGauge, nil},
			{"worker_mines_in_flight", KindGauge, nil},
			{"worker_previews_total", KindCounter, []string{"outcome"}},
			{"worker_rules_emitted_total", KindCounter, []string{"tenant", "flow"}},
			{"worker_rules_rejected_total", KindCounter, []string{"tenant", "flow", "reason"}},
			{"worker_specs_rejected_total", KindCounter, []string{"reason"}},
		},
	}
	for _, p := range Processes() {
		var got []pinned
		for _, d := range Registered(p) {
			assert.Equal(t, p, d.Process)
			assert.NotEmpty(t, d.Help, "%s has no help text", d.Name)
			got = append(got, pinned{d.Name, d.Kind, d.Labels})
		}
		assert.Equal(t, want[p], got, "the %s metrics", p)
	}
}

// TestRegistered_NamingRules: every name follows the Prometheus conventions
// the project keeps: counters end in _total, histograms in a unit, the worker's
// names start with worker_, the server's never do, and no label is called
// le (reserved for histogram buckets) or repeats.
func TestRegistered_NamingRules(t *testing.T) {
	for _, p := range Processes() {
		for _, d := range Registered(p) {
			switch d.Kind {
			case KindCounter:
				assert.True(t, strings.HasSuffix(d.Name, "_total"), "counter %s must end in _total", d.Name)
			case KindHistogram:
				assert.True(t, strings.HasSuffix(d.Name, "_seconds"), "histogram %s must end in its unit", d.Name)
			case KindGauge:
				assert.False(t, strings.HasSuffix(d.Name, "_total"), "gauge %s must not end in _total", d.Name)
			}
			assert.Equal(t, p == ProcessWorker, strings.HasPrefix(d.Name, "worker_"), "%s: process prefix", d.Name)
			seen := map[string]bool{}
			for _, l := range d.Labels {
				assert.NotEqual(t, "le", l, "%s: le is reserved", d.Name)
				assert.False(t, seen[l], "%s: label %s twice", d.Name, l)
				seen[l] = true
			}
		}
	}
}

// TestMetrics_EveryFieldRegistered: every field of M is a registered metric
// (a field added to Metrics but not built in M would panic at its first
// use), no two fields share one, and the registry holds nothing else.
func TestMetrics_EveryFieldRegistered(t *testing.T) {
	v := reflect.ValueOf(M).Elem()
	byName := map[string]string{}
	for i := 0; i < v.NumField(); i++ {
		field := v.Type().Field(i).Name
		m, ok := v.Field(i).Interface().(metric)
		require.Truef(t, ok, "Metrics.%s is not a metric", field)
		require.Falsef(t, v.Field(i).IsNil(), "Metrics.%s is nil in M", field)
		name := m.describe().Name
		if other, dup := byName[name]; dup {
			t.Errorf("Metrics.%s and Metrics.%s are both %s", field, other, name)
		}
		byName[name] = field
		assert.Same(t, reg.byName[name], m, "Metrics.%s is the registered %s", field, name)
	}
	assert.Len(t, append(Registered(ProcessServe), Registered(ProcessWorker)...), len(byName),
		"the two processes export exactly the fields of M")
}

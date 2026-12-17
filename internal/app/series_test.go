package app

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/obs"
)

// seriesText is a series as the exposition writes it (and scrapeOps keys
// it): name{label="value",...}. The pre-registered values need no escape.
func seriesText(d obs.Desc, values []string) string {
	if len(d.Labels) == 0 {
		return d.Name
	}
	pairs := make([]string, len(values))
	for i, v := range values {
		pairs[i] = fmt.Sprintf("%s=%q", d.Labels[i], v)
	}
	return d.Name + "{" + strings.Join(pairs, ",") + "}"
}

// preRegistered returns the series text of every series p pre-registers,
// sorted.
func preRegistered(p obs.Process) []string {
	var out []string
	for _, s := range enumSeriesOf(p) {
		for _, v := range s.values {
			out = append(out, seriesText(s.counter.Desc(), v))
		}
	}
	sort.Strings(out)
	return out
}

// TestPreRegisteredSeries_Pinned: the series each role creates at 0 at boot
// are exactly these: every value of every fixed enum label of its
// counters. Every other labeled counter of the role has a label whose
// values are the deployment's data (a tenant, a flow, a kid, a collector
// version) and is never pre-registered: a new labeled counter has to be
// put in one list or the other here.
func TestPreRegisteredSeries_Pinned(t *testing.T) {
	want := map[obs.Process][]string{
		obs.ProcessServe: {
			`api_key_lookups_total{result="busy"}`,
			`api_key_lookups_total{result="error"}`,
			`api_key_lookups_total{result="hit"}`,
			`api_key_lookups_total{result="miss"}`,
			`api_key_lookups_total{result="refresh"}`,
			`api_key_lookups_total{result="stale"}`,
			`check_requests_total{verdict="allow"}`,
			`check_requests_total{verdict="block"}`,
			`check_requests_total{verdict="dry_run_block"}`,
			`envelope_fields_dropped_total{reason="server_set"}`,
			`envelope_fields_dropped_total{reason="unknown"}`,
			`envelopes_rejected_total{reason="decrypt"}`,
			`envelopes_rejected_total{reason="foreign_format"}`,
			`envelopes_rejected_total{reason="invalid"}`,
			`envelopes_rejected_total{reason="key_unknown"}`,
			`envelopes_rejected_total{reason="missing"}`,
			`envelopes_rejected_total{reason="replay"}`,
			`envelopes_rejected_total{reason="tenant_mismatch"}`,
			`events_dropped_total{reason="buffer_full"}`,
			`events_dropped_total{reason="closed"}`,
			`events_dropped_total{reason="insert_failed"}`,
			`events_dropped_total{reason="invalid_row"}`,
			`events_dropped_total{reason="shutdown"}`,
			`rules_invalid_total{reason="empty_value"}`,
			`rules_invalid_total{reason="invalid_cidr"}`,
			`rules_invalid_total{reason="invalid_in"}`,
			`rules_invalid_total{reason="invalid_number"}`,
			`rules_invalid_total{reason="invalid_regex"}`,
			`rules_invalid_total{reason="malformed"}`,
			`rules_invalid_total{reason="no_predicates"}`,
			`rules_invalid_total{reason="unexpected_value"}`,
			`rules_invalid_total{reason="unknown_action"}`,
			`rules_invalid_total{reason="unknown_field"}`,
			`rules_invalid_total{reason="unknown_operator"}`,
			`rulesync_reloads_total{trigger="initial",outcome="error"}`,
			`rulesync_reloads_total{trigger="initial",outcome="ok"}`,
			`rulesync_reloads_total{trigger="invalidation_full",outcome="error"}`,
			`rulesync_reloads_total{trigger="invalidation_full",outcome="ok"}`,
			`rulesync_reloads_total{trigger="invalidation_partial",outcome="error"}`,
			`rulesync_reloads_total{trigger="invalidation_partial",outcome="ok"}`,
			`rulesync_reloads_total{trigger="periodic",outcome="error"}`,
			`rulesync_reloads_total{trigger="periodic",outcome="ok"}`,
		},
		obs.ProcessWorker: {
			`worker_ch_transient_retries_total{operation="cube_block_count"}`,
			`worker_ch_transient_retries_total{operation="cube_query"}`,
			`worker_ch_transient_retries_total{operation="eclat_count"}`,
			`worker_ch_transient_retries_total{operation="eclat_load"}`,
			`worker_ch_transient_retries_total{operation="ping"}`,
			`worker_invalidations_total{result="error"}`,
			`worker_invalidations_total{result="ok"}`,
			`worker_previews_total{outcome="discarded"}`,
			`worker_previews_total{outcome="error"}`,
			`worker_previews_total{outcome="guard_tripped"}`,
			`worker_previews_total{outcome="invalid"}`,
			`worker_previews_total{outcome="ok"}`,
			`worker_previews_total{outcome="panic"}`,
			`worker_previews_total{outcome="superseded"}`,
			`worker_previews_total{outcome="timeout"}`,
			`worker_previews_total{outcome="write_error"}`,
			`worker_previews_total{outcome="zero_rules"}`,
			`worker_specs_rejected_total{reason="conflict"}`,
			`worker_specs_rejected_total{reason="duplicate"}`,
			`worker_specs_rejected_total{reason="immutable"}`,
			`worker_specs_rejected_total{reason="invalid"}`,
			`worker_specs_rejected_total{reason="malformed"}`,
			`worker_specs_rejected_total{reason="not_minable"}`,
			`worker_specs_rejected_total{reason="out_of_range"}`,
			`worker_specs_rejected_total{reason="required"}`,
			`worker_specs_rejected_total{reason="unknown_field"}`,
		},
	}
	// The labeled counters whose values are data, by name.
	dataLabeled := map[obs.Process][]string{
		obs.ProcessServe: {"collector_requests_total", "envelopes_opened_total"},
		obs.ProcessWorker: {
			"worker_candidates_processed_total", "worker_candidates_pruned_total", "worker_dataset_rows_sampled_total",
			"worker_flow_runs_total", "worker_guard_extensions_total", "worker_guard_tripped_total", "worker_rules_emitted_total",
			"worker_rules_rejected_total",
		},
	}
	dataLabels := map[string]bool{"tenant": true, "flow": true, "kid": true, "version": true}

	for _, p := range obs.Processes() {
		assert.Equal(t, want[p], preRegistered(p), "the %s series pre-registered at boot", p)

		enum := map[string]bool{}
		for _, s := range enumSeriesOf(p) {
			d := s.counter.Desc()
			assert.Equal(t, p, d.Process, "%s is a %s metric", d.Name, d.Process)
			for _, l := range d.Labels {
				assert.False(t, dataLabels[l], "%s: its %s label is data, never pre-registered", d.Name, l)
			}
			enum[d.Name] = true
		}
		var labeled, data []string
		for _, d := range obs.Registered(p) {
			if d.Kind != obs.KindCounter || len(d.Labels) == 0 || enum[d.Name] {
				continue
			}
			labeled = append(labeled, d.Name)
			hasData := false
			for _, l := range d.Labels {
				hasData = hasData || dataLabels[l]
			}
			assert.True(t, hasData, "%s has only enum labels %v: pre-register its values", d.Name, d.Labels)
			data = append(data, d.Name)
		}
		assert.Equal(t, dataLabeled[p], labeled, "the %s counters with a data label", p)
		assert.Equal(t, labeled, data)
	}
}

// freshRoleEnv makes the test binary a child that boots one role in a
// fresh process (TestFreshRoles_ExportTheZeroSeries): its value is the
// role, serve or worker. TestMain then starts no container: the parent
// gave the child its services through the environment.
const freshRoleEnv = "SG_APP_TEST_FRESH_ROLE"

// freshSeriesPrefix starts each line of the child's scrape on its stdout.
const freshSeriesPrefix = "FRESH-SERIES\t"

// TestFreshRoles_ExportTheZeroSeries: a serve and a worker, each booted in
// a process of its own (this test binary run again as a child, so no other
// test has counted anything in it), export every series of their enum
// labels at 0 on their first scrape. The one exception is the series the
// boot itself moves: serve's initial rule load (trigger initial, outcome
// ok) has run once by the time /readyz answers 200.
func TestFreshRoles_ExportTheZeroSeries(t *testing.T) {
	if role := os.Getenv(freshRoleEnv); role != "" {
		freshRoleChild(t, role)
		return
	}
	ctx := t.Context()
	serveEnv(t, withClickHouse(chDatabaseName(t), nil))
	require.NoError(t, RunMigrate(ctx, "v-test"))

	for _, tc := range []struct {
		role    string
		process obs.Process
		moved   map[string]float64
	}{
		{"serve", obs.ProcessServe, map[string]float64{`rulesync_reloads_total{trigger="initial",outcome="ok"}`: 1}},
		{"worker", obs.ProcessWorker, nil},
	} {
		t.Run(tc.role, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(ctx, 3*bootTimeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0],
				"-test.run=^TestFreshRoles_ExportTheZeroSeries$", "-test.count=1", "-test.v",
				"-test.timeout="+(3*bootTimeout).String())
			cmd.Env = append(os.Environ(), freshRoleEnv+"="+tc.role)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "the fresh %s child failed:\n%s", tc.role, out)

			samples := map[string]float64{}
			sc := bufio.NewScanner(strings.NewReader(string(out)))
			for sc.Scan() {
				line, ok := strings.CutPrefix(sc.Text(), freshSeriesPrefix)
				if !ok {
					continue
				}
				series, value, ok := strings.Cut(line, "\t")
				require.True(t, ok, "a child line: %q", line)
				v, err := strconv.ParseFloat(value, 64)
				require.NoError(t, err, "a child line: %q", line)
				samples[series] = v
			}
			require.NotEmpty(t, samples, "the child printed no scrape:\n%s", out)
			for _, series := range preRegistered(tc.process) {
				v, ok := samples[series]
				if !assert.True(t, ok, "a fresh %s exports %s", tc.role, series) {
					continue
				}
				assert.Equal(t, tc.moved[series], v, "a fresh %s exports %s at %v", tc.role, series, tc.moved[series])
			}
		})
	}
}

// freshRoleChild boots role in this (child) process, scrapes its ops
// listener once it is ready and prints every sample for the parent.
func freshRoleChild(t *testing.T, role string) {
	var ops string
	switch role {
	case "serve":
		ops = launchServe(t).ops
	case "worker":
		ops = launchWorker(t)
	default:
		t.Fatalf("%s=%q: not a role", freshRoleEnv, role)
	}
	_, samples := scrapeOps(t, ops)
	keys := make([]string, 0, len(samples))
	for k := range samples {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("%s%s\t%s\n", freshSeriesPrefix, k, strconv.FormatFloat(samples[k], 'g', -1, 64))
	}
}

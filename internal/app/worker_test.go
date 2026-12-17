package app

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// captureLog sends the default logger to a buffer for one test and returns
// the JSON records written to it.
func captureLog(t *testing.T) func() []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return func() []map[string]any {
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var rec map[string]any
			require.NoError(t, json.Unmarshal([]byte(line), &rec))
			out = append(out, rec)
		}
		return out
	}
}

// TestWorkerRowCap: MAX_DATASET_ROWS wins when set; otherwise the cap is
// derived from the memory limit and MAX_CONCURRENT_MINES. Either way the cap
// is logged at boot with where it came from and returned with its source
// label, and only a derivation without GOMEMLIMIT warns that it assumed a
// limit (an explicit cap without GOMEMLIMIT does not).
func TestWorkerRowCap(t *testing.T) {
	const gib = int64(1) << 30

	records := captureLog(t)
	got, source := workerRowCap(config.Worker{MaxDatasetRows: 123456, MaxConcurrentMines: 2}, gib)
	assert.Equal(t, 123456, got, "an explicit MAX_DATASET_ROWS is used as is")
	assert.Equal(t, obs.RowCapSourceSetting, source)
	recs := records()
	require.Len(t, recs, 1)
	assert.Equal(t, "INFO", recs[0]["level"])
	assert.Equal(t, "dataset row cap", recs[0]["msg"])
	assert.Equal(t, "MAX_DATASET_ROWS", recs[0]["source"])
	assert.EqualValues(t, 123456, recs[0]["max_dataset_rows"])

	records = captureLog(t)
	got, source = workerRowCap(config.Worker{MaxConcurrentMines: 3}, 3*gib)
	want, _, _ := dataset.DeriveMaxRows(3*gib, 3)
	assert.Equal(t, want, got)
	assert.Equal(t, obs.RowCapSourceDerived, source)
	assert.Equal(t, int(3*gib/(3*dataset.BytesPerRow)), got)
	recs = records()
	require.Len(t, recs, 1)
	assert.Equal(t, "INFO", recs[0]["level"])
	assert.Equal(t, "derived", recs[0]["source"])
	assert.EqualValues(t, 3*gib, recs[0]["memory_limit_bytes"])
	assert.EqualValues(t, 3, recs[0]["max_concurrent_mines"])
	assert.EqualValues(t, dataset.BytesPerRow, recs[0]["bytes_per_row"])

	records = captureLog(t)
	got, source = workerRowCap(config.Worker{MaxConcurrentMines: 2}, math.MaxInt64)
	want, _, _ = dataset.DeriveMaxRows(dataset.DefaultMemoryLimit, 2)
	assert.Equal(t, want, got, "no GOMEMLIMIT: the assumed limit")
	assert.Equal(t, obs.RowCapSourceDerived, source)
	recs = records()
	require.Len(t, recs, 1)
	assert.Equal(t, "WARN", recs[0]["level"])
	assert.Contains(t, recs[0]["msg"], "GOMEMLIMIT is not set")
	assert.EqualValues(t, dataset.DefaultMemoryLimit, recs[0]["memory_limit_bytes"])

	records = captureLog(t)
	got, source = workerRowCap(config.Worker{MaxDatasetRows: 5000, MaxConcurrentMines: 2}, math.MaxInt64)
	assert.Equal(t, 5000, got)
	assert.Equal(t, obs.RowCapSourceSetting, source, "MAX_DATASET_ROWS without GOMEMLIMIT is still the setting")
	recs = records()
	require.Len(t, recs, 1)
	assert.Equal(t, "INFO", recs[0]["level"], "an explicit cap needs no GOMEMLIMIT: no warning")
}

// TestExportRowCap: worker_dataset_row_cap is one series, labeled with the
// cap's source (a later boot in the same process replaces the other
// source's series), and worker_memory_limit_bytes is the limit, 0 for none.
func TestExportRowCap(t *testing.T) {
	sources := func() map[string]float64 {
		var buf bytes.Buffer
		require.NoError(t, obs.WriteText(&buf, obs.ProcessWorker))
		out := map[string]float64{}
		for _, line := range strings.Split(buf.String(), "\n") {
			if rest, ok := strings.CutPrefix(line, "worker_dataset_row_cap{"); ok {
				i := strings.LastIndexByte(rest, ' ')
				v, err := strconv.ParseFloat(rest[i+1:], 64)
				require.NoError(t, err, line)
				out[rest[:i]] = v
			}
		}
		return out
	}
	t.Cleanup(func() {
		for _, s := range obs.RowCapSources() {
			obs.M.DatasetRowCap.Delete(s)
		}
		obs.M.MemoryLimit.Set(0)
	})

	exportRowCap(5000, obs.RowCapSourceSetting, math.MaxInt64)
	assert.Equal(t, map[string]float64{`source="max_dataset_rows"}`: 5000}, sources())
	assert.Equal(t, 0.0, obs.M.MemoryLimit.Get(), "no GOMEMLIMIT is exported as 0")

	exportRowCap(672164, obs.RowCapSourceDerived, 1200<<20)
	assert.Equal(t, map[string]float64{`source="derived"}`: 672164}, sources(), "the earlier source's series is gone")
	assert.Equal(t, float64(1200<<20), obs.M.MemoryLimit.Get())
}

// TestRunWorker_ValkeyDownIsFatalOutsideDev: outside SIGNALGATE_ENV=dev a
// Valkey that cannot be reached at boot stops the worker with an error that
// names Valkey and dev mode; with SIGNALGATE_ENV=dev the same worker boots
// (the no-op publisher, the periodic reconcile only) and stops cleanly.
func TestRunWorker_ValkeyDownIsFatalOutsideDev(t *testing.T) {
	chDB := chDatabaseName(t)
	workerEnv(t, chDB)
	require.NoError(t, RunMigrate(t.Context(), "v-test"))
	t.Setenv("REDIS_HOST", "127.0.0.1")
	t.Setenv("REDIS_PORT", "1")

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	err := RunWorker(ctx, "v-test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "valkey 127.0.0.1:1")
	assert.Contains(t, err.Error(), "SIGNALGATE_ENV=dev")

	t.Setenv("SIGNALGATE_ENV", "dev")
	runCtx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- RunWorker(runCtx, "v-test") }()
	select {
	case err := <-done:
		t.Fatalf("a dev worker without Valkey returned: %v", err)
	case <-time.After(2 * time.Second):
	}
	stop()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("the dev worker did not stop")
	}
}

// TestExportedMemoryLimit: worker_memory_limit_bytes is the Go memory
// limit, or 0 when none is set (debug.SetMemoryLimit reports
// math.MaxInt64) or the value is not positive.
func TestExportedMemoryLimit(t *testing.T) {
	for in, want := range map[int64]int64{math.MaxInt64: 0, 0: 0, -1: 0, 1200 << 20: 1200 << 20} {
		if got := exportedMemoryLimit(in); got != want {
			t.Errorf("exportedMemoryLimit(%d) = %d, want %d", in, got, want)
		}
	}
}

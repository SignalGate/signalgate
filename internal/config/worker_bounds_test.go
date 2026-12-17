package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// workerBoundsEnv lists the variables of the worker's mining bounds.
var workerBoundsEnv = []string{"MAX_CONCURRENT_MINES", "MAX_DATASET_ROWS", "CH_QUERY_MAX_MEMORY"}

func clearWorkerBounds(t *testing.T) {
	t.Helper()
	for _, k := range workerBoundsEnv {
		t.Setenv(k, "")
	}
}

// TestLoadWorker_BoundsDefaults pins the defaults of the mining bounds: two
// concurrent mines, a derived row cap (0) and no per-query memory limit.
func TestLoadWorker_BoundsDefaults(t *testing.T) {
	clearWorkerBounds(t)
	c, err := LoadWorker()
	require.NoError(t, err)
	assert.Equal(t, 2, c.MaxConcurrentMines)
	assert.Equal(t, DefaultMaxConcurrentMines, c.MaxConcurrentMines)
	assert.Equal(t, 0, c.MaxDatasetRows, "0 means derived from the memory limit")
	assert.Equal(t, int64(0), c.CHQueryMaxMemory, "no max_memory_usage sent by default")
}

// TestLoadWorker_BoundsFromEnv: every bound is read from its variable.
func TestLoadWorker_BoundsFromEnv(t *testing.T) {
	clearWorkerBounds(t)
	t.Setenv("MAX_CONCURRENT_MINES", "3")
	t.Setenv("MAX_DATASET_ROWS", "250000")
	t.Setenv("CH_QUERY_MAX_MEMORY", "2147483648")

	c, err := LoadWorker()
	require.NoError(t, err)
	assert.Equal(t, 3, c.MaxConcurrentMines)
	assert.Equal(t, 250000, c.MaxDatasetRows)
	assert.Equal(t, int64(2147483648), c.CHQueryMaxMemory)
}

// TestLoadWorker_RefusesBadBounds: a bound that is malformed or below its
// minimum is a boot error that names the variable. A malformed bound does
// not fall back to its default: a typo in a limit must not silently remove
// it.
func TestLoadWorker_RefusesBadBounds(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"MAX_CONCURRENT_MINES", "0"},
		{"MAX_CONCURRENT_MINES", "-1"},
		{"MAX_CONCURRENT_MINES", "two"},
		{"MAX_CONCURRENT_MINES", "1.5"},
		{"MAX_DATASET_ROWS", "-1"},
		{"MAX_DATASET_ROWS", "500k"},
		{"CH_QUERY_MAX_MEMORY", "-1"},
		{"CH_QUERY_MAX_MEMORY", "2GiB"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			clearWorkerBounds(t)
			t.Setenv(tc.key, tc.value)
			_, err := LoadWorker()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.key)
		})
	}
}

// TestLoadWorker_ZeroLimitsAreUnset: an explicit 0 for the row cap and the
// memory limit is the same as unset (derived cap, nothing sent).
func TestLoadWorker_ZeroLimitsAreUnset(t *testing.T) {
	clearWorkerBounds(t)
	t.Setenv("MAX_DATASET_ROWS", "0")
	t.Setenv("CH_QUERY_MAX_MEMORY", "0")
	c, err := LoadWorker()
	require.NoError(t, err)
	assert.Equal(t, 0, c.MaxDatasetRows)
	assert.Equal(t, int64(0), c.CHQueryMaxMemory)
}

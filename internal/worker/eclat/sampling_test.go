package eclat

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// sampledFixture is a sample of a window: a farm of 30 rows with renderer
// "farm" and no target events, and 270 human rows over nine renderers, a
// third of them target events.
func sampledFixture(sampleFactor uint64) *dataset.Dataset {
	groups := []valueGroup{{value: "farm", count: 30}}
	for _, v := range []string{"h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9"} {
		groups = append(groups,
			valueGroup{value: v, count: 20},
			valueGroup{value: v, count: 10, converted: true})
	}
	ds := oneFieldDataset("gpu_renderer", groups...)
	ds.SampleFactor = sampleFactor
	return ds
}

// TestMiner_SampledLoadScalesTheFloor: a load sampled with factor k holds
// about 1/k of each cluster, so the run's group-size floor is
// ceil(min_num_el_in_group / k). The 30-row farm in a 1-in-4 sample stands
// for about 120 real rows: with a stored floor of 100 the sampled run's floor
// is 25 and the farm is mined, while the same rows read as a whole window
// (k = 1) are below the floor. The stored spec is not changed.
func TestMiner_SampledLoadScalesTheFloor(t *testing.T) {
	spec := baseSpec("sampled_floor", []string{"gpu_renderer"})
	spec.MinNumElInGroup = 100
	spec.ConversionThreshold = 0.1

	res, err := runMinerResult(context.Background(), sampledFixture(4), spec)
	require.NoError(t, err)
	require.Len(t, res.Rules, 1, "the farm reaches the scaled floor")
	assert.Equal(t, "farm", res.Rules[0].Predicates["gpu_renderer"].Value)
	assert.Equal(t, 100, spec.MinNumElInGroup, "the caller's spec keeps its floor")

	res, err = runMinerResult(context.Background(), sampledFixture(1), spec)
	require.NoError(t, err)
	assert.Empty(t, res.Rules, "unsampled, 30 rows are below a floor of 100")
}

// TestMiner_SampledLoadMetrics: RunMetrics carries sample_rate = 1/k and
// capped for a sampled load, 1 and false for a whole window; the counts are
// those of the loaded (sampled) rows.
func TestMiner_SampledLoadMetrics(t *testing.T) {
	spec := baseSpec("sampled_metrics", []string{"gpu_renderer"})
	spec.MinNumElInGroup = 100
	spec.ConversionThreshold = 0.1

	res, err := runMinerResult(context.Background(), sampledFixture(4), spec)
	require.NoError(t, err)
	assert.Equal(t, 0.25, res.Metrics.SampleRate)
	assert.True(t, res.Metrics.Capped)
	assert.Equal(t, int64(300), res.Metrics.RowsTotal, "counts are of the sampled rows, not rescaled")
	assert.Equal(t, int64(30), res.Metrics.PredictionIfBlock.BlockedEvents)

	for _, k := range []uint64{0, 1} {
		res, err = runMinerResult(context.Background(), sampledFixture(k), spec)
		require.NoError(t, err)
		assert.Equalf(t, 1.0, res.Metrics.SampleRate, "k=%d", k)
		assert.Falsef(t, res.Metrics.Capped, "k=%d", k)
	}
}

// TestMiner_SampledEmptyLoadMetrics: the empty-dataset path reports the
// load's sampling too.
func TestMiner_SampledEmptyLoadMetrics(t *testing.T) {
	spec := baseSpec("sampled_empty", []string{"gpu_renderer"})
	ds := &dataset.Dataset{Fields: []string{"gpu_renderer"}, SampleFactor: 3}
	res, err := runMinerResult(context.Background(), ds, spec)
	require.NoError(t, err)
	assert.Empty(t, res.Rules)
	assert.InDelta(t, 1.0/3, res.Metrics.SampleRate, 1e-12)
	assert.True(t, res.Metrics.Capped)
}

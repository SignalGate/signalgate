package eclat

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// The memory a loaded row costs
//
// dataset.BytesPerRow, the row cost behind the derived MAX_DATASET_ROWS,
// comes from the measurement below: the live heap per row while an ECLAT run
// holds both its dataset and its inverted index, the run's peak (right after
// the index is built, the rows are released and the search runs on bitmaps).
// The rows are assembled by dataset.Builder, the code the ClickHouse loader
// assembles its rows with, from fresh strings as the driver returns them, so
// the retained memory is the loader's.

// footprintField is a synthetic fingerprint field: name, distinct values and
// the text of value i.
type footprintField struct {
	name     string
	distinct int
	text     func(i int) string
}

func numText(i int) string { return strconv.Itoa(i) }

// footprintFields are the dataset.RowCapFields fields of the flow the derived
// cap is sized for, with realistic cardinalities and value shapes.
var footprintFields = []footprintField{
	{"gpu_renderer", 300, func(i int) string {
		return fmt.Sprintf("ANGLE (Vendor %d, Renderer model %d Direct3D11 vs_5_0 ps_5_0, D3D11)", i%12, i)
	}},
	{"hardware_concurrency", 12, numText},
	{"device_memory", 6, numText},
	{"webrtc_supported", 2, func(i int) string { return strconv.FormatBool(i == 0) }},
	{"gpu_vendor", 12, func(i int) string { return fmt.Sprintf("Google Inc. (Vendor %d)", i) }},
	{"fonts_count", 80, numText},
	{"main_language", 40, func(i int) string { return fmt.Sprintf("l%d-R%d", i%20, i) }},
	{"user_agent_platform", 6, func(i int) string { return fmt.Sprintf("Platform%d", i) }},
	{"screen_width", 60, func(i int) string { return strconv.Itoa(320 + 16*i) }},
	{"timezone", 150, func(i int) string { return fmt.Sprintf("Region%d/City_%d", i%9, i) }},
	{"gpu_webgl2_supported", 2, func(i int) string { return strconv.FormatBool(i == 0) }},
	{"languages_length", 6, numText},
	{"screen_height", 60, func(i int) string { return strconv.Itoa(480 + 12*i) }},
	{"connection_rtt", 30, func(i int) string { return strconv.Itoa(25 * i) }},
	{"battery_charging", 3, func(i int) string { return []string{"true", "false", ""}[i] }},
	{"color_depth", 4, func(i int) string { return strconv.Itoa(16 + 8*i) }},
	{"max_touch_points", 6, numText},
	{"ua_data_platform", 6, func(i int) string { return fmt.Sprintf("Platform%d", i) }},
	{"cookie_enabled", 2, func(i int) string { return strconv.FormatBool(i == 0) }},
	{"connection_effective_type", 4, func(i int) string { return []string{"4g", "3g", "2g", "slow-2g"}[i] }},
}

// footprintDataset builds rows rows of the first fields fields through
// dataset.Builder. Values are skewed toward the first few of each field (as
// real fingerprints are) and every value is a fresh string, as the driver
// returns them; a third of the rows are target events.
func footprintDataset(rows, fields int) *dataset.Dataset {
	defs := footprintFields[:fields]
	names := make([]string, fields)
	for i, f := range defs {
		names[i] = f.name
	}
	rnd := rand.New(rand.NewPCG(7, 11))
	b := dataset.NewBuilder(names)
	vals := make([]string, fields)
	for r := 0; r < rows; r++ {
		for j, f := range defs {
			u := rnd.Float64()
			vals[j] = f.text(int(u * u * float64(f.distinct)))
		}
		b.Add(vals, r%3 == 0)
	}
	return b.Dataset()
}

// rowFootprint returns the live heap per row of a dataset of rows rows and
// fields fields alone, and with its inverted index and target bitmap (the
// run's peak).
func rowFootprint(rows, fields int) (datasetPerRow, peakPerRow float64) {
	var m0, m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)

	ds := footprintDataset(rows, fields)
	runtime.GC()
	runtime.ReadMemStats(&m1)

	idx := buildInvertedIndex(ds)
	conv := buildConvertersBitmap(ds)
	runtime.GC()
	runtime.ReadMemStats(&m2)

	runtime.KeepAlive(ds)
	runtime.KeepAlive(idx)
	runtime.KeepAlive(conv)
	n := float64(rows)
	return float64(int64(m1.HeapAlloc)-int64(m0.HeapAlloc)) / n,
		float64(int64(m2.HeapAlloc)-int64(m0.HeapAlloc)) / n
}

// TestRowFootprint_WithinBytesPerRow keeps dataset.BytesPerRow, the divisor
// of the derived cap, honest: the measured peak per row of a
// dataset.RowCapFields-field flow must stay within half of it (the factor 2
// is the headroom for the search and the collector). A change that makes
// rows heavier (no interning, a wider row layout) fails here until the row
// cost, and with it the derived cap, is measured again.
func TestRowFootprint_WithinBytesPerRow(t *testing.T) {
	require.Len(t, footprintFields, dataset.RowCapFields)
	ds, peak := rowFootprint(50_000, dataset.RowCapFields)
	t.Logf("bytes per row at %d fields: dataset %.0f, peak %.0f, BytesPerRow %d", dataset.RowCapFields, ds, peak, dataset.BytesPerRow)
	require.Greater(t, peak, 0.0)
	assert.LessOrEqual(t, 2*peak, float64(dataset.BytesPerRow),
		"BytesPerRow must be at least twice the measured %d-field peak", dataset.RowCapFields)
	assert.LessOrEqual(t, ds, peak)
	// Interned rows cost about one string header per field plus the row
	// slice: far below what a copy of every value would cost.
	assert.Less(t, ds, float64(dataset.RowCapFields*16+64),
		"rows are interned: about 16 bytes per field and the row header")
}

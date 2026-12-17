package dataset_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/worker/cube"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/eclat"
)

// Tests of the bounded load against a real ClickHouse: the count, the user
// sampling over MAX_DATASET_ROWS, the row ceiling, interning on the real scan
// path, the sampling-bias test and the per-query server limits.

// userEvents is the fixture of the sampling tests: user i logs events[i]
// events. Every event carries the user id in gpu_renderer, so a loaded row
// tells which user it belongs to; odd events are signup_verified.
func insertUserEvents(t *testing.T, db, tenant string, perUser []int) {
	t.Helper()
	at := time.Now().Add(-10 * time.Minute)
	var events []*model.Event
	for u, n := range perUser {
		user := fmt.Sprintf("user-%04d", u)
		for i := 0; i < n; i++ {
			method := methodSignup
			if i%2 == 1 {
				method = methodVerified
			}
			e := newEvent(tenant, user, method, at.Add(time.Duration(i)*time.Second))
			e.GPURenderer = user
			events = append(events, e)
		}
	}
	insertEvents(t, db, tenant, events)
}

// rowsPerUser counts a dataset's rows by the user id in gpu_renderer.
func rowsPerUser(ds *dataset.Dataset) map[string]int {
	out := map[string]int{}
	for _, row := range ds.Values {
		out[row[0]]++
	}
	return out
}

// sampledUsers asks ClickHouse which of the tenant's users the sampling term
// keeps for factor k.
func sampledUsers(t *testing.T, conn driver.Conn, db, tenant string, k uint64) map[string]bool {
	t.Helper()
	rows, err := conn.Query(t.Context(),
		"SELECT DISTINCT user_id FROM "+db+".events WHERE tenant_id = ? AND cityHash64(user_id) % ? = 0", tenant, k)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var u string
		require.NoError(t, rows.Scan(&u))
		out[u] = true
	}
	require.NoError(t, rows.Err())
	return out
}

// TestClickHouseLoad_UnderTheCapIsComplete: a window at or under the cap is
// loaded whole and is not marked sampled.
func TestClickHouseLoad_UnderTheCapIsComplete(t *testing.T) {
	db := freshDB(t)
	const tenant = "sample-under-cap"
	perUser := make([]int, 50)
	for i := range perUser {
		perUser[i] = 2
	}
	insertUserEvents(t, db, tenant, perUser)
	conn := openConn(t)
	spec := mineSpec(tenant, "under_cap", flowspec.StrategyEclat, []string{"gpu_renderer"})

	for _, maxRows := range []int{0, 100, 1000} {
		ds, err := dataset.NewClickHouseSource(conn, db, chEventsTable, dataset.WithMaxRows(maxRows)).Load(t.Context(), spec)
		require.NoError(t, err)
		assert.Equalf(t, 100, ds.Size, "max_rows=%d", maxRows)
		assert.LessOrEqualf(t, ds.SampleFactor, uint64(1), "max_rows=%d: not sampled", maxRows)
	}
}

// TestClickHouseLoad_SamplesUsersOverTheCap: over the cap the load keeps
// exactly the users ClickHouse hashes to 0 modulo k = ceil(count / cap),
// with every event of each kept user (both methods), never part of a user;
// the result is at most the row ceiling, marked with SampleFactor k, and
// the same on every load.
func TestClickHouseLoad_SamplesUsersOverTheCap(t *testing.T) {
	db := freshDB(t)
	const tenant = "sample-over-cap"
	perUser := make([]int, 400)
	total := 0
	for i := range perUser {
		perUser[i] = 1 + i%4 // 1 to 4 events, both methods from the second on
		total += perUser[i]
	}
	insertUserEvents(t, db, tenant, perUser)
	conn := openConn(t)
	spec := mineSpec(tenant, "over_cap", flowspec.StrategyEclat, []string{"gpu_renderer"})

	const maxRows = 300
	src := dataset.NewClickHouseSource(conn, db, chEventsTable, dataset.WithMaxRows(maxRows))
	ds, err := src.Load(t.Context(), spec)
	require.NoError(t, err)

	k := dataset.SampleFactor(uint64(total), maxRows)
	require.Greater(t, k, uint64(1))
	assert.Equal(t, k, ds.SampleFactor)
	assert.LessOrEqual(t, ds.Size, maxRows+maxRows/4, "within the row ceiling")

	want := sampledUsers(t, conn, db, tenant, k)
	require.NotEmpty(t, want)
	got := rowsPerUser(ds)
	assert.Len(t, got, len(want), "exactly the hashed users")
	for user, n := range got {
		require.Truef(t, want[user], "user %s is not one ClickHouse keeps for k=%d", user, k)
		var idx int
		_, err := fmt.Sscanf(user, "user-%04d", &idx)
		require.NoError(t, err)
		assert.Equalf(t, perUser[idx], n, "user %s keeps all of its events", user)
	}

	again, err := src.Load(t.Context(), spec)
	require.NoError(t, err)
	assert.Equal(t, got, rowsPerUser(again), "the same users on every load")
}

// TestClickHouseLoad_HeavyUserOverTheCeilingFails: sampling cannot split one
// user's events, so a window where one kept user holds most of the events is
// still over the cap after sampling. The load fails with ErrDatasetTooLarge
// once it passes the ceiling, instead of being cut short (which would bias
// it); the ECLAT run fails with it.
func TestClickHouseLoad_HeavyUserOverTheCeilingFails(t *testing.T) {
	db := freshDB(t)
	const tenant = "sample-heavy-user"
	conn := openConn(t)
	const maxRows = 100
	const heavyEvents, lightUsers = 300, 50
	k := dataset.SampleFactor(heavyEvents+lightUsers, maxRows)
	require.Equal(t, uint64(4), k)

	// Pick as the heavy user an id that ClickHouse keeps for k.
	heavy := ""
	for i := 0; i < 1000 && heavy == ""; i++ {
		cand := fmt.Sprintf("user-%04d", i)
		var h uint64
		require.NoError(t, conn.QueryRow(t.Context(), "SELECT toUInt64(cityHash64(?) % ?)", cand, k).Scan(&h))
		if h == 0 {
			heavy = cand
		}
	}
	require.NotEmpty(t, heavy)
	var idx int
	_, err := fmt.Sscanf(heavy, "user-%04d", &idx)
	require.NoError(t, err)
	perUser := make([]int, idx+lightUsers+1)
	perUser[idx] = heavyEvents
	light := 0
	for i := range perUser {
		if i != idx && light < lightUsers {
			perUser[i] = 1
			light++
		}
	}
	insertUserEvents(t, db, tenant, perUser)

	spec := mineSpec(tenant, "heavy_user", flowspec.StrategyEclat, []string{"gpu_renderer"})
	src := dataset.NewClickHouseSource(conn, db, chEventsTable, dataset.WithMaxRows(maxRows))
	_, err = src.Load(t.Context(), spec)
	require.ErrorIs(t, err, dataset.ErrDatasetTooLarge)
	assert.Contains(t, err.Error(), "cap 100")

	_, err = eclat.New(src).Run(t.Context(), spec)
	require.ErrorIs(t, err, dataset.ErrDatasetTooLarge, "the run fails; nothing is mined from part of a load")
	assert.False(t, errors.Is(err, context.DeadlineExceeded), "an error, not a timeout")

	// Uncapped, the same window loads whole.
	ds, err := dataset.NewClickHouseSource(conn, db, chEventsTable).Load(t.Context(), spec)
	require.NoError(t, err)
	assert.Equal(t, heavyEvents+lightUsers, ds.Size)
}

// TestClickHouseLoad_InternsRepeatedValues: on the real scan path, rows that
// hold the same value of a field share one string.
func TestClickHouseLoad_InternsRepeatedValues(t *testing.T) {
	db := freshDB(t)
	const tenant = "sample-interning"
	at := time.Now().Add(-10 * time.Minute)
	var events []*model.Event
	for i := 0; i < 40; i++ {
		e := newEvent(tenant, fmt.Sprintf("u%02d", i), methodSignup, at)
		e.GPURenderer = "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"
		e.Timezone = []string{"Europe/Lisbon", "America/Sao_Paulo"}[i%2]
		events = append(events, e)
	}
	insertEvents(t, db, tenant, events)

	spec := mineSpec(tenant, "interning", flowspec.StrategyEclat, []string{"gpu_renderer", "timezone"})
	ds, err := dataset.NewClickHouseSource(openConn(t), db, chEventsTable).Load(t.Context(), spec)
	require.NoError(t, err)
	require.Equal(t, 40, ds.Size)
	byValue := map[string]*byte{}
	for _, row := range ds.Values {
		for _, v := range row {
			p := unsafe.StringData(v)
			if first, ok := byValue[v]; ok {
				assert.Samef(t, first, p, "value %q is shared", v)
			} else {
				byValue[v] = p
			}
		}
	}
	assert.Len(t, byValue, 3)
}

// The sampling-bias fixture: humans convert (each logs a signup and, for
// three in five, a signup_verified) on six renderers; a farm signs up and
// never converts, on its own renderer.
const (
	biasHumans   = 6000 // 3600 of them convert: 9600 human events
	biasFarm     = 1200
	biasEvents   = 10800
	biasFarmGPU  = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)"
	biasMaxRows  = 2400 // ceil(10800 / 2400) = 5
	biasMinGroup = 800
)

var biasHumanGPUs = []string{
	"ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
	"ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)",
	"ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
	"ANGLE (AMD, AMD Radeon RX 580 Direct3D11 vs_5_0 ps_5_0, D3D11)",
	"Mali-G78",
	"Adreno (TM) 650",
}

func insertBiasFixture(t *testing.T, db, tenant string) {
	t.Helper()
	at := time.Now().Add(-10 * time.Minute)
	var events []*model.Event
	for i := 0; i < biasHumans; i++ {
		user := fmt.Sprintf("human-%05d", i)
		gpu := biasHumanGPUs[(i*7)%len(biasHumanGPUs)]
		e := newEvent(tenant, user, methodSignup, at)
		e.GPURenderer = gpu
		events = append(events, e)
		if i%5 < 3 {
			v := newEvent(tenant, user, methodVerified, at.Add(time.Second))
			v.GPURenderer = gpu
			events = append(events, v)
		}
	}
	for i := 0; i < biasFarm; i++ {
		e := newEvent(tenant, fmt.Sprintf("farm-%05d", i), methodSignup, at)
		e.GPURenderer = biasFarmGPU
		events = append(events, e)
	}
	insertEvents(t, db, tenant, events)
}

// conversionByValue is target rows ÷ method rows per value of field 0.
func conversionByValue(ds *dataset.Dataset) map[string]float64 {
	method, target := map[string]float64{}, map[string]float64{}
	for i, row := range ds.Values {
		if ds.Converted[i] {
			target[row[0]]++
		} else {
			method[row[0]]++
		}
	}
	out := map[string]float64{}
	for v, n := range method {
		out[v] = target[v] / n
	}
	return out
}

// unsampledView hands the miner a sampled load as if it were the whole
// window (SampleFactor dropped), to show what the floor scaling is for.
type unsampledView struct{ dataset.DataSource }

func (u unsampledView) Load(ctx context.Context, spec flowspec.FlowSpec) (*dataset.Dataset, error) {
	ds, err := u.DataSource.Load(ctx, spec)
	if ds != nil {
		ds.SampleFactor = 1
	}
	return ds, err
}

// TestSampling_ConversionWithinTolerance is the sampling-bias test: a load
// sampled by user over the cap keeps the window's conversion. The base
// conversion and every cluster's conversion of the sample stay within
// tolerance of the whole window's, the farm cluster stays at 0, and ECLAT
// mines the same rule from the sample as from the whole window, because the
// group-size floor is divided by k (without that division the sampled farm
// is below the floor). The sampled run reports capped and sample_rate 1/k;
// CUBE runs in ClickHouse and is not sampled.
func TestSampling_ConversionWithinTolerance(t *testing.T) {
	db := freshDB(t)
	const tenant = "sample-bias"
	insertBiasFixture(t, db, tenant)
	conn := openConn(t)
	spec := mineSpec(tenant, "bias", flowspec.StrategyEclat, []string{"gpu_renderer"})
	spec.MinNumElInGroup = biasMinGroup
	spec.ConversionThreshold = 0.1

	full := dataset.NewClickHouseSource(conn, db, chEventsTable)
	capped := dataset.NewClickHouseSource(conn, db, chEventsTable, dataset.WithMaxRows(biasMaxRows))

	fullDS, err := full.Load(t.Context(), spec)
	require.NoError(t, err)
	sampleDS, err := capped.Load(t.Context(), spec)
	require.NoError(t, err)
	require.Equal(t, biasEvents, fullDS.Size)
	require.Equal(t, uint64(5), sampleDS.SampleFactor)
	t.Logf("sampled %d of %d rows (k=5)", sampleDS.Size, fullDS.Size)
	assert.InDelta(t, float64(fullDS.Size)/5, float64(sampleDS.Size), float64(fullDS.Size)/5*0.15,
		"about 1/k of the rows")

	fullConv, sampleConv := conversionByValue(fullDS), conversionByValue(sampleDS)
	require.Len(t, sampleConv, len(fullConv), "every cluster is represented in the sample")
	for v, want := range fullConv {
		assert.InDeltaf(t, want, sampleConv[v], 0.1, "cluster %.20s… conversion", v)
	}
	assert.Equal(t, 0.0, sampleConv[biasFarmGPU], "the farm never converts, sampled or not")

	fullRes, err := eclat.New(full).Run(t.Context(), spec)
	require.NoError(t, err)
	sampleRes, err := eclat.New(capped).Run(t.Context(), spec)
	require.NoError(t, err)

	require.NotNil(t, fullRes.Metrics.BaseConversion)
	require.NotNil(t, sampleRes.Metrics.BaseConversion)
	t.Logf("base conversion: full %.4f, sampled %.4f", *fullRes.Metrics.BaseConversion, *sampleRes.Metrics.BaseConversion)
	assert.InDelta(t, *fullRes.Metrics.BaseConversion, *sampleRes.Metrics.BaseConversion, 0.05,
		"the sampled base conversion is within tolerance of the full one")
	assert.InDelta(t, fullRes.Metrics.PredictionIfBlock.BlockedFraction,
		sampleRes.Metrics.PredictionIfBlock.BlockedFraction, 0.05)

	farmRule := func(rules []rule.Rule) bool {
		return len(rules) == 1 && rules[0].Predicates["gpu_renderer"] ==
			rule.Predicate{Operator: rule.OpEqual, Value: biasFarmGPU}
	}
	assert.True(t, farmRule(fullRes.Rules), "the whole window mines the farm: %+v", fullRes.Rules)
	assert.True(t, farmRule(sampleRes.Rules), "the sample mines the same rule: %+v", sampleRes.Rules)

	assert.False(t, fullRes.Metrics.Capped)
	assert.Equal(t, 1.0, fullRes.Metrics.SampleRate)
	assert.True(t, sampleRes.Metrics.Capped)
	assert.Equal(t, 0.2, sampleRes.Metrics.SampleRate)
	assert.Equal(t, int64(sampleDS.Size), sampleRes.Metrics.RowsTotal, "counts are of the sample")

	// Without dividing the floor by k, the sampled farm (about 240 rows) is
	// below the floor of 800 and the flow mines nothing.
	unscaled, err := eclat.New(unsampledView{capped}).Run(t.Context(), spec)
	require.NoError(t, err)
	assert.Empty(t, unscaled.Rules, "the floor division is what keeps the farm")

	cubeSpec := spec
	cubeSpec.Strategy = flowspec.StrategyCube
	cubeRes, err := cube.New(conn, db, chEventsTable).Run(t.Context(), cubeSpec)
	require.NoError(t, err)
	assert.False(t, cubeRes.Metrics.Capped, "CUBE runs in ClickHouse and is not sampled")
	assert.Equal(t, 1.0, cubeRes.Metrics.SampleRate)
	assert.Equal(t, int64(biasEvents), cubeRes.Metrics.RowsTotal)
	assert.True(t, farmRule(cubeRes.Rules), "CUBE mines the farm from the whole window: %+v", cubeRes.Rules)
}

// limitedConn opens the worker's connection with a per-query memory limit.
func limitedConn(t *testing.T, limits dataset.QueryLimits) driver.Conn {
	t.Helper()
	cfg := connConfig(requireClickHouse(t))
	cfg.Limits = limits
	conn, err := dataset.OpenClickHouseConn(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// serverLimits reads the two limits as the server applies them to a query run
// under ctx on conn.
func serverLimits(t *testing.T, ctx context.Context, conn driver.Conn) (maxMemory, maxExecution string) {
	t.Helper()
	require.NoError(t, conn.QueryRow(ctx,
		"SELECT toString(getSetting('max_memory_usage')), toString(getSetting('max_execution_time'))").
		Scan(&maxMemory, &maxExecution))
	return maxMemory, maxExecution
}

// TestQueryLimits_ReachTheServer: CH_QUERY_MAX_MEMORY is what the server
// applies to each query, also under a run's budget deadline, for which the
// driver itself sends max_execution_time = deadline + 5s. Without a limit
// the server keeps its own memory setting.
func TestQueryLimits_ReachTheServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	mem, exec := serverLimits(t, ctx, openConn(t))
	assert.Equal(t, "0", mem, "no limit configured: the server default")
	assert.Contains(t, []string{"64", "65"}, exec, "the driver's own deadline + 5s")

	mem, exec = serverLimits(t, ctx, limitedConn(t, dataset.QueryLimits{MaxMemoryUsage: 123456789}))
	assert.Equal(t, "123456789", mem)
	assert.Contains(t, []string{"64", "65"}, exec, "the memory limit keeps the driver's deadline value")
}

// TestQueryLimits_ExceededIsAnError: a query over the memory limit fails on
// the server with an ordinary error, not a context deadline, so the runner
// records status error, not timeout.
func TestQueryLimits_ExceededIsAnError(t *testing.T) {
	db := freshDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	small := limitedConn(t, dataset.QueryLimits{MaxMemoryUsage: 20 << 20})
	var n uint64
	err := small.QueryRow(ctx, "SELECT length(groupArray(number)) FROM numbers(50000000)").Scan(&n)
	require.Error(t, err)
	assert.False(t, errors.Is(err, context.DeadlineExceeded), "a server error, not a deadline: %v", err)
	assert.Contains(t, strings.ToLower(err.Error()), "memory limit")

	// The worker's own queries run under the limits too: a sampled load
	// through the limited connection still works.
	ok := limitedConn(t, dataset.QueryLimits{MaxMemoryUsage: 1 << 30})
	perUser := make([]int, 40)
	for i := range perUser {
		perUser[i] = 2
	}
	insertUserEvents(t, db, "limits-load", perUser)
	spec := mineSpec("limits-load", "limits", flowspec.StrategyEclat, []string{"gpu_renderer"})
	ds, err := dataset.NewClickHouseSource(ok, db, chEventsTable, dataset.WithMaxRows(50)).Load(ctx, spec)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), ds.SampleFactor)
	assert.Positive(t, ds.Size)
}

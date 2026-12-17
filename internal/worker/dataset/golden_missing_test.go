package dataset_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/runmetrics"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/worker/cube"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/eclat"
)

// The NULL-and-empty golden fixture: a farm that lacks one Nullable field
// (gpu_max_texture_size, NULL) and one String field with an empty default
// (gpu_renderer, the empty string), mixed with humans that have both. The
// farm and half the humans share a vendor. Farm and human user ids
// alternate, so in storage order every farm row follows a human row: the
// exact case where a NULL used to take the previous row's value.
const (
	goldenFarmEvents = 20
	goldenHumans     = 20 // each logs one signup and one signup_verified
	goldenVendor     = "Google Inc. (Apple)"
)

var goldenFields = []string{"gpu_max_texture_size", "gpu_renderer", "gpu_vendor"}

// goldenFarmMember is a browser of the farm: the shared vendor, no renderer,
// no texture size.
func goldenFarmMember(tenant, user string, at time.Time) *model.Event {
	e := newEvent(tenant, user, methodSignup, at)
	e.GPUVendor = goldenVendor
	return e
}

// goldenHuman is human i: both fields present; even humans share the farm's
// vendor.
func goldenHuman(tenant, user, method string, i int, at time.Time) *model.Event {
	e := newEvent(tenant, user, method, at)
	if i%2 == 0 {
		e.GPUVendor = goldenVendor
		e.GPURenderer = "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"
		size := 16384
		e.GPUMaxTextureSize = &size
	} else {
		e.GPUVendor = "Intel Inc."
		e.GPURenderer = "Intel(R) Iris(TM) Plus Graphics 655"
		size := 8192
		e.GPUMaxTextureSize = &size
	}
	return e
}

func insertGoldenFixture(t *testing.T, db, tenant string) {
	t.Helper()
	at := time.Now().Add(-10 * time.Minute)
	var events []*model.Event
	for i := 0; i < goldenFarmEvents; i++ {
		events = append(events, goldenFarmMember(tenant, fmt.Sprintf("u%03d", 2*i+1), at))
	}
	for i := 0; i < goldenHumans; i++ {
		user := fmt.Sprintf("u%03d", 2*i)
		events = append(events,
			goldenHuman(tenant, user, methodSignup, i, at),
			goldenHuman(tenant, user, methodVerified, i, at.Add(time.Second)))
	}
	insertEvents(t, db, tenant, events)
}

// requireMissingOnly fails when a rule tests a golden missing field with any
// operator other than `missing`: no `equal` on the empty string, no `in`
// holding a missing value, no value on a `missing` predicate.
func requireMissingOnly(t *testing.T, rules []rule.Rule, fields ...string) {
	t.Helper()
	for _, rl := range rules {
		for _, f := range fields {
			p, ok := rl.Predicates[f]
			if !ok {
				continue
			}
			assert.Equal(t, rule.OpMissing, p.Operator, "rule %q: %s", rl.Description, f)
			assert.Empty(t, p.Value, "rule %q: a missing predicate has no value", rl.Description)
		}
	}
}

// hasPredicates reports whether some rule has exactly the given predicates.
func hasPredicates(rules []rule.Rule, want map[string]rule.Predicate) bool {
	for _, rl := range rules {
		if len(rl.Predicates) != len(want) {
			continue
		}
		same := true
		for f, p := range want {
			if rl.Predicates[f] != p {
				same = false
				break
			}
		}
		if same {
			return true
		}
	}
	return false
}

// requireFarmOnlyBlocked checks a block prediction that counts exactly the
// farm: every farm event blocked and no human, so the survivors convert 1:1.
func requireFarmOnlyBlocked(t *testing.T, p runmetrics.BlockPrediction) {
	t.Helper()
	assert.Equal(t, int64(goldenFarmEvents), p.BlockedEvents)
	require.NotNil(t, p.SurvivorConversion)
	assert.InDelta(t, 1.0, *p.SurvivorConversion, 1e-9, "no human event is blocked")
}

// TestGolden_LoaderReadsNullAsMissing: through the ECLAT loader, every farm
// row reads both missing fields as the empty string, even though it follows
// a human row with values, and no human row reads one as missing. With a
// plain toString and the reused scan buffer, a farm row read the previous
// human's texture size.
func TestGolden_LoaderReadsNullAsMissing(t *testing.T) {
	db := freshDB(t)
	const tenant = "golden-loader"
	insertGoldenFixture(t, db, tenant)

	src := dataset.NewClickHouseSource(openConn(t), db, chEventsTable)
	ds, err := src.Load(t.Context(), mineSpec(tenant, "golden", flowspec.StrategyEclat, goldenFields))
	require.NoError(t, err)
	require.Equal(t, goldenFarmEvents+2*goldenHumans, ds.Size)
	require.Equal(t, goldenFields, ds.Fields)

	missingTexture, missingRenderer := 0, 0
	for i, row := range ds.Values {
		texture, renderer, vendor := row[0], row[1], row[2]
		if dataset.IsMissing(texture) {
			missingTexture++
			assert.False(t, ds.Converted[i], "only farm rows lack the texture size")
		} else {
			assert.Contains(t, []string{"16384", "8192"}, texture)
		}
		if dataset.IsMissing(renderer) {
			missingRenderer++
			assert.Empty(t, renderer, "a missing String reads as the empty string")
		}
		assert.NotEmpty(t, vendor)
	}
	assert.Equal(t, goldenFarmEvents, missingTexture, "every farm row, and only those, lacks the texture size")
	assert.Equal(t, goldenFarmEvents, missingRenderer, "every farm row, and only those, lacks the renderer")
}

// TestGolden_NullAndEmpty_BothMinersEmitMissing is the golden test of
// missing values: ECLAT and CUBE both emit `missing` on the Nullable field
// and on the String field with an empty default, never an `equal` on the
// empty string and never an `in` holding a missing value; their block
// predictions count exactly the farm; and the server's engine blocks a
// fresh farm member and allows the humans.
func TestGolden_NullAndEmpty_BothMinersEmitMissing(t *testing.T) {
	db := freshDB(t)
	const tenant = "golden-missing"
	insertGoldenFixture(t, db, tenant)
	conn := openConn(t)

	freshFarm := goldenFarmMember(tenant, "fresh-farm", time.Now())
	humanSameVendor := goldenHuman(tenant, "fresh-human-0", methodSignup, 0, time.Now())
	humanOtherVendor := goldenHuman(tenant, "fresh-human-1", methodSignup, 1, time.Now())

	t.Run("eclat", func(t *testing.T) {
		spec := mineSpec(tenant, "golden-eclat", flowspec.StrategyEclat, goldenFields)
		res, err := eclat.New(dataset.NewClickHouseSource(conn, db, chEventsTable)).Run(t.Context(), spec)
		require.NoError(t, err)

		requireValidRules(t, res.Rules)
		requireMissingOnly(t, res.Rules, "gpu_max_texture_size", "gpu_renderer")
		missing := rule.Predicate{Operator: rule.OpMissing}
		assert.True(t, hasPredicates(res.Rules, map[string]rule.Predicate{"gpu_max_texture_size": missing}),
			"ECLAT emits missing on the Nullable field: %v", res.Rules)
		assert.True(t, hasPredicates(res.Rules, map[string]rule.Predicate{"gpu_renderer": missing}),
			"ECLAT emits missing on the String field with an empty default: %v", res.Rules)
		assert.Len(t, res.Rules, 2, "the two minimal farm rules only: %v", res.Rules)
		requireFarmOnlyBlocked(t, res.Metrics.PredictionIfBlock)

		assert.Equal(t, rule.ActionBlock, verdict(res.Rules, tenant, freshFarm), "a fresh farm member is blocked")
		assert.Equal(t, rule.ActionAllow, verdict(res.Rules, tenant, humanSameVendor))
		assert.Equal(t, rule.ActionAllow, verdict(res.Rules, tenant, humanOtherVendor))
	})

	t.Run("cube", func(t *testing.T) {
		// languages is not minable: CUBE leaves it out instead of grouping on
		// an array it could never match.
		fields := append(append([]string(nil), goldenFields...), "languages")
		spec := mineSpec(tenant, "golden-cube", flowspec.StrategyCube, fields)
		res, err := cube.New(conn, db, chEventsTable).Run(t.Context(), spec)
		require.NoError(t, err)

		requireValidRules(t, res.Rules)
		requireMissingOnly(t, res.Rules, "gpu_max_texture_size", "gpu_renderer")
		missing := rule.Predicate{Operator: rule.OpMissing}
		require.Len(t, res.Rules, 1, "the one farm grouping set survives the HAVING: %v", res.Rules)
		assert.Equal(t, map[string]rule.Predicate{
			"gpu_max_texture_size": missing,
			"gpu_renderer":         missing,
			"gpu_vendor":           {Operator: rule.OpEqual, Value: goldenVendor},
		}, res.Rules[0].Predicates)
		// The block count renders missing as IN ('', '[]') on real
		// ClickHouse and counts the farm exactly.
		requireFarmOnlyBlocked(t, res.Metrics.PredictionIfBlock)

		assert.Equal(t, rule.ActionBlock, verdict(res.Rules, tenant, freshFarm), "a fresh farm member is blocked")
		assert.Equal(t, rule.ActionAllow, verdict(res.Rules, tenant, humanSameVendor))
		assert.Equal(t, rule.ActionAllow, verdict(res.Rules, tenant, humanOtherVendor))
	})
}

// TestGolden_MissingExprOnEveryColumnKind runs dataset.MissingExpr, the
// test the CUBE block count uses, on real columns of each kind: a Nullable
// number, a String with an empty default and an Array(String) (an empty
// array reads as "[]"). It counts the events the engine sees the field
// absent on, and nothing else.
func TestGolden_MissingExprOnEveryColumnKind(t *testing.T) {
	db := freshDB(t)
	const tenant = "golden-missing-expr"
	at := time.Now().Add(-5 * time.Minute)
	var events []*model.Event
	for i := 0; i < 6; i++ {
		e := newEvent(tenant, fmt.Sprintf("u%d", i), methodSignup, at)
		if i%2 == 0 { // present on even events
			size := 4096
			e.GPUMaxTextureSize = &size
			e.GPURenderer = "Mesa"
			e.Languages = []string{"en-US", "fr"}
		}
		events = append(events, e)
	}
	insertEvents(t, db, tenant, events)
	conn := openConn(t)

	for _, f := range []string{"gpu_max_texture_size", "gpu_renderer", "languages"} {
		var missing, absent uint64
		q := fmt.Sprintf("SELECT countIf(%s), countIf(NOT (%s)) FROM %s.events AS e WHERE e.tenant_id = ?",
			dataset.MissingExpr(f), dataset.MissingExpr(f), db)
		require.NoError(t, conn.QueryRow(t.Context(), q, tenant).Scan(&missing, &absent), f)
		assert.Equal(t, uint64(3), missing, "%s: missing on the odd events", f)
		assert.Equal(t, uint64(3), absent, "%s: present on the even events", f)
	}

	// The engine agrees: the odd events lack all three fields.
	for i, e := range events {
		for _, f := range []string{"gpu_max_texture_size", "gpu_renderer", "languages"} {
			_, present := e.FieldValue(f)
			assert.Equal(t, i%2 == 0, present, "event %d field %s", i, f)
		}
	}
}

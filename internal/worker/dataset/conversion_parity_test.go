package dataset_test

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/worker/cube"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/eclat"
	"github.com/SignalGate/signalgate/internal/worker/strategy"
)

// The conversion-parity fixture (ARCHITECTURE 3.10): clusters of
// one gpu_vendor each, built around the emission edges, plus a cluster of
// a missing timezone. Inside most clusters the other two included fields
// (timezone, and the integer screen_width) take several values; inside the
// replay cluster both are constant, at values other clusters share. CUBE's
// rule that every rolled-up field must vary in its group (cube.buildSQL) skips a
// set of max_itemset_size fields, since no emittable set describes its
// rows better: so CUBE emits the replay cluster, as ECLAT, which has no
// such rule, does. Every field holds fewer distinct values than
// max_divisions_per_field, so ECLAT buckets nothing and both miners judge
// the same clusters.
const (
	parityThreshold = 0.25 // exactly representable, so the edge cluster sits on it in both float64 and ClickHouse
	parityMinGroup  = 5
	parityDivisions = 10
)

var parityFields = []string{"gpu_vendor", "timezone", "screen_width"}

// parityVendor is one gpu_vendor cluster: its events of the flow's method
// and of the target method.
type parityVendor struct {
	vendor            string
	method, converted int
}

var parityVendors = []parityVendor{
	{"Farm GPU Inc.", 20, 0},  // conversion 0: emitted
	{"Near GPU Inc.", 9, 2},   // 2/9 just below the threshold: emitted
	{"Edge GPU Inc.", 8, 2},   // 2/8 exactly at the threshold: not emitted
	{"Target GPU Inc.", 0, 6}, // only target events: no defined conversion, never emitted
	{"Human GPU Inc.", 20, 20},
	{"Small GPU Inc.", 3, 0}, // below min_num_el_in_group
	// One device replayed: every event holds the same timezone and width.
	{parityReplay, 12, 0},
}

// parityReplay is the vendor of the replay cluster, whose events all hold
// parityReplayTimezone and parityReplayWidth; other clusters hold both
// values too, at the conversions oracleClusters judges.
const (
	parityReplay         = "Replay GPU Inc."
	parityReplayTimezone = "Asia/Tokyo"
	parityReplayWidth    = 2560
)

var (
	parityTimezones = []string{"Europe/Lisbon", "America/Chicago", "Asia/Tokyo"}
	parityWidths    = []int{1920, 1440, 2560}
)

// parityEvents builds the fixture. Within a cluster the timezone and the
// width cycle at different speeds, except in the replay cluster, which
// holds both constant; the first eight farm events and the first target
// event have no timezone, which makes a low-converting cluster of the
// missing timezone across two vendors.
func parityEvents(tenant string, at time.Time) []*model.Event {
	var events []*model.Event
	user := 0
	for _, v := range parityVendors {
		n := 0
		add := func(method string) {
			e := newEvent(tenant, fmt.Sprintf("u%04d", user), method, at)
			user++
			e.GPUVendor = v.vendor
			missingTZ := (v.vendor == "Farm GPU Inc." && n < 8) || (v.vendor == "Target GPU Inc." && n == 0)
			if !missingTZ {
				e.Timezone = parityTimezones[n%len(parityTimezones)]
			}
			width := parityWidths[(n/2)%len(parityWidths)]
			if v.vendor == parityReplay {
				e.Timezone, width = parityReplayTimezone, parityReplayWidth
			}
			e.ScreenWidth = &width
			events = append(events, e)
			n++
		}
		for i := 0; i < v.method; i++ {
			add(methodSignup)
		}
		for i := 0; i < v.converted; i++ {
			add(methodVerified)
		}
	}
	return events
}

// parityValue is the value of one included field of e as both miners read
// it: its text, or the empty string for a missing value (dataset.ColumnExpr).
func parityValue(e *model.Event, field string) string {
	switch field {
	case "gpu_vendor":
		return e.GPUVendor
	case "timezone":
		return e.Timezone
	case "screen_width":
		if e.ScreenWidth == nil {
			return ""
		}
		return strconv.Itoa(*e.ScreenWidth)
	}
	panic("parityValue: " + field)
}

// cluster is one one-field cluster of the fixture as the oracle judges it.
type cluster struct {
	predicates string // the rule's predicate set as JSON
	support    int64  // events of both methods
	method     int64  // events of the flow's method
	conversion float64
}

// predicateKey is a rule's predicate set as compact JSON (sorted keys).
func predicateKey(t *testing.T, preds map[string]rule.Predicate) string {
	t.Helper()
	raw, err := json.Marshal(preds)
	require.NoError(t, err)
	return string(raw)
}

// oracleClusters judges every one-field cluster of the fixture by
// ARCHITECTURE 3.10: a rule when it holds at least min events of the two
// methods together, at least one event of the flow's method, and a
// conversion (target ÷ method events) below the threshold. It returns the
// clusters that pass and every cluster by its predicate set.
func oracleClusters(t *testing.T, events []*model.Event) (emitted, all map[string]cluster) {
	t.Helper()
	emitted, all = map[string]cluster{}, map[string]cluster{}
	for _, f := range parityFields {
		byValue := map[string]*cluster{}
		var values []string
		for _, e := range events {
			v := parityValue(e, f)
			c, ok := byValue[v]
			if !ok {
				p := rule.Predicate{Operator: rule.OpEqual, Value: v}
				if v == "" {
					p = rule.Predicate{Operator: rule.OpMissing}
				}
				c = &cluster{predicates: predicateKey(t, map[string]rule.Predicate{f: p})}
				byValue[v] = c
				values = append(values, v)
			}
			c.support++
			if e.Method == methodSignup {
				c.method++
			}
		}
		require.LessOrEqual(t, len(values), parityDivisions, "%s fits max_divisions_per_field", f)
		for _, v := range values {
			c := byValue[v]
			if c.method > 0 {
				c.conversion = float64(c.support-c.method) / float64(c.method)
			}
			all[c.predicates] = *c
			if c.support >= parityMinGroup && c.method > 0 && c.conversion < parityThreshold {
				emitted[c.predicates] = *c
			}
		}
	}
	return emitted, all
}

// otherValues returns the values the other included field takes among the
// events whose field holds value (the missing one counts as a value, as in
// CUBE).
func otherValues(events []*model.Event, field, value, other string) map[string]bool {
	seen := map[string]bool{}
	for _, e := range events {
		if parityValue(e, field) == value {
			seen[parityValue(e, other)] = true
		}
	}
	return seen
}

// requireFixtureShape checks the fixture's own premise: the replay
// cluster holds each other included field at one value, and the farm
// cluster takes several values of each.
func requireFixtureShape(t *testing.T, events []*model.Event) {
	t.Helper()
	for _, other := range parityFields[1:] {
		require.Len(t, otherValues(events, "gpu_vendor", parityReplay, other), 1,
			"the fixture: %s is constant in the replay cluster", other)
		require.GreaterOrEqual(t, len(otherValues(events, "gpu_vendor", "Farm GPU Inc.", other)), 2,
			"the fixture: %s varies in the farm cluster", other)
	}
}

// TestConversionParity_BothMinersEmitTheSameClusters: on one ClickHouse
// fixture whose fields fit max_divisions_per_field, ECLAT and CUBE with
// max_itemset_size 1 emit exactly the same one-field clusters, the ones
// ARCHITECTURE 3.10 makes rules, with the same support and conversion.
// Neither emits the cluster that sits exactly on conversion_threshold
// (2 of 8), the cluster with only target events (no defined conversion),
// or the one below min_num_el_in_group; both emit the cluster just below
// the threshold (2 of 9), the farm, the replay cluster whose other fields
// are constant and the missing timezone as a missing predicate. Every
// emitted rule matches, through the server's engine, exactly the events of
// its cluster.
func TestConversionParity_BothMinersEmitTheSameClusters(t *testing.T) {
	db := freshDB(t)
	const tenant = "conversion-parity"
	events := parityEvents(tenant, time.Now().Add(-10*time.Minute))
	requireFixtureShape(t, events)
	want, all := oracleClusters(t, events)

	// The fixture's edges, as the oracle sees them.
	vendor := func(v string) string {
		return predicateKey(t, map[string]rule.Predicate{"gpu_vendor": {Operator: rule.OpEqual, Value: v}})
	}
	missingTZ := predicateKey(t, map[string]rule.Predicate{"timezone": {Operator: rule.OpMissing}})
	require.Equal(t, parityThreshold, all[vendor("Edge GPU Inc.")].conversion, "the edge cluster sits on the threshold")
	require.Zero(t, all[vendor("Target GPU Inc.")].method, "the target cluster holds no event of the flow's method")
	require.GreaterOrEqual(t, all[vendor("Target GPU Inc.")].support, int64(parityMinGroup), "and is large enough to be judged")
	for _, key := range []string{vendor("Farm GPU Inc."), vendor("Near GPU Inc."), vendor(parityReplay), missingTZ} {
		require.Contains(t, want, key, "the oracle emits %s", key)
	}
	for _, key := range []string{vendor("Edge GPU Inc."), vendor("Target GPU Inc."), vendor("Human GPU Inc."), vendor("Small GPU Inc.")} {
		require.NotContains(t, want, key, "the oracle does not emit %s", key)
	}

	insertEvents(t, db, tenant, events)
	conn := openConn(t)
	miners := []struct {
		kind  flowspec.StrategyKind
		miner strategy.Strategy
	}{
		{flowspec.StrategyEclat, eclat.New(dataset.NewClickHouseSource(conn, db, chEventsTable))},
		{flowspec.StrategyCube, cube.New(conn, db, chEventsTable)},
	}
	mined := map[flowspec.StrategyKind]map[string]cluster{}
	for _, m := range miners {
		spec := mineSpec(tenant, "parity-"+string(m.kind), m.kind, parityFields)
		spec.MaxItemsetSize = 1
		spec.MinNumElInGroup = parityMinGroup
		spec.MaxDivisionsPerField = parityDivisions
		spec.ConversionThreshold = parityThreshold
		res, err := m.miner.Run(t.Context(), spec)
		require.NoError(t, err, "%s", m.kind)
		require.Len(t, res.Stats, len(res.Rules), "%s: one stats entry per rule", m.kind)
		requireValidRules(t, res.Rules)

		got := map[string]cluster{}
		for i, rl := range res.Rules {
			require.Len(t, rl.Predicates, 1, "%s: max_itemset_size 1 gives one-field rules: %q", m.kind, rl.Description)
			key := predicateKey(t, rl.Predicates)
			require.NotContains(t, got, key, "%s emits %s once", m.kind, key)
			st := res.Stats[i]
			require.NotNil(t, st.Conversion, "%s %s", m.kind, key)
			got[key] = cluster{predicates: key, support: st.Support, conversion: *st.Conversion}

			// Through the engine, the rule matches exactly its cluster.
			var matched int64
			for _, e := range events {
				if verdict([]rule.Rule{rl}, tenant, e) == rule.ActionBlock {
					matched++
				}
			}
			assert.Equal(t, st.Support, matched, "%s %s: the engine matches the cluster's events", m.kind, key)
		}
		mined[m.kind] = got

		keys := func(m map[string]cluster) []string {
			var out []string
			for k := range m {
				out = append(out, k)
			}
			sort.Strings(out)
			return out
		}
		assert.Equal(t, keys(want), keys(got), "%s emits exactly the clusters of ARCHITECTURE 3.10", m.kind)
		for key, w := range want {
			if g, ok := got[key]; ok {
				assert.Equal(t, w.support, g.support, "%s %s: support", m.kind, key)
				assert.Equal(t, w.conversion, g.conversion, "%s %s: conversion", m.kind, key)
			}
		}
	}
	assert.Equal(t, mined[flowspec.StrategyEclat], mined[flowspec.StrategyCube], "ECLAT and CUBE emit the same clusters")
	t.Logf("both miners emitted %d one-field clusters of %d judged", len(want), len(all))
}

// The clone cluster of TestCube_KeepsAClusterHeldConstantBeyondMaxItemsetSize:
// one device replayed, every included value of which no other event holds.
const (
	parityClone         = "Clone GPU Inc."
	parityCloneTimezone = "Pacific/Auckland"
	parityCloneWidth    = 1366
	parityCloneEvents   = 12
)

// cloneSets returns the field lists (sorted, comma-joined) of the rules
// that test a value of the clone cluster, sorted. Such a rule matches only
// the clone's events, so each of its predicates must be an `equal` on the
// clone's value.
func cloneSets(t *testing.T, kind flowspec.StrategyKind, rules []rule.Rule) []string {
	t.Helper()
	clone := map[string]string{
		"gpu_vendor": parityClone, "timezone": parityCloneTimezone, "screen_width": strconv.Itoa(parityCloneWidth),
	}
	var out []string
	for _, rl := range rules {
		var fs []string
		cloned := false
		for f, p := range rl.Predicates {
			fs = append(fs, f)
			cloned = cloned || (p.Operator == rule.OpEqual && p.Value == clone[f])
		}
		if !cloned {
			continue
		}
		for f, p := range rl.Predicates {
			require.Equal(t, rule.Predicate{Operator: rule.OpEqual, Value: clone[f]}, p,
				"%s %q: a rule over the clone's values tests only the clone's values", kind, rl.Description)
		}
		sort.Strings(fs)
		out = append(out, strings.Join(fs, ","))
	}
	sort.Strings(out)
	return out
}

// TestCube_KeepsAClusterHeldConstantBeyondMaxItemsetSize: a cluster that
// holds every included field constant, at values no other event holds, is
// one set of rows that each subset of its values describes. CUBE emits it
// as the sets of max_itemset_size fields while the full set is beyond the
// bound (max_itemset_size 2: the three two-field sets), and as the full set
// alone once that fits (max_itemset_size 3), never as a set that rolls up a
// constant field below the bound (cube.buildSQL). ECLAT emits its minimal sets, the
// three one-field sets, at both sizes. Through the engine, each miner's
// rules block every event of the cluster at both sizes.
func TestCube_KeepsAClusterHeldConstantBeyondMaxItemsetSize(t *testing.T) {
	db := freshDB(t)
	const tenant = "cube-constant"
	at := time.Now().Add(-10 * time.Minute)
	events := parityEvents(tenant, at)
	var clone []*model.Event
	for i := 0; i < parityCloneEvents; i++ {
		e := newEvent(tenant, fmt.Sprintf("c%04d", i), methodSignup, at)
		e.GPUVendor, e.Timezone = parityClone, parityCloneTimezone
		width := parityCloneWidth
		e.ScreenWidth = &width
		clone = append(clone, e)
	}
	events = append(events, clone...)
	insertEvents(t, db, tenant, events)
	conn := openConn(t)

	allOne := []string{"gpu_vendor", "screen_width", "timezone"}
	for _, tc := range []struct {
		maxSize   int
		cube, ecl []string
	}{
		{2, []string{"gpu_vendor,screen_width", "gpu_vendor,timezone", "screen_width,timezone"}, allOne},
		{3, []string{"gpu_vendor,screen_width,timezone"}, allOne},
	} {
		miners := []struct {
			kind  flowspec.StrategyKind
			miner strategy.Strategy
			want  []string
		}{
			{flowspec.StrategyEclat, eclat.New(dataset.NewClickHouseSource(conn, db, chEventsTable)), tc.ecl},
			{flowspec.StrategyCube, cube.New(conn, db, chEventsTable), tc.cube},
		}
		for _, m := range miners {
			spec := mineSpec(tenant, fmt.Sprintf("constant-%s-%d", m.kind, tc.maxSize), m.kind, parityFields)
			spec.MaxItemsetSize = tc.maxSize
			spec.MinNumElInGroup = parityMinGroup
			spec.MaxDivisionsPerField = parityDivisions
			spec.ConversionThreshold = parityThreshold
			res, err := m.miner.Run(t.Context(), spec)
			require.NoError(t, err, "%s at max_itemset_size %d", m.kind, tc.maxSize)
			requireValidRules(t, res.Rules)
			assert.Equal(t, m.want, cloneSets(t, m.kind, res.Rules),
				"%s at max_itemset_size %d: the sets that describe the clone cluster", m.kind, tc.maxSize)
			blocked := 0
			for _, e := range clone {
				if verdict(res.Rules, tenant, e) == rule.ActionBlock {
					blocked++
				}
			}
			assert.Equal(t, len(clone), blocked,
				"%s at max_itemset_size %d: the rules block every event of the clone cluster", m.kind, tc.maxSize)
		}
	}
}

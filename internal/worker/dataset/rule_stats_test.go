package dataset_test

import (
	"fmt"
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

// TestRuleStats_BothStrategiesAgreeWithTheEngine: against a real ClickHouse,
// both miners report, for every mined rule, the size of its cluster
// (support) and its conversion, in the order of their rules: the numbers a
// preview shows with each candidate. Each rule's support equals the number
// of the inserted events the server's engine matches with that rule alone,
// and its conversion is the target ÷ method events among them, below the
// threshold. The golden farm (missing renderer and texture size) is such a
// cluster: every rule on a missing renderer holds its 20 events, conversion
// 0 (CUBE's rule may add the farm's other shared values).
func TestRuleStats_BothStrategiesAgreeWithTheEngine(t *testing.T) {
	db := freshDB(t)
	const tenant = "rule-stats"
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
	conn := openConn(t)

	miners := map[flowspec.StrategyKind]strategy.Strategy{
		flowspec.StrategyEclat: eclat.New(dataset.NewClickHouseSource(conn, db, chEventsTable)),
		flowspec.StrategyCube:  cube.New(conn, db, chEventsTable),
	}
	for kind, miner := range miners {
		t.Run(string(kind), func(t *testing.T) {
			spec := mineSpec(tenant, "stats-"+string(kind), kind, goldenFields)
			res, err := miner.Run(t.Context(), spec)
			require.NoError(t, err)
			require.NotEmpty(t, res.Rules)
			require.Len(t, res.Stats, len(res.Rules), "one stats entry per rule, in order")

			sawFarm := false
			for i, rl := range res.Rules {
				var matched, targets int64
				for _, e := range events {
					if verdict([]rule.Rule{rl}, tenant, e) == rule.ActionBlock {
						matched++
						if e.Method == methodVerified {
							targets++
						}
					}
				}
				st := res.Stats[i]
				assert.Equal(t, matched, st.Support, "rule %q: support is the engine's match count", rl.Description)
				assert.GreaterOrEqual(t, st.Support, int64(spec.MinNumElInGroup), rl.Description)
				require.NotNil(t, st.Conversion, rl.Description)
				assert.InDelta(t, float64(targets)/float64(matched-targets), *st.Conversion, 1e-9, rl.Description)
				assert.Less(t, *st.Conversion, spec.ConversionThreshold, rl.Description)
				if rl.Predicates["gpu_renderer"] == (rule.Predicate{Operator: rule.OpMissing}) {
					sawFarm = true
					assert.Equal(t, int64(goldenFarmEvents), st.Support)
					assert.Equal(t, 0.0, *st.Conversion)
				}
			}
			assert.True(t, sawFarm, "the farm's renderer-missing cluster is mined")
		})
	}
}

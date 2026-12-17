package dataset_test

import (
	"encoding/json"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/worker/cube"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
)

// TestWindow_IsUTCWhateverTheSessionZone: the analysis window's start is
// bound as a UTC string to a {window_start:DateTime64(3, 'UTC')} slot and
// compared with the UTC timestamp column, so the ECLAT load and the CUBE run
// see the same rows whatever the session's time zone. Read in a zone 14 hours
// ahead, an unpinned slot would start the window 14 hours early and take in
// the old events; read 8 hours behind, it would start the window in the
// future and find nothing.
//
// Each of the three slots has its own behavioural pin, in both non-UTC
// sessions: the ECLAT count and load (one shared WHERE clause) by the
// dataset's size, the CUBE block count by RowsTotal, and the CUBE mining
// query by the rules it mines. The old events carry a GPU renderer of their
// own that never converts, so a mining query that took them in would mine a
// rule for it, and one that read nothing would mine none; the run must mine
// exactly the in-window rule in every zone.
func TestWindow_IsUTCWhateverTheSessionZone(t *testing.T) {
	db := freshDB(t)
	const (
		tenant         = "window-utc"
		inWindowValue  = "Example Renderer"
		outWindowValue = "Example Old Renderer"
	)
	now := time.Now()
	var events []*model.Event
	for i := 0; i < 10; i++ {
		e := newEvent(tenant, fmt.Sprintf("in-%02d", i), methodSignup, now.Add(-30*time.Minute))
		e.GPURenderer = inWindowValue
		events = append(events, e)
	}
	for i := 0; i < 5; i++ {
		e := newEvent(tenant, fmt.Sprintf("old-%02d", i), methodSignup, now.Add(-2*time.Hour))
		e.GPURenderer = outWindowValue
		events = append(events, e)
	}
	insertEvents(t, db, tenant, events)
	conn := openConn(t)
	spec := mineSpec(tenant, "window", flowspec.StrategyEclat, []string{"gpu_renderer"}) // a one-hour window
	// The five old events alone are a group of MinNumElInGroup that never
	// converts: a window that took them in would mine a rule for them.
	require.Equal(t, 5, spec.MinNumElInGroup)
	cubeSpec := spec
	cubeSpec.Strategy = flowspec.StrategyCube
	want := []string{`{"gpu_renderer":{"operator":"equal","value":"` + inWindowValue + `"}}`}

	for _, zone := range []string{"UTC", "Pacific/Kiritimati", "America/Los_Angeles"} {
		t.Run(zone, func(t *testing.T) {
			ctx := clickhouse.Context(t.Context(), clickhouse.WithSettings(clickhouse.Settings{"session_timezone": zone}))
			ds, err := dataset.NewClickHouseSource(conn, db, chEventsTable).Load(ctx, spec)
			require.NoError(t, err)
			require.Equal(t, 10, ds.Size, "the ECLAT load holds the last hour's events only")

			res, err := cube.New(conn, db, chEventsTable).Run(ctx, cubeSpec)
			require.NoError(t, err)
			require.Equal(t, int64(10), res.Metrics.RowsTotal, "the CUBE run counts the last hour's events only")
			require.Equal(t, want, minedPredicates(t, res.Rules),
				"the CUBE mining query groups the last hour's events only")
		})
	}
}

// minedPredicates returns the predicates of each rule as JSON (object keys
// in order), sorted, so runs can be compared whatever the rules' order.
func minedPredicates(t *testing.T, rules []rule.Rule) []string {
	t.Helper()
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		b, err := json.Marshal(r.Predicates)
		require.NoError(t, err)
		out = append(out, string(b))
	}
	sort.Strings(out)
	return out
}

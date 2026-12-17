// Integration tests of the mining read path against a real ClickHouse: the
// ECLAT loader and both miners on rows written by the server's sink, and
// every mined rule checked through the server's engine.
//
// TestMain boots one ClickHouse container for the package. Each test that
// stores events migrates a database of its own (freshDB: the embedded schema
// of migrations/clickhouse applied the way signalgate migrate does, under a
// name with a random suffix), so the tests can run again in the same process
// (go test -count=2). Where Docker is not reachable (testinfra.ProbeDocker),
// TestMain starts no container and these tests skip; CI's skip budget fails
// a run in which they skip, so they stay part of the green build. `go test
// -short` skips them and starts no container. Either way the package's unit
// tests still run.
//
// The tests live in the external package dataset_test so that they can
// import the miners (internal/worker/eclat and cube), which import this
// package.
package dataset_test

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/testinfra"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// chEventsTable is the events table of the embedded schema.
const chEventsTable = chschema.EventsTable

// The two methods every test flow mines.
const (
	methodSignup   = "signup"
	methodVerified = "signup_verified"
)

var testCH *testinfra.ClickHouse

func TestMain(m *testing.M) {
	testing.Init()
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	if err := testinfra.ProbeDocker(); err != nil {
		log.Printf("dataset tests: %v (%s)", err, testinfra.NoDockerReason)
		os.Exit(m.Run())
	}
	os.Exit(runWithClickHouse(m))
}

func runWithClickHouse(m *testing.M) int {
	ctx := context.Background()
	var err error
	testCH, err = testinfra.StartClickHouse(ctx)
	if err != nil {
		log.Printf("dataset tests: %v (Docker is required; use -short to skip these tests)", err)
		return 1
	}
	defer func() {
		if err := testCH.Terminate(ctx); err != nil {
			log.Printf("dataset tests: terminate clickhouse: %v", err)
		}
	}()
	return m.Run()
}

// freshDB creates and migrates a database of the test's own on the package's
// server (testinfra.UniqueDatabaseName: the test name and a random suffix,
// so a second run in the same process gets a new, empty one) and returns its
// name. The events of the test go there (insertEvents), and the miners read
// them from there.
func freshDB(t testing.TB) string {
	t.Helper()
	ch := requireClickHouse(t)
	db := testinfra.UniqueDatabaseName(t.Name())
	require.NoError(t, ch.Migrate(t.Context(), db))
	return db
}

// requireClickHouse returns the package's ClickHouse server, or skips the
// test under -short and where Docker is not reachable.
func requireClickHouse(t testing.TB) *testinfra.ClickHouse {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; skipped under -short")
	}
	testinfra.SkipWithoutDocker(t)
	require.NotNil(t, testCH, "TestMain did not start ClickHouse")
	return testCH
}

// openConn opens the worker's read connection with the worker's own opener
// (parser limits, timeouts and pool settings as in production).
func openConn(t testing.TB) driver.Conn {
	t.Helper()
	ch := requireClickHouse(t)
	conn, err := dataset.OpenClickHouseConn(t.Context(), connConfig(ch))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// connConfig is the worker's connection configuration for the test server,
// with the default pool, timeout and no query limits. Its database is the
// server's default one: every query of the miners and the tests names the
// test's database (freshDB) itself.
func connConfig(ch *testinfra.ClickHouse) dataset.ConnConfig {
	return dataset.ConnConfig{Host: ch.Host, Port: ch.Port, Database: "default", User: ch.User, Password: ch.Password}
}

// insertEvents writes events into the events table of database db through
// the server's ClickHouse sink, the path a /v1/log call takes (so a nil
// pointer becomes NULL, an empty string the column default and a nil slice
// an empty array), and checks that every row of the tenant arrived. The
// sink drops events when its queue is full, so its queue (SINK_BUFFER)
// holds them all.
func insertEvents(t testing.TB, db, tenant string, events []*model.Event) {
	t.Helper()
	ch := requireClickHouse(t)
	s, err := sink.NewClickHouseSink(t.Context(), sink.ClickHouseConfig{
		Host: ch.Host, Port: ch.Port, Database: db, User: ch.User, Password: ch.Password,
		Buffer: max(len(events), 1),
	})
	require.NoError(t, err)
	for _, e := range events {
		require.Equal(t, tenant, e.TenantID)
		s.SendEvent(e)
	}
	drain, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 2*time.Minute)
	defer cancel()
	require.NoError(t, s.Close(drain), "the sink drains and flushes every queued event")

	conn := openConn(t)
	var n uint64
	require.NoError(t, conn.QueryRow(t.Context(),
		"SELECT count() FROM "+db+".events WHERE tenant_id = ?", tenant).Scan(&n))
	require.Equal(t, uint64(len(events)), n, "every event of tenant %s must reach ClickHouse", tenant)
}

// newEvent returns an event of the tenant with only the request metadata
// set; the fingerprint fields are filled with setField.
func newEvent(tenant, user, method string, at time.Time) *model.Event {
	return &model.Event{
		IP:        "203.0.113.7",
		Method:    method,
		TenantID:  tenant,
		UserID:    user,
		Timestamp: at.UTC().Format(time.RFC3339),
	}
}

// mineSpec is the flow spec of the test runs: block rules, generous budget,
// a one-hour window that covers every inserted event.
func mineSpec(tenant, name string, strategy flowspec.StrategyKind, fields []string) flowspec.FlowSpec {
	return flowspec.FlowSpec{
		Name:                 name,
		TenantID:             tenant,
		Method:               methodSignup,
		TargetMethod:         methodVerified,
		AnalysisWindow:       time.Hour,
		IncludedFields:       fields,
		MinNumElInGroup:      5,
		MaxItemsetSize:       3,
		MaxDivisionsPerField: 100,
		MaxNumRulesFlow:      1000,
		InnerPoolSize:        4,
		ConversionThreshold:  0.2,
		WallClockBudget:      time.Minute,
		Schedule:             time.Hour,
		Action:               rule.ActionBlock,
		Priority:             50,
		Strategy:             strategy,
		RuleLifespan:         time.Hour,
	}
}

// minableBrowserFields returns the browser fields flows may mine: the
// minable rows of the canonical field table, in table order (the Event's
// fingerprint fields are the table's rows, as the model tests pin).
func minableBrowserFields() []string {
	return fields.MinableNames()
}

// eventField returns the Go field of e whose JSON name is name.
func eventField(e *model.Event, name string) (reflect.Value, error) {
	v := reflect.ValueOf(e).Elem()
	typ := v.Type()
	for i := 0; i < typ.NumField(); i++ {
		tag, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if tag == name {
			return v.Field(i), nil
		}
	}
	return reflect.Value{}, fmt.Errorf("event has no field %q", name)
}

// setField sets the field of e named by its JSON tag from its text form,
// parsed by the field's Go type: a string as is, *int, *float64 and *bool
// parsed. The empty string clears the field (nil or ""), which is how the
// collector leaves a field out. Array fields are not supported (they are not
// minable).
func setField(e *model.Event, name, value string) error {
	f, err := eventField(e, name)
	if err != nil {
		return err
	}
	switch f.Kind() {
	case reflect.String:
		f.SetString(value)
		return nil
	case reflect.Pointer:
		if value == "" {
			f.Set(reflect.Zero(f.Type()))
			return nil
		}
		switch f.Type().Elem().Kind() {
		case reflect.Int:
			n, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			f.Set(reflect.ValueOf(&n))
		case reflect.Float64:
			x, err := strconv.ParseFloat(value, 64)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			f.Set(reflect.ValueOf(&x))
		case reflect.Bool:
			b, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			f.Set(reflect.ValueOf(&b))
		default:
			return fmt.Errorf("%s: unsupported pointer type %s", name, f.Type())
		}
		return nil
	default:
		return fmt.Errorf("%s: unsupported type %s", name, f.Type())
	}
}

// mustSet is setField for test fixtures.
func mustSet(t *testing.T, e *model.Event, name, value string) {
	t.Helper()
	require.NoError(t, setField(e, name, value))
}

// verdict loads rules into a fresh server engine, in the partition of
// (tenant, signup), and returns the action it resolves for event.
func verdict(rules []rule.Rule, tenant string, event *model.Event) rule.Action {
	eng := engine.NewEngine()
	eng.ReloadAll(map[string][]rule.Rule{rule.PartitionKey(tenant, methodSignup): rules})
	action, _ := eng.Evaluate(tenant, methodSignup, event)
	return action
}

// requireValidRules fails when a mined rule does not pass the stored-rule
// validation the engine applies at load, with the engine's field set. That
// rules out an `equal` on the empty string, an `in` holding one, a `missing`
// with a value and an unknown field.
func requireValidRules(t *testing.T, rules []rule.Rule) {
	t.Helper()
	for i := range rules {
		require.NoError(t, rule.ValidateRule(&rules[i], fields.IsPredicateField),
			"mined rule %q must pass the engine's load check", rules[i].Description)
	}
}

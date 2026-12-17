package sink

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/testinfra"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

func ptr[T any](v T) *T { return &v }

// fullEvent sets every Event field the events table stores, with values
// each column type holds exactly (the Float32 values are binary fractions),
// plus one count over its column's maximum.
func fullEvent(tenant string) *model.Event {
	return &model.Event{
		IP:            "198.51.100.7",
		Method:        "login",
		TenantID:      tenant,
		Timestamp:     recentTimestamp(),
		UserID:        "user-42",
		EnvelopeError: "ENVELOPE_MISSING",
		Custom:        map[string]interface{}{"campaign": "spring", "step": 2},

		ColorDepth: ptr(24), PixelDepth: ptr(30), ScreenAvailHeight: ptr(1050), ScreenHeight: ptr(1080), ScreenWidth: ptr(1920),

		CookieEnabled: ptr(true), DeviceMemory: ptr(8.0), HardwareConcurrency: ptr(300),
		Languages: []string{"en-US", "en"}, LanguagesLength: ptr(2), MainLanguage: "en-US",
		MaxTouchPoints: ptr(0), UserAgentPlatform: "MacIntel",

		ConnectionDownlink: ptr(1.5), ConnectionEffType: "4g", ConnectionRTT: ptr(50),

		GPUAliasedPointSizeRangeMax: ptr(1024.0), GPUMaxAnisotropy: ptr(16.0),
		GPUMaxCombinedTexImageUnits: ptr(80), GPUMaxRenderbufferSize: ptr(16384),
		GPUMaxTextureSize: ptr(16384), GPUMaxVaryingVectors: ptr(30), GPUMaxVertexAttribs: ptr(16),
		GPURenderer: "ANGLE (Test Vendor, Test Renderer)", GPUShadingLangVer: "WebGL GLSL ES 3.00",
		GPUVendor: "Test Vendor", GPUWebGL2Supported: ptr(true), GPUWebGLVersion: "WebGL 2.0",

		CanvasFingerprintHash: "0123456789abcdef",

		FontsCount: ptr(42), FontsHash: "fedcba9876543210",

		Timezone: "Europe/Lisbon", TimezoneDateFormatLocale: "en-GB", TimezoneDSTSupported: ptr(true),
		TimezoneOffset: ptr(-60), TimezoneOffsetJan: ptr(0), TimezoneOffsetJun: ptr(-60),

		UADataBrands: "Chromium;130", UADataPlatform: "macOS",

		UAHighEntropyArchitecture: "arm", UAHighEntropyBitness: "64",
		UAHighEntropyModel: "", UAHighEntropyPlatformVersion: "15.1.0",

		AudioFingerprintHash: "a1b2c3d4", AudioFrequencyDataHash: "d4c3b2a1", AudioOscillatorSum: ptr(123.456),
		AudioBaseLatency: ptr(0.005), AudioChannelCount: ptr(2), AudioMaxChannelCount: ptr(2), AudioSampleRate: ptr(48000),

		BatteryCharging: ptr(false), BatteryLevel: ptr(0.75),

		WebRTCLocalIPs: []string{"192.0.2.10"}, WebRTCSTUNReflexiveIP: "203.0.113.55", WebRTCSupported: ptr(true),
	}
}

// recentTimestamp is a request timestamp of a minute ago, in milliseconds.
// Rows older than the tables' TTL (30 days) are dropped on insert, so a
// stored fixture never carries a fixed date.
func recentTimestamp() string {
	return time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z")
}

// readRow returns the single row of table for tenant as a JSON object keyed
// by column name, in the order of cols.
func readRow(t *testing.T, conn driver.Conn, database, table, tenant string, cols []string) map[string]any {
	t.Helper()
	ctx := t.Context()
	var n uint64
	if err := conn.QueryRow(ctx, "SELECT count() FROM "+database+"."+table+" WHERE tenant_id = ?", tenant).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	if n != 1 {
		t.Fatalf("%s has %d rows for tenant %s, want 1", table, n, tenant)
	}
	var line string
	q := fmt.Sprintf("SELECT formatRowNoNewline('JSONEachRow', %s) FROM %s.%s WHERE tenant_id = ?", strings.Join(cols, ", "), database, table)
	if err := conn.QueryRow(ctx, q, tenant).Scan(&line); err != nil {
		t.Fatalf("read %s: %v", table, err)
	}
	var row map[string]any
	if err := json.Unmarshal([]byte(line), &row); err != nil {
		t.Fatalf("%s row is not JSON (%q): %v", table, line, err)
	}
	return row
}

// jsonValue renders a value the sink binds as the JSON ClickHouse prints for
// it, so the two can be compared.
func jsonValue(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}
	return out
}

// assertRowMatches compares every column of a stored row with the value the
// row builder bound for it. timestamp is compared as an instant.
func assertRowMatches(t *testing.T, table string, cols []string, bound []any, stored map[string]any) {
	t.Helper()
	for i, col := range cols {
		got := stored[col]
		if col == "timestamp" {
			s, _ := got.(string)
			ts, err := time.Parse("2006-01-02 15:04:05.000", s)
			if err != nil || !ts.Equal(bound[i].(time.Time)) {
				t.Errorf("%s.timestamp = %v (err %v), want %v", table, got, err, bound[i])
			}
			continue
		}
		if want := jsonValue(t, bound[i]); !reflect.DeepEqual(got, want) {
			t.Errorf("%s.%s = %#v, want %#v", table, col, got, want)
		}
	}
}

func droppedTotal() uint64 {
	var n uint64
	for _, v := range obs.M.EventsDropped.Snapshot() {
		n += v
	}
	return n
}

// testConfig addresses the package's ClickHouse server and database.
func testConfig(ch *testinfra.ClickHouse, database string) ClickHouseConfig {
	return ClickHouseConfig{Host: ch.Host, Port: ch.Port, Database: database, User: ch.User, Password: ch.Password}
}

func newTestSink(t *testing.T, ctx context.Context, ch *testinfra.ClickHouse, database string) *ClickHouseSink {
	t.Helper()
	s, err := NewClickHouseSink(ctx, testConfig(ch, database))
	if err != nil {
		t.Fatalf("NewClickHouseSink: %v", err)
	}
	return s
}

// closeSink closes s with a generous drain deadline and fails the test when
// the drain was cut short.
func closeSink(t *testing.T, s *ClickHouseSink) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 30*time.Second)
	defer cancel()
	if err := s.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func openConn(t *testing.T, ch *testinfra.ClickHouse) driver.Conn {
	t.Helper()
	conn, err := ch.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestClickHouseSink_WritesEventsAndChecks: an event and a check sent
// through the sink land in the events and checks tables of the shipped
// schema with every column as bound (no Append error, nothing dropped):
// envelope_error in both tables, the check's verdict, rules and check_id,
// custom as JSON, the over-range count saturated and
// an unset field NULL.
func TestClickHouseSink_WritesEventsAndChecks(t *testing.T) {
	ch := requireClickHouse(t)
	conn := openConn(t, ch)
	db := freshDatabase(t, ch)
	before := droppedTotal()

	s := newTestSink(t, t.Context(), ch, db)
	ev := fullEvent("sink-it-full")
	check := fullEvent("sink-it-full")
	check.Verdict = "dry_run_block"
	check.ProcessingTimeUS = 1234
	check.Rules = []string{"0b6cd34e-3b3f-4f3a-9a7e-111111111111", "9c2ad81f-7e54-4f00-8a1b-222222222222"}
	check.CheckID = uuid.Must(uuid.NewV7())
	check.EnvelopeError = ""
	check.BatteryLevel = nil // stored as NULL
	s.SendEvent(ev)
	s.SendCheck(check)
	closeSink(t, s) // drains and flushes both tables

	if d := droppedTotal() - before; d != 0 {
		t.Fatalf("events_dropped_total grew by %d: %v", d, obs.M.EventsDropped.Snapshot())
	}

	events := readRow(t, conn, db, "events", ev.TenantID, eventColumns)
	assertRowMatches(t, "events", eventColumns, eventRow(ev), events)
	checks := readRow(t, conn, db, "checks", check.TenantID, checkColumns)
	assertRowMatches(t, "checks", checkColumns, checkRow(check), checks)

	if events["custom"] != `{"campaign":"spring","step":2}` {
		t.Errorf("events.custom = %q, want the passthrough as JSON", events["custom"])
	}
	if events["hardware_concurrency"] != float64(255) {
		t.Errorf("hardware_concurrency = %v, want 255 (saturated)", events["hardware_concurrency"])
	}
	if checks["battery_level"] != nil {
		t.Errorf("checks.battery_level = %v, want NULL", checks["battery_level"])
	}
	if checks["verdict"] != "dry_run_block" || checks["processing_time_us"] != float64(1234) {
		t.Errorf("checks tail = %v / %v", checks["verdict"], checks["processing_time_us"])
	}
	if checks["check_id"] != check.CheckID.String() {
		t.Errorf("checks.check_id = %v, want %s", checks["check_id"], check.CheckID)
	}
	if events["envelope_error"] != "ENVELOPE_MISSING" || checks["envelope_error"] != "" {
		t.Errorf("envelope_error = %v (events) / %v (checks), want ENVELOPE_MISSING / empty", events["envelope_error"], checks["envelope_error"])
	}
}

// TestClickHouseSink_MinimalEvent: an event with only the request metadata
// stores NULL and empty defaults for every fingerprint column and an empty
// envelope_error; a check with only its verdict stores the zero UUID as its
// check_id.
func TestClickHouseSink_MinimalEvent(t *testing.T) {
	ch := requireClickHouse(t)
	conn := openConn(t, ch)
	db := freshDatabase(t, ch)

	s := newTestSink(t, t.Context(), ch, db)
	ev := &model.Event{IP: "198.51.100.8", Method: "signup", TenantID: "sink-it-minimal", Timestamp: recentTimestamp(), UserID: "u"}
	check := &model.Event{IP: "198.51.100.8", Method: "signup", TenantID: "sink-it-minimal", Timestamp: recentTimestamp(), UserID: "u", Verdict: "allow"}
	s.SendEvent(ev)
	s.SendCheck(check)
	closeSink(t, s)

	row := readRow(t, conn, db, "events", ev.TenantID, eventColumns)
	assertRowMatches(t, "events", eventColumns, eventRow(ev), row)
	if row["custom"] != "" || row["screen_width"] != nil || len(row["languages"].([]any)) != 0 || row["envelope_error"] != "" {
		t.Errorf("minimal row: custom=%q screen_width=%v languages=%v envelope_error=%v", row["custom"], row["screen_width"], row["languages"], row["envelope_error"])
	}
	got := readRow(t, conn, db, "checks", check.TenantID, checkColumns)
	assertRowMatches(t, "checks", checkColumns, checkRow(check), got)
	if got["check_id"] != "00000000-0000-0000-0000-000000000000" {
		t.Errorf("minimal check: check_id = %v, want the zero UUID", got["check_id"])
	}
}

// TestClickHouseSink_CallerContextDoesNotStopTheFlushers: cancelling the
// context passed to NewClickHouseSink (a request or signal context) does not
// close the buffers; a send after the cancel is still written on Close.
func TestClickHouseSink_CallerContextDoesNotStopTheFlushers(t *testing.T) {
	ch := requireClickHouse(t)
	conn := openConn(t, ch)

	db := freshDatabase(t, ch)
	ctx, cancel := context.WithCancel(t.Context())
	s := newTestSink(t, ctx, ch, db)
	cancel()
	time.Sleep(3 * DefaultFlush) // give a (wrongly) cancelled flusher time to exit

	ev := &model.Event{IP: "198.51.100.9", Method: "login", TenantID: "sink-it-ctx", Timestamp: recentTimestamp(), UserID: "u"}
	s.SendEvent(ev) // would be dropped by a stopped flusher
	closeSink(t, s)

	readRow(t, conn, db, "events", ev.TenantID, []string{"tenant_id"})
}

// TestNewClickHouseSink_UnreachableFails: the sink fails fast (an error,
// no sink) when ClickHouse does not answer, so the server cannot start
// without it.
func TestNewClickHouseSink_UnreachableFails(t *testing.T) {
	s, err := NewClickHouseSink(t.Context(), ClickHouseConfig{Host: "127.0.0.1", Port: "1", Database: chschema.DefaultDatabase, User: "default"})
	if err == nil {
		_ = s.Close(t.Context())
		t.Fatal("NewClickHouseSink against a closed port must fail")
	}
	if s != nil {
		t.Fatalf("a failed NewClickHouseSink returned a sink: %v", s)
	}
}

// TestSchema_MatchesServerAndReapplies: the server's own column listing of
// both tables (system.columns, in position order) equals the names and types
// the schema file declares, and applying the migrations again changes
// nothing.
func TestSchema_MatchesServerAndReapplies(t *testing.T) {
	ch := requireClickHouse(t)
	conn := openConn(t, ch)
	db := freshDatabase(t, ch)

	if err := ch.Migrate(t.Context(), db); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	for _, table := range chschema.Tables() {
		rows, err := conn.Query(t.Context(), "SELECT name, type FROM system.columns WHERE database = ? AND table = ? ORDER BY position", db, table)
		if err != nil {
			t.Fatalf("system.columns %s: %v", table, err)
		}
		var got []ddlColumn
		for rows.Next() {
			var c ddlColumn
			if err := rows.Scan(&c.Name, &c.Type); err != nil {
				t.Fatal(err)
			}
			got = append(got, c)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
		if want := schemaColumns(t, table); !reflect.DeepEqual(got, want) {
			t.Errorf("%s on the server differs from the schema file\n got: %v\nwant: %v", table, got, want)
		}
	}
}

// TestClickHouseSink_FailingInsertIsRetriedThenDropped: against a database
// without the schema's tables every insert fails on the server; the sink
// retries each batch after every backoff, then drops it and counts every row
// (insert_failed), and Close still returns once the queues are empty.
func TestClickHouseSink_FailingInsertIsRetriedThenDropped(t *testing.T) {
	ch := requireClickHouse(t)
	conn := openConn(t, ch)
	database := testinfra.UniqueDatabaseName(t.Name()) // created without the schema's tables
	if err := conn.Exec(t.Context(), "CREATE DATABASE "+database); err != nil {
		t.Fatal(err)
	}
	before := obs.M.EventsDropped.Get(DropInsertFailed)

	backoff := []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond}
	s, err := newClickHouseSink(t.Context(), testConfig(ch, database), backoff, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		s.SendEvent(fullEvent("sink-it-retry"))
	}
	s.SendCheck(fullEvent("sink-it-retry"))
	closeSink(t, s)

	if got := obs.M.EventsDropped.Get(DropInsertFailed) - before; got != 4 {
		t.Errorf("events_dropped_total{insert_failed} grew by %d, want 4 (every row of both failed batches)", got)
	}
}

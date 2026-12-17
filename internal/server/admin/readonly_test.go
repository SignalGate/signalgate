package admin

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// TestCollectorConfig: the tenant's sgc1_ config names the newest key of
// the keyring and the tenant's collector id, and comes with the versioned
// script tag of this release on SIGNALGATE_PUBLIC_URL with the build's SRI
// hash; without a build, or on a binary without a release version, it
// comes with a warning instead of the tag; each tenant gets its own
// collector id; an unknown tenant is 404.
func TestCollectorConfig(t *testing.T) {
	extra, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bundle := builtBundle(t)
	h := newHarness(t, withBundle(bundle), withConfig(Config{Version: "v0.1.0", PublicURL: "https://fraud.example.test/sg/"}),
		withRing(envelopetest.Ring(t, extra))) // the extra key is the newest
	acme := h.tenants.add("acme")
	globex := h.tenants.add("globex")

	var got collectorConfigView
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/collector-config", nil), http.StatusOK, &got)
	cfg, err := collectorconfig.Decode(got.Config)
	if err != nil {
		t.Fatalf("the config does not decode: %v", err)
	}
	newest := h.ring.Newest()
	if cfg.KID != newest.KID || got.KID != newest.KID.String() || cfg.CollectorID != acme.CollectorID ||
		got.CollectorID != acme.CollectorID || got.TenantID != "acme" {
		t.Errorf("config of kid %s for cid %s (answer %+v), want the newest key %s and acme's cid", cfg.KID, cfg.CollectorID, got, newest.KID)
	}
	cur, _ := bundle.Current()
	want := `<script src="https://fraud.example.test/sg/v1/collector/0.1.0.js" integrity="` + cur.Integrity + `" crossorigin="anonymous"></script>`
	if got.ScriptTag != want || got.Warning != "" {
		t.Errorf("script_tag %q warning %q, want %q", got.ScriptTag, got.Warning, want)
	}

	var other collectorConfigView
	expectData(t, h.do(http.MethodGet, "/admin/v1/tenants/globex/collector-config", nil), http.StatusOK, &other)
	if oc, err := collectorconfig.Decode(other.Config); err != nil || oc.CollectorID != globex.CollectorID || other.Config == got.Config {
		t.Errorf("globex's config is not its own: %+v (%v)", other, err)
	}
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/nobody/collector-config", nil), http.StatusNotFound, middleware.CodeNotFound)

	for name, tc := range map[string]struct {
		bundle  *browser.Bundle
		version string
		warn    string
	}{
		"not built":          {&browser.Bundle{}, "0.1.0", "make collector"},
		"no release version": {bundle, "dev", "/v1/collector.js"},
	} {
		w := newHarness(t, withBundle(tc.bundle), withConfig(Config{Version: tc.version, PublicURL: "http://localhost:8080"}))
		w.tenants.add("acme")
		rec := w.do(http.MethodGet, "/admin/v1/tenants/acme/collector-config", nil)
		var v collectorConfigView
		expectData(t, rec, http.StatusOK, &v)
		if v.ScriptTag != "" || !strings.Contains(v.Warning, tc.warn) || v.Config == "" {
			t.Errorf("%s: %+v, want the config and a warning naming %q", name, v, tc.warn)
		}
		if strings.Contains(rec.Body.String(), "script_tag") {
			t.Errorf("%s: the answer carries an empty script_tag: %s", name, rec.Body.String())
		}
	}
}

// TestKeys: the loaded keyring newest first with each key's file time,
// then the retired keys (in key_usage but no longer loaded) by kid; each
// key's last use is the later of this process's memory and the table, its
// count since boot from memory; no key material is in the answer; a table
// failure is 500.
func TestKeys(t *testing.T) {
	older, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	first, err := envelope.WriteKeyFile(dir, older)
	if err != nil {
		t.Fatal(err)
	}
	second, err := envelope.WriteKeyFile(dir, envelopetest.DeploymentKey(t))
	if err != nil {
		t.Fatal(err)
	}
	ring, err := envelope.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, withRing(ring))

	memory := t0.Add(-time.Minute)
	table := t0.Add(-time.Hour)
	h.usage.rows = []storage.KeyUsage{
		{KID: first.KID.String(), LastOpenedAt: table},  // older than memory
		{KID: second.KID.String(), LastOpenedAt: t0},    // newer than memory
		{KID: "00000000000000aa", LastOpenedAt: table},  // retired
		{KID: "ffffffffffffff00", LastOpenedAt: memory}, // retired
	}
	h.opened.rows = []envelope.KeyUsage{
		{KID: first.KID, Opened: 3, LastOpened: memory},
		{KID: second.KID, Opened: 1, LastOpened: memory},
	}
	rec := h.do(http.MethodGet, "/admin/v1/keys", nil)
	if strings.Contains(rec.Body.String(), "PRIVATE") || strings.Contains(rec.Body.String(), "spki") {
		t.Fatalf("the key list carries key material: %s", rec.Body.String())
	}
	var got keysData
	expectData(t, rec, http.StatusOK, &got)
	type row struct {
		kid             string
		newest, retired bool
		created         bool
		last            time.Time
		opened          uint64
	}
	var rows []row
	for _, k := range got.Items {
		r := row{kid: k.KID, newest: k.Newest, retired: k.Retired, created: k.CreatedAt != nil, opened: k.OpenedSinceBoot}
		if k.LastOpenedAt != nil {
			r.last = *k.LastOpenedAt
		}
		rows = append(rows, r)
	}
	want := []row{
		{second.KID.String(), true, false, true, t0, 1},
		{first.KID.String(), false, false, true, memory, 3},
		{"00000000000000aa", false, true, false, table, 0},
		{"ffffffffffffff00", false, true, false, memory, 0},
	}
	if fmt.Sprint(rows) != fmt.Sprint(want) {
		t.Errorf("keys:\n got %v\nwant %v", rows, want)
	}
	if got.Items[0].CreatedAt == nil || !got.Items[0].CreatedAt.Equal(second.Created) {
		t.Errorf("created_at = %v, want the file time %s", got.Items[0].CreatedAt, second.Created)
	}

	// A key that never opened anything has a null last_opened_at.
	h.usage.rows, h.opened.rows = nil, nil
	rec = h.do(http.MethodGet, "/admin/v1/keys", nil)
	if !strings.Contains(rec.Body.String(), `"last_opened_at":null`) || !strings.Contains(rec.Body.String(), `"opened_since_boot":0`) {
		t.Errorf("an unused key: %s", rec.Body.String())
	}
	h.usage.err = errStore
	expectError(t, h.do(http.MethodGet, "/admin/v1/keys", nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestFields: the field table and the request fields, exactly as
// internal/core/fields holds them (the rows of testdata/fields.json).
func TestFields(t *testing.T) {
	h := newHarness(t)
	var got struct {
		Fields        []fields.Field `json:"fields"`
		RequestFields []string       `json:"request_fields"`
	}
	expectData(t, h.do(http.MethodGet, "/admin/v1/schema/fields", nil), http.StatusOK, &got)
	if fmt.Sprint(got.Fields) != fmt.Sprint(fields.All()) || fmt.Sprint(got.RequestFields) != fmt.Sprint(fields.RequestFields()) {
		t.Errorf("fields = %v / %v", got.Fields, got.RequestFields)
	}
	if len(got.Fields) != len(fields.All()) || len(got.Fields) == 0 {
		t.Errorf("%d rows", len(got.Fields))
	}
}

// TestStatus_ReplayAndCollector: the replay member gives the configured
// REPLAY_MAX_AGE, REPLAY_CLOCK_SKEW and outer window in seconds; the
// collector member names the release version the current build is served
// as and the previous-minor slot's version, and counts the scripts the data
// plane served per label over the last 24 hours; a dev binary with a build
// has no versioned build of its own (version null).
func TestStatus_ReplayAndCollector(t *testing.T) {
	slot := fstest.MapFS{"0.1.4.js": &fstest.MapFile{Data: []byte(`var SignalGateOSS={old:1};`)}}
	bundle, err := browser.Load(fstest.MapFS{browser.ScriptFile: &fstest.MapFile{Data: []byte(`var SignalGateOSS={};`)}}, slot)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, withBundle(bundle), withConfig(Config{Version: "v0.2.1", PublicURL: "http://localhost:8080",
		ReplayMaxAge: 90 * time.Second, ReplayClockSkew: 1500 * time.Millisecond, OuterWindow: 20 * time.Minute}))
	h.collectorReqs.Record("0.2.1")
	h.collectorReqs.Record("0.1.4")
	h.collectorReqs.Record("0.1.4")
	h.collectorReqs.Record(dataplane.LatestLabel)
	rec := h.do(http.MethodGet, "/admin/v1/status", nil)
	var st statusData
	expectData(t, rec, http.StatusOK, &st)
	if st.Replay != (statusReplay{MaxAgeS: 90, ClockSkewS: 1.5, OuterWindowS: 1200}) {
		t.Errorf("replay = %+v", st.Replay)
	}
	if st.Collector.Version == nil || *st.Collector.Version != "0.2.1" || st.Collector.PreviousVersion == nil ||
		*st.Collector.PreviousVersion != "0.1.4" ||
		!maps.Equal(st.Collector.Requests24h, map[string]uint64{"0.2.1": 1, "0.1.4": 2, "latest": 1}) {
		t.Errorf("collector = %+v", st.Collector)
	}
	if !strings.Contains(rec.Body.String(), `"replay":{"max_age_s":90,"clock_skew_s":1.5,"outer_window_s":1200}`) {
		t.Errorf("replay member: %s", rec.Body.String())
	}

	dev := newHarness(t, withBundle(bundle), withConfig(Config{Version: "dev"}))
	var ds statusData
	expectData(t, dev.do(http.MethodGet, "/admin/v1/status?tenant=acme", nil), http.StatusOK, &ds)
	if ds.Collector.Version != nil || ds.Collector.PreviousVersion == nil || len(ds.Collector.Requests24h) != 0 {
		t.Errorf("a dev binary: collector = %+v", ds.Collector)
	}
}

// TestStatus: the status body of ARCHITECTURE 7.5 with exactly its
// members: the version and uptime, the probes' readiness, checks and schema,
// replay fail-open, Valkey's memory and evictions (or null unread), the
// sink's depth, every drop reason and ClickHouse's memory-limit errors (a
// count and its last time, 0 and null, or null unread), the in-memory
// engine (loaded, last reload, rule total,
// partitions by key) and the per-tenant invalid-envelope share of this
// process's last hour; ?tenant= keeps one tenant's partitions and share
// (zero calls: a null share); a bad ?tenant= is 400; a probe that reports a
// dependency down is still a 200.
func TestStatus(t *testing.T) {
	h := newHarness(t)
	no := false
	pgV, chV, ttl := uint(1), uint(1), 30
	memErrors, memLast := uint64(3), time.Date(2026, 12, 10, 14, 45, 59, 0, time.UTC)
	vkUsed, vkMax, vkEvicted := uint64(45403136), uint64(167772160), uint64(12)
	h.health.h = Health{Ready: true, Postgres: true, Valkey: false, ClickHouse: &no, MigrationsApplied: true, FirstRuleSync: true,
		PostgresVersion: &pgV, ClickHouseVersion: &chV, ClickHouseTTLDays: &ttl, ReplayFailOpen: true,
		ClickHouseMemoryLimitErrors: &memErrors, ClickHouseMemoryLimitErrorLast: &memLast,
		ValkeyUsedMemory: &vkUsed, ValkeyMaxMemory: &vkMax, ValkeyEvictedKeys: &vkEvicted}
	block := func(id string) rule.Rule {
		return rule.Rule{ID: id, Action: rule.ActionBlock, Predicates: map[string]rule.Predicate{"user_id": {Operator: rule.OpEqual, Value: id}}}
	}
	h.engine.ReloadAll(map[string][]rule.Rule{
		"acme:login":   {block("a"), block("b")},
		"acme:signup":  {block("c")},
		"globex:login": {block("d")},
	})
	for i := 0; i < 4; i++ {
		h.shares.Record("acme", i == 0)
	}
	h.shares.Record("globex", true)

	rec := h.do(http.MethodGet, "/admin/v1/status", nil)
	var keys map[string]json.RawMessage
	expectData(t, rec, http.StatusOK, &keys)
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	for _, k := range []string{"version", "uptime_s", "time", "ready", "checks", "schema", "replay_fail_open", "valkey", "replay", "sink", "engine", "collector", "tenants"} {
		if keys[k] == nil {
			t.Errorf("the status lacks %q", k)
		}
	}
	if len(keys) != 13 {
		t.Errorf("status members %v, want exactly the nine of ARCHITECTURE 7.5 and time, valkey, replay and collector", names)
	}
	if got := string(keys["valkey"]); got != `{"used_memory":45403136,"maxmemory":167772160,"evicted_keys":12}` {
		t.Errorf("valkey = %s", got)
	}
	var st statusData
	expectData(t, rec, http.StatusOK, &st)
	if st.Version != "0.1.0" || st.UptimeS != 90 || !st.Ready || !st.ReplayFailOpen || !st.Time.Equal(t0) {
		t.Errorf("status = %+v", st)
	}
	// The replay settings: the defaults when the config leaves them out.
	if st.Replay != (statusReplay{MaxAgeS: 300, ClockSkewS: 30, OuterWindowS: 600}) {
		t.Errorf("replay = %+v", st.Replay)
	}
	if !strings.Contains(rec.Body.String(), `"time":"`+t0.UTC().Format(time.RFC3339Nano)+`"`) {
		t.Errorf("time is not the clock's now in UTC: %s", rec.Body.String())
	}
	// No collector build: no versions, and no request yet.
	if st.Collector.Version != nil || st.Collector.PreviousVersion != nil || len(st.Collector.Requests24h) != 0 ||
		!strings.Contains(rec.Body.String(), `"collector":{"version":null,"previous_version":null,"requests_24h":{}}`) {
		t.Errorf("collector = %+v", st.Collector)
	}
	if !st.Checks.PG || st.Checks.Valkey || st.Checks.ClickHouse == nil || *st.Checks.ClickHouse || !st.Checks.MigrationsApplied || !st.Checks.FirstRuleSync {
		t.Errorf("checks = %+v", st.Checks)
	}
	if st.Schema.PGVersion == nil || *st.Schema.PGVersion != 1 || st.Schema.CHTTLDays == nil || *st.Schema.CHTTLDays != 30 {
		t.Errorf("schema = %+v", st.Schema)
	}
	if st.Sink.QueueDepth != 7 || len(st.Sink.DroppedTotal) != len(sink.DropReasons()) {
		t.Errorf("sink = %+v", st.Sink)
	}
	if !strings.Contains(rec.Body.String(), `"clickhouse_memory_limit_errors":3,"clickhouse_memory_limit_error_last":"2026-12-10T14:45:59Z"`) {
		t.Errorf("ClickHouse's memory-limit errors: %s", rec.Body.String())
	}
	for _, reason := range sink.DropReasons() {
		if st.Sink.DroppedTotal[reason] != obs.M.EventsDropped.Get(reason) {
			t.Errorf("dropped_total[%s] = %d, want the counter's %d", reason, st.Sink.DroppedTotal[reason], obs.M.EventsDropped.Get(reason))
		}
	}
	if !st.Engine.Loaded || st.Engine.LastReloadAt == nil || st.Engine.RulesTotal != 4 ||
		fmt.Sprint(st.Engine.Partitions) != "[{acme:login 2} {acme:signup 1} {globex:login 1}]" {
		t.Errorf("engine = %+v", st.Engine)
	}
	if len(st.Tenants) != 2 || st.Tenants[0].ID != "acme" || st.Tenants[0].Checks != 4 || st.Tenants[0].Invalid != 1 ||
		st.Tenants[0].InvalidEnvelopeShare1h == nil || *st.Tenants[0].InvalidEnvelopeShare1h != 0.25 ||
		st.Tenants[0].Window != "1h, since boot" || st.Tenants[1].ID != "globex" {
		t.Errorf("tenants = %+v", st.Tenants)
	}

	var acme statusData
	expectData(t, h.do(http.MethodGet, "/admin/v1/status?tenant=acme", nil), http.StatusOK, &acme)
	if acme.Engine.RulesTotal != 3 || fmt.Sprint(acme.Engine.Partitions) != "[{acme:login 2} {acme:signup 1}]" ||
		len(acme.Tenants) != 1 || acme.Tenants[0].ID != "acme" {
		t.Errorf("?tenant=acme: engine %+v, tenants %+v", acme.Engine, acme.Tenants)
	}
	var quiet statusData
	rec = h.do(http.MethodGet, "/admin/v1/status?tenant=initech", nil)
	expectData(t, rec, http.StatusOK, &quiet)
	if len(quiet.Engine.Partitions) != 0 || len(quiet.Tenants) != 1 || quiet.Tenants[0].Checks != 0 || quiet.Tenants[0].InvalidEnvelopeShare1h != nil {
		t.Errorf("?tenant=initech: %+v", quiet)
	}
	if !strings.Contains(rec.Body.String(), `"partitions":[]`) || !strings.Contains(rec.Body.String(), `"invalid_envelope_share_1h":null`) {
		t.Errorf("empty lists and a null share: %s", rec.Body.String())
	}
	details := expectError(t, h.do(http.MethodGet, "/admin/v1/status?tenant=a:b", nil), http.StatusBadRequest, middleware.CodeValidationFailed)
	if !hasDetail(details, "tenant", middleware.IssueInvalid) {
		t.Errorf("a bad ?tenant=: %+v", details)
	}

	// Before the first load and with ClickHouse unused.
	fresh := newHarness(t)
	fresh.health.h = Health{}
	rec = fresh.do(http.MethodGet, "/admin/v1/status", nil)
	if !strings.Contains(rec.Body.String(), `"loaded":false`) || !strings.Contains(rec.Body.String(), `"last_reload_at":null`) ||
		!strings.Contains(rec.Body.String(), `"clickhouse":null`) || !strings.Contains(rec.Body.String(), `"tenants":[]`) ||
		!strings.Contains(rec.Body.String(), `"pg_version":null`) ||
		!strings.Contains(rec.Body.String(), `"clickhouse_memory_limit_errors":null,"clickhouse_memory_limit_error_last":null`) ||
		!strings.Contains(rec.Body.String(), `"valkey":{"used_memory":null,"maxmemory":null,"evicted_keys":null}`) {
		t.Errorf("a fresh status: %s", rec.Body.String())
	}

	// ClickHouse read, with no memory-limit error since it started.
	yes, zero := true, uint64(0)
	clean := newHarness(t)
	clean.health.h = Health{Ready: true, Postgres: true, ClickHouse: &yes, ClickHouseMemoryLimitErrors: &zero}
	rec = clean.do(http.MethodGet, "/admin/v1/status", nil)
	if !strings.Contains(rec.Body.String(), `"clickhouse_memory_limit_errors":0,"clickhouse_memory_limit_error_last":null`) {
		t.Errorf("no memory-limit error: %s", rec.Body.String())
	}
}

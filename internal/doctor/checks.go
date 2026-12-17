package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/bootstrap"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/obs"
)

// The thresholds of the checks.
const (
	// ShareThreshold is the invalid-envelope share above which a tenant is
	// flagged, ShareMinChecks the checks of the last hour it takes to judge
	// it (fewer give an info finding).
	ShareThreshold = 0.05
	ShareMinChecks = 100
	// RowCapHeadroom is the share of the worker's row cap a flow's last
	// load may reach before it is flagged.
	RowCapHeadroom = 0.8
	// ValkeyFullShare is the share of Valkey's maxmemory its used memory
	// may reach before it is flagged.
	ValkeyFullShare = 0.8
)

// The fixes doctor prints.
const (
	fixAdminUnreachable = "start the server (docker compose up -d --wait), or point --admin-url or SIGNALGATE_ADMIN_URL at its admin listener (inside compose: http://server:8081)"
	fixAdminRead        = "read the server's log (docker compose logs server): the admin plane answered the status but not this read"
	fixAdminToken       = "use the deployment's admin token: SIGNALGATE_ADMIN_TOKEN_FILE naming the admin_token file of the sg-app-secrets volume (docker compose run --rm doctor reads it)"
	fixPostgres         = "check Postgres and the server's DB_* settings: docker compose ps postgres; docker compose logs postgres server"
	fixClickHouse       = "check ClickHouse and the server's CH_* settings (docker compose logs clickhouse server); a schema the server does not expect needs signalgate migrate (docker compose up -d runs it through init)"
	fixValkey           = "check Valkey and the server's REDIS_* settings: docker compose logs valkey server"
	fixRuleSync         = "read the rule load's error in the server's log (docker compose logs server); /readyz stays 503 until a load succeeds"
	fixReplayFailOpen   = "check Valkey (docker compose logs valkey); the flag clears once the server's readiness ping of Valkey succeeds"
	fixValkeyRoom       = "give Valkey more room: maxmemory in valkey.conf and its container's mem_limit; see docs/self-hosting.md#sizing"
	fixNotReady         = "read the server's log (docker compose logs server); /readyz answers 503 until Postgres answers at the expected schema and the rules are loaded"
	fixVersion          = "run the doctor of the server's own image (docker compose run --rm doctor), or upgrade the server and this binary to one release"
	fixMigrate          = "run signalgate migrate with the server's settings (docker compose up -d runs it through init), then restart the server"
	fixOtherBuild       = "run the doctor of the server's own image (docker compose run --rm doctor), or upgrade both to one release"
	fixKeyringReload    = "reload the server's keyring: docker compose kill -s HUP server in compose; kill -s HUP <pid> for a signalgate serve process on Linux or macOS; on Windows, which has no SIGHUP, restart signalgate serve"
	fixKeyringDir       = "point SIGNALGATE_RSA_KEYS_DIR or --keyring-dir at the server's keyring directory (docker compose run --rm doctor mounts the sg-keyring volume read-only)"
	fixServedConfig     = "restart the server (docker compose restart server): the collector config it hands out must name its newest key"
	fixShare            = "find the cause before you switch the tenant to block: the server's access log names each refused envelope's envelope_error (docker compose logs server) and explain shows it per check; ENVELOPE_MISSING means the page runs no collector or the backend does not pass the envelope on"
	fixPrevious         = "a page still loads the previous minor's collector: replace its script tag with the current one (docker compose run --rm cli collector-config); the previous build is served only until the next minor release"
	fixNoBuild          = "run a release image, or build the binary after make collector with a release version, to serve the versioned collector script"
	fixClock            = "synchronise this host's and the server's clocks (NTP): an envelope stamped more than REPLAY_CLOCK_SKEW ahead of the server's clock, or older than REPLAY_MAX_AGE, is refused"
	fixInvalidFlow      = "read the flow's last_error (docker compose run --rm cli flows get <name>) and fix its spec: a stored flow that fails validation does not run, and its auto rules are gone"
	fixTTLUnknown       = "keep every analysis_window within the real TTL: set CH_RETENTION_DAYS above 0 and let signalgate migrate manage the TTL, or compare the windows by hand"
	fixDropped          = "check ClickHouse (docker compose logs clickhouse server): insert_failed means inserts failed after their retries, buffer_full that the sink's queue (SINK_BUFFER) filled while ClickHouse was slow; the counts start over when the server restarts"
	fixCHMemory         = "give ClickHouse more memory (SG_CH_MEM_LIMIT in .env, then docker compose up -d), or raise CH_QUERY_MAX_MEMORY when the worker's runs failed; see docs/self-hosting.md#sizing"
	fixWorkerReach      = "run the doctor where it reaches the worker (docker compose run --rm doctor), or pass --worker-ops-url or SIGNALGATE_WORKER_OPS_URL"
	fixWorkerDown       = "the worker is down or not at the URL named: start it or read its log (docker compose ps worker; docker compose logs worker), or correct --worker-ops-url or SIGNALGATE_WORKER_OPS_URL"
	fixWorkerUnhealthy  = "read the worker's log (docker compose logs worker): its /healthz answers 503 when the reconcile loop has not loaded the flows for 30s"
	fixMemoryLimit      = "set GOMEMLIMIT on the worker to about 80% of its container's memory (compose: SG_WORKER_GOMEMLIMIT), or set MAX_DATASET_ROWS"
	fixHeadroom         = "give the worker more memory (SG_WORKER_MEM_LIMIT and SG_WORKER_GOMEMLIMIT, or GOMEMLIMIT) or raise MAX_DATASET_ROWS, or shorten the flow's analysis_window"
	fixNoCredentials    = "pass --tenant and --api-key-file, or set SIGNALGATE_CREDENTIALS_FILE to the credentials.json bootstrap init wrote (docker compose run --rm doctor mounts it)"
	fixCredentials      = "fix or rewrite credentials.json, or pass --tenant and --api-key-file (docker compose run --rm cli api-keys create --name <name> makes a new key)"
	fixDataPlane        = "check the data plane on --url or SIGNALGATE_URL (inside compose: http://server:8080) and the API key: the error above names the refusal"
	fixEnvelope         = "the server refused an envelope sealed with its own collector config: compare the clocks, then reload the keyring (docker compose kill -s HUP server)"
	fixExplain          = "the event sink has not written the check: check ClickHouse and the status's sink.queue_depth (docker compose logs clickhouse server)"
)

// keyFile is the local keyring's file name pattern: <kid hex>.pem.
var keyFile = regexp.MustCompile(`^([0-9a-f]{16})\.pem$`)

// doctor is one run: its options, its clients and its findings so far.
type doctor struct {
	o        options
	s        settings
	version  string
	admin    *adminclient.Client
	http     *http.Client
	findings []Finding

	status   *statusAnswer // nil when the status could not be read
	rtt      time.Duration // the status request's round trip
	sentAt   time.Time     // when the status request went out
	tenants  []string      // the deployment's tenants, when listed
	flows    []tenantFlow  // every tenant's flows, when listed
	listErr  error         // why the tenants or flows could not be listed
	tripUser string        // the round trip's tenant ("" without credentials)
	tripKey  string        // and its API key
	tripSkip *Finding      // why there is no round trip (no or bad credentials)
}

func newDoctor(o options, s settings, version string) *doctor {
	return &doctor{o: o, s: s, version: version, admin: adminclient.New(o.adminURL, o.token, o.timeout),
		http: adminclient.NewHTTPClient(o.timeout)}
}

func (d *doctor) add(id, check string, sev Severity, fix, format string, a ...any) {
	d.findings = append(d.findings, Finding{ID: id, Check: check, Severity: sev, Message: fmt.Sprintf(format, a...), Fix: fix})
}

// skip adds the skipped finding of a check that needs the status.
func (d *doctor) skipNoStatus(check string) {
	d.add(check+".not_checked", check, SeveritySkipped, "", "not checked: the admin plane's status could not be read")
}

func (d *doctor) report() Report {
	sv := ""
	if d.status != nil {
		sv = d.status.Version
	}
	return newReport(d.version, sv, Targets{
		AdminURL:     adminclient.Display(d.o.adminURL),
		URL:          adminclient.Display(d.o.dataURL),
		WorkerOpsURL: adminclient.Display(d.o.opsURL),
	}, d.findings)
}

// run runs every check, in the order of Checks.
func (d *doctor) run(ctx context.Context) {
	d.checkAdmin(ctx)
	d.readCredentials()
	if d.status != nil {
		d.listTenantsAndFlows(ctx)
		d.checkReadiness()
		d.checkVersion()
		d.checkSchema()
		d.checkKeyring(ctx)
		d.checkEnvelopeShare()
		d.checkCollector()
		d.checkClock()
		d.checkRetention()
		d.checkSink()
	} else {
		for _, c := range []string{CheckReadiness, CheckVersion, CheckSchema, CheckKeyring, CheckEnvelopeShare,
			CheckCollector, CheckClock, CheckRetention, CheckSink} {
			d.skipNoStatus(c)
		}
	}
	d.checkWorker(ctx)
	d.checkRoundTrip(ctx)
}

// statusAnswer is the part of GET /admin/v1/status doctor reads. time,
// replay and collector are pointers: a server of an older build leaves
// them out, and the checks that need them are skipped. valkey is one too:
// without it Valkey's room is not judged. The sink's ClickHouse
// memory-limit errors and Valkey's fields are pointers as well: null when
// the server did not read them (or does not use ClickHouse), and then not
// judged.
type statusAnswer struct {
	Version string     `json:"version"`
	UptimeS int64      `json:"uptime_s"`
	Time    *time.Time `json:"time"`
	Ready   bool       `json:"ready"`
	Checks  struct {
		PG                bool  `json:"pg"`
		Valkey            bool  `json:"valkey"`
		ClickHouse        *bool `json:"clickhouse"`
		MigrationsApplied bool  `json:"migrations_applied"`
		FirstRuleSync     bool  `json:"first_rule_sync"`
	} `json:"checks"`
	Schema struct {
		PGVersion *uint `json:"pg_version"`
		CHVersion *uint `json:"ch_version"`
		CHTTLDays *int  `json:"ch_ttl_days"`
	} `json:"schema"`
	ReplayFailOpen bool `json:"replay_fail_open"`
	Valkey         *struct {
		UsedMemory  *uint64 `json:"used_memory"`
		MaxMemory   *uint64 `json:"maxmemory"`
		EvictedKeys *uint64 `json:"evicted_keys"`
	} `json:"valkey"`
	Replay *struct {
		MaxAgeS      float64 `json:"max_age_s"`
		ClockSkewS   float64 `json:"clock_skew_s"`
		OuterWindowS float64 `json:"outer_window_s"`
	} `json:"replay"`
	Sink struct {
		QueueDepth          int               `json:"queue_depth"`
		DroppedTotal        map[string]uint64 `json:"dropped_total"`
		CHMemoryLimitErrors *uint64           `json:"clickhouse_memory_limit_errors"`
		CHMemoryLimitLast   *time.Time        `json:"clickhouse_memory_limit_error_last"`
	} `json:"sink"`
	Collector *struct {
		Version         *string           `json:"version"`
		PreviousVersion *string           `json:"previous_version"`
		Requests24h     map[string]uint64 `json:"requests_24h"`
	} `json:"collector"`
	Tenants []struct {
		ID      string   `json:"id"`
		Share   *float64 `json:"invalid_envelope_share_1h"`
		Checks  uint64   `json:"checks"`
		Invalid uint64   `json:"invalid"`
	} `json:"tenants"`
}

// checkAdmin reads the status; without it most checks cannot run.
func (d *doctor) checkAdmin(ctx context.Context) {
	d.sentAt = d.s.now()
	st, err := adminclient.Do[statusAnswer](ctx, d.admin, http.MethodGet, "/admin/v1/status", nil, nil)
	d.rtt = d.s.now().Sub(d.sentAt)
	switch {
	case adminclient.IsCode(err, http.StatusUnauthorized, "UNAUTHORIZED"):
		d.add("admin.unauthorized", CheckAdmin, SeverityError, fixAdminToken,
			"the admin plane at %s refused the admin token (401)", adminclient.Display(d.o.adminURL))
		return
	case err != nil:
		d.add("admin.unreachable", CheckAdmin, SeverityError, fixAdminUnreachable,
			"the admin plane did not answer the status: %v", redact.Error(err))
		return
	}
	d.status = &st
	d.add("admin.ok", CheckAdmin, SeverityOK, "", "the admin plane at %s answered: server %s, up %s",
		adminclient.Display(d.o.adminURL), redact.Plain(st.Version), time.Duration(st.UptimeS)*time.Second)
}

// checkReadiness: the status's readiness checks, and Valkey's evictions
// and room.
func (d *doctor) checkReadiness() {
	st := d.status
	n := len(d.findings)
	if !st.Checks.PG {
		d.add("readiness.postgres", CheckReadiness, SeverityError, fixPostgres, "the server cannot reach Postgres: API-key lookups fail closed (500)")
	}
	if st.Checks.ClickHouse != nil && !*st.Checks.ClickHouse {
		d.add("readiness.clickhouse", CheckReadiness, SeverityError, fixClickHouse,
			"the server cannot reach ClickHouse, or its schema is not this build's: checks and events are dropped after the sink's retries")
	}
	if !st.Checks.Valkey {
		d.add("readiness.valkey", CheckReadiness, SeverityWarn, fixValkey,
			"the server cannot reach Valkey: replay protection fails open, and rule changes wait for the periodic reload")
	}
	if !st.Checks.FirstRuleSync {
		d.add("readiness.rule_sync", CheckReadiness, SeverityError, fixRuleSync,
			"the server has not loaded the rules yet (its first full rule load has not succeeded)")
	}
	if st.ReplayFailOpen && st.Checks.Valkey {
		d.add("readiness.replay_fail_open", CheckReadiness, SeverityWarn, fixReplayFailOpen,
			"replay protection fails open: the server's last nonce claim on Valkey failed, so a replayed envelope is not refused")
	}
	if !st.Ready && len(d.findings) == n {
		d.add("readiness.not_ready", CheckReadiness, SeverityError, fixNotReady, "the server is not ready (/readyz answers 503)")
	}
	d.checkValkeyRoom()
	if len(d.findings) == n {
		what := "Postgres and Valkey answer"
		if st.Checks.ClickHouse != nil {
			what = "Postgres, Valkey and ClickHouse answer"
		}
		d.add("readiness.ok", CheckReadiness, SeverityOK, "", "the server is ready: %s and the rules are loaded", what)
	}
}

// checkValkeyRoom: Valkey evicted no key since it started, and its used
// memory is within ValkeyFullShare of its maxmemory (not judged without a
// maxmemory, or when the status has no value).
func (d *doctor) checkValkeyRoom() {
	v := d.status.Valkey
	if v == nil {
		return
	}
	if v.EvictedKeys != nil && *v.EvictedKeys > 0 {
		d.add("readiness.valkey_evicting", CheckReadiness, SeverityWarn, fixValkeyRoom,
			"Valkey evicted %s since it started: replay nonces expired early, so an envelope could be accepted twice", plural(int(*v.EvictedKeys), "key"))
	}
	if v.UsedMemory != nil && v.MaxMemory != nil && *v.MaxMemory > 0 && float64(*v.UsedMemory) > ValkeyFullShare*float64(*v.MaxMemory) {
		d.add("readiness.valkey_near_full", CheckReadiness, SeverityInfo, fixValkeyRoom,
			"Valkey holds %s of its %s maxmemory (%s): when it is full, Valkey evicts nonces early or refuses them and the "+
				"replay guard fails open, as its maxmemory-policy decides (the generated valkey.conf evicts the nonces closest to expiry)",
			mib(*v.UsedMemory), mib(*v.MaxMemory), percent(float64(*v.UsedMemory)/float64(*v.MaxMemory)))
	}
}

// mib is a byte count in MiB, to one decimal.
func mib(b uint64) string {
	return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
}

// checkVersion: the server runs the doctor's version.
func (d *doctor) checkVersion() {
	if d.status.Version != d.version {
		d.add("version.mismatch", CheckVersion, SeverityWarn, fixVersion,
			"the server is version %s, this doctor %s", redact.Plain(d.status.Version), d.version)
		return
	}
	d.add("version.ok", CheckVersion, SeverityOK, "", "the server and this doctor are version %s", d.version)
}

// checkSchema: the migrations are applied, at the versions this build
// expects.
func (d *doctor) checkSchema() {
	st := d.status
	pg, ch := versionText(st.Schema.PGVersion), versionText(st.Schema.CHVersion)
	if !st.Checks.MigrationsApplied {
		d.add("schema.not_migrated", CheckSchema, SeverityError, fixMigrate,
			"the databases are not at the schema the server expects (Postgres at %s, ClickHouse at %s)", pg, ch)
		return
	}
	wantPG, wantCH := migrate.PostgresSchemaVersion(), migrate.ClickHouseSchemaVersion()
	if (st.Schema.PGVersion != nil && *st.Schema.PGVersion != wantPG) || (st.Schema.CHVersion != nil && *st.Schema.CHVersion != wantCH) {
		d.add("schema.other_build", CheckSchema, SeverityWarn, fixOtherBuild,
			"the databases are at schema Postgres %s, ClickHouse %s; this doctor's build expects %d and %d", pg, ch, wantPG, wantCH)
		return
	}
	d.add("schema.ok", CheckSchema, SeverityOK, "", "migrations applied: Postgres at schema %s, ClickHouse at %s", pg, ch)
}

func versionText(v *uint) string {
	if v == nil {
		return "none"
	}
	return fmt.Sprint(*v)
}

// keysAnswer is the part of GET /admin/v1/keys doctor reads.
type keysAnswer struct {
	Items []struct {
		KID     string `json:"kid"`
		Newest  bool   `json:"newest"`
		Retired bool   `json:"retired"`
	} `json:"items"`
}

// collectorConfigAnswer is the part of a tenant's collector config doctor
// reads.
type collectorConfigAnswer struct {
	TenantID string `json:"tenant_id"`
	KID      string `json:"kid"`
	Config   string `json:"config"`
}

// localKey is one key file of the keyring directory: its kid and time.
type localKey struct {
	kid      string
	modified time.Time
}

// listKeyring lists the keyring directory's <kid>.pem files, newest first
// (the later modification time, then the greater kid: the server's own
// order). It stats each name and never opens a file, so it reads no key
// material and needs no read permission on the files.
func listKeyring(dir string) ([]localKey, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var keys []localKey
	for _, e := range entries {
		m := keyFile.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		info, err := os.Stat(dir + string(os.PathSeparator) + e.Name())
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		keys = append(keys, localKey{kid: m[1], modified: info.ModTime()})
	}
	sort.SliceStable(keys, func(i, j int) bool {
		if !keys[i].modified.Equal(keys[j].modified) {
			return keys[i].modified.After(keys[j].modified)
		}
		return keys[i].kid > keys[j].kid
	})
	return keys, nil
}

// checkKeyring compares the keyring directory with the keys the server has
// loaded, and the collector config it serves with its newest key.
func (d *doctor) checkKeyring(ctx context.Context) {
	keys, err := adminclient.Do[keysAnswer](ctx, d.admin, http.MethodGet, "/admin/v1/keys", nil, nil)
	if err != nil {
		d.add("keyring.unreadable", CheckKeyring, SeverityError, fixAdminRead, "the server's keyring could not be read: %v", redact.Error(err))
		return
	}
	var loaded []string
	newest := ""
	for _, k := range keys.Items {
		if k.Retired {
			continue
		}
		loaded = append(loaded, k.KID)
		if k.Newest {
			newest = k.KID
		}
	}
	n := len(d.findings)

	// The collector config the server hands out names its newest key.
	if t := d.configTenant(); t != "" {
		cc, err := adminclient.Do[collectorConfigAnswer](ctx, d.admin, http.MethodGet, adminclient.TenantPath(t, "collector-config"), nil, nil)
		switch {
		case err != nil:
			d.add("keyring.served_config", CheckKeyring, SeverityError, fixServedConfig,
				"the collector config of tenant %s could not be read: %v", redact.Plain(t), redact.Error(err))
		case cc.KID != newest:
			d.add("keyring.served_config", CheckKeyring, SeverityError, fixServedConfig,
				"the collector config of tenant %s names key %s, not the server's newest key %s", redact.Plain(t), cc.KID, newest)
		}
	}

	// The keyring directory against what the server loaded.
	if d.o.keyringDir == "" {
		d.add("keyring.no_dir", CheckKeyring, SeveritySkipped, fixKeyringDir,
			"the keyring directory was not compared: set SIGNALGATE_RSA_KEYS_DIR or pass --keyring-dir (the server holds %s, newest %s)",
			plural(len(loaded), "key"), newest)
		return
	}
	local, err := listKeyring(d.o.keyringDir)
	if err != nil {
		d.add("keyring.dir_unreadable", CheckKeyring, SeveritySkipped, fixKeyringDir,
			"the keyring directory %s cannot be listed: %v", d.o.shownKeyring, redact.Error(err))
		return
	}
	if len(local) == 0 {
		d.add("keyring.empty_dir", CheckKeyring, SeverityWarn, fixKeyringDir,
			"the keyring directory %s holds no <kid>.pem file, but the server holds %s", d.o.shownKeyring, plural(len(loaded), "key"))
		return
	}
	var localKIDs []string
	for _, k := range local {
		localKIDs = append(localKIDs, k.kid)
	}
	var notLoaded, notLocal []string
	for _, k := range localKIDs {
		if !slices.Contains(loaded, k) {
			notLoaded = append(notLoaded, k)
		}
	}
	for _, k := range loaded {
		if !slices.Contains(localKIDs, k) {
			notLocal = append(notLocal, k)
		}
	}
	sort.Strings(notLocal)
	if local[0].kid != newest || len(notLoaded) > 0 || len(notLocal) > 0 {
		var parts []string
		if local[0].kid != newest {
			parts = append(parts, fmt.Sprintf("its newest key is %s, the server's newest %s", local[0].kid, newest))
		}
		if len(notLoaded) > 0 {
			parts = append(parts, "the server has not loaded "+strings.Join(notLoaded, ", "))
		}
		if len(notLocal) > 0 {
			parts = append(parts, "the server still holds "+strings.Join(notLocal, ", ")+", which the directory no longer has")
		}
		d.add("keyring.not_reloaded", CheckKeyring, SeverityWarn, fixKeyringReload,
			"the keyring directory %s and the server's keyring differ: %s", d.o.shownKeyring, strings.Join(parts, "; "))
		return
	}
	if len(d.findings) == n {
		d.add("keyring.ok", CheckKeyring, SeverityOK, "",
			"the keyring directory and the server hold the same %s; the newest, %s, is the one the collector config names", plural(len(loaded), "key"), newest)
	}
}

// configTenant is the tenant whose served collector config doctor reads:
// the round trip's, else the first one listed.
func (d *doctor) configTenant() string {
	if d.tripUser != "" {
		return d.tripUser
	}
	if len(d.tenants) > 0 {
		return d.tenants[0]
	}
	return ""
}

// checkEnvelopeShare: each tenant's invalid-envelope share of the last
// hour.
func (d *doctor) checkEnvelopeShare() {
	n := len(d.findings)
	with := 0
	for _, t := range d.status.Tenants {
		if t.Checks == 0 {
			continue
		}
		with++
		share := float64(t.Invalid) / float64(t.Checks)
		if t.Share != nil {
			share = *t.Share
		}
		if share <= ShareThreshold {
			continue
		}
		if t.Checks >= ShareMinChecks {
			d.add("envelope_share.high", CheckEnvelopeShare, SeverityWarn, fixShare,
				"tenant %s: %s of its /v1/check calls in the last hour had no valid envelope (%d of %d)",
				redact.Plain(t.ID), percent(share), t.Invalid, t.Checks)
			continue
		}
		d.add("envelope_share.few_checks", CheckEnvelopeShare, SeverityInfo, "",
			"tenant %s: %s of its /v1/check calls in the last hour had no valid envelope (%d of %d), but fewer than %d checks are too few to judge",
			redact.Plain(t.ID), percent(share), t.Invalid, t.Checks, ShareMinChecks)
	}
	if len(d.findings) == n {
		d.add("envelope_share.ok", CheckEnvelopeShare, SeverityOK, "",
			"no tenant's invalid-envelope share is above 5%% over the last hour (%s with checks on this server process)", plural(with, "tenant"))
	}
}

// plural is n and word, with an s unless n is 1.
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func percent(f float64) string {
	return fmt.Sprintf("%.1f%%", f*100)
}

// checkCollector: the versions the server serves and the requests for the
// previous minor's build.
func (d *doctor) checkCollector() {
	c := d.status.Collector
	if c == nil {
		d.add("collector.not_reported", CheckCollector, SeveritySkipped, fixVersion, "not checked: the server's status reports no collector (an older build)")
		return
	}
	if c.PreviousVersion != nil {
		if n := c.Requests24h[*c.PreviousVersion]; n > 0 {
			d.add("collector.previous_requested", CheckCollector, SeverityWarn, fixPrevious,
				"%s for the previous minor's collector %s in the last 24 hours (this server process)", plural(int(n), "request"), redact.Plain(*c.PreviousVersion))
			return
		}
	}
	if c.Version == nil {
		d.add("collector.no_build", CheckCollector, SeverityInfo, fixNoBuild,
			"this server serves no versioned collector script (no collector build, or a binary without a release version)")
		return
	}
	d.add("collector.ok", CheckCollector, SeverityOK, "", "collector %s served; no request for a previous build in the last 24 hours", redact.Plain(*c.Version))
}

// checkClock: this host's clock against the server's, corrected by half
// the status request's round trip, against REPLAY_CLOCK_SKEW.
func (d *doctor) checkClock() {
	st := d.status
	if st.Time == nil || st.Replay == nil || st.Replay.ClockSkewS <= 0 {
		d.add("clock.not_reported", CheckClock, SeveritySkipped, fixVersion, "not checked: the server's status reports no time or replay settings (an older build)")
		return
	}
	skew := time.Duration(st.Replay.ClockSkewS * float64(time.Second))
	offset := st.Time.Sub(d.sentAt.Add(d.rtt / 2))
	abs := offset
	if abs < 0 {
		abs = -abs
	}
	what := fmt.Sprintf("this host's clock and the server's differ by %s (corrected by half the %s round trip); REPLAY_CLOCK_SKEW is %s",
		abs.Round(time.Millisecond), d.rtt.Round(time.Millisecond), skew)
	switch {
	case abs > skew:
		d.add("clock.skew", CheckClock, SeverityError, fixClock, "%s", what)
	case abs > skew/2:
		d.add("clock.skew", CheckClock, SeverityWarn, fixClock, "%s (more than half of it)", what)
	default:
		d.add("clock.ok", CheckClock, SeverityOK, "", "%s", what)
	}
}

// tenantFlow is one flow of one tenant, as the flows list shows it.
type tenantFlow struct {
	Tenant string
	flowAnswer
}

// flowAnswer is the part of a flow doctor reads.
type flowAnswer struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Spec    struct {
		AnalysisWindow string `json:"analysis_window"`
	} `json:"spec"`
	LastRunStatus  string `json:"last_run_status"`
	LastError      string `json:"last_error"`
	LastRunMetrics *struct {
		RowsTotal  int64   `json:"rows_total"`
		SampleRate float64 `json:"sample_rate"`
		Capped     bool    `json:"capped"`
	} `json:"last_run_metrics"`
}

type page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// listAll follows a list's pages (at most 500 items each, at most 1,000
// pages).
func listAll[T any](ctx context.Context, c *adminclient.Client, path string) ([]T, error) {
	var out []T
	cursor := ""
	for range 1000 {
		q := url.Values{"limit": {"500"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		p, err := adminclient.Do[page[T]](ctx, c, http.MethodGet, path, q, nil)
		if err != nil {
			return out, err
		}
		out = append(out, p.Items...)
		if p.NextCursor == nil || *p.NextCursor == "" {
			return out, nil
		}
		cursor = *p.NextCursor
	}
	return out, errors.New("more than 1,000 pages")
}

// listTenantsAndFlows reads every tenant and its flows, for the retention
// and headroom checks and the keyring's served config.
func (d *doctor) listTenantsAndFlows(ctx context.Context) {
	ts, err := listAll[struct {
		ID string `json:"id"`
	}](ctx, d.admin, "/admin/v1/tenants")
	if err != nil {
		d.listErr = err
		return
	}
	for _, t := range ts {
		d.tenants = append(d.tenants, t.ID)
	}
	for _, t := range d.tenants {
		fs, err := listAll[flowAnswer](ctx, d.admin, adminclient.TenantPath(t, "flows"))
		if adminclient.IsCode(err, http.StatusNotFound, "NOT_FOUND") {
			continue // deleted since it was listed
		}
		if err != nil {
			d.listErr = err
			return
		}
		for _, f := range fs {
			d.flows = append(d.flows, tenantFlow{Tenant: t, flowAnswer: f})
		}
	}
}

func (f tenantFlow) shown() string { return redact.Plain(f.Tenant) + "/" + redact.Plain(f.Name) }

// checkRetention: no flow is invalid, and no flow's analysis_window is
// longer than the TTL ClickHouse keeps events for.
func (d *doctor) checkRetention() {
	if d.listErr != nil {
		d.add("retention.unlisted", CheckRetention, SeverityError, fixAdminRead, "the flows could not be listed: %v", redact.Error(d.listErr))
		return
	}
	ttl := d.status.Schema.CHTTLDays
	n := len(d.findings)
	for _, f := range d.flows {
		if f.LastRunStatus == "invalid" {
			d.add("retention.invalid_flow", CheckRetention, SeverityError, fixInvalidFlow,
				"flow %s is invalid and does not run: %s", f.shown(), redact.Plain(f.LastError))
			continue
		}
		if ttl == nil {
			continue
		}
		w, err := time.ParseDuration(f.Spec.AnalysisWindow)
		if err != nil {
			continue
		}
		if limit := time.Duration(*ttl) * 24 * time.Hour; w > limit {
			d.add("retention.window_over_ttl", CheckRetention, SeverityError,
				fmt.Sprintf("shorten the flow's analysis_window to at most %dd, or raise CH_RETENTION_DAYS and run signalgate migrate (docker compose up -d runs it through init)", *ttl),
				"flow %s reads a %s window, but ClickHouse keeps events for %s (the TTL): the rest of its window is empty", f.shown(), w, plural(*ttl, "day"))
		}
	}
	if len(d.findings) > n {
		return
	}
	if ttl == nil {
		d.add("retention.ttl_unknown", CheckRetention, SeverityInfo, fixTTLUnknown,
			"no flow is invalid; the windows were not compared: the server reports no TTL it manages (EVENT_SINK=none, CH_MANAGE_SCHEMA=false or CH_RETENTION_DAYS=0)")
		return
	}
	d.add("retention.ok", CheckRetention, SeverityOK, "",
		"%s of %s: none invalid, every analysis_window within the %d-day retention", plural(len(d.flows), "flow"), plural(len(d.tenants), "tenant"), *ttl)
}

// checkSink: no row dropped since the server started, and no memory-limit
// error in ClickHouse since it started (not judged when the status has no
// count).
func (d *doctor) checkSink() {
	var parts []string
	var total uint64
	for _, reason := range slices.Sorted(maps.Keys(d.status.Sink.DroppedTotal)) {
		if n := d.status.Sink.DroppedTotal[reason]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", reason, n))
			total += n
		}
	}
	before := len(d.findings)
	if total > 0 {
		d.add("sink.dropped", CheckSink, SeverityWarn, fixDropped,
			"the event sink dropped %s since the server started (%s)", plural(int(total), "row"), strings.Join(parts, ", "))
	}
	if errs := d.status.Sink.CHMemoryLimitErrors; errs != nil && *errs > 0 {
		last := ""
		if at := d.status.Sink.CHMemoryLimitLast; at != nil {
			last = ", the last at " + at.UTC().Format(time.RFC3339)
		}
		d.add("sink.clickhouse_memory", CheckSink, SeverityWarn, fixCHMemory,
			"ClickHouse hit a memory limit %s since it started%s: merges, inserts or queries failed (an insert that still fails after its retries counts in sink.dropped_total; a mining query over CH_QUERY_MAX_MEMORY fails its run)",
			plural(int(*errs), "time"), last)
	}
	if len(d.findings) > before {
		return
	}
	d.add("sink.ok", CheckSink, SeverityOK, "", "the event sink dropped no row since the server started (queue depth %d)", d.status.Sink.QueueDepth)
}

// checkWorker: the worker's health and memory headroom (its ops listener's
// /healthz and /metrics), and every flow whose last run was capped. A
// worker that does not answer is a warning at a URL the flag or the
// variable names, and skipped at the default URL.
func (d *doctor) checkWorker(ctx context.Context) {
	n := len(d.findings)
	for _, f := range d.flows {
		if m := f.LastRunMetrics; m != nil && m.Capped {
			d.add("worker.capped", CheckWorker, SeverityWarn, fixHeadroom,
				"flow %s: its last run hit the worker's row cap and mined a sample (%d rows at a sample rate of %g)", f.shown(), m.RowsTotal, m.SampleRate)
		}
	}
	ops := adminclient.Display(d.o.opsURL)
	status, body, err := d.get(ctx, "/healthz")
	if err != nil {
		// At a URL the user named (compose names it) the worker is down: no
		// flow mines and no rule is removed, and the fix is the worker or
		// the URL, not where the doctor runs. At the default URL, a doctor
		// on a host without a worker skips it.
		sev, fix := SeveritySkipped, fixWorkerReach
		if d.o.opsNamed {
			sev, fix = SeverityWarn, fixWorkerDown
		}
		d.add("worker.unreachable", CheckWorker, sev, fix,
			"the worker's ops listener at %s did not answer, so its health and headroom were not checked: %v", ops, err)
		return
	}
	if status != http.StatusOK {
		d.add("worker.unhealthy", CheckWorker, SeverityError, fixWorkerUnhealthy,
			"the worker's ops /healthz answered %d: %s", status, strings.TrimSpace(string(body)))
	}
	status, body, err = d.get(ctx, "/metrics")
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("status %d", status)
	}
	var samples []sample
	if err == nil {
		samples, err = parseMetrics(strings.NewReader(string(body)))
	}
	if err != nil {
		d.add("worker.metrics", CheckWorker, SeveritySkipped, fixWorkerReach, "the worker's ops /metrics could not be read: %v", err)
		return
	}
	// The row cap is one series labeled with its source: the
	// MAX_DATASET_ROWS setting, or derived from the memory limit.
	rowCap, source, okCap := labeledValue(samples, "worker_dataset_row_cap", "source")
	limit, okLimit := metricValue(samples, "worker_memory_limit_bytes")
	if !okCap || !okLimit || !slices.Contains(obs.RowCapSources(), source) {
		d.add("worker.not_reported", CheckWorker, SeveritySkipped, fixVersion,
			"the worker exports no row cap with its source or no memory limit (another build), so its headroom was not checked")
		return
	}
	// Only a derived cap depends on GOMEMLIMIT: without it the worker
	// assumed a limit (and warned at boot). A MAX_DATASET_ROWS cap needs none.
	if source == obs.RowCapSourceDerived && limit == 0 {
		d.add("worker.no_memory_limit", CheckWorker, SeverityWarn, fixMemoryLimit,
			"GOMEMLIMIT is not set on the worker: its row cap (%.0f rows) is derived from an assumed memory limit", rowCap)
	}
	for _, s := range samples {
		if s.name != "worker_dataset_rows_loaded" || rowCap <= 0 || s.value <= RowCapHeadroom*rowCap {
			continue
		}
		d.add("worker.near_cap", CheckWorker, SeverityWarn, fixHeadroom,
			"flow %s/%s: its last load held %.0f rows, %s of the worker's row cap (%.0f)",
			redact.Plain(s.labels["tenant"]), redact.Plain(s.labels["flow"]), s.value, percent(s.value/rowCap), rowCap)
	}
	if len(d.findings) == n {
		mem := "no limit"
		if limit > 0 {
			mem = fmt.Sprintf("%.0f MiB", limit/(1<<20))
		}
		if source == obs.RowCapSourceSetting {
			d.add("worker.ok", CheckWorker, SeverityOK, "",
				"the worker is healthy; row cap %.0f rows set by MAX_DATASET_ROWS (memory limit: %s); no flow's last load is near it or capped", rowCap, mem)
			return
		}
		d.add("worker.ok", CheckWorker, SeverityOK, "",
			"the worker is healthy; row cap %.0f rows at a memory limit of %s; no flow's last load is near it or capped", rowCap, mem)
	}
}

// get GETs a path of the worker's ops listener (no credentials).
func (d *doctor) get(ctx context.Context, path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.o.opsURL.String()+path, nil)
	if err != nil {
		return 0, nil, adminclient.ErrorWithoutURL(err)
	}
	req.Header.Set("User-Agent", adminclient.UserAgent)
	resp, err := d.http.Do(req)
	if err != nil {
		return 0, nil, adminclient.ErrorWithoutURL(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetricsBytes))
	return resp.StatusCode, body, err
}

// readCredentials finds the round trip's tenant and API key: --tenant and
// --api-key-file, else credentials.json's tenant_id and api_key (never its
// URLs).
func (d *doctor) readCredentials() {
	if d.o.tenant != "" {
		d.tripUser, d.tripKey = d.o.tenant, d.o.apiKey
		return
	}
	c, err := bootstrap.ReadCredentials(d.o.credentials)
	if errors.Is(err, bootstrap.ErrNoCredentials) {
		d.tripSkip = &Finding{ID: "round_trip.no_credentials", Check: CheckRoundTrip, Severity: SeveritySkipped, Fix: fixNoCredentials,
			Message: fmt.Sprintf("no round trip: %v", err)}
		return
	}
	if err != nil {
		d.tripSkip = &Finding{ID: "round_trip.credentials", Check: CheckRoundTrip, Severity: SeverityError, Fix: fixCredentials,
			Message: fmt.Sprintf("the credentials file cannot be used: %v", redact.Error(err))}
		return
	}
	if !tenant.ValidID(c.TenantID) || redact.Credential(c.TenantID) {
		d.tripSkip = &Finding{ID: "round_trip.credentials", Check: CheckRoundTrip, Severity: SeverityError, Fix: fixCredentials,
			Message: "the credentials file's tenant_id is not a tenant id"}
		return
	}
	if err := credential.Check(credential.APIKey, c.APIKey); err != nil {
		d.tripSkip = &Finding{ID: "round_trip.credentials", Check: CheckRoundTrip, Severity: SeverityError, Fix: fixCredentials,
			Message: fmt.Sprintf("the credentials file's api_key is not a usable API key: %v", err)}
		return
	}
	d.tripUser, d.tripKey = c.TenantID, c.APIKey
}

// checkAnswer is the part of a /v1/check verdict doctor reads.
type checkAnswer struct {
	CheckID       string `json:"check_id"`
	Action        string `json:"action"`
	EnvelopeError string `json:"envelope_error"`
}

// tripBody is the body of the round trip's /v1/check and /v1/log.
type tripBody struct {
	UserID    string `json:"user_id"`
	IP        string `json:"ip"`
	Method    string `json:"method"`
	Timestamp string `json:"timestamp"`
	Envelope  string `json:"envelope"`
}

// checkRoundTrip seals an envelope with the tenant's served collector
// config, as a browser would, and sends it to /v1/check (200, no
// envelope_error) and then, freshly sealed, to /v1/log (202), both with
// method signalgate.doctor; with the ClickHouse sink, explain must then
// find the check within the explain wait.
func (d *doctor) checkRoundTrip(ctx context.Context) {
	if d.tripSkip != nil {
		d.findings = append(d.findings, *d.tripSkip)
		return
	}
	if d.status == nil {
		d.skipNoStatus(CheckRoundTrip)
		return
	}
	t := redact.Plain(d.tripUser)
	cc, err := adminclient.Do[collectorConfigAnswer](ctx, d.admin, http.MethodGet, adminclient.TenantPath(d.tripUser, "collector-config"), nil, nil)
	if err != nil {
		d.add("round_trip.collector_config", CheckRoundTrip, SeverityError, fixCredentials,
			"the collector config of tenant %s could not be read: %v", t, redact.Error(err))
		return
	}
	sealer, err := envelope.NewSealer(cc.Config)
	if err != nil {
		d.add("round_trip.collector_config", CheckRoundTrip, SeverityError, fixServedConfig, "the collector config of tenant %s does not seal: %v", t, err)
		return
	}
	data := adminclient.New(d.o.dataURL, d.tripKey, d.o.timeout)
	body := func() (tripBody, error) {
		env, err := sealer.Seal(map[string]any{}, envelope.SealOptions{})
		return tripBody{UserID: "signalgate-doctor", IP: "192.0.2.1", Method: Method,
			Timestamp: d.s.now().UTC().Format(time.RFC3339Nano), Envelope: env}, err
	}
	b, err := body()
	if err != nil {
		d.add("round_trip.seal", CheckRoundTrip, SeverityError, fixServedConfig, "sealing an envelope failed: %v", err)
		return
	}
	v, err := adminclient.Do[checkAnswer](ctx, data, http.MethodPost, "/v1/check", nil, b)
	if err != nil {
		d.add("round_trip.check", CheckRoundTrip, SeverityError, fixDataPlane, "POST /v1/check of tenant %s failed: %v", t, redact.Error(err))
		return
	}
	if v.EnvelopeError != "" {
		d.add("round_trip.envelope", CheckRoundTrip, SeverityError, fixEnvelope,
			"POST /v1/check of tenant %s answered %s with envelope_error %s for an envelope sealed with the tenant's own collector config (key %s)",
			t, redact.Plain(v.Action), redact.Plain(v.EnvelopeError), cc.KID)
		return
	}
	if b, err = body(); err != nil {
		d.add("round_trip.seal", CheckRoundTrip, SeverityError, fixServedConfig, "sealing an envelope failed: %v", err)
		return
	}
	status, _, err := data.Call(ctx, http.MethodPost, "/v1/log", nil, b)
	if err == nil && status != http.StatusAccepted {
		err = fmt.Errorf("answered %d, want 202", status)
	}
	if err != nil {
		d.add("round_trip.log", CheckRoundTrip, SeverityError, fixDataPlane, "POST /v1/log of tenant %s failed: %v", t, redact.Error(err))
		return
	}
	what := fmt.Sprintf("tenant %s: a sealed /v1/check (%s, check %s) and /v1/log (202) with method %s", t, redact.Plain(v.Action), v.CheckID, Method)
	if d.status.Checks.ClickHouse == nil {
		d.add("round_trip.ok", CheckRoundTrip, SeverityOK, "", "%s; not read back (the server stores no checks: EVENT_SINK=none)", what)
		return
	}
	start := d.s.now()
	found, err := d.explain(ctx, d.tripUser, v.CheckID)
	took := d.s.now().Sub(start)
	switch {
	case err != nil:
		d.add("round_trip.explain", CheckRoundTrip, SeverityError, fixExplain, "%s; explain of the check failed: %v", what, redact.Error(err))
	case !found:
		d.add("round_trip.explain", CheckRoundTrip, SeverityError, fixExplain,
			"%s; explain did not find the check within %s", what, d.s.explainWait)
	default:
		d.add("round_trip.ok", CheckRoundTrip, SeverityOK, "", "%s; explain found the check after %s", what, took.Round(10*time.Millisecond))
	}
}

// explain reads the check back, retrying while it is not yet visible, for
// at most the explain wait (one retry always comes before the deadline is
// checked).
func (d *doctor) explain(ctx context.Context, tenantID, checkID string) (bool, error) {
	deadline := d.s.now().Add(d.s.explainWait)
	for try := 1; ; try++ {
		_, _, err := d.admin.Call(ctx, http.MethodGet, adminclient.TenantPath(tenantID, "checks", checkID), nil, nil)
		if err == nil {
			return true, nil
		}
		if !adminclient.IsCode(err, http.StatusNotFound, "NOT_YET_VISIBLE") {
			return false, err
		}
		if try > 1 && d.s.now().After(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(d.s.explainPoll):
		}
	}
}

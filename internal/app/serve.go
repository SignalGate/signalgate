package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/engine"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/rulesync"
	"github.com/SignalGate/signalgate/internal/server/admin"
	"github.com/SignalGate/signalgate/internal/server/dataplane"
	"github.com/SignalGate/signalgate/internal/server/middleware"
	"github.com/SignalGate/signalgate/internal/sink"
	"github.com/SignalGate/signalgate/internal/storage"
)

// shutdownTimeout bounds the graceful HTTP shutdown.
const shutdownTimeout = 10 * time.Second

// sinkDrainTimeout bounds the event sink's drain after the HTTP shutdown:
// rows still queued (or waiting for an insert retry) when it ends are
// dropped and counted.
const sinkDrainTimeout = 5 * time.Second

// setupLogger installs the role's default logger (obs.SetupLogger: level,
// format, version, service). A variable so a test can keep its own
// capturing logger while a role boots.
var setupLogger = obs.SetupLogger

// listen opens the HTTP listener named name (listenerData, listenerAdmin
// or listenerOps) on addr. A variable so the boot test can bind ephemeral
// loopback ports instead.
var listen = func(name, addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

// notifyReload delivers the signals that reload the keyring (SIGHUP) and
// returns the function that stops the delivery. A variable so a test can
// send a reload without signalling its own process.
var notifyReload = func() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	return ch, func() { signal.Stop(ch) }
}

// generateKey draws the dev mode's ephemeral key (a test seam).
var generateKey = envelope.GenerateKey

// collectorBundle returns the embedded collector builds (a test seam).
var collectorBundle = browser.Embedded

// sinkFlush is how long a partial batch of the ClickHouse sink waits before
// it is inserted. A variable so a test can flush sooner, or hold the rows
// until the drain.
var sinkFlush = sink.DefaultFlush

// ruleSyncInterval is the period of the full rule reload, which covers a
// lost rule_invalidation message and retries a failed first load. A
// variable so a test can reload sooner, or only through Valkey.
var ruleSyncInterval = 60 * time.Second

// replayOuterWindow is how far a request's own timestamp may be from the
// server's clock (422 TIMESTAMP_OUT_OF_WINDOW outside it); explain and the
// status use it too. A variable so a test can narrow it.
var replayOuterWindow = dataplane.DefaultOuterWindow

// keyCacheFresh is how long a cached API key answers before the next check
// reads it from Postgres again (middleware.KeyCacheFresh). A variable so a
// test can see a change made directly in SQL sooner, or let a cached key go
// stale.
var keyCacheFresh = middleware.KeyCacheFresh

// uncachedKeyLookups is how many lookups of API keys that are not cached
// may run at once: about half the Postgres pool, so a flood of unknown keys
// leaves the other half to the refreshes of cached keys, the admin plane,
// the rule sync and /readyz. pgx's default pool has the larger of 4 and the
// number of CPUs.
func uncachedKeyLookups(pool *pgxpool.Pool) int {
	return max(1, int(pool.Config().MaxConns)/2)
}

// RunServe runs `signalgate serve` with three listeners. The data listener
// (SIGNALGATE_ADDR) serves the data plane (/v1/check, /v1/log, the
// collector, /healthz, /readyz) and nothing else; every /v0 path answers 404
// API_VERSION_UNSUPPORTED. The admin listener (SIGNALGATE_ADMIN_ADDR,
// loopback unless SIGNALGATE_ADMIN_ALLOW_REMOTE=true) serves /admin/v1
// behind the sga_ admin token and nothing else; the data listener never
// serves an admin route. The ops listener (OPS_ADDR, under the same
// loopback rule) serves the serve metrics at /metrics. Both planes write
// the access log (middleware.AccessLog).
//
// Boot order: the configuration and its security checks (the admin token
// among them; in dev mode an unset token is replaced by an ephemeral one,
// printed once to stderr), the public URL, the RSA keyring
// (SIGNALGATE_RSA_KEYS_DIR, reloaded on SIGHUP; in dev mode an ephemeral
// key when it holds none), the embedded collector, Postgres and its schema
// version, Valkey, the ClickHouse schema version and the event sink, the
// explain's ClickHouse reader, the replay guard and the envelope opener, the
// rule engine with its background
// sync, the key-usage flusher, the API-key cache (following api_keys_changed
// on Valkey), then the three HTTP servers. serve never applies
// a migration: signalgate migrate does, and serve refuses a Postgres or
// ClickHouse schema that is not at this build's version. It returns an
// error when any precondition fails: an invalid configuration (a bad or
// missing admin token, a non-loopback admin address without the flag), no
// usable keyring (outside dev mode a missing SIGNALGATE_RSA_KEYS_DIR or an
// empty one), a bad embedded collector, Postgres unreachable or not
// migrated, Valkey unreachable or refusing its password outside dev mode,
// (with EVENT_SINK=clickhouse) ClickHouse unreachable or not migrated, or a
// listener that cannot be opened. In dev mode Valkey is optional: rules then
// reload periodically only and the replay guard's nonce check fails open
// (counted in replay_fail_open_total, and /readyz says "degraded").
//
// It returns nil after a graceful shutdown when ctx is cancelled, and the
// listener's error if an HTTP server stops on its own (the others are then
// shut down too). The shutdown runs the steps of shutdownPlan in their
// order: the listeners, the rule sync and the key cache's subscription, the
// sink drain, the check reader, the key-usage flusher's last flush, the
// Valkey clients, Postgres.
func RunServe(ctx context.Context, version string) error {
	started := time.Now()
	// 1. Configuration (environment only) and the security checks, before
	//    any data store is touched.
	cfg, err := config.LoadServer()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := cfg.ValidateSecurityConfig(); err != nil {
		return fmt.Errorf("security config: %w", err)
	}
	// The collector tag of the admin plane is built on the public URL.
	if _, err := browser.ScriptURL(cfg.PublicURL, "0.0.0"); err != nil {
		return fmt.Errorf("config: SIGNALGATE_PUBLIC_URL: %w", err)
	}

	// 2. Structured logging, now that the level is known.
	setupLogger(cfg.LogLevel, cfg.LogFormat, version, "serve")
	routeLibraryLogs()
	// The enum series of the serve metrics exist at 0 from boot.
	preRegisterSeries(obs.ProcessServe)
	slog.Info("server starting",
		slog.String("env", cfg.Env),
		slog.String("addr", cfg.Addr),
		slog.String("admin_addr", cfg.AdminAddr),
		slog.String("ops_addr", cfg.OpsAddr),
		slog.String("public_url", cfg.PublicURL),
		slog.String("event_sink", cfg.EventSink),
		slog.String("redis_addr", cfg.RedisAddr()),
		slog.Int("ch_retention_days", cfg.CHRetentionDays),
	)
	// The admin token: SIGNALGATE_ADMIN_TOKEN, checked above, or in dev mode
	// an ephemeral one printed to stderr (never logged).
	token, err := resolveAdminToken(cfg.AdminToken, cfg.Dev())
	if err != nil {
		return fmt.Errorf("admin token: %w", err)
	}
	if cfg.AdminToken == "" {
		slog.Warn("dev mode: SIGNALGATE_ADMIN_TOKEN is not set; an ephemeral admin token was printed to stderr, dev only")
	}

	// The run context: cancelled on return, so the background loops stop
	// before the clients they use are closed.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Everything the boot opens is closed by the plan, in its step order,
	// on a graceful stop and on a failed boot alike.
	plan := newShutdownPlan("serve")
	defer plan.run()

	// 3. The RSA keyring, before any network dependency: without a key no
	//    envelope can open, so the server refuses to start.
	keys, err := openKeyring(ctx, cfg)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}

	// 4. The embedded collector: a bad build is a broken binary.
	bundle, err := collectorBundle()
	if err != nil {
		return fmt.Errorf("collector: %w", err)
	}
	if !bundle.Built() {
		slog.Warn("no browser collector is embedded: /v1/collector answers 503 COLLECTOR_NOT_BUILT (run make collector before make build)")
	}

	// 5. Postgres, at the schema version this build expects.
	ruleStore, err := storage.NewRuleStore(ctx, cfg.PostgresDSN())
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	plan.add(stopPostgres, ruleStore.Close)
	slog.Info("connected to postgres", slog.String("host", cfg.DBHost), slog.String("port", cfg.DBPort), slog.String("db", cfg.DBName))
	if err := checkPostgresSchema(ctx, ruleStore.Pool()); err != nil {
		return err
	}

	// 6. Valkey: the rule-invalidation subscription and the replay guard's
	//    nonce store. Fatal outside dev mode; in dev mode the server runs
	//    without it, on the explicit no-ops (storage.NoInvalidations for the
	//    rule sync, storage.NoPublisher for the admin plane).
	var redisClient *redis.Client
	closeRuleCache := func() {}
	ruleCache, err := storage.NewRuleCache(cfg.RedisAddr(), cfg.RedisPassword, cfg.RedisTLS)
	if err != nil {
		if !cfg.Dev() {
			return fmt.Errorf("valkey %s: %w (outside SIGNALGATE_ENV=dev a Valkey connect or auth failure is fatal)", cfg.RedisAddr(), err)
		}
		slog.Warn("dev mode: valkey unavailable; rule sync runs on its periodic reload only and the replay guard's nonce check fails open",
			slog.String("err", err.Error()))
		ruleCache = nil
	} else {
		// Cancel first: the invalidation subscription closes itself when
		// the context is done; closing the client with the context alive
		// would leave go-redis's receive loop to find the closed client on
		// its next read. Runs once: stopping the rule sync (step 9) closes
		// the client early, and the valkey step covers a return before the
		// sync starts.
		var closeOnce sync.Once
		closeRuleCache = func() {
			closeOnce.Do(func() {
				cancel()
				if err := ruleCache.Close(); err != nil {
					slog.Warn("valkey close", slog.String("err", err.Error()))
				}
			})
		}
		redisClient = redis.NewClient(replayValkeyOptions(cfg.Common))
		plan.add(stopValkey, func() {
			if err := redisClient.Close(); err != nil {
				slog.Warn("valkey close", slog.String("err", err.Error()))
			}
		})
		plan.add(stopValkey, closeRuleCache)
		slog.Info("connected to valkey", slog.String("addr", cfg.RedisAddr()), slog.Bool("tls", cfg.RedisTLS))
	}

	// 7. Event sink, never nil: the ClickHouse batch sink or Noop.
	//    ClickHouse is fail-fast: the server does not answer verdicts it
	//    cannot persist. The ClickHouse schema version is checked first: the
	//    server refuses to start on a database signalgate migrate has not
	//    brought to the version this build writes. It only reads the TTL, to
	//    warn when it differs from CH_RETENTION_DAYS. The sink drains only
	//    after the HTTP servers have stopped (the plan's sink step comes
	//    after its listeners step), within sinkDrainTimeout.
	var (
		eventSink sink.Sink         = sink.Noop{}
		checks    admin.CheckReader = sink.NoChecks{}
	)
	switch cfg.EventSink {
	case config.EventSinkClickHouse:
		schema, err := checkClickHouseSchema(ctx, cfg.Common)
		if err != nil {
			return err
		}
		warnRetentionMismatch(schema, cfg.CHRetentionDays)
		chSink, err := sink.NewClickHouseSink(ctx, sinkConfig(cfg))
		if err != nil {
			return fmt.Errorf("clickhouse sink: %w", err)
		}
		eventSink = chSink
		slog.Info("event sink: clickhouse",
			slog.String("addr", cfg.CHAddr()), slog.String("database", cfg.CHDatabase), slog.Bool("tls", cfg.CHTLS),
			slog.Int("buffer", cfg.SinkBuffer), slog.Int("batch", min(sink.DefaultBatch, cfg.SinkBuffer)), slog.Duration("flush", sinkFlush))
		// Explain reads checks rows back on its own small pool.
		reader, err := sink.NewCheckReader(ctx, sinkConfig(cfg))
		if err != nil {
			closeSink(ctx, chSink)
			return fmt.Errorf("clickhouse check reader: %w", err)
		}
		plan.add(stopCheckReader, func() {
			if err := reader.Close(); err != nil {
				slog.Warn("clickhouse check reader close", slog.String("err", err.Error()))
			}
		})
		checks = reader
	case config.EventSinkNone:
		// The explicit no-ops: Noop stores nothing, NoChecks makes explain
		// answer its 500 naming EVENT_SINK=none.
		slog.Info("event sink: none (EVENT_SINK=none): nothing is persisted, the ClickHouse schema is not checked and explain answers 500")
	}
	plan.add(stopSink, func() { closeSink(ctx, eventSink) })
	plan.add(stopMetrics, obs.M.SinkQueueDepth.SetFunc(func() float64 {
		return float64(queueDepth{eventSink}.QueueDepth())
	}))

	// 8. The replay guard and the envelope opener. The guard always runs:
	//    without Valkey (a nil client, dev mode only) its age and skew
	//    checks still refuse, and only its nonce check fails open, counted
	//    in replay_fail_open_total. The nonce TTL is derived from
	//    REPLAY_MAX_AGE and REPLAY_CLOCK_SKEW. A claim runs detached from
	//    the request context (a client hang-up neither skips it nor counts
	//    as a Valkey failure), bounded by envelope.NonceClaimTimeout.
	replayGuard, err := envelope.NewReplayGuard(redisClient, envelope.ReplayConfig{
		MaxAge:    cfg.ReplayMaxAge,
		ClockSkew: cfg.ReplayClockSkew,
	})
	if err != nil {
		return fmt.Errorf("replay guard: %w", err)
	}
	slog.Info("replay guard",
		slog.Duration("max_age", cfg.ReplayMaxAge),
		slog.Duration("clock_skew", cfg.ReplayClockSkew),
		slog.Duration("nonce_ttl", replayGuard.Config().NonceTTL()),
		slog.Duration("nonce_claim_timeout", envelope.NonceClaimTimeout),
		slog.Duration("outer_window", replayOuterWindow),
	)
	opener := envelope.NewOpener(keys, replayGuard)

	// 9. The rule engine and its background sync (full load at start, then
	//    Valkey invalidations and the periodic reload).
	eng := engine.NewEngine()
	plan.add(stopMetrics, obs.M.RulesLoaded.SetFunc(func() float64 { return float64(eng.TotalRuleCount()) }))
	plan.add(stopMetrics, obs.M.RulesPartitions.SetFunc(func() float64 { return float64(eng.Partitions()) }))
	var invalidations rulesync.InvalidationSource = storage.NoInvalidations{}
	if ruleCache != nil {
		invalidations = ruleCache
	}
	syncer := rulesync.NewSyncer(ruleStore, invalidations, eng, ruleSyncInterval)
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		syncer.Run(ctx)
	}()
	// Stop the rule sync: cancel, close its Valkey client, then wait. The
	// syncer waits for a subscription attempt still in flight (a Valkey
	// that stops answering after the boot ping), which ends with ctx (the
	// attempt closes its subscription) and at the latest when the client is
	// closed. The rule sync never holds up the sink's drain.
	plan.add(stopRuleSync, func() {
		cancel()
		closeRuleCache()
		<-syncDone
	})

	// 10. The key-usage flusher: the opener's per-key last use goes to
	//     key_usage once a minute and at shutdown (the plan's key-usage
	//     step: after the HTTP servers have stopped and the sink has
	//     drained, before Postgres closes).
	pool := ruleStore.Pool()
	keyUsage := storage.NewKeyUsageStore(pool)
	flusher := newKeyUsageFlusher(opener.Usage, keyUsage)
	flusherDone := make(chan struct{})
	go func() {
		defer close(flusherDone)
		flusher.Run(ctx, keyUsageFlushInterval)
	}()
	plan.add(stopKeyUsage, func() {
		cancel()
		<-flusherDone
		flusher.Close(ctx)
	})

	// 11. The data plane and the admin plane (their stores share the
	//     Postgres pool). The data plane looks API keys up through the key
	//     cache, which follows api_keys_changed on Valkey; the admin plane
	//     drops a tenant's cached keys after a write that changes them.
	apiKeyStore := storage.NewAPIKeyStore(pool)
	keyCache := middleware.NewKeyCache(apiKeyStore, keyCacheFresh, uncachedKeyLookups(pool))
	slog.Info("api key cache",
		slog.Duration("fresh", keyCacheFresh),
		slog.Duration("stale", middleware.KeyCacheStale),
		slog.Int("uncached_lookups", uncachedKeyLookups(pool)),
		slog.Bool("follows_key_changes", ruleCache != nil))
	if ruleCache != nil {
		followDone := make(chan struct{})
		go func() {
			defer close(followDone)
			keyCache.Follow(ctx, ruleCache)
		}()
		// Like the rule sync: the subscription ends with ctx, at the latest
		// when its Valkey client is closed.
		plan.add(stopRuleSync, func() {
			cancel()
			closeRuleCache()
			<-followDone
		})
	}
	ready := readiness{pool: pool, synced: syncer.Synced, guard: replayGuard, valkey: redisClient}
	dp := dataplane.New(dataplane.Deps{
		Opener:    opener,
		Evaluator: eng,
		Sink:      eventSink,
		Collector: bundle,
		Readiness: ready,
	}, dataplane.Config{
		Version:     version,
		OuterWindow: replayOuterWindow,
	})
	health := serveHealth{ready: ready}
	if cfg.EventSink == config.EventSinkClickHouse {
		target := clickHouseTarget(cfg.Common)
		health.clickhouse = &target
	}
	adminDeps := admin.Deps{
		Tenants:   storage.NewTenantStore(pool),
		APIKeys:   apiKeyStore,
		Flows:     storage.NewFlowSpecStore(pool),
		Previews:  storage.NewFlowPreviewStore(pool),
		Rules:     storage.NewRuleAdminStore(pool),
		Checks:    checks,
		KeyUsage:  keyUsage,
		Keyring:   keys,
		Usage:     opener,
		Collector: bundle,
		Engine:    eng,
		Health:    health,
		Sink:      queueDepth{eventSink},
		Shares:    dp.Shares(),
		// The collector scripts the data plane served, for the status.
		CollectorRequests: dp.CollectorRequests(),
		// Without Valkey (dev mode only) the explicit no-op: writes still
		// succeed, and reach the engine and the worker through their
		// periodic reloads.
		Publisher: storage.NoPublisher{},
		KeyCache:  keyCache,
	}
	if ruleCache != nil {
		adminDeps.Publisher = ruleCache
	}
	adm := admin.New(adminDeps, admin.Config{
		Version:     version,
		PublicURL:   cfg.PublicURL,
		Started:     started,
		FlowLimits:  cfg.FlowLimits(),
		OuterWindow: replayOuterWindow,
		// Reported by the status for doctor's clock check.
		ReplayMaxAge:    cfg.ReplayMaxAge,
		ReplayClockSkew: cfg.ReplayClockSkew,
	})

	// 12. The three HTTP servers, with graceful shutdown.
	servers, err := openListeners(cfg,
		newRouter(dp, keyCache),
		newAdminRouter(adm, token),
		obs.OpsHandler(obs.ProcessServe, nil))
	if err != nil {
		return err
	}
	serveErr := make(chan error, len(servers))
	for _, s := range servers {
		go func() {
			err := s.srv.Serve(s.ln)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				err = fmt.Errorf("%s listener: %w", s.name, err)
			}
			serveErr <- err
		}()
		slog.Info("server listening", slog.String("listener", s.name), slog.String("addr", s.ln.Addr().String()))
	}

	var serveFailed error
	select {
	case <-ctx.Done():
		slog.Info("shutting down")
	case serveFailed = <-serveErr:
		slog.Error("http server stopped", slog.String("err", serveFailed.Error()))
	}
	// Stop accepting and wait for in-flight requests on every listener in
	// every case, so no handler can send to the sink after it is closed.
	plan.add(stopListeners, func() { shutdownServers(ctx, servers, serveErr, serveFailed != nil) })
	// Then the rest of the plan: the rule sync stops (its Valkey client
	// closed first), the sink drains and closes (closeSink), explain's
	// reader closes, the key-usage flusher writes its last flush, the
	// Valkey clients and Postgres close.
	plan.run()
	if serveFailed != nil {
		return fmt.Errorf("http server: %w", serveFailed)
	}
	slog.Info("server stopped")
	return nil
}

// shutdownServers shuts the servers down within shutdownTimeout and waits
// for their Serve goroutines, which report on serveErr; one fewer when one
// of them has already stopped on its own (oneFailed).
func shutdownServers(ctx context.Context, servers []httpServer, serveErr <-chan error, oneFailed bool) {
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	for _, s := range servers {
		if err := s.srv.Shutdown(shutdownCtx); err != nil {
			slog.Warn("http shutdown", slog.String("listener", s.name), slog.String("err", err.Error()))
		}
	}
	pending := len(servers)
	if oneFailed {
		pending--
	}
	for ; pending > 0; pending-- {
		if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("http server", slog.String("err", err.Error()))
		}
	}
}

// httpServer is one of serve's listeners with its server.
type httpServer struct {
	name string
	ln   net.Listener
	srv  *http.Server
}

// newHTTPServer is an HTTP server with serve's timeouts (ARCHITECTURE 4.2)
// whose own error log (a failed accept, a TLS or protocol error of a client)
// goes through slog at WARN.
func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
	}
}

// openListeners opens the data listener on SIGNALGATE_ADDR, the admin
// listener on SIGNALGATE_ADMIN_ADDR and the ops listener on OPS_ADDR; when
// one fails the ones already open are closed again.
func openListeners(cfg config.Server, data, adminRoutes, ops http.Handler) ([]httpServer, error) {
	dataLn, err := listen(listenerData, cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	adminLn, err := listen(listenerAdmin, cfg.AdminAddr)
	if err != nil {
		_ = dataLn.Close()
		return nil, fmt.Errorf("listen (admin): %w", err)
	}
	opsLn, err := listen(listenerOps, cfg.OpsAddr)
	if err != nil {
		_ = dataLn.Close()
		_ = adminLn.Close()
		return nil, fmt.Errorf("listen (ops): %w", err)
	}
	return []httpServer{
		{name: listenerData, ln: dataLn, srv: newHTTPServer(data)},
		{name: listenerAdmin, ln: adminLn, srv: newHTTPServer(adminRoutes)},
		{name: listenerOps, ln: opsLn, srv: newHTTPServer(ops)},
	}, nil
}

// openKeyring loads the RSA keyring of SIGNALGATE_RSA_KEYS_DIR and reloads
// it on SIGHUP until ctx ends. Any bad file, the test-only key, an empty
// directory and an unset variable are errors, except in dev mode, where an
// unset variable or an empty directory draws one ephemeral in-memory key
// (logged with its kid; its envelopes open only until the process exits).
func openKeyring(ctx context.Context, cfg config.Server) (serveKeyring, error) {
	if cfg.RSAKeysDir == "" {
		if cfg.Dev() {
			return ephemeralKeyring("SIGNALGATE_RSA_KEYS_DIR is not set")
		}
		return nil, fmt.Errorf("%s is not set: point it at the keyring directory (signalgate keys rotate --dir <dir> writes the first key)", config.EnvRSAKeysDir)
	}
	dir, err := envelope.OpenDir(cfg.RSAKeysDir)
	if err != nil {
		if cfg.Dev() && errors.Is(err, envelope.ErrNoKeys) {
			return ephemeralKeyring(config.EnvRSAKeysDir + " holds no key")
		}
		return nil, fmt.Errorf("%s=%s: %w", config.EnvRSAKeysDir, cfg.RSAKeysDir, err)
	}
	slog.Info("keyring loaded", slog.String("dir", dir.Dir()), slog.Int("keys", dir.Ring().Len()),
		slog.String("newest", dir.Newest().KID.String()))
	signals, stop := notifyReload()
	go func() {
		defer stop()
		envelope.ReloadOnSignal(ctx, dir, signals)
	}()
	return dir, nil
}

// ephemeralKeyring is the dev mode's keyring: one key drawn for this
// process.
func ephemeralKeyring(why string) (serveKeyring, error) {
	priv, err := generateKey()
	if err != nil {
		return nil, fmt.Errorf("draw an ephemeral key: %w", err)
	}
	ring, err := envelope.NewRing(priv)
	if err != nil {
		return nil, err
	}
	slog.Warn("dev mode: "+why+"; using an ephemeral in-memory RSA key, dev only: envelopes sealed for it stop opening when the process exits",
		slog.String("kid", ring.Newest().KID.String()))
	return ring, nil
}

// replayValkeyOptions are the options of the Valkey client the replay
// guard claims nonces with (and readiness pings). The client honours context
// deadlines (ContextTimeoutEnabled), so envelope.NonceClaimTimeout bounds a
// claim's reads and writes too, not only its pool wait and dial, and the
// readiness ping stays within the /readyz budget.
func replayValkeyOptions(cfg config.Common) *redis.Options {
	opts := &redis.Options{
		Addr:                  cfg.RedisAddr(),
		Password:              cfg.RedisPassword,
		ContextTimeoutEnabled: true,
	}
	if cfg.RedisTLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return opts
}

// checkPostgresSchema is the Postgres boot check of serve and worker: the
// database is at the schema version this build expects, clean. Any other
// state is an error that names signalgate migrate, and the role refuses to
// start.
func checkPostgresSchema(ctx context.Context, pool *pgxpool.Pool) error {
	v, err := migrate.CheckPostgres(ctx, pool, migrate.PostgresSchemaVersion())
	if err != nil {
		return fmt.Errorf("postgres schema: %w", err)
	}
	slog.Info("postgres schema checked", slog.Uint64("schema_version", uint64(v)))
	return nil
}

// sinkConfig is the ClickHouse sink's configuration: the Common ClickHouse
// connection (CH_TLS included), SINK_BUFFER and sinkFlush. The batch is the
// sink's default, 10,000 rows or SINK_BUFFER when that is smaller.
func sinkConfig(cfg config.Server) sink.ClickHouseConfig {
	return sink.ClickHouseConfig{
		Host:     cfg.CHHost,
		Port:     cfg.CHPort,
		Database: cfg.CHDatabase,
		User:     cfg.CHUser,
		Password: cfg.CHPassword,
		TLS:      cfg.CHTLS,
		Buffer:   cfg.SinkBuffer,
		Flush:    sinkFlush,
	}
}

// closeSink drains and closes the event sink within sinkDrainTimeout (the
// run context is already cancelled at shutdown, so the deadline starts from
// a context without its cancel). A drain cut short is logged; the rows it
// dropped are counted in events_dropped_total{reason="shutdown"}.
func closeSink(ctx context.Context, s sink.Sink) {
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sinkDrainTimeout)
	defer cancel()
	if err := s.Close(drainCtx); err != nil {
		slog.Warn("event sink close", slog.String("err", err.Error()))
	}
}

// newRouter builds the routes of the data listener: the data plane and
// nothing else (dataplane.Register also answers every /v0 path 404
// API_VERSION_UNSUPPORTED and every other unknown path, /admin/v1 included,
// 404 NOT_FOUND). No /admin/v1 route is ever mounted here (newAdminRouter
// has them).
func newRouter(dp *dataplane.Handler, keys middleware.KeyLookup) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	// No forwarded header is trusted: the end user's address comes from the
	// request body, never from the connection.
	_ = r.SetTrustedProxies(nil)
	// Exactly the routes below: no redirect to a path with or without a
	// trailing slash.
	r.RedirectTrailingSlash = false
	r.RedirectFixedPath = false
	r.Use(middleware.RequestID(), middleware.AccessLog(listenerData), middleware.Recovery())
	dp.Register(r, middleware.APIKeyAuth(keys))
	return r
}

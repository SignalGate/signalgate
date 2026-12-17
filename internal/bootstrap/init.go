package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mattn/go-isatty"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/storage"
)

// InitTenant is the tenant init creates on a new database, and InitKeyName
// the name of the API key it gives that tenant.
const (
	InitTenant  = "default"
	InitKeyName = "bootstrap"
)

// InitOptions is one run of bootstrap init.
type InitOptions struct {
	Config config.BootstrapInit
	// Version is the binary's version, for the collector script tag.
	Version string
	// ShowSecrets prints the API key whatever stdout is (--show-secrets);
	// Terminal reports that stdout is a terminal, which prints it too.
	ShowSecrets bool
	Terminal    bool
	// Collector returns the embedded collector build (nil:
	// browser.Embedded).
	Collector func() (*browser.Bundle, error)
}

// InitResult is what a run of init did.
type InitResult struct {
	// Created reports that the database was new: the tenant, its key and
	// the credentials file were written. False means already initialised:
	// nothing was written.
	Created bool
	// TenantID and KeyID name what was created (empty unless Created).
	TenantID, KeyID string
	// CredentialsFile is the file's path; CredentialsPresent whether it
	// exists after the run, and CredentialsReplaced whether a run on a new
	// database replaced a file left from an earlier one.
	CredentialsFile     string
	CredentialsPresent  bool
	CredentialsReplaced bool
}

// initEnv is what a run uses beside its options; tests replace it.
type initEnv struct {
	newAPIKey      func() (string, error)
	newCollectorID func() (string, error)
	// migrate runs the migrations (migrate.Run).
	migrate func(ctx context.Context, cfg migrate.Config) (*migrate.Result, error)
	// openDB opens the database side of the run (openInitDB).
	openDB func(ctx context.Context, dsn string) (initDB, error)
	// cleaned and staged, when set, run under the init lock after the
	// stale staged files were removed and after this run's file was
	// staged (before the transaction): the tests interleave two runs
	// there.
	cleaned, staged func()
}

var defaultInitEnv = initEnv{
	newAPIKey:      func() (string, error) { return credential.New(credential.APIKey) },
	newCollectorID: tenant.NewCollectorID,
	migrate:        migrate.Run,
	openDB:         openInitDB,
}

// The Postgres session advisory lock that serialises bootstrap init runs:
// the two-key form, so it is neither the migration lock (migrate.LockClassID,
// migrate.LockObjectID) nor the single-key lock of golang-migrate.
const (
	InitLockClassID  int32 = 0x5347 // "SG"
	InitLockObjectID int32 = 0x494e // "IN"
)

// initDB is the database side of a run of init: the init lock, the
// emptiness check and the one-transaction creation of the first tenant.
type initDB interface {
	// Lock takes the init lock, waiting while another init holds it, and
	// returns its release (safe to call more than once).
	Lock(ctx context.Context) (unlock func(), err error)
	// Empty reports whether the tenants table has no row at all
	// (storage.TenantStore.Empty).
	Empty(ctx context.Context) (bool, error)
	// CreateFirst creates the tenant and its key in one transaction
	// (storage.TenantStore.CreateFirst).
	CreateFirst(ctx context.Context, in storage.FirstTenant) (*model.Tenant, *model.APIKey, error)
	Close()
}

// pgInitDB is initDB on Postgres.
type pgInitDB struct {
	dsn     string
	pool    *pgxpool.Pool
	tenants *storage.TenantStore
}

func openInitDB(ctx context.Context, dsn string) (initDB, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	return &pgInitDB{dsn: dsn, pool: pool, tenants: storage.NewTenantStore(pool)}, nil
}

func (d *pgInitDB) Empty(ctx context.Context) (bool, error) { return d.tenants.Empty(ctx) }

func (d *pgInitDB) CreateFirst(ctx context.Context, in storage.FirstTenant) (*model.Tenant, *model.APIKey, error) {
	return d.tenants.CreateFirst(ctx, in)
}

func (d *pgInitDB) Close() { d.pool.Close() }

// unlockTimeout bounds the release of the init lock after a cancelled run.
const unlockTimeout = 5 * time.Second

// Lock takes the init lock on a session of its own (a connection outside
// the pool), so closing that connection always releases it.
func (d *pgInitDB) Lock(ctx context.Context) (func(), error) {
	conn, err := pgx.Connect(ctx, d.dsn)
	if err != nil {
		return nil, fmt.Errorf("init lock: connect to postgres: %w", err)
	}
	closeConn := func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockTimeout)
		defer cancel()
		_ = conn.Close(cctx)
	}
	var got bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1, $2)", InitLockClassID, InitLockObjectID).Scan(&got); err != nil {
		closeConn()
		return nil, fmt.Errorf("init lock: %w", err)
	}
	if !got {
		slog.Info("bootstrap init: waiting for the init lock: another bootstrap init is running")
		if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1, $2)", InitLockClassID, InitLockObjectID); err != nil {
			closeConn() // releases the lock if it was granted after all
			if ctx.Err() != nil {
				return nil, fmt.Errorf("init lock: %w", ctx.Err())
			}
			return nil, fmt.Errorf("init lock: %w", err)
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockTimeout)
			defer cancel()
			if _, err := conn.Exec(cctx, "SELECT pg_advisory_unlock($1, $2)", InitLockClassID, InitLockObjectID); err != nil {
				slog.Warn("bootstrap init: unlock failed; closing the connection releases the lock", slog.String("err", err.Error()))
			}
			_ = conn.Close(cctx)
		})
	}, nil
}

// RunInit runs bootstrap init and prints its banner to stdout:
//
//  1. the migrations, with the configuration of `signalgate migrate`;
//  2. when the tenants table has no row at all (deleted tenants count), the
//     tenant InitTenant with a fresh collector id and one API key
//     named "bootstrap" (SIGNALGATE_INIT_API_KEY, else a fresh one), in one
//     Postgres transaction, and SIGNALGATE_CREDENTIALS_FILE (0400) with the
//     collector config of the keyring's newest key. The file is staged
//     before the transaction and renamed into place after its commit, so a
//     file that cannot be written fails the run before the database is
//     touched;
//  3. on any other database nothing is written (SIGNALGATE_INIT_API_KEY is
//     ignored) and the banner says it is already initialised, and how to
//     get a key when the credentials file is missing.
//
// Concurrent runs are serialised by a Postgres session advisory lock
// (InitLockClassID, InitLockObjectID), taken after the migrations and
// before the emptiness check and released after the credentials file is
// renamed into place: the second run waits, then finds the tenant and says
// already initialised. The staged files a killed run left are removed
// under that lock only, so no run removes the file another one has staged.
// A SIGNALGATE_CREDENTIALS_FILE that exists and is not a regular file (a
// directory, a symlink) fails the run before anything is touched.
//
// The banner holds the API key only with ShowSecrets or Terminal.
func RunInit(ctx context.Context, opts InitOptions, stdout io.Writer) (*InitResult, error) {
	return defaultInitEnv.run(ctx, opts, stdout)
}

func (e initEnv) run(ctx context.Context, opts InitOptions, stdout io.Writer) (*InitResult, error) {
	cfg := opts.Config
	if _, err := browser.ScriptURL(cfg.PublicURL, "0.0.0"); err != nil {
		return nil, fmt.Errorf("%s: %w", config.EnvPublicURL, err)
	}
	if _, err := adminclient.ParseBaseURL(config.EnvPublicAdminURL, cfg.PublicAdminURL); err != nil {
		return nil, err
	}
	if cfg.CredentialsFile == "" {
		return nil, fmt.Errorf("%s is empty", config.EnvCredentialsFile)
	}
	if err := checkCredentialsPath(cfg.CredentialsFile); err != nil {
		return nil, err
	}

	res, err := e.migrate(ctx, MigrateConfig(cfg.Common))
	if err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	attrs := []any{slog.Uint64("postgres_version", uint64(res.PostgresVersion))}
	if res.ClickHouse != nil {
		attrs = append(attrs, slog.Uint64("clickhouse_version", uint64(res.ClickHouse.Version)))
	}
	slog.Info("bootstrap init: migrations applied", attrs...)

	db, err := e.openDB(ctx, cfg.PostgresDSN())
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	defer db.Close()
	unlock, err := db.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	empty, err := db.Empty(ctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}

	credDir := filepath.Dir(cfg.CredentialsFile)
	removeStale(credDir, filepath.Base(cfg.CredentialsFile))
	if e.cleaned != nil {
		e.cleaned()
	}
	out := &InitResult{CredentialsFile: cfg.CredentialsFile}
	b := e.banner(opts)
	if !empty {
		return e.alreadyInitialised(out, b, stdout)
	}

	// A new database. The keyring and the record come first: nothing is
	// written while they can still fail.
	ring, err := envelope.LoadDir(cfg.KeyringDir)
	if err != nil {
		return nil, fmt.Errorf("the keyring %s: %w (bootstrap secrets writes the first key)", cfg.KeyringDir, err)
	}
	cid, err := e.newCollectorID()
	if err != nil {
		return nil, err
	}
	apiKey := cfg.InitAPIKey
	if apiKey == "" {
		if apiKey, err = e.newAPIKey(); err != nil {
			return nil, err
		}
	}
	if err := credential.Check(credential.APIKey, apiKey); err != nil {
		return nil, fmt.Errorf("the API key: %w", err)
	}
	cc, err := ring.Newest().CollectorConfig(cid)
	if err != nil {
		return nil, fmt.Errorf("collector config: %w", err)
	}
	collectorConfig, err := cc.Encode()
	if err != nil {
		return nil, fmt.Errorf("collector config: %w", err)
	}
	rec := Credentials{
		BaseURL: cfg.PublicURL, AdminURL: cfg.PublicAdminURL, TenantID: InitTenant,
		APIKey: apiKey, CollectorConfig: collectorConfig,
	}
	data, err := rec.Marshal()
	if err != nil {
		return nil, err
	}
	if err := ensureFileDir(credDir, AppDirMode); err != nil {
		return nil, err
	}
	_, statErr := os.Lstat(cfg.CredentialsFile)
	replacing := statErr == nil
	if err := checkCredentialsPath(cfg.CredentialsFile); err != nil {
		return nil, err
	}
	staged, err := stage(cfg.CredentialsFile, data, AppFileMode)
	if err != nil {
		return nil, err
	}
	if e.staged != nil {
		e.staged()
	}

	t, key, err := db.CreateFirst(ctx, storage.FirstTenant{
		Tenant:      storage.TenantCreate{ID: InitTenant},
		CollectorID: cid,
		KeyName:     InitKeyName,
		KeyHash:     credential.Hash(apiKey),
		KeyPrefix:   credential.DisplayPrefix(apiKey),
	})
	if errors.Is(err, storage.ErrAlreadyInitialised) {
		// Another init (or a tenant create) won the race.
		staged.discard()
		return e.alreadyInitialised(out, b, stdout)
	}
	if err != nil {
		staged.discard()
		return nil, fmt.Errorf("create the tenant %s and its API key: %w", InitTenant, err)
	}
	if err := staged.commit(); err != nil {
		return nil, fmt.Errorf("the tenant %s and its API key %s are created, but %w; the key is stored nowhere else, so create another with signalgate admin api-keys create and revoke this one",
			t.ID, key.ID, err)
	}
	unlock()
	slog.Info("bootstrap init: tenant created",
		slog.String("tenant", t.ID), slog.String("api_key_id", key.ID), slog.String("credentials_file", cfg.CredentialsFile))

	out.Created, out.TenantID, out.KeyID = true, t.ID, key.ID
	out.CredentialsPresent, out.CredentialsReplaced = true, replacing
	b.created, b.tenant = true, t.ID
	b.credentialsPresent, b.credentialsReplaced = true, replacing
	b.collectorConfig = collectorConfig
	if opts.ShowSecrets || opts.Terminal {
		b.apiKey = apiKey
	}
	if err := b.write(stdout); err != nil {
		return out, fmt.Errorf("write the banner: %w", err)
	}
	return out, nil
}

// alreadyInitialised finishes a run on a database that has a tenant.
func (e initEnv) alreadyInitialised(out *InitResult, b banner, stdout io.Writer) (*InitResult, error) {
	_, err := os.Stat(out.CredentialsFile)
	switch {
	case err == nil:
		out.CredentialsPresent = true
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	b.credentialsPresent = out.CredentialsPresent
	slog.Info("bootstrap init: already initialised, nothing written",
		slog.String("credentials_file", out.CredentialsFile), slog.Bool("credentials_present", out.CredentialsPresent))
	if err := b.write(stdout); err != nil {
		return out, fmt.Errorf("write the banner: %w", err)
	}
	return out, nil
}

// banner starts the banner of a run: the script tag, or why there is none.
func (e initEnv) banner(opts InitOptions) banner {
	b := banner{credentialsFile: opts.Config.CredentialsFile, publicURL: opts.Config.PublicURL}
	load := opts.Collector
	if load == nil {
		load = browser.Embedded
	}
	bundle, err := load()
	if err != nil {
		b.tagWarning = fmt.Sprintf("the embedded collector build is malformed (%v), so there is no script tag; serve refuses to start with it", err)
		return b
	}
	tag, err := bundle.Tag(opts.Config.PublicURL, opts.Version)
	switch {
	case err == nil:
		b.scriptTag = tag
	case errors.Is(err, browser.ErrNotBuilt):
		b.tagWarning = "this binary embeds no collector build, so there is no script tag (build it with make collector, then make build; or bundle the npm package)"
	case errors.Is(err, browser.ErrNotReleaseVersion):
		b.tagWarning = fmt.Sprintf("this binary's version %q is not a release version, so the collector has no versioned URL and no script tag (bundle the npm package, or use a release build)", opts.Version)
	default:
		b.tagWarning = fmt.Sprintf("no script tag: %v", err)
	}
	return b
}

// checkCredentialsPath refuses a SIGNALGATE_CREDENTIALS_FILE that exists
// and is not a regular file: the rename after the tenant's transaction
// could not replace it, and the key would be stored nowhere.
func checkCredentialsPath(path string) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("%s (%s): %w", config.EnvCredentialsFile, redact.Plain(path), redact.Error(err))
	case !info.Mode().IsRegular():
		return fmt.Errorf("%s (%s) is not a regular file (it is a %s): init writes the credentials there, so point the variable at a file path", config.EnvCredentialsFile, redact.Plain(path), fileKind(info.Mode()))
	}
	return nil
}

// fileKind names the type of a file mode that is not a regular file's.
func fileKind(m fs.FileMode) string {
	switch {
	case m.IsDir():
		return "directory"
	case m&fs.ModeSymlink != 0:
		return "symbolic link"
	case m&fs.ModeNamedPipe != 0:
		return "named pipe"
	case m&fs.ModeSocket != 0:
		return "socket"
	case m&fs.ModeDevice != 0:
		return "device"
	default:
		return "special file"
	}
}

// isTerminal reports whether w is a terminal: an *os.File that the
// terminal ioctl accepts (go-isatty). Another character device, such as
// /dev/null, is not one.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && isatty.IsTerminal(f.Fd())
}

// initCommand is `signalgate bootstrap init`.
func initCommand(ctx context.Context, args []string, version string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("signalgate bootstrap init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	show := flags.Bool("show-secrets", false, "print the API key whatever stdout is")
	keyringDir := flags.String("keyring-dir", "", "the keyring directory")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, Usage)
			return 0
		}
		fmt.Fprintf(stderr, "signalgate bootstrap init: %v\n\n%s", redact.FlagError(err), Usage)
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "signalgate bootstrap init: unexpected arguments %s\n\n%s", redact.Quotes(flags.Args()), Usage)
		return 2
	}
	cfg, err := config.LoadBootstrapInit()
	if err != nil {
		fmt.Fprintf(stderr, "signalgate bootstrap init: config: %v\n", err)
		return 1
	}
	if *keyringDir != "" {
		cfg.KeyringDir = *keyringDir
	}
	// The terminal test needs the stream itself, before it is wrapped.
	terminal := isTerminal(stdout)
	// SIGNALGATE_CREDENTIALS_FILE and the keyring directory may be a key
	// or a URL set in the wrong place: the banner, the log and every
	// message print them as <redacted> then, and a file error naming a
	// parent of one (MkdirAll) goes through redact.Error.
	typed := []string{cfg.CredentialsFile, filepath.Dir(cfg.CredentialsFile), cfg.KeyringDir}
	stdout = redact.Writer(stdout, typed...)
	stderr = redact.Writer(stderr, typed...)
	// The log goes to stderr, so stdout holds the banner alone.
	prev := slog.Default()
	slog.SetDefault(obs.NewLogger(stderr, cfg.LogLevel, cfg.LogFormat, version, "bootstrap"))
	defer slog.SetDefault(prev)

	if _, err := RunInit(ctx, InitOptions{
		Config: cfg, Version: version, ShowSecrets: *show, Terminal: terminal,
	}, stdout); err != nil {
		fmt.Fprintf(stderr, "signalgate bootstrap init: %v\n", redact.Error(err))
		return 1
	}
	return 0
}

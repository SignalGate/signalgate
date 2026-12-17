package app

import (
	"bytes"
	"context"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/bootstrap"
	"github.com/SignalGate/signalgate/internal/cli"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/storage"
)

// bootstrapVars lists the variables of the bootstrap steps that serveVars
// leaves out.
var bootstrapVars = []string{
	"SIGNALGATE_INIT_API_KEY", "SIGNALGATE_PUBLIC_ADMIN_URL", "SIGNALGATE_CREDENTIALS_FILE",
}

// conflictRE finds a conflict reported in a banner: the status 409 as a
// word of its own, or the word conflict. A bare substring "409" is not
// one: the banner names the credentials file under t.TempDir(), whose
// random decimal suffix holds "409" about once in 125 runs.
var conflictRE = regexp.MustCompile(`\b409\b|(?i:conflict)`)

// secretsDirs runs `signalgate bootstrap secrets` into three fresh
// directories with nothing supplied (as compose's secrets service does, but
// not as root, so the files keep the test's user) and returns them.
func secretsDirs(t *testing.T) bootstrap.Dirs {
	t.Helper()
	for _, k := range []string{"DB_PASSWORD", "CH_PASSWORD", "REDIS_PASSWORD", "SIGNALGATE_ADMIN_TOKEN", "SIGNALGATE_RSA_KEYS_DIR"} {
		t.Setenv(k, "")
		t.Setenv(k+"_FILE", "")
	}
	root := t.TempDir()
	d := bootstrap.Dirs{DB: filepath.Join(root, "db"), App: filepath.Join(root, "app"), Keyring: filepath.Join(root, "keyring")}
	code, out, errOut := runBootstrap(t, "secrets", "--db-dir", d.DB, "--app-dir", d.App, "--keyring-dir", d.Keyring)
	require.Equal(t, 0, code, "bootstrap secrets: stdout %q, stderr %q", out, errOut)
	return d
}

// initEnv points init (and a later serve) at a fresh database on the test
// services, with the keyring and admin token of d and the credentials file
// in d.App; overrides win. It returns the database DSN.
func initEnv(t *testing.T, d bootstrap.Dirs, overrides map[string]string) (dsn string) {
	t.Helper()
	for _, k := range bootstrapVars {
		t.Setenv(k, "")
	}
	env := map[string]string{
		"SIGNALGATE_RSA_KEYS_DIR":     d.Keyring,
		"SIGNALGATE_CREDENTIALS_FILE": filepath.Join(d.App, bootstrap.CredentialsFile),
		"SIGNALGATE_ADMIN_TOKEN":      "",
		"SIGNALGATE_ADMIN_TOKEN_FILE": filepath.Join(d.App, bootstrap.AdminTokenFile),
		// The default; set so the test does not depend on it.
		"CH_MANAGE_SCHEMA": "false",
	}
	for k, v := range overrides {
		env[k] = v
	}
	return roleEnv(t, env)
}

// runBootstrap runs `signalgate bootstrap args…` in the test's environment.
func runBootstrap(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = bootstrap.Main(t.Context(), args, "v-test", &out, &errOut)
	return code, out.String(), errOut.String()
}

// initDB is what init leaves in Postgres: the tenants and API keys rows.
type initDB struct {
	tenants []tenantRow
	keys    []keyRow
}

type tenantRow struct {
	id, collectorID string
	createdAt       time.Time
	deleted         bool
}

type keyRow struct {
	tenantID, name, hash string
}

func readInitDB(t *testing.T, dsn string) initDB {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	var db initDB
	rows, err := conn.Query(t.Context(), `SELECT id, collector_id, created_at, deleted_at IS NOT NULL FROM tenants ORDER BY id`)
	require.NoError(t, err)
	for rows.Next() {
		var r tenantRow
		require.NoError(t, rows.Scan(&r.id, &r.collectorID, &r.createdAt, &r.deleted))
		db.tenants = append(db.tenants, r)
	}
	require.NoError(t, rows.Err())
	rows, err = conn.Query(t.Context(), `SELECT tenant_id, name, key_hash FROM api_keys ORDER BY created_at`)
	require.NoError(t, err)
	for rows.Next() {
		var r keyRow
		require.NoError(t, rows.Scan(&r.tenantID, &r.name, &r.hash))
		db.keys = append(db.keys, r)
	}
	require.NoError(t, rows.Err())
	return db
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

// TestBootstrap_InitTwiceThenServe: on secrets bootstrap wrote, init on a
// new database migrates both stores, creates tenant default with one API
// key named bootstrap and writes credentials.json (0400) whose collector
// config is the tenant's collector id under the keyring's newest key; the
// banner, not on a terminal, holds no sgk_ value. A second init writes
// nothing: one tenant (the same collector id and created_at), one key and
// a byte-identical credentials.json, and the banner says already
// initialised. A serve booted on the generated admin token and keyring
// then answers allow, with no envelope_error, to a /v1/check that sends
// the credentials' API key and an envelope sealed from their collector
// config, and its admin plane takes the generated token.
func TestBootstrap_InitTwiceThenServe(t *testing.T) {
	d := secretsDirs(t)
	chDB := chDatabaseName(t)
	dsn := initEnv(t, d, withClickHouse(chDB, map[string]string{"CH_MANAGE_SCHEMA": "true", "EVENT_SINK": "clickhouse", "LOG_LEVEL": "info"}))
	credPath := filepath.Join(d.App, bootstrap.CredentialsFile)

	code, out, errOut := runBootstrap(t, "init")
	require.Equal(t, 0, code, "init: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, `SignalGate is initialised: tenant "default"`)
	assert.Contains(t, out, "docker compose run --rm cli credentials show")
	assert.NotContains(t, out, "sgk_", "the banner off a terminal holds an API key")
	assert.Contains(t, errOut, "bootstrap init: tenant created", "the log goes to stderr")
	assert.NotContains(t, errOut, "sgk_", "the log holds an API key")
	// Each JSON log line carries the binary's version once; a migration's
	// line names the schema version schema_version.
	for _, msg := range []string{"postgres schema applied", "clickhouse schema applied"} {
		line := logLine(t, errOut, msg)
		assert.Equal(t, 1, strings.Count(line, `"version":`), "%s: one version attribute", msg)
		assert.Equal(t, 1, strings.Count(line, `"schema_version":`), "%s: one schema_version attribute", msg)
		assert.Contains(t, line, `"version":"v-test"`)
	}

	info, err := os.Stat(credPath)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o400), info.Mode())
	first := readFile(t, credPath)
	creds, err := bootstrap.ReadCredentials(credPath)
	require.NoError(t, err)
	assert.NotContains(t, errOut, creds.APIKey)
	assert.Equal(t, "default", creds.TenantID)
	assert.Equal(t, "http://localhost:8080", creds.BaseURL)
	assert.Equal(t, "http://127.0.0.1:8081", creds.AdminURL)
	require.NoError(t, credential.Check(credential.APIKey, creds.APIKey))

	db := readInitDB(t, dsn)
	require.Len(t, db.tenants, 1)
	assert.Equal(t, "default", db.tenants[0].id)
	assert.Equal(t, []keyRow{{"default", "bootstrap", credential.Hash(creds.APIKey)}}, db.keys)
	cc, err := collectorconfig.Decode(creds.CollectorConfig)
	require.NoError(t, err)
	assert.Equal(t, db.tenants[0].collectorID, cc.CollectorID)
	ring, err := envelope.LoadDir(d.Keyring)
	require.NoError(t, err)
	assert.Equal(t, ring.Newest().KID, cc.KID)
	assert.True(t, chDatabaseExists(t, chDB), "init migrated ClickHouse")
	_, err = migrate.CheckClickHouse(t.Context(), testCH.Target(chDB), migrate.ClickHouseSchemaVersion())
	require.NoError(t, err)

	code, out, errOut = runBootstrap(t, "init")
	require.Equal(t, 0, code, "second init: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, "SignalGate is already initialised")
	assert.Contains(t, out, "Credentials: "+credPath+".")
	assert.NotContains(t, out, "sgk_")
	assert.NotContains(t, errOut, "sgk_", "the second run's log holds an API key")
	assert.NotRegexp(t, conflictRE, out)
	assert.Equal(t, first, readFile(t, credPath), "credentials.json is byte-identical")
	assert.Equal(t, db, readInitDB(t, dsn), "the tenant, its collector id, created_at and the one key are unchanged")

	t.Setenv("LOG_LEVEL", "warn")
	served := launchServe(t)
	now := time.Now()
	env, err := mustSealer(t, creds.CollectorConfig).Seal(testFP, envelope.SealOptions{})
	require.NoError(t, err)
	v := verdict(t, served.base, creds.APIKey, requestBody(t, "bootstrap-user", env, now))
	assert.Equal(t, "allow", v.Action)
	assert.Empty(t, v.EnvelopeError)
	assert.Regexp(t, `^[0-9a-f-]{36}$`, v.CheckID)

	token := strings.TrimSpace(string(readFile(t, filepath.Join(d.App, bootstrap.AdminTokenFile))))
	status, resp := call(t, http.MethodGet, served.admin+"/admin/v1/tenants/default", token, nil)
	require.Equal(t, http.StatusOK, status, "%+v", resp)
	assert.Contains(t, string(resp.Data), db.tenants[0].collectorID)
}

func mustSealer(t *testing.T, config string) *envelope.Sealer {
	t.Helper()
	s, err := envelope.NewSealer(config)
	require.NoError(t, err)
	return s
}

// TestBootstrap_InitValuesApplyToANewDatabaseOnly: SIGNALGATE_INIT_API_KEY
// and the public URLs shape the first run (the supplied key is the tenant
// default's, --show-secrets prints it); a later run with another key writes
// nothing and prints no key, even with --show-secrets.
func TestBootstrap_InitValuesApplyToANewDatabaseOnly(t *testing.T) {
	d := secretsDirs(t)
	key, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	dsn := initEnv(t, d, map[string]string{
		"SIGNALGATE_INIT_API_KEY": key, "SIGNALGATE_PUBLIC_URL": "https://fraud.example.com",
		"SIGNALGATE_PUBLIC_ADMIN_URL": "http://127.0.0.1:18081",
	})
	credPath := filepath.Join(d.App, bootstrap.CredentialsFile)

	code, out, errOut := runBootstrap(t, "init", "--show-secrets")
	require.Equal(t, 0, code, "init: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, `tenant "default"`)
	assert.Contains(t, out, "  "+key+"\n", "--show-secrets prints the key")
	assert.NotContains(t, errOut, "sgk_", "--show-secrets prints the key on stdout only, never in the log")
	creds, err := bootstrap.ReadCredentials(credPath)
	require.NoError(t, err)
	assert.Equal(t, bootstrap.Credentials{
		BaseURL: "https://fraud.example.com", AdminURL: "http://127.0.0.1:18081", TenantID: "default",
		APIKey: key, CollectorConfig: creds.CollectorConfig,
	}, *creds)
	db := readInitDB(t, dsn)
	require.Len(t, db.tenants, 1)
	assert.Equal(t, "default", db.tenants[0].id)
	assert.Equal(t, []keyRow{{"default", "bootstrap", credential.Hash(key)}}, db.keys)
	first := readFile(t, credPath)

	other, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	t.Setenv("SIGNALGATE_INIT_API_KEY", other)
	code, out, errOut = runBootstrap(t, "init", "--show-secrets")
	require.Equal(t, 0, code, "second init: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, "already initialised")
	assert.NotContains(t, out, "sgk_")
	assert.NotContains(t, errOut, "sgk_")
	assert.Equal(t, db, readInitDB(t, dsn), "the second run's values are ignored")
	assert.Equal(t, first, readFile(t, credPath))
}

// TestBootstrap_DeletedTenantMeansInitialised: a database whose only
// tenant was deleted is not new: init writes nothing, no credentials file
// appears, and the banner says how to get a key.
func TestBootstrap_DeletedTenantMeansInitialised(t *testing.T) {
	d := secretsDirs(t)
	dsn := initEnv(t, d, nil)
	_, err := migrate.Run(t.Context(), migrate.Config{PostgresDSN: dsn})
	require.NoError(t, err)
	pool, err := pgxpool.New(t.Context(), dsn)
	require.NoError(t, err)
	defer pool.Close()
	tenants := storage.NewTenantStore(pool)
	_, err = tenants.Create(t.Context(), storage.TenantCreate{ID: "gone"})
	require.NoError(t, err)
	_, err = tenants.Delete(t.Context(), "gone")
	require.NoError(t, err)

	code, out, errOut := runBootstrap(t, "init")
	require.Equal(t, 0, code, "init: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, "already initialised")
	assert.Contains(t, out, "is missing")
	assert.Contains(t, out, "docker compose run --rm cli api-keys create --name <name>")
	_, err = os.Stat(filepath.Join(d.App, bootstrap.CredentialsFile))
	assert.ErrorIs(t, err, fs.ErrNotExist)
	db := readInitDB(t, dsn)
	assert.Len(t, db.tenants, 1)
	assert.True(t, db.tenants[0].deleted)
	assert.Empty(t, db.keys)
}

// TestBootstrap_ForgetThenInit: after `admin credentials forget` the file
// is gone and a later init does not write it again (the database is not
// new); it says so and how to get a key.
func TestBootstrap_ForgetThenInit(t *testing.T) {
	d := secretsDirs(t)
	dsn := initEnv(t, d, nil)
	credPath := filepath.Join(d.App, bootstrap.CredentialsFile)
	code, out, errOut := runBootstrap(t, "init")
	require.Equal(t, 0, code, "init: stdout %q, stderr %q", out, errOut)
	db := readInitDB(t, dsn)

	var cliOut, cliErr bytes.Buffer
	require.Equal(t, 0, cli.Admin([]string{"credentials", "forget"}, strings.NewReader(""), &cliOut, &cliErr), cliErr.String())
	_, err := os.Stat(credPath)
	require.ErrorIs(t, err, fs.ErrNotExist)

	code, out, errOut = runBootstrap(t, "init")
	require.Equal(t, 0, code, "init after forget: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, credPath+" is missing")
	_, err = os.Stat(credPath)
	assert.ErrorIs(t, err, fs.ErrNotExist, "init wrote the forgotten file again")
	assert.Equal(t, db, readInitDB(t, dsn))
}

// TestBootstrap_InitWritesNothingWhenItCannotFinish: without a key in the
// keyring, or when the credentials file cannot be written, init fails
// before the tenant is created, so a fixed re-run initialises the database.
func TestBootstrap_InitWritesNothingWhenItCannotFinish(t *testing.T) {
	d := secretsDirs(t)
	emptyKeyring := t.TempDir()
	dsn := initEnv(t, d, map[string]string{"SIGNALGATE_RSA_KEYS_DIR": emptyKeyring})
	credPath := filepath.Join(d.App, bootstrap.CredentialsFile)

	code, _, errOut := runBootstrap(t, "init")
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "the keyring "+emptyKeyring)
	assert.Empty(t, readInitDB(t, dsn).tenants)
	_, err := os.Stat(credPath)
	assert.ErrorIs(t, err, fs.ErrNotExist)

	// The credentials path is a directory: refused before the migrations,
	// naming the variable, and nothing is created.
	dirAtPath := filepath.Join(t.TempDir(), "credentials.json")
	require.NoError(t, os.Mkdir(dirAtPath, 0o700))
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", dirAtPath)
	code, _, errOut = runBootstrap(t, "init", "--keyring-dir", d.Keyring)
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "SIGNALGATE_CREDENTIALS_FILE ("+dirAtPath+") is not a regular file (it is a directory)")
	assert.Empty(t, readInitDB(t, dsn).tenants)
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", credPath)

	// The credentials path's directory is a file.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	t.Setenv("SIGNALGATE_RSA_KEYS_DIR", "")
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", filepath.Join(blocker, "credentials.json"))
	code, _, errOut = runBootstrap(t, "init", "--keyring-dir", d.Keyring)
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "not-a-dir")
	assert.Empty(t, readInitDB(t, dsn).tenants)

	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", credPath)
	code, out, errOut := runBootstrap(t, "init", "--keyring-dir", d.Keyring)
	require.Equal(t, 0, code, "init: stdout %q, stderr %q", out, errOut)
	assert.Len(t, readInitDB(t, dsn).tenants, 1)
	entries, err := os.ReadDir(d.App)
	require.NoError(t, err)
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	assert.Equal(t, []string{bootstrap.AdminTokenFile, bootstrap.CredentialsFile}, got, "no staged file left behind")
}

// logLine is the first line of a JSON log whose msg is msg.
func logLine(t *testing.T, logs, msg string) string {
	t.Helper()
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, `"msg":"`+msg+`"`) {
			return line
		}
	}
	t.Fatalf("no log line %q in %q", msg, logs)
	return ""
}

// TestBootstrap_ConcurrentInits: two inits started together on a new
// database end with one tenant and one key, and credentials.json holds
// that key; one run created them, the other says already initialised. The
// init lock serialises the runs, so neither removes the file the other
// staged.
func TestBootstrap_ConcurrentInits(t *testing.T) {
	d := secretsDirs(t)
	dsn := initEnv(t, d, nil)
	credPath := filepath.Join(d.App, bootstrap.CredentialsFile)
	cfg, err := config.LoadBootstrapInit()
	require.NoError(t, err)
	// Migrated first, so the two runs meet at the init lock rather than
	// at the migration lock.
	_, err = migrate.Run(t.Context(), bootstrap.MigrateConfig(cfg.Common))
	require.NoError(t, err)

	type result struct {
		res *bootstrap.InitResult
		out string
		err error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			var out bytes.Buffer
			res, err := bootstrap.RunInit(t.Context(), bootstrap.InitOptions{Config: cfg, Version: "v-test"}, &out)
			results <- result{res, out.String(), err}
		}()
	}
	close(start)
	var created, initialised int
	for range 2 {
		r := <-results
		require.NoError(t, r.err, "stdout %q", r.out)
		if r.res.Created {
			created++
			assert.Contains(t, r.out, "SignalGate is initialised")
		} else {
			initialised++
			assert.Contains(t, r.out, "SignalGate is already initialised")
			assert.True(t, r.res.CredentialsPresent, "the loser finds the winner's file")
		}
		assert.NotContains(t, r.out, "sgk_")
	}
	assert.Equal(t, 1, created)
	assert.Equal(t, 1, initialised)
	db := readInitDB(t, dsn)
	require.Len(t, db.tenants, 1)
	require.Len(t, db.keys, 1)
	creds, err := bootstrap.ReadCredentials(credPath)
	require.NoError(t, err)
	assert.Equal(t, credential.Hash(creds.APIKey), db.keys[0].hash, "credentials.json holds the stored key")
	matches, err := filepath.Glob(filepath.Join(d.App, ".credentials.json-*.tmp"))
	require.NoError(t, err)
	assert.Empty(t, matches, "no staged file is left")
}

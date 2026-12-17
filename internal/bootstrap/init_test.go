package bootstrap

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/migrate"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/storage"
)

// fakeDB is the database side of init in memory, shared by the runs of a
// test: the init lock is a mutex, and the tenants table either holds the
// one tenant or nothing.
type fakeDB struct {
	lock     sync.Mutex
	arrivals atomic.Int32
	// second is closed when a second Lock call arrives (it may then block).
	second     chan struct{}
	secondOnce sync.Once

	mu       sync.Mutex
	tenant   *model.Tenant
	key      *model.APIKey
	keyHash  string
	creates  int
	migrated int
}

func newFakeDB() *fakeDB { return &fakeDB{second: make(chan struct{})} }

func (d *fakeDB) Lock(context.Context) (func(), error) {
	if d.arrivals.Add(1) == 2 {
		d.secondOnce.Do(func() { close(d.second) })
	}
	d.lock.Lock()
	var once sync.Once
	return func() { once.Do(d.lock.Unlock) }, nil
}

func (d *fakeDB) Empty(context.Context) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tenant == nil, nil
}

func (d *fakeDB) CreateFirst(_ context.Context, in storage.FirstTenant) (*model.Tenant, *model.APIKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.creates++
	if d.tenant != nil {
		return nil, nil, storage.ErrAlreadyInitialised
	}
	d.tenant = &model.Tenant{ID: in.Tenant.ID, CollectorID: in.CollectorID}
	d.key = &model.APIKey{ID: "0190a8b2-7c4e-7d1a-9b2c-3d4e5f607182", TenantID: in.Tenant.ID, Name: in.KeyName}
	d.keyHash = in.KeyHash
	return d.tenant, d.key, nil
}

func (d *fakeDB) Close() {}

// fakeInitEnv is a run's environment on db: the migrations are a no-op
// that counts, the key and the collector id are fresh.
func fakeInitEnv(db *fakeDB) initEnv {
	return initEnv{
		newAPIKey:      func() (string, error) { return credential.New(credential.APIKey) },
		newCollectorID: tenant.NewCollectorID,
		migrate: func(context.Context, migrate.Config) (*migrate.Result, error) {
			db.mu.Lock()
			db.migrated++
			db.mu.Unlock()
			return &migrate.Result{PostgresVersion: 1}, nil
		},
		openDB: func(context.Context, string) (initDB, error) { return db, nil },
	}
}

// initOptions is a run of init on a keyring holding the package's
// deployment key, with the credentials file in a fresh directory.
func initOptions(t *testing.T) InitOptions {
	t.Helper()
	keyring := t.TempDir()
	_, err := envelope.WriteKeyFile(keyring, envelopetest.DeploymentKey(t))
	require.NoError(t, err)
	return InitOptions{
		Config: config.BootstrapInit{
			KeyringDir: keyring, PublicURL: config.DefaultPublicURL, PublicAdminURL: config.DefaultPublicAdminURL,
			CredentialsFile: filepath.Join(t.TempDir(), "app", CredentialsFile),
		},
		Version:   "0.1.0",
		Collector: func() (*browser.Bundle, error) { return &browser.Bundle{}, nil },
	}
}

// logTo sends the default logger to w for one test.
func logTo(t *testing.T, w io.Writer) {
	t.Helper()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(w, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
}

// TestInit_ConcurrentRunsKeepTheStagedFile: run A stages credentials.json,
// then run B starts; B waits on the init lock instead of removing A's
// staged file, A commits the tenant and renames its file into place, and
// B then finds the tenant and says already initialised. One tenant, one
// key, and credentials.json holds that key.
func TestInit_ConcurrentRunsKeepTheStagedFile(t *testing.T) {
	db := newFakeDB()
	opts := initOptions(t)
	envA, envB := fakeInitEnv(db), fakeInitEnv(db)
	var keyA string
	envA.newAPIKey = func() (string, error) {
		k, err := credential.New(credential.APIKey)
		keyA = k
		return k, err
	}
	bCleaned := make(chan struct{})
	envB.cleaned = func() { close(bCleaned) }
	type result struct {
		res *InitResult
		out string
		err error
	}
	bDone := make(chan result, 1)
	envA.staged = func() {
		// A's file is staged: start B, and go on once B is at the lock
		// (or, without the lock, has removed the staged files).
		go func() {
			var out bytes.Buffer
			res, err := envB.run(context.Background(), opts, &out)
			bDone <- result{res, out.String(), err}
		}()
		select {
		case <-db.second:
		case <-bCleaned:
		case <-time.After(10 * time.Second):
			t.Error("run B neither reached the init lock nor removed the staged files")
		}
		time.Sleep(20 * time.Millisecond) // let a run without the lock go on
	}
	var outA bytes.Buffer
	resA, err := envA.run(context.Background(), opts, &outA)
	require.NoError(t, err, "run A")
	assert.True(t, resA.Created)
	b := <-bDone
	require.NoError(t, b.err, "run B")
	assert.False(t, b.res.Created)
	assert.True(t, b.res.CredentialsPresent)
	assert.Contains(t, b.out, "SignalGate is already initialised")

	creds, err := ReadCredentials(opts.Config.CredentialsFile)
	require.NoError(t, err, "credentials.json survives")
	assert.Equal(t, keyA, creds.APIKey)
	assert.Equal(t, credential.Hash(keyA), db.keyHash, "the file holds the stored key")
	assert.Equal(t, 1, db.creates, "B never reached the transaction")
	assert.Equal(t, 2, db.migrated)
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(opts.Config.CredentialsFile), tempPattern(CredentialsFile)))
	require.NoError(t, err)
	assert.Empty(t, matches, "no staged file is left")
}

// TestInit_StaleFilesAreRemovedUnderTheLock: a staged file a killed run
// left is removed by the next run, after it holds the init lock.
func TestInit_StaleFilesAreRemovedUnderTheLock(t *testing.T) {
	db := newFakeDB()
	opts := initOptions(t)
	dir := filepath.Dir(opts.Config.CredentialsFile)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	stale := filepath.Join(dir, ".credentials.json-123.tmp")
	require.NoError(t, os.WriteFile(stale, []byte("left"), 0o400))
	env := fakeInitEnv(db)
	env.cleaned = func() {
		assert.False(t, db.lock.TryLock(), "removeStale runs with the init lock held")
		_, err := os.Stat(stale)
		assert.True(t, os.IsNotExist(err), "the stale file is gone")
	}
	_, err := env.run(context.Background(), opts, io.Discard)
	require.NoError(t, err)
	assert.True(t, db.lock.TryLock(), "the lock is released at the end")
}

// TestInit_CredentialsPathThatIsNotAFile: a directory or a symbolic link
// at SIGNALGATE_CREDENTIALS_FILE fails the run before the migrations and
// the database, naming the variable; nothing is created.
func TestInit_CredentialsPathThatIsNotAFile(t *testing.T) {
	for name, create := range map[string]func(t *testing.T, path string){
		"a directory": func(t *testing.T, path string) { require.NoError(t, os.MkdirAll(path, 0o700)) },
		"a symbolic link": func(t *testing.T, path string) {
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			target := filepath.Join(t.TempDir(), "elsewhere.json")
			require.NoError(t, os.WriteFile(target, []byte("{}"), 0o600))
			require.NoError(t, os.Symlink(target, path))
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := newFakeDB()
			opts := initOptions(t)
			create(t, opts.Config.CredentialsFile)
			var out bytes.Buffer
			_, err := fakeInitEnv(db).run(context.Background(), opts, &out)
			require.Error(t, err)
			assert.Contains(t, err.Error(), config.EnvCredentialsFile+" ("+opts.Config.CredentialsFile+") is not a regular file")
			assert.Equal(t, 0, db.migrated, "the migrations did not run")
			assert.Equal(t, 0, db.creates)
			assert.Nil(t, db.tenant)
			assert.Empty(t, out.String())
		})
	}
}

// TestInit_TheKeyIsShownOnATerminalOnly: the first run's banner holds the
// API key with Terminal (stdout is a terminal) or ShowSecrets, and not
// otherwise; the log never holds it.
func TestInit_TheKeyIsShownOnATerminalOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		terminal, show, shown bool
	}{
		"not a terminal":         {false, false, false},
		"a terminal":             {true, false, true},
		"--show-secrets":         {false, true, true},
		"a terminal and --show-": {true, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			logTo(t, &logs)
			db := newFakeDB()
			opts := initOptions(t)
			opts.Terminal, opts.ShowSecrets = tc.terminal, tc.show
			env := fakeInitEnv(db)
			var key string
			env.newAPIKey = func() (string, error) {
				k, err := credential.New(credential.APIKey)
				key = k
				return k, err
			}
			var out bytes.Buffer
			_, err := env.run(context.Background(), opts, &out)
			require.NoError(t, err)
			assert.Equal(t, tc.shown, strings.Contains(out.String(), key), "the banner holds the key")
			assert.Equal(t, tc.shown, strings.Contains(out.String(), "sgk_"))
			assert.Equal(t, !tc.shown, strings.Contains(out.String(), "docker compose run --rm cli credentials show"))
			assert.Contains(t, logs.String(), "bootstrap init: tenant created")
			assert.NotContains(t, logs.String(), "sgk_", "the log holds no API key")
		})
	}
}

// TestInit_BannerUsesThePublicURL: the host-process snippets and the curl
// smoke use SIGNALGATE_PUBLIC_URL, as credentials.json's base_url does; the
// container line stays http://server:8080.
func TestInit_BannerUsesThePublicURL(t *testing.T) {
	opts := initOptions(t)
	opts.Config.PublicURL = "http://localhost:18080"
	var out bytes.Buffer
	_, err := fakeInitEnv(newFakeDB()).run(context.Background(), opts, &out)
	require.NoError(t, err)
	text := out.String()
	for _, s := range []string{
		"give it base_url explicitly: http://localhost:18080\n",
		`Client(base_url="http://localhost:18080", api_key=api_key)`,
		`new Client({ baseUrl: "http://localhost:18080", apiKey })`,
		`signalgate.New("http://localhost:18080", apiKey)`,
		"curl -sS http://localhost:18080/v1/check",
		"http://server:8080 from a\n   container on the docker network signalgate.",
	} {
		assert.Contains(t, text, s)
	}
	assert.NotContains(t, text, "localhost:8080")
	creds, err := ReadCredentials(opts.Config.CredentialsFile)
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:18080", creds.BaseURL)
}

// TestIsTerminal: a pipe, a regular file and /dev/null (a character device
// that is no terminal) are not terminals, and neither is a writer that is
// not a file.
func TestIsTerminal(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = r.Close(); _ = w.Close() }()
	assert.False(t, isTerminal(w), "the write end of a pipe")
	assert.False(t, isTerminal(r), "the read end of a pipe")

	f, err := os.Create(filepath.Join(t.TempDir(), "banner.txt"))
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	assert.False(t, isTerminal(f), "a regular file")

	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	require.NoError(t, err)
	defer func() { _ = null.Close() }()
	info, err := null.Stat()
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeCharDevice, "/dev/null is a character device")
	assert.False(t, isTerminal(null), "/dev/null")

	assert.False(t, isTerminal(&bytes.Buffer{}), "a buffer")
}

// TestInitCommand_SensitivePathsAreRedacted: SIGNALGATE_CREDENTIALS_FILE
// and the keyring directory (SIGNALGATE_RSA_KEYS_DIR or --keyring-dir) may
// be an API key or a URL with a password set in the wrong place. Every
// line bootstrap init prints, the banner and the log of a first run
// included, shows such a path as <redacted>, and so does each refusal: a
// keyring that is missing, a credentials path below a regular file (a
// file error that names the path) and a directory at the credentials path.
func TestInitCommand_SensitivePathsAreRedacted(t *testing.T) {
	key, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	prev := defaultInitEnv
	t.Cleanup(func() { defaultInitEnv = prev })
	for _, probe := range []string{key, "http://alice:s3cret@127.0.0.1:1"} {
		parts := []string{probe, filepath.Clean(probe), "s3cret", key[4:20], key[20:36]}
		root := t.TempDir()
		keyring := t.TempDir()
		_, err := envelope.WriteKeyFile(keyring, envelopetest.DeploymentKey(t))
		require.NoError(t, err)
		file := filepath.Join(root, "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "dir", probe), 0o700))
		ok := filepath.Join(t.TempDir(), "app", CredentialsFile)
		for _, tc := range []struct {
			name        string
			creds, ring string
			args        []string
			code        int
			want        string
		}{
			{"a first run", root + "/new/" + probe + "/" + CredentialsFile, keyring, nil, 0, "<redacted>"},
			{"a missing keyring", ok, root + "/missing/" + probe, nil, 1, "the keyring <redacted>"},
			{"a missing --keyring-dir", ok, keyring, []string{"--keyring-dir", root + "/missing/" + probe}, 1, "the keyring <redacted>"},
			{"below a regular file", file + "/" + probe, keyring, nil, 1, config.EnvCredentialsFile + " (<redacted>): "},
			{"a directory", root + "/dir/" + probe, keyring, nil, 1, config.EnvCredentialsFile + " (<redacted>) is not a regular file"},
		} {
			defaultInitEnv = fakeInitEnv(newFakeDB())
			for _, k := range []string{"SIGNALGATE_INIT_API_KEY", "SIGNALGATE_PUBLIC_URL", "SIGNALGATE_PUBLIC_ADMIN_URL", "LOG_FORMAT", "LOG_LEVEL"} {
				t.Setenv(k, "")
			}
			t.Setenv(config.EnvCredentialsFile, tc.creds)
			t.Setenv(config.EnvRSAKeysDir, tc.ring)
			code, out, errOut := runMain(t, append([]string{"init"}, tc.args...)...)
			name := strings.ReplaceAll(tc.name, probe, "<probe>")
			if code != tc.code || !strings.Contains(out+errOut, tc.want) {
				t.Errorf("%s: exit %d, want %d and %q (stdout %q, stderr %q)", name, code, tc.code, tc.want,
					strings.ReplaceAll(out, probe, "<probe>"), strings.ReplaceAll(errOut, probe, "<probe>"))
			}
			for _, part := range parts {
				if strings.Contains(out, part) || strings.Contains(errOut, part) {
					t.Errorf("%s: the output holds the probe or a part of it", name)
					break
				}
			}
		}
	}
}

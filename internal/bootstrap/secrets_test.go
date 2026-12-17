package bootstrap

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
)

// chownCall is one recorded chown.
type chownCall struct {
	path     string
	uid, gid int
}

// chownRecorder records the chowns of a run instead of making them (a test
// cannot give files to root or to uid 65532).
type chownRecorder struct {
	mu    sync.Mutex
	calls []chownCall
}

func (r *chownRecorder) chown(path string, uid, gid int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, chownCall{path, uid, gid})
	return nil
}

func (r *chownRecorder) sorted() []chownCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := append([]chownCall(nil), r.calls...)
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// rootEnv is the run's outside world as root, with the chowns recorded and
// the package's deployment key as the generated key (no RSA key is drawn
// per test).
func rootEnv(t *testing.T) (secretsEnv, *chownRecorder) {
	t.Helper()
	rec := &chownRecorder{}
	key := envelopetest.DeploymentKey(t)
	return secretsEnv{
		random:      rand.Reader,
		generateKey: func() (*rsa.PrivateKey, error) { return key, nil },
		chown:       rec.chown,
		euid:        func() int { return 0 },
	}, rec
}

// testDirs are three directories that do not exist yet, under a fresh
// temporary directory.
func testDirs(t *testing.T) Dirs {
	t.Helper()
	root := t.TempDir()
	return Dirs{DB: filepath.Join(root, "db"), App: filepath.Join(root, "app"), Keyring: filepath.Join(root, "keyring")}
}

// entry is what a snapshot records of one path.
type entry struct {
	mode    fs.FileMode
	size    int64
	sum     string
	modTime time.Time
}

// snapshot records the three directories and every entry in them.
func snapshot(t *testing.T, d Dirs) map[string]entry {
	t.Helper()
	out := map[string]entry{}
	for _, dir := range []string{d.DB, d.App, d.Keyring} {
		info, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		require.NoError(t, err)
		out[dir] = entry{mode: info.Mode(), modTime: info.ModTime()}
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			info, err := os.Lstat(p)
			require.NoError(t, err)
			data, err := os.ReadFile(p)
			require.NoError(t, err)
			sum := sha256.Sum256(data)
			out[p] = entry{mode: info.Mode(), size: info.Size(), sum: hex.EncodeToString(sum[:]), modTime: info.ModTime()}
		}
	}
	return out
}

// names lists the entries of dir.
func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	return info.Mode()
}

func content(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

var generatedPassword = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// TestWriteSecrets_FirstRun: one run as root writes exactly the files of
// the three volumes with their modes (db 0444 in a 0755 directory, app and
// keyring 0400 in 0700 ones), gives the db entries to root and the app and
// keyring entries to uid 65532, and nothing else: fresh 43-character
// passwords, a usable admin token, valkey.conf with the four directives and
// the Valkey password, and one RSA key the keyring loads.
func TestWriteSecrets_FirstRun(t *testing.T) {
	env, rec := rootEnv(t)
	d := testDirs(t)
	res, err := env.write(SecretsOptions{Dirs: d})
	require.NoError(t, err)
	assert.True(t, res.Chowned)

	assert.Equal(t, []string{CHPasswordFile, PGPasswordFile, ValkeyConfFile, ValkeyPasswordFile}, names(t, d.DB))
	assert.Equal(t, []string{AdminTokenFile}, names(t, d.App))
	kr := names(t, d.Keyring)
	require.Len(t, kr, 1)
	assert.Regexp(t, `^[0-9a-f]{16}\.pem$`, kr[0])

	assert.Equal(t, fs.ModeDir|0o755, mode(t, d.DB))
	assert.Equal(t, fs.ModeDir|0o700, mode(t, d.App))
	assert.Equal(t, fs.ModeDir|0o700, mode(t, d.Keyring))
	for _, f := range names(t, d.DB) {
		assert.Equal(t, fs.FileMode(0o444), mode(t, filepath.Join(d.DB, f)), f)
	}
	assert.Equal(t, fs.FileMode(0o400), mode(t, filepath.Join(d.App, AdminTokenFile)))
	keyPath := filepath.Join(d.Keyring, kr[0])
	assert.Equal(t, fs.FileMode(0o400), mode(t, keyPath))

	pg, ch, vk := content(t, filepath.Join(d.DB, PGPasswordFile)), content(t, filepath.Join(d.DB, CHPasswordFile)),
		content(t, filepath.Join(d.DB, ValkeyPasswordFile))
	for _, pw := range []string{pg, ch, vk} {
		assert.Regexp(t, generatedPassword, pw, "a generated password, with no line break")
	}
	assert.NotEqual(t, pg, ch)
	assert.NotEqual(t, ch, vk)
	conf := content(t, filepath.Join(d.DB, ValkeyConfFile))
	for _, line := range []string{"requirepass " + vk, `save ""`, "maxmemory 160mb", "maxmemory-policy volatile-ttl"} {
		assert.Contains(t, strings.Split(conf, "\n"), line)
	}
	assert.NoError(t, credential.Check(credential.AdminToken, content(t, filepath.Join(d.App, AdminTokenFile))))
	ring, err := envelope.LoadDir(d.Keyring)
	require.NoError(t, err)
	assert.Equal(t, 1, ring.Len())

	want := []chownCall{
		{d.App, AppUID, AppGID}, {filepath.Join(d.App, AdminTokenFile), AppUID, AppGID},
		{d.DB, 0, 0}, {filepath.Join(d.DB, CHPasswordFile), 0, 0}, {filepath.Join(d.DB, PGPasswordFile), 0, 0},
		{filepath.Join(d.DB, ValkeyConfFile), 0, 0}, {filepath.Join(d.DB, ValkeyPasswordFile), 0, 0},
		{d.Keyring, AppUID, AppGID}, {keyPath, AppUID, AppGID},
	}
	sort.Slice(want, func(i, j int) bool { return want[i].path < want[j].path })
	assert.Equal(t, want, rec.sorted())

	for _, f := range res.Files {
		assert.Equal(t, ActionGenerated, f.Action, f.Path)
	}
	assert.Len(t, res.Files, 6)
}

// TestWriteSecrets_SecondRunChangesNothing: a second run keeps every file:
// no byte, no mode and no modification time changes, in the files or the
// directories.
func TestWriteSecrets_SecondRunChangesNothing(t *testing.T) {
	env, _ := rootEnv(t)
	d := testDirs(t)
	_, err := env.write(SecretsOptions{Dirs: d})
	require.NoError(t, err)
	before := snapshot(t, d)
	// A modification time that changed would differ from one set in the past.
	time.Sleep(20 * time.Millisecond)

	res, err := env.write(SecretsOptions{Dirs: d})
	require.NoError(t, err)
	assert.Equal(t, before, snapshot(t, d))
	for _, f := range res.Files {
		assert.Equal(t, ActionKept, f.Action, f.Path)
	}
	assert.Contains(t, res.Files[len(res.Files)-1].Note, "1 key, newest ")
}

// TestWriteSecrets_RotateAdminToken: --rotate-admin-token replaces the admin
// token with a fresh, usable one and changes no other file.
func TestWriteSecrets_RotateAdminToken(t *testing.T) {
	env, _ := rootEnv(t)
	d := testDirs(t)
	_, err := env.write(SecretsOptions{Dirs: d})
	require.NoError(t, err)
	tokenPath := filepath.Join(d.App, AdminTokenFile)
	before := snapshot(t, d)
	time.Sleep(20 * time.Millisecond)

	res, err := env.write(SecretsOptions{Dirs: d, RotateAdminToken: true})
	require.NoError(t, err)
	after := snapshot(t, d)
	assert.NotEqual(t, before[tokenPath].sum, after[tokenPath].sum, "the token changed")
	assert.Equal(t, fs.FileMode(0o400), after[tokenPath].mode)
	assert.NoError(t, credential.Check(credential.AdminToken, content(t, tokenPath)))
	for p, e := range before {
		if p == tokenPath || p == d.App {
			continue // the app directory's time moves with the rename
		}
		assert.Equal(t, e, after[p], p)
	}
	assert.Equal(t, names(t, d.App), []string{AdminTokenFile}, "no file left behind")
	rotated := 0
	for _, f := range res.Files {
		if f.Action == ActionRotated {
			rotated++
			assert.Equal(t, tokenPath, f.Path)
		} else {
			assert.Equal(t, ActionKept, f.Action, f.Path)
		}
	}
	assert.Equal(t, 1, rotated)
}

// TestWriteSecrets_Supplied: a supplied value is written when its file is
// absent (the result names where it came from) and must equal the file
// otherwise; the supplied Valkey password is the one in valkey.conf.
func TestWriteSecrets_Supplied(t *testing.T) {
	env, _ := rootEnv(t)
	d := testDirs(t)
	token, err := credential.New(credential.AdminToken)
	require.NoError(t, err)
	sup := config.BootstrapSecrets{
		DBPassword:    config.Supplied{Value: "supplied-db-password-0123", From: "DB_PASSWORD"},
		RedisPassword: config.Supplied{Value: "supplied.valkey~password", From: "REDIS_PASSWORD_FILE (/run/x)"},
		AdminToken:    config.Supplied{Value: token, From: "SIGNALGATE_ADMIN_TOKEN"},
	}
	res, err := env.write(SecretsOptions{Dirs: d, Supplied: sup})
	require.NoError(t, err)
	assert.Equal(t, "supplied-db-password-0123", content(t, filepath.Join(d.DB, PGPasswordFile)))
	assert.Equal(t, "supplied.valkey~password", content(t, filepath.Join(d.DB, ValkeyPasswordFile)))
	assert.Contains(t, content(t, filepath.Join(d.DB, ValkeyConfFile)), "requirepass supplied.valkey~password\n")
	assert.Equal(t, token, content(t, filepath.Join(d.App, AdminTokenFile)))
	assert.Regexp(t, generatedPassword, content(t, filepath.Join(d.DB, CHPasswordFile)), "the one not supplied is generated")
	from := map[string]string{}
	for _, f := range res.Files {
		if f.Action == ActionWritten {
			from[filepath.Base(f.Path)] = f.From
		}
	}
	assert.Equal(t, map[string]string{
		PGPasswordFile: "DB_PASSWORD", ValkeyPasswordFile: "REDIS_PASSWORD_FILE (/run/x)", AdminTokenFile: "SIGNALGATE_ADMIN_TOKEN",
	}, from)

	// The same values again: equal to the files, so kept.
	before := snapshot(t, d)
	res, err = env.write(SecretsOptions{Dirs: d, Supplied: sup})
	require.NoError(t, err)
	assert.Equal(t, before, snapshot(t, d))
	for _, f := range res.Files {
		assert.Equal(t, ActionKept, f.Action, f.Path)
	}
}

// TestWriteSecrets_Refusals: a malformed, example or wrong-kind admin token,
// a password that is short or holds a character outside the set, a
// supplied token with --rotate-admin-token, and a supplied value that
// differs from its file are refused with the variable named and without
// the value; a refused run writes nothing.
func TestWriteSecrets_Refusals(t *testing.T) {
	apiKey, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	token, err := credential.New(credential.AdminToken)
	require.NoError(t, err)
	badSum := token[:len(token)-1] + map[bool]string{true: "B", false: "A"}[token[len(token)-1] == 'A']
	tok := func(v string) config.BootstrapSecrets {
		return config.BootstrapSecrets{AdminToken: config.Supplied{Value: v, From: "SIGNALGATE_ADMIN_TOKEN"}}
	}
	pw := func(v string) config.BootstrapSecrets {
		return config.BootstrapSecrets{CHPassword: config.Supplied{Value: v, From: "CH_PASSWORD_FILE (/run/ch)"}}
	}
	for name, tc := range map[string]struct {
		sup    config.BootstrapSecrets
		rotate bool
		value  string
		want   string
	}{
		"malformed token":    {tok("sga_short"), false, "sga_short", "SIGNALGATE_ADMIN_TOKEN is not a usable admin token"},
		"example token":      {tok(credential.Example(credential.AdminToken)), false, credential.Example(credential.AdminToken), "SIGNALGATE_ADMIN_TOKEN is not a usable admin token"},
		"an API key":         {tok(apiKey), false, apiKey, "SIGNALGATE_ADMIN_TOKEN is not a usable admin token"},
		"bad checksum":       {tok(badSum), false, badSum, "SIGNALGATE_ADMIN_TOKEN is not a usable admin token"},
		"token with rotate":  {tok(token), true, token, "--rotate-admin-token draws a fresh admin token, so SIGNALGATE_ADMIN_TOKEN must not be set"},
		"short password":     {pw("changeme"), false, "changeme", "CH_PASSWORD_FILE (/run/ch) must be 16 to 256 characters"},
		"password with a \"": {pw(`a-long-password-with"quote`), false, `a-long-password-with"quote`, "CH_PASSWORD_FILE (/run/ch) must be 16 to 256 characters"},
		"password with a /":  {pw("a-long/password/with-slashes"), false, "a-long/password/with-slashes", "must be 16 to 256 characters"},
	} {
		t.Run(name, func(t *testing.T) {
			env, rec := rootEnv(t)
			d := testDirs(t)
			_, err := env.write(SecretsOptions{Dirs: d, Supplied: tc.sup, RotateAdminToken: tc.rotate})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.NotContains(t, err.Error(), tc.value, "the error holds the value")
			assert.Empty(t, snapshot(t, d), "nothing written")
			assert.Empty(t, rec.sorted())
		})
	}

	t.Run("differs from its file", func(t *testing.T) {
		env, _ := rootEnv(t)
		d := testDirs(t)
		_, err := env.write(SecretsOptions{Dirs: d})
		require.NoError(t, err)
		before := snapshot(t, d)
		for _, sup := range []config.BootstrapSecrets{
			{DBPassword: config.Supplied{Value: "another-db-password-0123", From: "DB_PASSWORD"}},
			{RedisPassword: config.Supplied{Value: "another-valkey-password", From: "REDIS_PASSWORD"}},
			{AdminToken: config.Supplied{Value: token, From: "SIGNALGATE_ADMIN_TOKEN_FILE (/run/t)"}},
		} {
			_, err := env.write(SecretsOptions{Dirs: d, Supplied: sup})
			require.Error(t, err)
			from := sup.DBPassword.From + sup.RedisPassword.From + sup.AdminToken.From
			assert.Contains(t, err.Error(), from+" differs from the existing ")
			assert.Contains(t, err.Error(), "which is kept")
			for _, v := range []string{"another-db-password-0123", "another-valkey-password", token} {
				assert.NotContains(t, err.Error(), v)
			}
			assert.Equal(t, before, snapshot(t, d), "nothing written")
		}
	})
}

// TestWriteSecrets_ExistingFiles: an empty file counts as absent; an admin
// token file that holds no usable token is refused until
// --rotate-admin-token replaces it; a valkey.conf that does not require the
// Valkey password is refused; a path that is not a regular file or a
// directory is refused.
func TestWriteSecrets_ExistingFiles(t *testing.T) {
	env, _ := rootEnv(t)

	t.Run("empty file", func(t *testing.T) {
		d := testDirs(t)
		require.NoError(t, os.MkdirAll(d.DB, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(d.DB, PGPasswordFile), nil, 0o444))
		_, err := env.write(SecretsOptions{Dirs: d})
		require.NoError(t, err)
		assert.Regexp(t, generatedPassword, content(t, filepath.Join(d.DB, PGPasswordFile)))
	})

	t.Run("unusable admin token", func(t *testing.T) {
		d := testDirs(t)
		require.NoError(t, os.MkdirAll(d.App, 0o700))
		tokenPath := filepath.Join(d.App, AdminTokenFile)
		require.NoError(t, os.WriteFile(tokenPath, []byte("not-a-token\n"), 0o400))
		_, err := env.write(SecretsOptions{Dirs: d})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "run bootstrap secrets --rotate-admin-token")
		assert.NotContains(t, err.Error(), "not-a-token")
		assert.Empty(t, names(t, d.App)[1:], "nothing written")

		_, err = env.write(SecretsOptions{Dirs: d, RotateAdminToken: true})
		require.NoError(t, err)
		assert.NoError(t, credential.Check(credential.AdminToken, content(t, tokenPath)))
	})

	t.Run("a token file with a line break", func(t *testing.T) {
		d := testDirs(t)
		token, err := credential.New(credential.AdminToken)
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(d.App, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(d.App, AdminTokenFile), []byte(token+"\n"), 0o400))
		_, err = env.write(SecretsOptions{Dirs: d, Supplied: config.BootstrapSecrets{
			AdminToken: config.Supplied{Value: token, From: "SIGNALGATE_ADMIN_TOKEN"}}})
		require.NoError(t, err, "the file's trailing line break is not part of the value")
	})

	t.Run("valkey.conf for another password", func(t *testing.T) {
		d := testDirs(t)
		_, err := env.write(SecretsOptions{Dirs: d})
		require.NoError(t, err)
		confPath := filepath.Join(d.DB, ValkeyConfFile)
		require.NoError(t, os.Chmod(confPath, 0o644))
		require.NoError(t, os.WriteFile(confPath, valkeyConf("some-other-password-1234"), 0o644))
		_, err = env.write(SecretsOptions{Dirs: d})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not require the password in")
		assert.NotContains(t, err.Error(), "some-other-password-1234")

		// The conf's own quoting is understood.
		vk := content(t, filepath.Join(d.DB, ValkeyPasswordFile))
		require.NoError(t, os.WriteFile(confPath, []byte("requirepass \""+vk+"\"\n"), 0o644))
		_, err = env.write(SecretsOptions{Dirs: d})
		require.NoError(t, err)
	})

	t.Run("not a regular file", func(t *testing.T) {
		d := testDirs(t)
		require.NoError(t, os.MkdirAll(filepath.Join(d.DB, CHPasswordFile), 0o755))
		_, err := env.write(SecretsOptions{Dirs: d})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not a regular file")
	})

	t.Run("a directory that is a file", func(t *testing.T) {
		d := testDirs(t)
		require.NoError(t, os.MkdirAll(filepath.Dir(d.App), 0o755))
		require.NoError(t, os.WriteFile(d.App, []byte("x"), 0o600))
		_, err := env.write(SecretsOptions{Dirs: d})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not a directory")
		_, statErr := os.Stat(d.DB)
		assert.ErrorIs(t, statErr, fs.ErrNotExist, "nothing written")
	})
}

// TestWriteSecrets_UTF16AdminToken: an admin token file saved as UTF-16 (as
// Windows PowerShell 5.1's > writes it) is refused with its cause and the
// way out, --rotate-admin-token, which replaces it; one with a UTF-8
// byte-order mark is read without it and kept.
func TestWriteSecrets_UTF16AdminToken(t *testing.T) {
	env, _ := rootEnv(t)
	token, err := credential.New(credential.AdminToken)
	require.NoError(t, err)

	t.Run("UTF-16", func(t *testing.T) {
		d := testDirs(t)
		require.NoError(t, os.MkdirAll(d.App, 0o700))
		tokenPath := filepath.Join(d.App, AdminTokenFile)
		require.NoError(t, os.WriteFile(tokenPath, utf16File(token+"\r\n", false), 0o400))
		_, err := env.write(SecretsOptions{Dirs: d})
		require.Error(t, err)
		assert.Equal(t, tokenPath+" is UTF-16 (Windows PowerShell's > writes UTF-16): save it as UTF-8 or ASCII, or run bootstrap secrets --rotate-admin-token to replace it", err.Error())
		_, statErr := os.Stat(d.DB)
		assert.ErrorIs(t, statErr, fs.ErrNotExist, "nothing written")

		res, err := env.write(SecretsOptions{Dirs: d, RotateAdminToken: true})
		require.NoError(t, err, "the rotation replaces the file it cannot read")
		assert.NoError(t, credential.Check(credential.AdminToken, content(t, tokenPath)))
		assert.Contains(t, res.Files, FileResult{Path: tokenPath, Action: ActionRotated})
	})

	t.Run("a UTF-8 byte-order mark", func(t *testing.T) {
		d := testDirs(t)
		require.NoError(t, os.MkdirAll(d.App, 0o700))
		tokenPath := filepath.Join(d.App, AdminTokenFile)
		require.NoError(t, os.WriteFile(tokenPath, []byte("\xEF\xBB\xBF"+token+"\r\n"), 0o400))
		res, err := env.write(SecretsOptions{Dirs: d})
		require.NoError(t, err)
		assert.Contains(t, res.Files, FileResult{Path: tokenPath, Action: ActionKept})
	})
}

// TestWriteSecrets_Keyring: a keyring that holds a key gets no new one (its
// files get mode 0400 and, as root, uid 65532); a keyring serve would refuse
// (a .pem that is not a key, the test-only key) is refused, naming it.
func TestWriteSecrets_Keyring(t *testing.T) {
	t.Run("a key is kept", func(t *testing.T) {
		env, rec := rootEnv(t)
		d := testDirs(t)
		k, err := envelope.WriteKeyFile(d.Keyring, envelopetest.DeploymentKey(t))
		require.NoError(t, err)
		calls := 0
		env.generateKey = func() (*rsa.PrivateKey, error) { calls++; return nil, errors.New("no key wanted") }
		res, err := env.write(SecretsOptions{Dirs: d})
		require.NoError(t, err)
		assert.Zero(t, calls)
		assert.Equal(t, []string{filepath.Base(k.File)}, names(t, d.Keyring))
		last := res.Files[len(res.Files)-1]
		assert.Equal(t, FileResult{Path: d.Keyring, Action: ActionKept, Note: "1 key, newest " + k.KID.String()}, last)
		assert.Contains(t, rec.sorted(), chownCall{k.File, AppUID, AppGID})
	})

	t.Run("a bad key file", func(t *testing.T) {
		env, _ := rootEnv(t)
		d := testDirs(t)
		require.NoError(t, os.MkdirAll(d.Keyring, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(d.Keyring, "0123456789abcdef.pem"), []byte("not a key"), 0o400))
		_, err := env.write(SecretsOptions{Dirs: d})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "0123456789abcdef.pem")
		for _, dir := range []string{d.DB, d.App} {
			_, statErr := os.Stat(dir)
			assert.ErrorIs(t, statErr, fs.ErrNotExist, "nothing written")
		}
	})

	t.Run("the test-only key", func(t *testing.T) {
		env, _ := rootEnv(t)
		d := testDirs(t)
		_, err := envelope.WriteKeyFile(d.Keyring, envelopetest.PrivateKey(t))
		require.NoError(t, err)
		_, err = env.write(SecretsOptions{Dirs: d})
		require.ErrorIs(t, err, envelope.ErrTestOnlyKey)
	})
}

// TestWriteSecrets_NotRoot: a run that is not root chowns nothing and says
// so; the files and modes are the same.
func TestWriteSecrets_NotRoot(t *testing.T) {
	env, rec := rootEnv(t)
	env.euid = func() int { return 1000 }
	d := testDirs(t)
	res, err := env.write(SecretsOptions{Dirs: d})
	require.NoError(t, err)
	assert.False(t, res.Chowned)
	assert.Empty(t, rec.sorted())
	assert.Equal(t, fs.FileMode(0o400), mode(t, filepath.Join(d.App, AdminTokenFile)))
	var out bytes.Buffer
	writeSecretsReport(&out, res)
	assert.Contains(t, out.String(), "not running as root")
}

// TestSecretsCommand: `bootstrap secrets` with its flags writes the three
// directories and prints one line per file and no secret; a second run
// prints kept; --rotate-admin-token says to restart the server; a supplied
// value comes from the environment (and a _FILE naming the step's own file
// supplies nothing); a usage error exits 2 and a refused value 1.
func TestSecretsCommand(t *testing.T) {
	for _, k := range []string{"DB_PASSWORD", "CH_PASSWORD", "REDIS_PASSWORD", "SIGNALGATE_ADMIN_TOKEN", "SIGNALGATE_RSA_KEYS_DIR"} {
		t.Setenv(k, "")
		t.Setenv(k+"_FILE", "")
	}
	d := testDirs(t)
	t.Setenv("DB_PASSWORD_FILE", filepath.Join(d.DB, PGPasswordFile)) // the step's own output: not supplied
	t.Setenv("CH_PASSWORD", "supplied-clickhouse-0123")
	args := []string{"secrets", "--db-dir", d.DB, "--app-dir", d.App, "--keyring-dir", d.Keyring}

	code, out, errOut := runMain(t, args...)
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "generated "+filepath.Join(d.DB, PGPasswordFile)+"\n")
	assert.Contains(t, out, "written   "+filepath.Join(d.DB, CHPasswordFile)+" (from CH_PASSWORD)\n")
	assert.Contains(t, out, "the first RSA key, kid ")
	assert.Equal(t, "supplied-clickhouse-0123", content(t, filepath.Join(d.DB, CHPasswordFile)))
	for _, f := range []string{filepath.Join(d.DB, PGPasswordFile), filepath.Join(d.DB, ValkeyPasswordFile), filepath.Join(d.App, AdminTokenFile)} {
		assert.NotContains(t, out, content(t, f), "a secret on stdout")
	}

	code, out, errOut = runMain(t, args...)
	require.Equal(t, 0, code, errOut)
	assert.Equal(t, 6, strings.Count(out, "kept      "), out)

	code, out, errOut = runMain(t, append(args, "--rotate-admin-token")...)
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "rotated   "+filepath.Join(d.App, AdminTokenFile))
	assert.Contains(t, out, "restart the server")

	t.Setenv("CH_PASSWORD", "another-clickhouse-0123")
	code, _, errOut = runMain(t, args...)
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "CH_PASSWORD differs from the existing")

	for _, bad := range [][]string{{"secrets", "extra"}, {"secrets", "--bogus"}, {"secrets", "--db-dir"}} {
		code, out, errOut := runMain(t, bad...)
		assert.Equal(t, 2, code, "%v", bad)
		assert.Empty(t, out)
		assert.Contains(t, errOut, "usage: signalgate bootstrap")
	}
}

// TestSecretsCommand_SensitiveDirsAreRedacted: a directory flag (or
// SIGNALGATE_RSA_KEYS_DIR, which --keyring-dir defaults from) may be an API
// key or a URL with a password typed in the wrong place. Every line of
// bootstrap secrets shows such a directory as <redacted>: the report of a
// run that creates it, and each refusal (a directory that cannot be
// created below a regular file, a regular file where the directory goes,
// and a parent of it MkdirAll names).
func TestSecretsCommand_SensitiveDirsAreRedacted(t *testing.T) {
	for _, k := range []string{"DB_PASSWORD", "CH_PASSWORD", "REDIS_PASSWORD", "SIGNALGATE_ADMIN_TOKEN", "SIGNALGATE_RSA_KEYS_DIR"} {
		t.Setenv(k, "")
		t.Setenv(k+"_FILE", "")
	}
	key, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	for _, probe := range []string{key, "http://alice:s3cret@127.0.0.1:1"} {
		parts := []string{probe, filepath.Clean(probe), "s3cret", key[4:20], key[20:36]}
		root := t.TempDir()
		file := filepath.Join(root, "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "x"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, "x", filepath.Base(probe)), nil, 0o600))
		asFile := filepath.Join(root, "x", filepath.Base(probe))
		// A directory nobody may write to: MkdirAll fails on the first
		// missing parent, which holds the probe (root ignores the mode).
		readOnly := filepath.Join(root, "ro")
		require.NoError(t, os.MkdirAll(readOnly, 0o500))
		cases := []struct {
			flag, value string
			code        int
		}{
			{"--db-dir", root + "/new/" + probe, 0},
			{"--app-dir", root + "/new2/" + probe, 0},
			{"--keyring-dir", root + "/new3/" + probe, 0},
			{"SIGNALGATE_RSA_KEYS_DIR", root + "/new4/" + probe, 0},
			{"--db-dir", file + "/" + probe, 1},
			{"--app-dir", file + "/" + probe + "/sub", 1},
			{"--keyring-dir", asFile, 1},
			{"SIGNALGATE_RSA_KEYS_DIR", file + "/" + probe, 1},
		}
		if os.Geteuid() != 0 {
			cases = append(cases, struct {
				flag, value string
				code        int
			}{"--db-dir", readOnly + "/" + probe + "/sub", 1})
		}
		for i, tc := range cases {
			d := testDirs(t)
			args := []string{"secrets", "--db-dir", d.DB, "--app-dir", d.App, "--keyring-dir", d.Keyring}
			t.Setenv("SIGNALGATE_RSA_KEYS_DIR", "")
			if tc.flag == "SIGNALGATE_RSA_KEYS_DIR" {
				args = args[:5]
				t.Setenv(tc.flag, tc.value)
			} else {
				args = append(args, tc.flag, tc.value)
			}
			code, out, errOut := runMain(t, args...)
			name := fmt.Sprintf("case %d %s", i, tc.flag)
			assert.Equal(t, tc.code, code, "%s: stderr %q", name, strings.ReplaceAll(errOut, probe, "<probe>"))
			assert.Contains(t, out+errOut, "<redacted>", name)
			for _, part := range parts {
				if strings.Contains(out, part) || strings.Contains(errOut, part) {
					t.Errorf("%s: the output holds the probe or a part of it", name)
					break
				}
			}
		}
	}
}

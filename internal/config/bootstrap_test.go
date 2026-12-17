package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// bootstrapEnv lists the variables of the bootstrap section.
var bootstrapEnv = []string{
	EnvInitAPIKey, EnvPublicURL, EnvPublicAdminURL, EnvCredentialsFile, EnvRSAKeysDir,
	EnvDBPassword, EnvDBPassword + "_FILE", EnvCHPassword, EnvCHPassword + "_FILE",
	EnvRedisPassword, EnvRedisPassword + "_FILE", EnvAdminToken, EnvAdminTokenFile,
}

func clearBootstrapEnv(t *testing.T) {
	t.Helper()
	clearCommonEnv(t)
	for _, k := range bootstrapEnv {
		t.Setenv(k, "")
	}
}

// TestLoadBootstrapInit_Defaults pins the defaults of init's section: no
// supplied key, the local URLs, the image's credentials path and keyring,
// and the Common defaults (no password).
func TestLoadBootstrapInit_Defaults(t *testing.T) {
	clearBootstrapEnv(t)
	c, err := LoadBootstrapInit()
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/signalgate/keyring", c.KeyringDir)
	assert.Empty(t, c.InitAPIKey)
	assert.Equal(t, "http://localhost:8080", c.PublicURL)
	assert.Equal(t, "http://127.0.0.1:8081", c.PublicAdminURL)
	assert.Equal(t, "/var/lib/signalgate/app/credentials.json", c.CredentialsFile)
	assert.Empty(t, c.DBPassword, "no password has a default")
	assert.Equal(t, "localhost", c.DBHost)
}

// TestLoadBootstrapInit_Overrides: every variable is read from its name.
func TestLoadBootstrapInit_Overrides(t *testing.T) {
	clearBootstrapEnv(t)
	key, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	t.Setenv("SIGNALGATE_RSA_KEYS_DIR", "/srv/keys")
	t.Setenv("SIGNALGATE_INIT_API_KEY", key)
	t.Setenv("SIGNALGATE_PUBLIC_URL", "https://fraud.example.com")
	t.Setenv("SIGNALGATE_PUBLIC_ADMIN_URL", "http://127.0.0.1:18081")
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", "/srv/app/creds.json")
	t.Setenv("DB_HOST", "postgres")
	c, err := LoadBootstrapInit()
	require.NoError(t, err)
	assert.Equal(t, BootstrapInit{
		Common: c.Common, KeyringDir: "/srv/keys", InitAPIKey: key,
		PublicURL: "https://fraud.example.com", PublicAdminURL: "http://127.0.0.1:18081",
		CredentialsFile: "/srv/app/creds.json",
	}, c)
	assert.Equal(t, "postgres", c.DBHost)
}

// TestLoadBootstrapInit_Refusals: an API key credential.Check refuses
// (malformed, a bad checksum, an admin token, the documented example) is
// refused at load, naming the variable and never the value; a Common error
// is refused too, and a malformed value holding a key is not printed.
func TestLoadBootstrapInit_Refusals(t *testing.T) {
	admin, err := credential.New(credential.AdminToken)
	require.NoError(t, err)
	key, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	badSum := key[:len(key)-1] + map[bool]string{true: "B", false: "A"}[key[len(key)-1] == 'A']
	for name, tc := range map[string]struct{ key, value, want string }{
		"malformed key":      {EnvInitAPIKey, "sgk_short", "SIGNALGATE_INIT_API_KEY is not a usable API key"},
		"bad checksum":       {EnvInitAPIKey, badSum, "SIGNALGATE_INIT_API_KEY is not a usable API key"},
		"an admin token":     {EnvInitAPIKey, admin, "SIGNALGATE_INIT_API_KEY is not a usable API key"},
		"the example":        {EnvInitAPIKey, credential.Example(credential.APIKey), "SIGNALGATE_INIT_API_KEY is not a usable API key"},
		"a common setting":   {"LOG_LEVEL", "loud", "LOG_LEVEL must be one of"},
		"a key as LOG_LEVEL": {"LOG_LEVEL", key, "LOG_LEVEL must be one of"},
	} {
		t.Run(name, func(t *testing.T) {
			clearBootstrapEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := LoadBootstrapInit()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			if tc.key == EnvInitAPIKey || strings.Contains(tc.value, "sg") {
				assert.NotContains(t, err.Error(), tc.value, "the error holds the value")
				assert.NotContains(t, err.Error(), key[4:20], "the error holds a part of the key")
				assert.NotContains(t, err.Error(), admin[4:20], "the error holds a part of the token")
			}
		})
	}
}

// TestLoadBootstrapSecrets: each secret is unset, inline or from its _FILE
// (named in From with its path, the trailing line break dropped); both set
// is refused naming the two variables; a _FILE that names the file the
// step writes supplies nothing (and then the inline value, when set, is
// the supplied one); an unreadable _FILE is refused; no error holds a
// value.
func TestLoadBootstrapSecrets(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "pg_password")
	targets := SecretTargets{EnvDBPassword: target, EnvAdminToken: filepath.Join(dir, "admin_token")}

	clearBootstrapEnv(t)
	c, err := LoadBootstrapSecrets(targets)
	require.NoError(t, err)
	assert.Equal(t, BootstrapSecrets{}, c, "nothing supplied")

	t.Setenv("CH_PASSWORD", "inline-ch-password-0123")
	other := filepath.Join(dir, "supplied")
	require.NoError(t, os.WriteFile(other, []byte("file-db-password-0123\n"), 0o600))
	t.Setenv("DB_PASSWORD_FILE", other)
	c, err = LoadBootstrapSecrets(targets)
	require.NoError(t, err)
	assert.Equal(t, Supplied{Value: "file-db-password-0123", From: "DB_PASSWORD_FILE (" + other + ")"}, c.DBPassword)
	assert.Equal(t, Supplied{Value: "inline-ch-password-0123", From: "CH_PASSWORD"}, c.CHPassword)
	assert.Equal(t, Supplied{}, c.RedisPassword)

	// The step's own output is not a supplied value, whether it exists or
	// not, and in any spelling of its path.
	t.Setenv("DB_PASSWORD_FILE", filepath.Join(dir, ".", "pg_password"))
	c, err = LoadBootstrapSecrets(targets)
	require.NoError(t, err)
	assert.Equal(t, Supplied{}, c.DBPassword)
	t.Setenv("DB_PASSWORD", "inline-db-password-0123")
	c, err = LoadBootstrapSecrets(targets)
	require.NoError(t, err)
	assert.Equal(t, Supplied{Value: "inline-db-password-0123", From: "DB_PASSWORD"}, c.DBPassword)

	t.Setenv("DB_PASSWORD_FILE", other)
	_, err = LoadBootstrapSecrets(targets)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "DB_PASSWORD and DB_PASSWORD_FILE are both set")
	assert.NotContains(t, err.Error(), "password-0123")

	t.Setenv("DB_PASSWORD", "")
	t.Setenv("DB_PASSWORD_FILE", filepath.Join(dir, "missing"))
	_, err = LoadBootstrapSecrets(targets)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "DB_PASSWORD_FILE")
}

// TestBootstrapKeyringDir: SIGNALGATE_RSA_KEYS_DIR, else the image's path.
func TestBootstrapKeyringDir(t *testing.T) {
	t.Setenv(EnvRSAKeysDir, "")
	assert.Equal(t, DefaultKeyringDir, BootstrapKeyringDir())
	t.Setenv(EnvRSAKeysDir, "/srv/keys")
	assert.Equal(t, "/srv/keys", BootstrapKeyringDir())
}

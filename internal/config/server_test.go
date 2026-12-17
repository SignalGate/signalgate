package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// serverEnv lists every variable of the Server section beyond Common.
var serverEnv = []string{
	"SIGNALGATE_ADDR", "SIGNALGATE_ADMIN_ADDR", "SIGNALGATE_ADMIN_TOKEN", "SIGNALGATE_PUBLIC_URL",
	"SIGNALGATE_RSA_KEYS_DIR",
	"EVENT_SINK", "SINK_BUFFER",
	"REPLAY_MAX_AGE", "REPLAY_CLOCK_SKEW",
}

// clearServerEnv empties every Common and Server variable for one test.
func clearServerEnv(t *testing.T) {
	t.Helper()
	clearCommonEnv(t)
	for _, k := range serverEnv {
		t.Setenv(k, "")
	}
	t.Setenv(EnvAdminTokenFile, "")
}

// adminToken is a fresh, valid admin token.
func adminToken(t *testing.T) string {
	t.Helper()
	tok, err := credential.New(credential.AdminToken)
	require.NoError(t, err)
	return tok
}

// TestLoadServer_Defaults pins the default of every server-only variable and
// that the Common section is the shared one.
func TestLoadServer_Defaults(t *testing.T) {
	clearServerEnv(t)
	c, err := LoadServer()
	require.NoError(t, err)
	assert.Equal(t, ":8080", c.Addr)
	assert.Equal(t, DefaultAddr, c.Addr)
	assert.Equal(t, "127.0.0.1:8081", c.AdminAddr, "the admin listener is loopback by default")
	assert.Equal(t, DefaultAdminAddr, c.AdminAddr)
	assert.Equal(t, "", c.AdminToken, "there is no built-in admin token")
	assert.Equal(t, "http://localhost:8080", c.PublicURL)
	assert.Equal(t, DefaultPublicURL, c.PublicURL)
	assert.Equal(t, "", c.RSAKeysDir, "there is no default keyring directory")
	assert.Equal(t, EventSinkClickHouse, c.EventSink, "the sink defaults to ClickHouse")
	assert.Equal(t, 10000, c.SinkBuffer)
	assert.Equal(t, DefaultSinkBuffer, c.SinkBuffer)
	assert.Equal(t, 5*time.Minute, c.ReplayMaxAge)
	assert.Equal(t, 30*time.Second, c.ReplayClockSkew)
	assert.Equal(t, DefaultReplayMaxAge, c.ReplayMaxAge)
	assert.Equal(t, DefaultReplayClockSkew, c.ReplayClockSkew)

	w, err := LoadWorker()
	require.NoError(t, err)
	assert.Equal(t, w.Common, c.Common, "server and worker read the same Common section")
	assert.Error(t, c.ValidateSecurityConfig(), "the defaults alone do not pass the security check")
}

// TestLoadServer_Overrides: every server-only variable is read from its
// environment name.
func TestLoadServer_Overrides(t *testing.T) {
	clearServerEnv(t)
	token := adminToken(t)
	env := map[string]string{
		"SIGNALGATE_ADDR": "127.0.0.1:9999", "SIGNALGATE_ADMIN_ADDR": "[::1]:9998", "SIGNALGATE_ADMIN_TOKEN": token,
		"SIGNALGATE_PUBLIC_URL": "https://fraud.example.test/sg", "SIGNALGATE_RSA_KEYS_DIR": "/var/lib/signalgate/keys",
		"EVENT_SINK": "none", "SINK_BUFFER": "2000", "REPLAY_MAX_AGE": "2m", "REPLAY_CLOCK_SKEW": "10s",
	}
	require.Len(t, env, len(serverEnv), "the override table covers every server variable")
	for k, v := range env {
		t.Setenv(k, v)
	}
	c, err := LoadServer()
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:9999", c.Addr)
	assert.Equal(t, "[::1]:9998", c.AdminAddr)
	assert.Equal(t, token, c.AdminToken)
	assert.Equal(t, "https://fraud.example.test/sg", c.PublicURL)
	assert.Equal(t, "/var/lib/signalgate/keys", c.RSAKeysDir)
	assert.Equal(t, EventSinkNone, c.EventSink)
	assert.Equal(t, 2000, c.SinkBuffer)
	assert.Equal(t, 2*time.Minute, c.ReplayMaxAge)
	assert.Equal(t, 10*time.Second, c.ReplayClockSkew)
}

// TestLoadServer_EventSinkRejectsUnknown: only clickhouse and none are
// sinks; a former or misspelt value is a boot error, not a silent fallback.
func TestLoadServer_EventSinkRejectsUnknown(t *testing.T) {
	for _, v := range []string{"kafka", "ClickHouse", "stdout"} {
		clearServerEnv(t)
		t.Setenv("EVENT_SINK", v)
		_, err := LoadServer()
		require.Error(t, err, "EVENT_SINK=%s", v)
		assert.Contains(t, err.Error(), "EVENT_SINK must be")
	}
}

// TestLoadServer_ClickHouseTLSAccepted: the sink dials TLS with SNI, so
// CH_TLS=true is accepted with either sink and read into the Common section.
func TestLoadServer_ClickHouseTLSAccepted(t *testing.T) {
	for _, sink := range []string{"clickhouse", "none"} {
		clearServerEnv(t)
		t.Setenv("CH_TLS", "true")
		t.Setenv("EVENT_SINK", sink)
		c, err := LoadServer()
		require.NoError(t, err, "EVENT_SINK=%s", sink)
		assert.True(t, c.CHTLS, "EVENT_SINK=%s", sink)
	}
}

// TestLoadServer_SinkSettingsRefused: a malformed, zero, negative or
// out-of-range SINK_BUFFER is a boot error that names the variable, never a
// silent default; the bounds themselves pass.
func TestLoadServer_SinkSettingsRefused(t *testing.T) {
	for _, tc := range []struct{ key, value, want string }{
		{"SINK_BUFFER", "0", "SINK_BUFFER"},
		{"SINK_BUFFER", "-5", "SINK_BUFFER"},
		{"SINK_BUFFER", "lots", "SINK_BUFFER"},
		{"SINK_BUFFER", "1000001", "SINK_BUFFER"},
	} {
		clearServerEnv(t)
		t.Setenv(tc.key, tc.value)
		_, err := LoadServer()
		if assert.Error(t, err, "%s=%s", tc.key, tc.value) {
			assert.Contains(t, err.Error(), tc.want, "%s=%s", tc.key, tc.value)
		}
	}

	clearServerEnv(t)
	t.Setenv("SINK_BUFFER", "1000000")
	c, err := LoadServer()
	require.NoError(t, err)
	assert.Equal(t, MaxSinkBuffer, c.SinkBuffer)

	clearServerEnv(t)
	t.Setenv("SINK_BUFFER", "1")
	c, err = LoadServer()
	require.NoError(t, err)
	assert.Equal(t, 1, c.SinkBuffer)
}

// TestLoadServer_ReplaySettingsRefused: a zero, negative or malformed replay
// window is refused at load (a typo never falls back to the default), and
// any positive duration is taken as given.
func TestLoadServer_ReplaySettingsRefused(t *testing.T) {
	for _, key := range []string{"REPLAY_MAX_AGE", "REPLAY_CLOCK_SKEW"} {
		for _, v := range []string{"0", "0s", "-1s", "-5m", "5", "five minutes", "1d"} {
			t.Run(key+"="+v, func(t *testing.T) {
				clearServerEnv(t)
				t.Setenv(key, v)
				_, err := LoadServer()
				require.Error(t, err)
				assert.Contains(t, err.Error(), key+" must be a duration > 0")
			})
		}
		t.Run(key+" positive", func(t *testing.T) {
			clearServerEnv(t)
			t.Setenv(key, "1ms")
			c, err := LoadServer()
			require.NoError(t, err)
			got := map[string]time.Duration{"REPLAY_MAX_AGE": c.ReplayMaxAge, "REPLAY_CLOCK_SKEW": c.ReplayClockSkew}
			assert.Equal(t, time.Millisecond, got[key])
		})
	}
}

// TestLoadServer_Addr: SIGNALGATE_ADDR defaults to :8080, and to
// 127.0.0.1:8080 with SIGNALGATE_ENV=dev, where a wildcard or any other
// address that is not loopback is refused; in every mode the value must be
// host:port with a numeric port.
func TestLoadServer_Addr(t *testing.T) {
	clearServerEnv(t)
	t.Setenv("SIGNALGATE_ENV", "dev")
	c, err := LoadServer()
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:8080", c.Addr)
	assert.Equal(t, DefaultDevAddr, c.Addr)

	for _, tc := range []struct {
		addr      string
		prod, dev bool // accepted in that mode
	}{
		{":9000", true, false},
		{"0.0.0.0:8080", true, false},
		{"[::]:8080", true, false},
		{"192.0.2.10:8080", true, false},
		{"example.test:8080", true, false},
		{"127.0.0.1:8080", true, true},
		{"127.0.0.2:1", true, true},
		{"localhost:9000", true, true},
		{"[::1]:8080", true, true},
		{"[::ffff:127.0.0.1]:8080", true, true},
		{"[fe80::1%lo0]:8080", true, false},
		{"8080", false, false},
		{"127.0.0.1", false, false},
		{"127.0.0.1:", false, false},
		{"127.0.0.1:http", false, false},
		{"127.0.0.1:65536", false, false},
		{"127.0.0.1:08080", false, false},
		{"127.0.0.1:-1", false, false},
	} {
		for mode, ok := range map[string]bool{"prod": tc.prod, "dev": tc.dev} {
			clearServerEnv(t)
			t.Setenv("SIGNALGATE_ENV", mode)
			t.Setenv("SIGNALGATE_ADDR", tc.addr)
			c, err := LoadServer()
			if ok {
				if assert.NoError(t, err, "%s SIGNALGATE_ADDR=%s", mode, tc.addr) {
					assert.Equal(t, tc.addr, c.Addr)
				}
				continue
			}
			if assert.Error(t, err, "%s SIGNALGATE_ADDR=%s", mode, tc.addr) {
				assert.Contains(t, err.Error(), "SIGNALGATE_ADDR must")
			}
		}
	}
}

// TestLoopback: the loopback test behind the dev-mode refusal.
func TestLoopback(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "127.0.0.1": true, "127.255.255.254": true, "::1": true,
		"::ffff:127.0.0.1": true, "": false, "0.0.0.0": false, "::": false, "192.0.2.1": false,
		"fe80::1%lo0": false, "localhost.example.test": false, "127.0.0.1.example.test": false,
	} {
		assert.Equal(t, want, Loopback(host), "Loopback(%q)", host)
	}
}

// TestLoadServer_AdminAddr: SIGNALGATE_ADMIN_ADDR defaults to
// 127.0.0.1:8081; an address that is not loopback (a wildcard, a LAN
// address, a host name) is refused unless SIGNALGATE_ADMIN_ALLOW_REMOTE=true,
// and in dev mode even with it; the value is host:port with a numeric port
// in every case.
func TestLoadServer_AdminAddr(t *testing.T) {
	for _, tc := range []struct {
		addr                   string
		local, remote, devmode bool // accepted: default, ALLOW_REMOTE=true, dev mode with ALLOW_REMOTE=true
	}{
		{"127.0.0.1:8081", true, true, true},
		{"localhost:9001", true, true, true},
		{"[::1]:8081", true, true, true},
		{"127.0.0.2:1", true, true, true},
		{":8081", false, true, false},
		{"0.0.0.0:8081", false, true, false},
		{"[::]:8081", false, true, false},
		{"192.0.2.10:8081", false, true, false},
		{"admin.example.test:8081", false, true, false},
		{"8081", false, false, false},
		{"127.0.0.1", false, false, false},
		{"127.0.0.1:http", false, false, false},
		{"127.0.0.1:65536", false, false, false},
	} {
		for _, mode := range []struct {
			name     string
			env      map[string]string
			accepted bool
		}{
			{"default", nil, tc.local},
			{"allow remote", map[string]string{"SIGNALGATE_ADMIN_ALLOW_REMOTE": "true"}, tc.remote},
			{"dev with allow remote", map[string]string{"SIGNALGATE_ENV": "dev", "SIGNALGATE_ADMIN_ALLOW_REMOTE": "true"}, tc.devmode},
		} {
			clearServerEnv(t)
			for k, v := range mode.env {
				t.Setenv(k, v)
			}
			t.Setenv("SIGNALGATE_ADMIN_ADDR", tc.addr)
			c, err := LoadServer()
			if mode.accepted {
				if assert.NoError(t, err, "%s SIGNALGATE_ADMIN_ADDR=%s", mode.name, tc.addr) {
					assert.Equal(t, tc.addr, c.AdminAddr)
				}
				continue
			}
			if assert.Error(t, err, "%s SIGNALGATE_ADMIN_ADDR=%s", mode.name, tc.addr) {
				assert.Contains(t, err.Error(), "SIGNALGATE_ADMIN_ADDR must")
			}
		}
	}
	clearServerEnv(t)
	t.Setenv("SIGNALGATE_ADMIN_ADDR", "0.0.0.0:8081")
	_, err := LoadServer()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unless SIGNALGATE_ADMIN_ALLOW_REMOTE=true", "the refusal names the flag")

	clearServerEnv(t)
	t.Setenv("SIGNALGATE_ADMIN_ALLOW_REMOTE", "yes")
	_, err = LoadServer()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SIGNALGATE_ADMIN_ALLOW_REMOTE must be true or false", "a strict boolean")
}

// TestValidateSecurityConfig_AdminToken: outside dev mode the admin token is
// required; in every mode a value credential.Check refuses (the wrong
// shape, a bad checksum, an API key, a documented example, a placeholder) is
// refused with a reason that never holds the value; a fresh token passes;
// dev mode accepts an unset token (serve then draws one).
func TestValidateSecurityConfig_AdminToken(t *testing.T) {
	good := adminToken(t)
	apiKey, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	last := byte('A')
	if good[len(good)-1] == last {
		last = 'B'
	}
	bad := map[string]string{
		"changeme":                  "changeme",
		"truncated":                 good[:len(good)-1],
		"a bad checksum":            good[:len(good)-1] + string(last),
		"an API key":                apiKey,
		"the documented example":    credential.Example(credential.AdminToken),
		"a leading space":           " " + good,
		"the prefix alone":          "sga_",
		"identical random bytes":    "sga_" + strings.Repeat("A", 48),
		"the JWT-style placeholder": "replace-me-with-a-secret",
	}
	for _, env := range []string{EnvProd, EnvDev} {
		c := Server{Common: Common{Env: env}}
		c.AdminToken = good
		assert.NoError(t, c.ValidateSecurityConfig(), "%s: a fresh token", env)
		for name, v := range bad {
			c.AdminToken = v
			err := c.ValidateSecurityConfig()
			if assert.Error(t, err, "%s: %s", env, name) {
				assert.Contains(t, err.Error(), "SIGNALGATE_ADMIN_TOKEN is not a usable admin token", "%s: %s", env, name)
				if len(v) > 4 {
					assert.NotContains(t, err.Error(), v, "%s: the error holds the value", name)
				}
			}
		}
		c.AdminToken = ""
		err := c.ValidateSecurityConfig()
		if env == EnvDev {
			assert.NoError(t, err, "dev mode draws a token when none is set")
		} else if assert.Error(t, err) {
			assert.Contains(t, err.Error(), "SIGNALGATE_ADMIN_TOKEN (or SIGNALGATE_ADMIN_TOKEN_FILE) is not set")
		}
	}
}

// TestLoadServer_AdminTokenFile: the admin token can come from
// SIGNALGATE_ADMIN_TOKEN_FILE (read without its trailing line break);
// setting it together with SIGNALGATE_ADMIN_TOKEN is a boot error that
// holds neither value; an unreadable file is an error naming the variable.
func TestLoadServer_AdminTokenFile(t *testing.T) {
	token := adminToken(t)
	path := filepath.Join(t.TempDir(), "admin_token")
	require.NoError(t, os.WriteFile(path, []byte(token+"\n"), 0o400))

	clearServerEnv(t)
	t.Setenv(EnvAdminTokenFile, path)
	c, err := LoadServer()
	require.NoError(t, err)
	assert.Equal(t, token, c.AdminToken)

	t.Setenv(EnvAdminToken, token)
	_, err = LoadServer()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SIGNALGATE_ADMIN_TOKEN and SIGNALGATE_ADMIN_TOKEN_FILE are both set")
	assert.NotContains(t, err.Error(), token)

	clearServerEnv(t)
	t.Setenv(EnvAdminTokenFile, filepath.Join(t.TempDir(), "missing"))
	_, err = LoadServer()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SIGNALGATE_ADMIN_TOKEN_FILE:")
}

// TestLoad_RefusedValuesAreNotPrinted: a malformed setting is refused with
// the variable named, and a value that holds an "@", "://", sga_ or sgk_
// (a URL with a password, an admin token or an API key set in the wrong
// variable) prints as <redacted> in the refusal, never in part; any other
// malformed value is still quoted.
func TestLoad_RefusedValuesAreNotPrinted(t *testing.T) {
	key, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	token := adminToken(t)
	probes := []string{"http://alice:s3cret@127.0.0.1:1", "alice:s3cret@127.0.0.1:1", key, token, "x" + key[:len(key)-1]}
	server := func() error { _, err := LoadServer(); return err }
	worker := func() error { _, err := LoadWorker(); return err }
	for _, tc := range []struct {
		key  string
		load func() error
	}{
		{"SIGNALGATE_ENV", server}, {"CH_RETENTION_DAYS", server}, {"LOG_LEVEL", server}, {"LOG_FORMAT", server},
		{"CH_TLS", server}, {"REDIS_TLS", server}, {"CH_MANAGE_SCHEMA", server}, {"OPS_ADDR", server},
		{"SIGNALGATE_ADDR", server}, {"SIGNALGATE_ADMIN_ADDR", server},
		{"EVENT_SINK", server}, {"SINK_BUFFER", server}, {"REPLAY_MAX_AGE", server},
		{"MAX_CONCURRENT_MINES", worker}, {"CH_QUERY_MAX_MEMORY", worker},
	} {
		for _, v := range probes {
			clearServerEnv(t)
			clearWorkerBounds(t)
			t.Setenv(EnvAdminToken, token)
			t.Setenv(tc.key, v)
			err := tc.load()
			if err == nil || !strings.Contains(err.Error(), tc.key) || !strings.Contains(err.Error(), "<redacted>") {
				t.Errorf("%s=<probe>: %v, want a refusal naming it with <redacted>", tc.key, strings.ReplaceAll(fmt.Sprint(err), v, "<probe>"))
				continue
			}
			for _, part := range []string{v, "s3cret", key[4:20], key[20:36], token[4:20]} {
				if strings.Contains(err.Error(), part) {
					t.Errorf("%s=<probe>: the refusal holds the probe or a part of it", tc.key)
					break
				}
			}
		}
	}
	// A malformed value without a secret's marks is still quoted.
	clearServerEnv(t)
	t.Setenv(EnvAdminToken, token)
	t.Setenv("EVENT_SINK", "kafka")
	_, err = LoadServer()
	require.Error(t, err)
	assert.Contains(t, err.Error(), `(got "kafka")`)
}

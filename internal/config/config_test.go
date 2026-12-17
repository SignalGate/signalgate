package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// commonEnv lists every variable of the Common section but the _FILE forms
// of the passwords (secretFileEnv).
var commonEnv = []string{
	"SIGNALGATE_ENV",
	"DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_SSL_MODE",
	"CH_HOST", "CH_PORT", "CH_DATABASE", "CH_USER", "CH_PASSWORD", "CH_TLS",
	"CH_RETENTION_DAYS", "CH_MANAGE_SCHEMA", "CH_RETENTION_ALLOW_SHRINK",
	"REDIS_HOST", "REDIS_PORT", "REDIS_PASSWORD", "REDIS_TLS",
	"LOG_LEVEL", "LOG_FORMAT", "OPS_ADDR", "SIGNALGATE_ADMIN_ALLOW_REMOTE",
}

// secretFileEnv lists the _FILE forms of the Common passwords.
var secretFileEnv = []string{"DB_PASSWORD_FILE", "CH_PASSWORD_FILE", "REDIS_PASSWORD_FILE"}

// clearCommonEnv empties every Common variable, the _FILE forms included.
func clearCommonEnv(t *testing.T) {
	t.Helper()
	for _, k := range append(append([]string(nil), commonEnv...), secretFileEnv...) {
		t.Setenv(k, "")
	}
}

// TestLoadWorker_CommonDefaults pins the default of every Common variable.
// Both roles read these, so a role-specific default would be a drift.
func TestLoadWorker_CommonDefaults(t *testing.T) {
	clearCommonEnv(t)
	c, err := LoadWorker()
	require.NoError(t, err)
	assert.Equal(t, Common{
		Env:    EnvProd,
		DBHost: "localhost", DBPort: "5432", DBName: "signalgate", DBUser: "signalgate",
		DBPassword: "", DBSSLMode: "disable",
		CHHost: "localhost", CHPort: "9000", CHDatabase: "signalgate", CHUser: "default",
		CHPassword: "", CHTLS: false, CHRetentionDays: 30,
		CHManageSchema: true, CHRetentionAllowShrink: false,
		RedisHost: "localhost", RedisPort: "6379", RedisPassword: "", RedisTLS: false,
		LogLevel: "info", LogFormat: "json", OpsAddr: "127.0.0.1:9090", AdminAllowRemote: false,
	}, c.Common)
}

// TestLoadWorker_CommonOverrides: every Common variable is read from its
// environment name.
func TestLoadWorker_CommonOverrides(t *testing.T) {
	clearCommonEnv(t)
	env := map[string]string{
		"SIGNALGATE_ENV": "dev",
		"DB_HOST":        "pg.internal", "DB_PORT": "6543", "DB_NAME": "n", "DB_USER": "u",
		"DB_PASSWORD": "p", "DB_SSL_MODE": "require",
		"CH_HOST": "ch.internal", "CH_PORT": "9440", "CH_DATABASE": "d", "CH_USER": "cu",
		"CH_PASSWORD": "cp", "CH_TLS": "true", "CH_RETENTION_DAYS": "7",
		"CH_MANAGE_SCHEMA": "false", "CH_RETENTION_ALLOW_SHRINK": "true",
		"REDIS_HOST": "kv.internal", "REDIS_PORT": "6380", "REDIS_PASSWORD": "rp", "REDIS_TLS": "true",
		"LOG_LEVEL": "debug", "LOG_FORMAT": "text", "OPS_ADDR": "127.0.0.1:9191",
		"SIGNALGATE_ADMIN_ALLOW_REMOTE": "true",
	}
	require.Len(t, env, len(commonEnv), "the override table covers every Common variable")
	for k, v := range env {
		t.Setenv(k, v)
	}
	c, err := LoadWorker()
	require.NoError(t, err)
	assert.True(t, c.Dev())
	assert.Equal(t, Common{
		Env:    EnvDev,
		DBHost: "pg.internal", DBPort: "6543", DBName: "n", DBUser: "u",
		DBPassword: "p", DBSSLMode: "require",
		CHHost: "ch.internal", CHPort: "9440", CHDatabase: "d", CHUser: "cu",
		CHPassword: "cp", CHTLS: true, CHRetentionDays: 7,
		CHManageSchema: false, CHRetentionAllowShrink: true,
		RedisHost: "kv.internal", RedisPort: "6380", RedisPassword: "rp", RedisTLS: true,
		LogLevel: "debug", LogFormat: "text", OpsAddr: "127.0.0.1:9191", AdminAllowRemote: true,
	}, c.Common)
}

// TestLoadCommon_LogSettings: LOG_LEVEL and LOG_FORMAT are read in any case
// and kept in lower case (warning as warn); an unknown value of either is a
// boot error in every role that names the variable and the accepted values.
func TestLoadCommon_LogSettings(t *testing.T) {
	for in, want := range map[string]string{"": "info", "DEBUG": "debug", "Info": "info", "warning": "warn", "WARN": "warn", "error": "error"} {
		clearCommonEnv(t)
		t.Setenv("LOG_LEVEL", in)
		c, err := LoadWorker()
		require.NoError(t, err, "LOG_LEVEL=%q", in)
		assert.Equal(t, want, c.LogLevel, "LOG_LEVEL=%q", in)
	}
	for in, want := range map[string]string{"": "json", "JSON": "json", "text": "text", "Text": "text"} {
		clearCommonEnv(t)
		t.Setenv("LOG_FORMAT", in)
		c, err := LoadMigrate()
		require.NoError(t, err, "LOG_FORMAT=%q", in)
		assert.Equal(t, want, c.LogFormat, "LOG_FORMAT=%q", in)
	}
	for _, tc := range []struct{ key, value, want string }{
		{"LOG_LEVEL", "trace", `LOG_LEVEL must be one of debug, info, warn, error (got "trace")`},
		{"LOG_LEVEL", "verbose", "LOG_LEVEL must be one of"},
		{"LOG_FORMAT", "logfmt", `LOG_FORMAT must be one of json, text (got "logfmt")`},
		{"LOG_FORMAT", "pretty", "LOG_FORMAT must be one of"},
	} {
		clearCommonEnv(t)
		t.Setenv(tc.key, tc.value)
		for role, load := range map[string]func() error{
			"worker":  func() error { _, err := LoadWorker(); return err },
			"migrate": func() error { _, err := LoadMigrate(); return err },
		} {
			err := load()
			if assert.Error(t, err, "%s %s=%s", role, tc.key, tc.value) {
				assert.Contains(t, err.Error(), tc.want)
			}
		}
	}
}

// TestLoadCommon_OpsAddr: OPS_ADDR defaults to 127.0.0.1:9090; an address
// that is not loopback (a wildcard, a LAN address, a host name) is refused
// unless SIGNALGATE_ADMIN_ALLOW_REMOTE=true, and in dev mode even with it;
// the value is host:port with a numeric port in every case. Every role reads
// it (it is in Common), so each refuses a bad one.
func TestLoadCommon_OpsAddr(t *testing.T) {
	for _, tc := range []struct {
		addr                   string
		local, remote, devmode bool // accepted: default, ALLOW_REMOTE=true, dev mode with ALLOW_REMOTE=true
	}{
		{"127.0.0.1:9090", true, true, true},
		{"127.0.0.1:0", true, true, true},
		{"localhost:9191", true, true, true},
		{"[::1]:9090", true, true, true},
		{":9090", false, true, false},
		{"0.0.0.0:9090", false, true, false},
		{"[::]:9090", false, true, false},
		{"192.0.2.10:9090", false, true, false},
		{"ops.example.test:9090", false, true, false},
		{"9090", false, false, false},
		{"127.0.0.1", false, false, false},
		{"127.0.0.1:metrics", false, false, false},
		{"127.0.0.1:65536", false, false, false},
	} {
		for _, mode := range []struct {
			name     string
			env      map[string]string
			accepted bool
		}{
			{"default", nil, tc.local},
			{"allow remote", map[string]string{EnvAdminAllowRemote: "true"}, tc.remote},
			{"dev with allow remote", map[string]string{"SIGNALGATE_ENV": "dev", EnvAdminAllowRemote: "true"}, tc.devmode},
		} {
			clearCommonEnv(t)
			for k, v := range mode.env {
				t.Setenv(k, v)
			}
			t.Setenv("OPS_ADDR", tc.addr)
			c, err := LoadWorker()
			if mode.accepted {
				if assert.NoError(t, err, "%s OPS_ADDR=%s", mode.name, tc.addr) {
					assert.Equal(t, tc.addr, c.OpsAddr)
				}
				continue
			}
			if assert.Error(t, err, "%s OPS_ADDR=%s", mode.name, tc.addr) {
				assert.Contains(t, err.Error(), "OPS_ADDR must")
			}
		}
	}
	clearCommonEnv(t)
	t.Setenv("OPS_ADDR", "0.0.0.0:9090")
	_, err := LoadMigrate()
	require.Error(t, err, "migrate reads Common too")
	assert.Contains(t, err.Error(), "unless SIGNALGATE_ADMIN_ALLOW_REMOTE=true", "the refusal names the flag")
}

// TestLoadCommon_EnvRefusesUnknown: SIGNALGATE_ENV is prod or dev; any other
// spelling is a boot error in every role, not a silent prod.
func TestLoadCommon_EnvRefusesUnknown(t *testing.T) {
	for _, v := range []string{"production", "Dev", "development", "test"} {
		clearCommonEnv(t)
		t.Setenv("SIGNALGATE_ENV", v)
		for role, load := range map[string]func() error{
			"worker":  func() error { _, err := LoadWorker(); return err },
			"migrate": func() error { _, err := LoadMigrate(); return err },
		} {
			err := load()
			require.Error(t, err, "%s SIGNALGATE_ENV=%s", role, v)
			assert.Contains(t, err.Error(), `SIGNALGATE_ENV must be "prod" or "dev"`)
		}
	}
}

// TestLoadCommon_SecretFiles: each password can come from its _FILE form,
// read without the trailing line break; setting both forms is a boot error
// that names the two variables and not the value; an unreadable file is an
// error naming its variable; and without either form the default holds.
func TestLoadCommon_SecretFiles(t *testing.T) {
	read := func(c Common) map[string]string {
		return map[string]string{"DB_PASSWORD": c.DBPassword, "CH_PASSWORD": c.CHPassword, "REDIS_PASSWORD": c.RedisPassword}
	}
	for _, key := range []string{"DB_PASSWORD", "CH_PASSWORD", "REDIS_PASSWORD"} {
		t.Run(key, func(t *testing.T) {
			clearCommonEnv(t)
			path := filepath.Join(t.TempDir(), "secret")
			for content, want := range map[string]string{
				"from-a-file\n":   "from-a-file",
				"crlf-file\r\n":   "crlf-file",
				"no-newline":      "no-newline",
				"inner\nline\n\n": "inner\nline",
			} {
				require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
				t.Setenv(key+"_FILE", path)
				c, err := LoadWorker()
				require.NoError(t, err)
				assert.Equal(t, want, read(c.Common)[key], "content %q", content)
			}

			t.Setenv(key, "inline-value-xyz")
			_, err := LoadWorker()
			require.Error(t, err)
			assert.Contains(t, err.Error(), key+" and "+key+"_FILE are both set")
			assert.NotContains(t, err.Error(), "inline-value-xyz")
			assert.NotContains(t, err.Error(), "no-newline")

			t.Setenv(key, "")
			t.Setenv(key+"_FILE", filepath.Join(t.TempDir(), "missing"))
			_, err = LoadWorker()
			require.Error(t, err)
			assert.Contains(t, err.Error(), key+"_FILE:")

			t.Setenv(key+"_FILE", "")
			t.Setenv(key, "inline-only")
			c, err := LoadWorker()
			require.NoError(t, err)
			assert.Equal(t, "inline-only", read(c.Common)[key])
		})
	}
}

// utf16File is text as Windows PowerShell 5.1's > writes it: UTF-16, with
// the byte-order mark of the byte order.
func utf16File(text string, bigEndian bool) []byte {
	out := []byte{0xFF, 0xFE}
	if bigEndian {
		out = []byte{0xFE, 0xFF}
	}
	for _, u := range utf16.Encode([]rune(text)) {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// TestSecretFiles_ByteOrderMarks: a _FILE that starts with a UTF-16
// byte-order mark is refused with an error that names the variable and the
// cause, never the value; only the admin token's adds token new --out, the
// command that writes one. A UTF-8 byte-order mark is not part of the
// value.
func TestSecretFiles_ByteOrderMarks(t *testing.T) {
	token := adminToken(t)
	const cause = " is UTF-16 (Windows PowerShell's > writes UTF-16): save it as UTF-8 or ASCII"
	for _, tc := range []struct {
		key   string
		value string
		load  func() (string, error)
		want  string
	}{
		{"DB_PASSWORD", "s3cret-db-1234", func() (string, error) { c, err := LoadWorker(); return c.DBPassword, err }, "DB_PASSWORD_FILE" + cause},
		{"CH_PASSWORD", "s3cret-ch-1234", func() (string, error) { c, err := LoadWorker(); return c.CHPassword, err }, "CH_PASSWORD_FILE" + cause},
		{"REDIS_PASSWORD", "s3cret-vk-1234", func() (string, error) { c, err := LoadWorker(); return c.RedisPassword, err }, "REDIS_PASSWORD_FILE" + cause},
		{EnvAdminToken, token, func() (string, error) { c, err := LoadServer(); return c.AdminToken, err },
			EnvAdminTokenFile + cause + ", or write it with signalgate token new --admin --out FILE"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			clearServerEnv(t)
			path := filepath.Join(t.TempDir(), "secret")
			t.Setenv(tc.key+"_FILE", path)
			for _, bigEndian := range []bool{false, true} {
				require.NoError(t, os.WriteFile(path, utf16File(tc.value+"\r\n", bigEndian), 0o600))
				_, err := tc.load()
				require.Error(t, err)
				assert.Equal(t, tc.want, err.Error(), "big-endian %v", bigEndian)
			}
			require.NoError(t, os.WriteFile(path, []byte("\xEF\xBB\xBF"+tc.value+"\r\n"), 0o600))
			v, err := tc.load()
			require.NoError(t, err)
			assert.Equal(t, tc.value, v, "the UTF-8 byte-order mark is stripped")
		})
	}
}

// TestCHRetentionDays_BoundsTheFlowWindow: CH_RETENTION_DAYS defaults to 30,
// accepts 0 (the window bound is then 90 days) and is read by both roles; the
// limits it gives the flow-spec validation are the same for the server and
// the worker.
func TestCHRetentionDays_BoundsTheFlowWindow(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct {
		env  string
		days int
		max  time.Duration
	}{{"", 30, 30 * day}, {"0", 0, 90 * day}, {"1", 1, day}, {"36500", 36500, 36500 * day}} {
		t.Setenv("CH_RETENTION_DAYS", tc.env)
		w, err := LoadWorker()
		require.NoError(t, err, "worker, %q", tc.env)
		assert.Equal(t, tc.days, w.CHRetentionDays)
		assert.Equal(t, tc.max, w.FlowLimits().MaxAnalysisWindow())

		s, err := LoadServer()
		require.NoError(t, err, "server, %q", tc.env)
		assert.Equal(t, w.FlowLimits(), s.FlowLimits(), "both roles validate flows alike")
	}
}

// TestCHRetentionDays_RefusesBadValues: a malformed, negative or too large
// CH_RETENTION_DAYS is a load error for both roles, not a silent default.
func TestCHRetentionDays_RefusesBadValues(t *testing.T) {
	for _, v := range []string{"-1", "30d", "1.5", "36501", "x"} {
		t.Setenv("CH_RETENTION_DAYS", v)
		_, err := LoadWorker()
		require.Error(t, err, "worker, %q", v)
		assert.Contains(t, err.Error(), "CH_RETENTION_DAYS")
		_, err = LoadServer()
		require.Error(t, err, "server, %q", v)
		assert.Contains(t, err.Error(), "CH_RETENTION_DAYS")
	}
}

// TestSchemaFlags_Strict: CH_MANAGE_SCHEMA (default true) and
// CH_RETENTION_ALLOW_SHRINK (default false) take the strconv.ParseBool forms
// and refuse anything else at load, for every role, instead of silently
// reading a typo as false.
func TestSchemaFlags_Strict(t *testing.T) {
	for _, tc := range []struct {
		manage, shrink         string
		wantManage, wantShrink bool
	}{
		{"", "", true, false},
		{"false", "true", false, true},
		{"0", "1", false, true},
		{"TRUE", "False", true, false},
	} {
		t.Setenv("CH_MANAGE_SCHEMA", tc.manage)
		t.Setenv("CH_RETENTION_ALLOW_SHRINK", tc.shrink)
		m, err := LoadMigrate()
		require.NoError(t, err)
		assert.Equal(t, tc.wantManage, m.CHManageSchema, "%+v", tc)
		assert.Equal(t, tc.wantShrink, m.CHRetentionAllowShrink, "%+v", tc)
	}
	for _, key := range []string{"CH_MANAGE_SCHEMA", "CH_RETENTION_ALLOW_SHRINK"} {
		for _, v := range []string{"yes", "no", "ture", "on"} {
			t.Setenv("CH_MANAGE_SCHEMA", "")
			t.Setenv("CH_RETENTION_ALLOW_SHRINK", "")
			t.Setenv(key, v)
			_, err := LoadMigrate()
			require.Error(t, err, "%s=%s", key, v)
			assert.Contains(t, err.Error(), key+" must be true or false")
			_, err = LoadWorker()
			assert.Error(t, err, "worker, %s=%s", key, v)
			_, err = LoadServer()
			assert.Error(t, err, "server, %s=%s", key, v)
		}
	}
}

// TestTLSFlags_Strict: CH_TLS and REDIS_TLS (default false) take the
// strconv.ParseBool forms and refuse anything else at load, for every role:
// a misspelt switch must not silently dial in plain text.
func TestTLSFlags_Strict(t *testing.T) {
	for _, key := range []string{"CH_TLS", "REDIS_TLS"} {
		t.Run(key, func(t *testing.T) {
			clearCommonEnv(t)
			for v, want := range map[string]bool{"": false, "false": false, "true": true, "1": true, "TRUE": true, "0": false} {
				t.Setenv(key, v)
				c, err := LoadMigrate()
				require.NoError(t, err, "%s=%q", key, v)
				got := c.CHTLS
				if key == "REDIS_TLS" {
					got = c.RedisTLS
				}
				assert.Equal(t, want, got, "%s=%q", key, v)
			}
			for _, v := range []string{"yes", "on", "ture", "enabled"} {
				t.Setenv(key, v)
				for role, load := range map[string]func() error{
					"migrate": func() error { _, err := LoadMigrate(); return err },
					"worker":  func() error { _, err := LoadWorker(); return err },
					"serve":   func() error { _, err := LoadServer(); return err },
				} {
					err := load()
					if err == nil || !strings.Contains(err.Error(), key+" must be true or false") {
						t.Errorf("%s, %s=%q: %v", role, key, v, err)
					}
				}
			}
		})
	}
}

// TestLoadMigrate_IsTheCommonSection: signalgate migrate reads the Common
// section and nothing else; a bad Common value is refused there too.
func TestLoadMigrate_IsTheCommonSection(t *testing.T) {
	clearCommonEnv(t)
	m, err := LoadMigrate()
	require.NoError(t, err)
	w, err := LoadWorker()
	require.NoError(t, err)
	assert.Equal(t, w.Common, m.Common)
	assert.Equal(t, "signalgate", m.CHDatabase)
	assert.Equal(t, DefaultCHDatabase, m.CHDatabase)

	t.Setenv("CH_RETENTION_DAYS", "-1")
	_, err = LoadMigrate()
	assert.ErrorContains(t, err, "CH_RETENTION_DAYS")
}

// TestPostgresDSN_Format: the DSN carries the SSL mode and a 5 s
// connect_timeout, which pgx applies to each address a new connection tries
// (the dial, TLS and the startup together), and no statement_timeout:
// migrate's DDL and the worker share this DSN, so per-call deadlines bound
// the server's queries instead.
func TestPostgresDSN_Format(t *testing.T) {
	c := Common{
		DBHost: "h", DBPort: "5432", DBName: "n", DBUser: "u", DBPassword: "p", DBSSLMode: "disable",
	}
	assert.Equal(t, "postgres://u:p@h:5432/n?connect_timeout=5&sslmode=disable", c.PostgresDSN())
	cfg, err := pgconn.ParseConfig(c.PostgresDSN())
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, cfg.ConnectTimeout, "connect_timeout reached pgx")
	assert.NotContains(t, c.PostgresDSN(), "statement_timeout")
	_, set := cfg.RuntimeParams["statement_timeout"]
	assert.False(t, set, "no statement_timeout reaches Postgres")
}

// TestPostgresDSN_EscapesEveryValue: a user, password or database name
// holding any URL-reserved character, a "%" that is no escape, a space or
// a non-ASCII letter goes into the DSN escaped, so pgx reads back exactly
// the configured values (and its parse can never quote a part of the
// password as a port or a database). An IPv6 host is taken with or
// without its brackets.
func TestPostgresDSN_EscapesEveryValue(t *testing.T) {
	for _, pw := range []string{
		"a/b", "a?b", "a#b", "a@b", "a%b", "a:b", "a b", "a@/b", "a%zz", "ü", "p@ss/word#1", "x:y?z",
		"PROBEa/PROBEb", "PROBEpw@/PROBE", `"'\`, "%25", "a+b", "a&b=c", "ünïcødé@/?#%: ",
	} {
		c := Common{DBHost: "db.internal", DBPort: "6543", DBName: "sg/name?#", DBUser: "us@er:x", DBPassword: pw, DBSSLMode: "require"}
		cfg, err := pgconn.ParseConfig(c.PostgresDSN())
		if !assert.NoError(t, err, "password %q", pw) {
			continue
		}
		assert.Equal(t, pw, cfg.Password)
		assert.Equal(t, "db.internal", cfg.Host)
		assert.Equal(t, uint16(6543), cfg.Port)
		assert.Equal(t, "sg/name?#", cfg.Database)
		assert.Equal(t, "us@er:x", cfg.User)
		assert.NotNil(t, cfg.TLSConfig, "sslmode=require reached pgx")
	}
	for _, host := range []string{"::1", "[::1]"} {
		c := Common{DBHost: host, DBPort: "5432", DBName: "n", DBUser: "u", DBPassword: "p", DBSSLMode: "disable"}
		assert.Equal(t, "postgres://u:p@[::1]:5432/n?connect_timeout=5&sslmode=disable", c.PostgresDSN())
		cfg, err := pgconn.ParseConfig(c.PostgresDSN())
		require.NoError(t, err)
		assert.Equal(t, "::1", cfg.Host)
		assert.Nil(t, cfg.TLSConfig, "sslmode=disable reached pgx")
	}
}

// TestLoadCommon_RefusesMalformedPortsAndSSLMode: DB_PORT, CH_PORT and
// REDIS_PORT take decimal 1 to 65535 only and DB_SSL_MODE libpq's six
// modes; anything else is refused at load, naming the variable and
// printing neither the value nor the database password.
func TestLoadCommon_RefusesMalformedPortsAndSSLMode(t *testing.T) {
	for _, key := range []string{"DB_PORT", "CH_PORT", "REDIS_PORT"} {
		for _, v := range []string{"abc", "0", "65536", "-1", "+80", " 80", "80 ", "80x", "1e3", "0x50", "PROBEv", "99999999999999999999"} {
			clearCommonEnv(t)
			t.Setenv("DB_PASSWORD", "PROBEpw@/PROBE")
			t.Setenv(key, v)
			_, err := LoadWorker()
			if assert.Error(t, err, "%s=%q", key, v) {
				assert.Equal(t, key+" must be a port number from 1 to 65535 (the value is not printed)", err.Error())
			}
		}
		for _, v := range []string{"1", "65535", "08081", "5432"} {
			clearCommonEnv(t)
			t.Setenv(key, v)
			_, err := LoadWorker()
			assert.NoError(t, err, "%s=%q", key, v)
		}
	}
	for _, v := range []string{"disabled", "DISABLE", "true", "require ", "PROBEv"} {
		clearCommonEnv(t)
		t.Setenv("DB_PASSWORD", "PROBEpw@/PROBE")
		t.Setenv("DB_SSL_MODE", v)
		_, err := LoadMigrate()
		if assert.Error(t, err, "DB_SSL_MODE=%q", v) {
			assert.Equal(t, "DB_SSL_MODE must be one of disable, allow, prefer, require, verify-ca, verify-full (the value is not printed)", err.Error())
			assert.NotContains(t, err.Error(), "PROBE")
		}
	}
	for _, v := range PostgresSSLModes {
		clearCommonEnv(t)
		t.Setenv("DB_SSL_MODE", v)
		c, err := LoadMigrate()
		require.NoError(t, err)
		assert.Equal(t, v, c.DBSSLMode)
	}
}

func TestCHAddr(t *testing.T) {
	c := Common{CHHost: "ch.example.com", CHPort: "9440"}
	assert.Equal(t, "ch.example.com:9440", c.CHAddr())
}

func TestRedisAddr(t *testing.T) {
	c := Common{RedisHost: "r", RedisPort: "6380"}
	assert.Equal(t, "r:6380", c.RedisAddr())
}

// Package config reads the environment into the runtime configuration of the
// signalgate subcommands. It is the only package that reads the environment,
// and it reads every variable through one function, readEnv.
//
// The settings are grouped in sections: Common holds what every role reads
// (Postgres, Valkey, ClickHouse, logging, the ops listener) and each role
// has its own section that embeds Common. LoadServer returns the server's
// (`signalgate serve`, server.go), LoadWorker the worker's (`signalgate
// worker`), LoadMigrate the migration runner's (`signalgate migrate`),
// LoadKeys the keyring tool's (`signalgate keys`, keys.go) and LoadCLI,
// LoadAdminToken and LoadAPIKey the operator commands' (`signalgate admin`,
// the `keys retire` guard, `send`, `healthcheck`; cli.go).
//
// Every setting is checked at load: a malformed value is an error that
// names the variable, never its default in disguise; only an unset (or
// empty) variable takes the default. A secret's error never holds its
// value.
//
// Flow definitions are not configuration: they live in the Postgres
// `flow_specs` table and the worker's orchestrator polls them at runtime.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/obs"
)

// Deployment modes of SIGNALGATE_ENV.
const (
	// EnvProd is the default mode.
	EnvProd = "prod"
	// EnvDev is the development mode: serve may draw an ephemeral RSA key
	// when the keyring holds none, its data listener defaults to and must
	// stay on loopback, and a Valkey failure at boot is not fatal. It never
	// skips a security check and never accepts a placeholder or example
	// value.
	EnvDev = "dev"
)

// Common is the part of the configuration every role reads.
type Common struct {
	// Env is SIGNALGATE_ENV: EnvProd (default) or EnvDev; any other value
	// is refused at load.
	Env string

	// Postgres. Each password may come from a file instead (DB_PASSWORD_FILE,
	// CH_PASSWORD_FILE, REDIS_PASSWORD_FILE; the file's content without its
	// trailing line break); setting a password and its _FILE form together
	// is refused at load. A password may hold any character (PostgresDSN
	// escapes it). DB_PORT, CH_PORT and REDIS_PORT are decimal port numbers
	// from 1 to 65535 and DB_SSL_MODE one of PostgresSSLModes; anything
	// else is refused at load, naming the variable.
	DBHost     string
	DBPort     string
	DBName     string
	DBUser     string
	DBPassword string
	DBSSLMode  string

	// ClickHouse. The schema's tables have fixed names (events, checks)
	// inside CHDatabase (CH_DATABASE, default signalgate).
	CHHost     string
	CHPort     string
	CHDatabase string
	CHUser     string
	CHPassword string
	CHTLS      bool // CH_TLS (a strict boolean): dial with TLS and SNI (usually port 9440)
	// CHRetentionDays is CH_RETENTION_DAYS (default 30, 0 to
	// MaxCHRetentionDays): how many days ClickHouse keeps events. signalgate
	// migrate sets the tables' TTL to it (0 leaves the TTL alone); both
	// roles pass it to the flow-spec validation, which refuses an
	// analysis_window longer than it (90 days when it is 0), and serve warns
	// when the tables' TTL differs from it. A malformed value is refused at
	// load.
	CHRetentionDays int
	// CHManageSchema is CH_MANAGE_SCHEMA (default true): signalgate migrate
	// applies the ClickHouse migrations and the retention reconcile. Set it
	// to false when you apply the shipped DDL yourself; serve and worker
	// still check the schema version at boot.
	CHManageSchema bool
	// CHRetentionAllowShrink is CH_RETENTION_ALLOW_SHRINK (default false):
	// lets signalgate migrate shorten the TTL, which deletes the rows older
	// than the new retention.
	CHRetentionAllowShrink bool

	// Valkey (Redis protocol)
	RedisHost     string
	RedisPort     string
	RedisPassword string
	RedisTLS      bool

	// LogLevel is LOG_LEVEL: debug, info (the default), warn or error, in
	// lower case (a value is read in any case, and warning means warn);
	// anything else is refused at load.
	LogLevel string
	// LogFormat is LOG_FORMAT: json (the default, one object per line) or
	// text (for humans), in lower case; anything else is refused at load.
	LogFormat string

	// OpsAddr is the ops listener's host:port (OPS_ADDR, default
	// DefaultOpsAddr): /metrics for serve and worker, /healthz for the
	// worker. Like the admin listener it must be loopback unless
	// SIGNALGATE_ADMIN_ALLOW_REMOTE=true, and always in dev mode. serve and
	// worker share the default, so two processes on one host need two
	// addresses.
	OpsAddr string

	// AdminAllowRemote is SIGNALGATE_ADMIN_ALLOW_REMOTE (default false, a
	// strict boolean): without it the admin listener and the ops listener
	// must bind a loopback address. It never lifts the loopback rule of dev
	// mode. Containers set it, because they must bind every interface for
	// port publishing.
	AdminAllowRemote bool
}

// Dev reports whether the role runs in development mode (SIGNALGATE_ENV=dev).
func (c Common) Dev() bool { return c.Env == EnvDev }

// PostgresConnectTimeout is the connect_timeout of the Postgres DSN: pgx
// gives up on each address the host name resolves to (the dial, TLS and the
// startup together) after this long, so an unreachable or stalled Postgres
// cannot hold a new connection for the operating system's TCP timeout. As
// in libpq, it applies per address, not to the whole connect: a name with
// two addresses (localhost gives ::1 and 127.0.0.1) can take twice this
// long to fail, and the name lookup before the dial is not part of it. It
// is a whole number of seconds, as libpq's connect_timeout takes.
const PostgresConnectTimeout = 5 * time.Second

// PostgresDSN returns the Postgres connection URL for pgx
// (postgres://user:password@host:port/database?connect_timeout=5&sslmode=mode).
// It is built with net/url, so the user, the password and the database name
// may hold any character ("/", "?", "#", "@", "%", ":", spaces,
// non-ASCII): each is escaped, and pgx reads back exactly the configured
// values. Unescaped, a "/" in a password would end the host early and the
// parser's error would quote the head of the password as the port. An IPv6
// DB_HOST may be given with or without its brackets.
//
// The DSN carries no statement_timeout: migrate's DDL and the worker's
// queries use it too, so the server bounds its own queries with per-call
// deadlines instead (the API-key lookup, the rule reloads).
func (c Common) PostgresDSN() string {
	host := c.DBHost
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(c.DBUser, c.DBPassword),
		Host:   net.JoinHostPort(host, c.DBPort),
		Path:   "/" + c.DBName,
		RawQuery: url.Values{
			"sslmode":         {c.DBSSLMode},
			"connect_timeout": {strconv.Itoa(int(PostgresConnectTimeout / time.Second))},
		}.Encode(),
	}
	return u.String()
}

// PostgresSSLModes are the values DB_SSL_MODE takes: libpq's six modes.
var PostgresSSLModes = []string{"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}

// CHAddr returns the host:port for the ClickHouse driver's Addr slice.
func (c Common) CHAddr() string { return c.CHHost + ":" + c.CHPort }

// RedisAddr returns the host:port for go-redis.
func (c Common) RedisAddr() string { return c.RedisHost + ":" + c.RedisPort }

// Defaults and bounds of the Common section.
const (
	DefaultCHRetentionDays = 30
	// MaxCHRetentionDays keeps the derived analysis_window bound inside a
	// time.Duration (about 292 years).
	MaxCHRetentionDays = 36500
)

// FlowLimits returns the deployment settings the flow-spec validation
// depends on; the server's admin writes and the worker's loader pass the same
// value.
func (c Common) FlowLimits() flowspec.Limits {
	return flowspec.Limits{RetentionDays: c.CHRetentionDays}
}

// DefaultCHDatabase is the ClickHouse database unless CH_DATABASE names
// another (migrations/clickhouse DefaultDatabase).
const DefaultCHDatabase = "signalgate"

// EnvAdminAllowRemote is the variable that allows a non-loopback admin or
// ops listener.
const EnvAdminAllowRemote = "SIGNALGATE_ADMIN_ALLOW_REMOTE"

// DefaultOpsAddr is the ops listener's default address (OPS_ADDR).
const DefaultOpsAddr = "127.0.0.1:9090"

// Defaults of the logging settings.
const (
	DefaultLogLevel  = "info"
	DefaultLogFormat = obs.LogFormatJSON
)

// loadCommon reads the Common section. Every default is a local one, so an
// unset environment addresses services on localhost. A malformed
// SIGNALGATE_ENV, DB_PORT, CH_PORT, REDIS_PORT, DB_SSL_MODE,
// CH_RETENTION_DAYS, CH_MANAGE_SCHEMA, CH_RETENTION_ALLOW_SHRINK, CH_TLS,
// REDIS_TLS, SIGNALGATE_ADMIN_ALLOW_REMOTE, LOG_LEVEL, LOG_FORMAT or
// OPS_ADDR is an error (OPS_ADDR also when it is not loopback
// without the remote flag, or not loopback in dev mode), and so is a
// password set both inline and as a _FILE, or a _FILE that cannot be read.
func loadCommon() (Common, error) {
	env := getenv("SIGNALGATE_ENV", EnvProd)
	if env != EnvProd && env != EnvDev {
		return Common{}, fmt.Errorf("SIGNALGATE_ENV must be %q or %q (got %s)", EnvProd, EnvDev, redact.Quote(env))
	}
	// No password has a default: a deployment's are generated (bootstrap
	// secrets) or supplied, never a value the public source knows.
	dbPassword, err := secret("DB_PASSWORD", "")
	if err != nil {
		return Common{}, err
	}
	chPassword, err := secret("CH_PASSWORD", "")
	if err != nil {
		return Common{}, err
	}
	redisPassword, err := secret("REDIS_PASSWORD", "")
	if err != nil {
		return Common{}, err
	}
	days, err := intAtLeast("CH_RETENTION_DAYS", DefaultCHRetentionDays, 0)
	if err == nil && days > MaxCHRetentionDays {
		err = fmt.Errorf("CH_RETENTION_DAYS must be an integer in [0, %d] (got %s)", MaxCHRetentionDays, redact.Quote(readEnv("CH_RETENTION_DAYS")))
	}
	if err != nil {
		return Common{}, err
	}
	manage, err := strictBool("CH_MANAGE_SCHEMA", true)
	if err != nil {
		return Common{}, err
	}
	allowShrink, err := strictBool("CH_RETENTION_ALLOW_SHRINK", false)
	if err != nil {
		return Common{}, err
	}
	allowRemote, err := strictBool(EnvAdminAllowRemote, false)
	if err != nil {
		return Common{}, err
	}
	// A misspelt TLS switch must not silently dial in plain text.
	chTLS, err := strictBool("CH_TLS", false)
	if err != nil {
		return Common{}, err
	}
	redisTLS, err := strictBool("REDIS_TLS", false)
	if err != nil {
		return Common{}, err
	}
	logLevel, logFormat, err := logSettings()
	if err != nil {
		return Common{}, err
	}
	dbPort, err := port("DB_PORT", "5432")
	if err != nil {
		return Common{}, err
	}
	chPort, err := port("CH_PORT", "9000")
	if err != nil {
		return Common{}, err
	}
	redisPort, err := port("REDIS_PORT", "6379")
	if err != nil {
		return Common{}, err
	}
	sslMode := getenv("DB_SSL_MODE", "disable")
	if !slices.Contains(PostgresSSLModes, sslMode) {
		return Common{}, fmt.Errorf("DB_SSL_MODE must be one of %s (the value is not printed)", strings.Join(PostgresSSLModes, ", "))
	}
	c := Common{
		Env: env,

		DBHost:     getenv("DB_HOST", "localhost"),
		DBPort:     dbPort,
		DBName:     getenv("DB_NAME", "signalgate"),
		DBUser:     getenv("DB_USER", "signalgate"),
		DBPassword: dbPassword,
		DBSSLMode:  sslMode,

		CHHost:     getenv("CH_HOST", "localhost"),
		CHPort:     chPort,
		CHDatabase: getenv("CH_DATABASE", DefaultCHDatabase),
		CHUser:     getenv("CH_USER", "default"),
		CHPassword: chPassword,
		CHTLS:      chTLS,

		CHRetentionDays:        days,
		CHManageSchema:         manage,
		CHRetentionAllowShrink: allowShrink,

		RedisHost:     getenv("REDIS_HOST", "localhost"),
		RedisPort:     redisPort,
		RedisPassword: redisPassword,
		RedisTLS:      redisTLS,

		LogLevel:  logLevel,
		LogFormat: logFormat,
		OpsAddr:   getenv("OPS_ADDR", DefaultOpsAddr),

		AdminAllowRemote: allowRemote,
	}
	if err := checkAdminAddr("OPS_ADDR", c.OpsAddr, DefaultOpsAddr, c); err != nil {
		return Common{}, err
	}
	return c, nil
}

// logSettings reads LOG_LEVEL and LOG_FORMAT, lower-cased (warning reads as
// warn); an unknown value of either is an error.
func logSettings() (level, format string, err error) {
	level = strings.ToLower(getenv("LOG_LEVEL", DefaultLogLevel))
	if _, perr := obs.ParseLevel(level); perr != nil {
		return "", "", fmt.Errorf("LOG_LEVEL must be one of %s (got %s)", strings.Join(obs.LogLevels(), ", "), redact.Quote(readEnv("LOG_LEVEL")))
	}
	if level == "warning" {
		level = "warn"
	}
	format = strings.ToLower(getenv("LOG_FORMAT", DefaultLogFormat))
	if !obs.ValidFormat(format) {
		return "", "", fmt.Errorf("LOG_FORMAT must be one of %s (got %s)", strings.Join(obs.LogFormats(), ", "), redact.Quote(readEnv("LOG_FORMAT")))
	}
	return level, format, nil
}

// Migrate is the configuration of `signalgate migrate`: the Common section
// alone (Postgres, ClickHouse, CH_MANAGE_SCHEMA, CH_RETENTION_DAYS and
// CH_RETENTION_ALLOW_SHRINK).
type Migrate struct {
	Common
}

// LoadMigrate reads the configuration of `signalgate migrate` from the
// environment.
func LoadMigrate() (Migrate, error) {
	common, err := loadCommon()
	if err != nil {
		return Migrate{}, err
	}
	return Migrate{Common: common}, nil
}

// Worker is the configuration of `signalgate worker`.
type Worker struct {
	Common

	// Bounds of the mining work. A malformed value of any of these is
	// refused at load, like every other setting: only an unset (or empty)
	// variable takes its default.

	// MaxConcurrentMines is how many mining runs execute at once across the
	// process (MAX_CONCURRENT_MINES, default 2, at least 1); a run that
	// finds every slot taken waits for one.
	MaxConcurrentMines int
	// MaxDatasetRows caps one ECLAT load (MAX_DATASET_ROWS); a window over
	// the cap is sampled by user. 0 (the default) means derived from the
	// memory limit: GOMEMLIMIT / (MaxConcurrentMines × bytes per row).
	MaxDatasetRows int
	// CHQueryMaxMemory is the server's max_memory_usage for each worker
	// query, in bytes (CH_QUERY_MAX_MEMORY); 0 (the default) sends nothing.
	CHQueryMaxMemory int64
}

// DefaultMaxConcurrentMines is MAX_CONCURRENT_MINES when it is unset.
const DefaultMaxConcurrentMines = 2

// LoadWorker reads the worker's configuration from the environment.
func LoadWorker() (Worker, error) {
	common, err := loadCommon()
	if err != nil {
		return Worker{}, err
	}
	c := Worker{Common: common}
	if c.MaxConcurrentMines, err = intAtLeast("MAX_CONCURRENT_MINES", DefaultMaxConcurrentMines, 1); err != nil {
		return Worker{}, err
	}
	if c.MaxDatasetRows, err = intAtLeast("MAX_DATASET_ROWS", 0, 0); err != nil {
		return Worker{}, err
	}
	if c.CHQueryMaxMemory, err = int64AtLeast("CH_QUERY_MAX_MEMORY", 0, 0); err != nil {
		return Worker{}, err
	}
	return c, nil
}

// intAtLeast reads key as a base-10 int: fallback when unset or empty, an
// error when malformed or below min.
func intAtLeast(key string, fallback, min int) (int, error) {
	v := readEnv(key)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min {
		return 0, fmt.Errorf("%s must be an integer >= %d (got %s)", key, min, redact.Quote(v))
	}
	return n, nil
}

// int64AtLeast is intAtLeast for int64 values (byte counts).
func int64AtLeast(key string, fallback, min int64) (int64, error) {
	v := readEnv(key)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < min {
		return 0, fmt.Errorf("%s must be an integer >= %d (got %s)", key, min, redact.Quote(v))
	}
	return n, nil
}

// port reads key as a TCP port: decimal digits only, 1 to 65535; fallback
// when unset or empty. A malformed value is an error that names the
// variable and does not print the value (a value set by mistake may be a
// password).
func port(key, fallback string) (string, error) {
	v := getenv(key, fallback)
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 || strings.TrimLeft(v, "0123456789") != "" {
		return "", fmt.Errorf("%s must be a port number from 1 to 65535 (the value is not printed)", key)
	}
	return v, nil
}

// strictBool reads key as a boolean (the forms strconv.ParseBool accepts:
// true, false, 1, 0, …): fallback when unset or empty, an error when
// malformed. For settings whose silent misreading would be harmful.
func strictBool(key string, fallback bool) (bool, error) {
	v := readEnv(key)
	if v == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false (got %s)", key, redact.Quote(v))
	}
	return b, nil
}

// secret reads a secret from key or from the file named by key+"_FILE": the
// file's content as SecretFileValue reads it (without a UTF-8 byte-order
// mark and its trailing CR and LF characters; a UTF-16 file is an error).
// Neither set gives fallback; both set is an error (neither silently
// wins). No error holds the value.
func secret(key, fallback string) (string, error) {
	v, _, err := secretFrom(key, fallback)
	return v, err
}

// secretFrom is secret that also names where the value came from: key, or
// key+"_FILE (<path>)" when the file supplied it; "" when neither is set.
// The error for a UTF-16 admin token file also names the command that
// writes one as a file, token new --out.
func secretFrom(key, fallback string) (value, from string, err error) {
	inline := readEnv(key)
	path := readEnv(key + "_FILE")
	switch {
	case path == "" && inline == "":
		return fallback, "", nil
	case path == "":
		return inline, key, nil
	case inline != "":
		return "", "", fmt.Errorf("%s and %s_FILE are both set: set one of them", key, key)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		// A path that may be a secret (a key or a URL set as the _FILE
		// variable by mistake) prints as <redacted>.
		return "", "", fmt.Errorf("%s_FILE: %w", key, redact.Error(err))
	}
	v, err := SecretFileValue(key+"_FILE", data)
	if err != nil {
		if key == EnvAdminToken {
			err = fmt.Errorf("%w, or write it with signalgate token new --admin --out FILE", err)
		}
		return "", "", err
	}
	return v, fmt.Sprintf("%s_FILE (%s)", key, redact.Plain(path)), nil
}

// ErrUTF16 is the cause of SecretFileValue's error for a file saved as
// UTF-16.
var ErrUTF16 = errors.New("UTF-16")

// The byte-order marks SecretFileValue looks for.
var (
	bomUTF8    = []byte{0xEF, 0xBB, 0xBF}
	bomUTF16LE = []byte{0xFF, 0xFE}
	bomUTF16BE = []byte{0xFE, 0xFF}
)

// SecretFileValue is the secret a secret file holds: its content without a
// leading UTF-8 byte-order mark and without its trailing CR and LF
// characters. Both _FILE readers use it, this package's and bootstrap
// secrets', and so do the --api-key-file flags of send and doctor. A file
// that starts with a UTF-16 byte-order mark (Windows PowerShell 5.1's >
// and Out-File write UTF-16) is an error wrapping ErrUTF16, which says so
// and names the file as name (a variable or a path); it never holds the
// value.
func SecretFileValue(name string, data []byte) (string, error) {
	if bytes.HasPrefix(data, bomUTF16LE) || bytes.HasPrefix(data, bomUTF16BE) {
		return "", fmt.Errorf("%s is %w (Windows PowerShell's > writes UTF-16): save it as UTF-8 or ASCII", name, ErrUTF16)
	}
	return strings.TrimRight(string(bytes.TrimPrefix(data, bomUTF8)), "\r\n"), nil
}

// readEnv is the one place this package reads the environment: every loader
// and helper reads each variable through it, and nothing else in the module
// calls os.Getenv or os.LookupEnv outside tests. Every variable is named by a
// quoted upper-case literal of this package, except the _FILE forms that
// secret, secretFrom and suppliedSecret build as key + "_FILE". The doc test
// of internal/doccheck takes those literals, and the _FILE form of each name
// the three are given as a literal or a constant, as the variables this
// package reads, and compares them with section 8.2 of docs/ARCHITECTURE.md:
// an upper-case string literal here is a setting.
var readEnv = os.Getenv

// getenv reads key through readEnv: fallback when it is unset or empty.
func getenv(key, fallback string) string {
	if v := readEnv(key); v != "" {
		return v
	}
	return fallback
}

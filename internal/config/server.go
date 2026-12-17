package config

import (
	"fmt"
	"time"

	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/core/credential"
)

// Event sink names accepted in EVENT_SINK.
const (
	// EventSinkClickHouse writes events and checks straight to ClickHouse
	// (the default). The server refuses to start when ClickHouse cannot be
	// reached.
	EventSinkClickHouse = "clickhouse"
	// EventSinkNone runs the server with the no-op sink: verdicts are
	// answered, nothing is persisted or mined.
	EventSinkNone = "none"
)

// Server is the configuration of `signalgate serve`.
type Server struct {
	Common

	// Addr is the data listener's host:port (SIGNALGATE_ADDR): DefaultAddr
	// (every interface), or DefaultDevAddr in dev mode, where an address
	// that is not loopback (a wildcard included) is refused.
	Addr string

	// AdminAddr is the admin listener's host:port (SIGNALGATE_ADMIN_ADDR,
	// default DefaultAdminAddr, loopback). An address that is not loopback
	// is refused at load unless SIGNALGATE_ADMIN_ALLOW_REMOTE=true, and
	// always in dev mode: the admin plane is a superuser API.
	AdminAddr string

	// AdminToken is the deployment's sga_ admin token
	// (SIGNALGATE_ADMIN_TOKEN, or the file SIGNALGATE_ADMIN_TOKEN_FILE
	// names; setting both is refused at load). ValidateSecurityConfig
	// refuses a value credential.Check refuses (shape, checksum, kind, a
	// documented example) in every mode, and an empty one outside dev mode,
	// where serve then draws an ephemeral token. Never log it.
	AdminToken string

	// PublicURL is the server's data-plane URL as browsers reach it
	// (SIGNALGATE_PUBLIC_URL, default DefaultPublicURL): the base of the
	// versioned collector script tag the admin plane prints. serve refuses
	// to start when it is not an absolute http or https URL without user
	// info, query or fragment.
	PublicURL string

	// RSAKeysDir is the keyring directory SIGNALGATE_RSA_KEYS_DIR (one
	// <kid hex>.pem per key), loaded at boot and on SIGHUP; empty when
	// unset. Outside dev mode serve refuses to start without it.
	RSAKeysDir string

	// EventSink selects where events and checks are written (EVENT_SINK):
	// EventSinkClickHouse (default) or EventSinkNone. Any other value is a
	// boot error.
	EventSink string

	// The ClickHouse sink's queues (EVENT_SINK=clickhouse; read and checked
	// with either sink). A malformed or out-of-range value is refused at
	// load.

	// SinkBuffer is each table's queue capacity in rows (SINK_BUFFER,
	// default 10000, 1 to MaxSinkBuffer); a send to a full queue drops the
	// row.
	SinkBuffer int

	// Replay protection. Each is a Go duration that must be > 0; a
	// malformed, zero or negative value is refused at load. The age and skew
	// checks count whole milliseconds. The nonce TTL is not a setting: the
	// replay guard derives it as ReplayMaxAge + ReplayClockSkew + 1s.

	// ReplayMaxAge is how old the envelope's inner ts may be
	// (REPLAY_MAX_AGE, default 5m).
	ReplayMaxAge time.Duration
	// ReplayClockSkew is how far in the future the inner ts may be
	// (REPLAY_CLOCK_SKEW, default 30s).
	ReplayClockSkew time.Duration
}

// Defaults and bounds of the sink settings.
const (
	DefaultSinkBuffer = 10000
	// MaxSinkBuffer bounds SINK_BUFFER: each of the two queues allocates
	// its slots up front.
	MaxSinkBuffer = 1_000_000
)

// Defaults of the listeners' addresses and of the public URL.
const (
	DefaultAddr      = ":8080"
	DefaultDevAddr   = "127.0.0.1:8080"
	DefaultAdminAddr = "127.0.0.1:8081"
	DefaultPublicURL = "http://localhost:8080"
)

// The variables of the admin token.
const (
	EnvAdminToken     = "SIGNALGATE_ADMIN_TOKEN"
	EnvAdminTokenFile = EnvAdminToken + "_FILE"
)

// Defaults of the replay settings.
const (
	DefaultReplayMaxAge    = 5 * time.Minute
	DefaultReplayClockSkew = 30 * time.Second
)

// LoadServer reads the server's configuration from the environment.
func LoadServer() (Server, error) {
	common, err := loadCommon()
	if err != nil {
		return Server{}, err
	}
	defaultAddr := DefaultAddr
	if common.Dev() {
		defaultAddr = DefaultDevAddr
	}
	adminToken, err := secret(EnvAdminToken, "")
	if err != nil {
		return Server{}, err
	}
	c := Server{
		Common:     common,
		Addr:       getenv("SIGNALGATE_ADDR", defaultAddr),
		AdminAddr:  getenv("SIGNALGATE_ADMIN_ADDR", DefaultAdminAddr),
		AdminToken: adminToken,
		PublicURL:  getenv(EnvPublicURL, DefaultPublicURL),
		RSAKeysDir: readEnv(EnvRSAKeysDir),
		EventSink:  getenv("EVENT_SINK", EventSinkClickHouse),
	}

	if err := checkListenAddr("SIGNALGATE_ADDR", c.Addr, DefaultDevAddr, common.Dev(), "with SIGNALGATE_ENV=dev"); err != nil {
		return Server{}, err
	}
	if err := checkAdminAddr("SIGNALGATE_ADMIN_ADDR", c.AdminAddr, DefaultAdminAddr, common); err != nil {
		return Server{}, err
	}
	switch c.EventSink {
	case EventSinkClickHouse, EventSinkNone:
	default:
		return Server{}, fmt.Errorf("EVENT_SINK must be %q or %q (got %s)", EventSinkClickHouse, EventSinkNone, redact.Quote(c.EventSink))
	}
	if c.SinkBuffer, err = intAtLeast("SINK_BUFFER", DefaultSinkBuffer, 1); err == nil && c.SinkBuffer > MaxSinkBuffer {
		err = fmt.Errorf("SINK_BUFFER must be an integer in [1, %d] (got %s)", MaxSinkBuffer, redact.Quote(readEnv("SINK_BUFFER")))
	}
	if err != nil {
		return Server{}, err
	}

	if c.ReplayMaxAge, err = positiveDuration("REPLAY_MAX_AGE", DefaultReplayMaxAge); err != nil {
		return Server{}, err
	}
	if c.ReplayClockSkew, err = positiveDuration("REPLAY_CLOCK_SKEW", DefaultReplayClockSkew); err != nil {
		return Server{}, err
	}
	return c, nil
}

// positiveDuration reads key as a Go duration that must be > 0: fallback
// when unset or empty, an error naming key when malformed, zero or
// negative. Every duration setting is read through it; none falls back to
// its default on a malformed value.
func positiveDuration(key string, fallback time.Duration) (time.Duration, error) {
	v := readEnv(key)
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a duration > 0 such as %s (got %s)", key, fallback, redact.Quote(v))
	}
	return d, nil
}

// ValidateSecurityConfig fails fast when the process is started with an
// insecure admin credential. Call it right after LoadServer and before
// connecting to any data store, so a misconfigured deployment stops at
// startup rather than at the first admin call.
//
// The admin token must pass credential.Check for an admin token in every
// mode: the sga_ shape, its checksum, and not a documented example (the
// error names the reason, never the value). Outside dev mode it is
// required; in dev mode an unset token is allowed, and serve draws an
// ephemeral one.
func (c Server) ValidateSecurityConfig() error {
	if c.AdminToken == "" {
		if c.Dev() {
			return nil
		}
		return fmt.Errorf("%s (or %s) is not set: signalgate token new --admin prints one", EnvAdminToken, EnvAdminTokenFile)
	}
	if err := credential.Check(credential.AdminToken, c.AdminToken); err != nil {
		return fmt.Errorf("%s is not a usable admin token: %w", EnvAdminToken, err)
	}
	return nil
}

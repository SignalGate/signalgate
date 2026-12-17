package config

import (
	"fmt"
	"path/filepath"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// The variables of `signalgate bootstrap init` (and of `signalgate admin
// credentials`, which reads the file init writes).
const (
	// EnvInitAPIKey is the sgk_ API key init gives the tenant it creates on
	// a new database instead of a generated one.
	EnvInitAPIKey = "SIGNALGATE_INIT_API_KEY"
	// EnvPublicURL is the data plane's URL as browsers and backends reach
	// it: the base_url of credentials.json and of the printed script tag
	// (serve reads it too, for the admin plane's script tag).
	EnvPublicURL = "SIGNALGATE_PUBLIC_URL"
	// EnvPublicAdminURL is the admin plane's URL as the operator reaches
	// it: the admin_url of credentials.json.
	EnvPublicAdminURL = "SIGNALGATE_PUBLIC_ADMIN_URL"
	// EnvCredentialsFile is where init writes credentials.json and where
	// `signalgate admin credentials` reads and deletes it.
	EnvCredentialsFile = "SIGNALGATE_CREDENTIALS_FILE"
)

// The image's paths, the defaults of the bootstrap directories (the flags
// --db-dir, --app-dir and --keyring-dir override them). Each is the mount
// point of one secret volume in every service that runs the signalgate
// image.
const (
	// DefaultDBSecretsDir holds the database and Valkey passwords and
	// valkey.conf (the sg-db-secrets volume).
	DefaultDBSecretsDir = "/var/lib/signalgate/db"
	// DefaultAppSecretsDir holds the admin token and credentials.json (the
	// sg-app-secrets volume).
	DefaultAppSecretsDir = "/var/lib/signalgate/app"
	// DefaultKeyringDir is the RSA keyring (the sg-keyring volume), unless
	// SIGNALGATE_RSA_KEYS_DIR names another directory.
	DefaultKeyringDir = "/var/lib/signalgate/keyring"
	// DefaultCredentialsFile is SIGNALGATE_CREDENTIALS_FILE when it is
	// unset.
	DefaultCredentialsFile = DefaultAppSecretsDir + "/credentials.json"
)

// DefaultPublicAdminURL is the admin URL init records when
// SIGNALGATE_PUBLIC_ADMIN_URL is unset.
const DefaultPublicAdminURL = "http://127.0.0.1:8081"

// Supplied is a secret the operator gave `bootstrap secrets` instead of
// letting it generate one.
type Supplied struct {
	// Value is the secret; "" when none was supplied.
	Value string
	// From names where it came from, for the error that refuses it: the
	// variable, or "<VAR>_FILE (<path>)".
	From string
}

// SecretTargets maps a secret's variable (DB_PASSWORD, CH_PASSWORD,
// REDIS_PASSWORD, SIGNALGATE_ADMIN_TOKEN) to the file `bootstrap secrets`
// writes it to. A <VAR>_FILE that names that very file supplies nothing:
// it is the step's own output, which the other services read (one
// environment block can then serve every service).
type SecretTargets map[string]string

// The secrets `bootstrap secrets` accepts, by variable.
const (
	EnvDBPassword    = "DB_PASSWORD"
	EnvCHPassword    = "CH_PASSWORD"
	EnvRedisPassword = "REDIS_PASSWORD"
)

// BootstrapSecrets is the configuration of `signalgate bootstrap secrets`
// beside its directories: the values the operator supplied. Each may come
// inline or from its _FILE form; setting both is refused at load.
type BootstrapSecrets struct {
	DBPassword    Supplied
	CHPassword    Supplied
	RedisPassword Supplied
	AdminToken    Supplied
}

// LoadBootstrapSecrets reads the supplied secrets of `bootstrap secrets`.
// targets names the files the step writes (see SecretTargets). It reads
// nothing else: the step runs before the databases exist, so it loads no
// Common section. The step checks the values (their format, and against the
// files it finds).
func LoadBootstrapSecrets(targets SecretTargets) (BootstrapSecrets, error) {
	// One call per variable, each naming its constant, so the doc test of
	// section 8 counts each one's _FILE form (see readEnv).
	var c BootstrapSecrets
	var err error
	if c.DBPassword, err = suppliedSecret(EnvDBPassword, targets[EnvDBPassword]); err != nil {
		return BootstrapSecrets{}, err
	}
	if c.CHPassword, err = suppliedSecret(EnvCHPassword, targets[EnvCHPassword]); err != nil {
		return BootstrapSecrets{}, err
	}
	if c.RedisPassword, err = suppliedSecret(EnvRedisPassword, targets[EnvRedisPassword]); err != nil {
		return BootstrapSecrets{}, err
	}
	if c.AdminToken, err = suppliedSecret(EnvAdminToken, targets[EnvAdminToken]); err != nil {
		return BootstrapSecrets{}, err
	}
	return c, nil
}

// suppliedSecret reads key or key_FILE like secretFrom, except that a
// key_FILE naming target (the step's own output) is not a supplied value.
func suppliedSecret(key, target string) (Supplied, error) {
	path := readEnv(key + "_FILE")
	if path != "" && target != "" && samePath(path, target) {
		v := readEnv(key)
		if v == "" {
			return Supplied{}, nil
		}
		return Supplied{Value: v, From: key}, nil
	}
	v, from, err := secretFrom(key, "")
	if err != nil {
		return Supplied{}, err
	}
	return Supplied{Value: v, From: from}, nil
}

// samePath reports whether a and b name the same path once made absolute
// and cleaned (the file need not exist).
func samePath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && absA == absB
}

// BootstrapKeyringDir is the keyring directory of the bootstrap steps when
// no --keyring-dir is given: SIGNALGATE_RSA_KEYS_DIR, else
// DefaultKeyringDir.
func BootstrapKeyringDir() string {
	return getenv(EnvRSAKeysDir, DefaultKeyringDir)
}

// BootstrapInit is the configuration of `signalgate bootstrap init`.
type BootstrapInit struct {
	// Common addresses Postgres and ClickHouse, which init migrates as
	// `signalgate migrate` does (CH_MANAGE_SCHEMA, CH_RETENTION_DAYS and
	// CH_RETENTION_ALLOW_SHRINK included).
	Common

	// KeyringDir is SIGNALGATE_RSA_KEYS_DIR, else DefaultKeyringDir (the
	// --keyring-dir flag overrides it): init reads the newest key's public
	// half for the collector config; it never writes the keyring.
	KeyringDir string

	// InitAPIKey is SIGNALGATE_INIT_API_KEY ("" when unset: init draws
	// one). A value credential.Check refuses for an API key (shape,
	// checksum, kind, a documented example) is refused at load. Never log
	// it.
	InitAPIKey string

	// PublicURL is SIGNALGATE_PUBLIC_URL (default DefaultPublicURL) and
	// PublicAdminURL SIGNALGATE_PUBLIC_ADMIN_URL (default
	// DefaultPublicAdminURL): the base_url and admin_url init records, for
	// the operator to copy. init checks both.
	PublicURL      string
	PublicAdminURL string

	// CredentialsFile is SIGNALGATE_CREDENTIALS_FILE (default
	// DefaultCredentialsFile).
	CredentialsFile string
}

// LoadBootstrapInit reads the configuration of `signalgate bootstrap init`.
// SIGNALGATE_INIT_API_KEY is checked here, in every run, although init
// applies it to a new database only: a malformed value fails init before
// anything is touched.
func LoadBootstrapInit() (BootstrapInit, error) {
	common, err := loadCommon()
	if err != nil {
		return BootstrapInit{}, err
	}
	c := BootstrapInit{
		Common:          common,
		KeyringDir:      BootstrapKeyringDir(),
		InitAPIKey:      readEnv(EnvInitAPIKey),
		PublicURL:       getenv(EnvPublicURL, DefaultPublicURL),
		PublicAdminURL:  getenv(EnvPublicAdminURL, DefaultPublicAdminURL),
		CredentialsFile: getenv(EnvCredentialsFile, DefaultCredentialsFile),
	}
	if c.InitAPIKey != "" {
		if err := credential.Check(credential.APIKey, c.InitAPIKey); err != nil {
			return BootstrapInit{}, fmt.Errorf("%s is not a usable API key: %w (signalgate token new --api-key prints one)", EnvInitAPIKey, err)
		}
	}
	return c, nil
}

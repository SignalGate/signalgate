// Package bootstrap holds the two first-run one-shots of a deployment,
// behind `signalgate bootstrap`:
//
//   - `bootstrap secrets` runs before the databases start (as root in the
//     container image) and writes every secret that is missing into the
//     three secret directories: the Postgres, ClickHouse and Valkey
//     passwords and valkey.conf (the db directory), the admin token (the app
//     directory) and the first RSA key (the keyring). It never replaces an
//     existing secret; --rotate-admin-token is the one replacement.
//   - `bootstrap init` runs once Postgres and ClickHouse are up: it applies
//     the migrations as `signalgate migrate` does and, on a new database
//     only, creates the first tenant with one API key and writes
//     credentials.json, then prints the next steps.
//
// Both are idempotent: a second run changes nothing.
package bootstrap

import (
	"context"
	"fmt"
	"io"

	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/migrate"
)

// Usage is the help text of `signalgate bootstrap`.
const Usage = `usage: signalgate bootstrap <secrets | init> [flags]

The first-run one-shots of a deployment. Both are idempotent: a second run
changes nothing.

  secrets [--rotate-admin-token] [--db-dir DIR] [--app-dir DIR] [--keyring-dir DIR]
      Write every secret that is missing: pg_password, ch_password,
      valkey_password and valkey.conf into the db directory (default
      /var/lib/signalgate/db, files 0444), admin_token into the app directory
      (default /var/lib/signalgate/app, 0400) and, when the keyring (default
      SIGNALGATE_RSA_KEYS_DIR, else /var/lib/signalgate/keyring) holds no key,
      the first RSA key (0400). Run as root, it gives the db files to root and
      the app and keyring files to uid 65532, the image's user. A value
      supplied through DB_PASSWORD, CH_PASSWORD, REDIS_PASSWORD or
      SIGNALGATE_ADMIN_TOKEN (or their _FILE forms) is written when its file
      is absent and must equal the file otherwise. An existing secret is
      never replaced, except the admin token with --rotate-admin-token
      (restart the server afterwards).

  init [--show-secrets] [--keyring-dir DIR]
      Apply the Postgres and ClickHouse migrations (as signalgate migrate
      does) and, when the database has no tenant at all, create the tenant
      "default" with one API key named "bootstrap" (SIGNALGATE_INIT_API_KEY,
      else a fresh one), write SIGNALGATE_CREDENTIALS_FILE (default
      /var/lib/signalgate/app/credentials.json) and print the next steps. The
      API key is printed only when stdout is a terminal or with
      --show-secrets.

Exit status: 0 on success, 1 when the step fails or refuses a value, 2 for a
usage error.
`

// File names in the secret directories.
const (
	PGPasswordFile     = "pg_password"
	CHPasswordFile     = "ch_password"
	ValkeyPasswordFile = "valkey_password"
	ValkeyConfFile     = "valkey.conf"
	AdminTokenFile     = "admin_token"
	CredentialsFile    = "credentials.json"
)

// The paths of the secret files in the container image: what compose's
// _FILE variables and Valkey's config argument name.
const (
	PGPasswordPath     = config.DefaultDBSecretsDir + "/" + PGPasswordFile
	CHPasswordPath     = config.DefaultDBSecretsDir + "/" + CHPasswordFile
	ValkeyPasswordPath = config.DefaultDBSecretsDir + "/" + ValkeyPasswordFile
	ValkeyConfPath     = config.DefaultDBSecretsDir + "/" + ValkeyConfFile
	AdminTokenPath     = config.DefaultAppSecretsDir + "/" + AdminTokenFile
	CredentialsPath    = config.DefaultCredentialsFile
)

// AppUID and AppGID own the app and keyring directories and their files:
// the user the image runs as (distroless nonroot).
const (
	AppUID = 65532
	AppGID = 65532
)

// Main runs `signalgate bootstrap <args>` and returns the exit status: 0 on
// success, 1 when the step fails or refuses a value, 2 for a usage error.
// ctx stops init (a migration in progress stops between two migrations).
// version is the binary's version, for the collector script tag.
func Main(ctx context.Context, args []string, version string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, Usage)
		return 2
	}
	switch cmd, rest := args[0], args[1:]; cmd {
	case "secrets":
		return secretsCommand(rest, stdout, stderr)
	case "init":
		return initCommand(ctx, rest, version, stdout, stderr)
	case "-h", "-help", "--help":
		fmt.Fprint(stdout, Usage)
		return 0
	default:
		fmt.Fprintf(stderr, "signalgate bootstrap: unknown command %s\n\n%s", redact.Quote(cmd), Usage)
		return 2
	}
}

// MigrateConfig is the migration run of `signalgate migrate`, which init
// runs too: Postgres, then (CH_MANAGE_SCHEMA) ClickHouse and (when
// CH_RETENTION_DAYS > 0) the retention reconcile, under one advisory lock.
func MigrateConfig(c config.Common) migrate.Config {
	return migrate.Config{
		PostgresDSN: c.PostgresDSN(),
		ClickHouse: migrate.ClickHouse{
			Addr:     c.CHAddr(),
			Database: c.CHDatabase,
			User:     c.CHUser,
			Password: c.CHPassword,
			TLS:      c.CHTLS,
		},
		ManageClickHouse: c.CHManageSchema,
		RetentionDays:    c.CHRetentionDays,
		AllowShrink:      c.CHRetentionAllowShrink,
	}
}

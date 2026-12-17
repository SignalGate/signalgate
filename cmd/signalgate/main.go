// Command signalgate is the single SignalGate binary. Each subcommand is one
// role: `serve` runs the server, `worker` runs rule mining, `migrate` applies
// the Postgres and ClickHouse schema migrations, `bootstrap` holds the
// first-run one-shots (`secrets` writes the missing secrets, `init`
// migrates and creates the first tenant and its credentials), `demo` shows
// the whole stack at work on a throwaway tenant, `admin` is a client for
// the admin plane of a running serve, `token` prints a fresh credential,
// `seal` prints an sgo1 envelope sealed with a collector config and `send`
// also posts it to the data plane, `keys` manages the RSA keyring
// directory, `healthcheck` probes a running server or worker, `doctor`
// checks a running deployment and prints a fix for each finding, `version`
// prints the build version (and, with --require-collector, fails when the
// binary embeds no browser collector build).
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/SignalGate/signalgate/internal/app"
	"github.com/SignalGate/signalgate/internal/bootstrap"
	"github.com/SignalGate/signalgate/internal/cli"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/demo"
	"github.com/SignalGate/signalgate/internal/doctor"
)

// version is the build version. Release builds set it with
//
//	go build -ldflags "-X main.version=v0.1.0" ./cmd/signalgate
//
// Nothing reads it from the environment.
var version = "dev"

// usage lists the subcommands this build provides.
const usage = `usage: signalgate <command>

commands:
  serve     run the server (verdicts, event intake and the admin routes)
  worker    run the rule-mining worker
  migrate   apply the Postgres and ClickHouse migrations and the retention
            setting (run it before serve and worker start on a new version)
  bootstrap bootstrap secrets | init: the first-run one-shots; secrets writes
            every missing secret (passwords, valkey.conf, the admin token, the
            first RSA key), init migrates and, on a new database, creates the
            tenant default, its API key and credentials.json
  demo      demo [--assert] [--keep]: on a throwaway tenant, send seeded
            human and bot traffic through /v1/log, let the worker mine a
            rule from it and check a fresh bot (block) and a fresh human
            (allow) (SIGNALGATE_URL, SIGNALGATE_ADMIN_URL)
  admin     admin <command>: tenants, API keys, the collector config, the
            keyring's use, flows, previews, rules, explain, evaluate and
            export through the admin plane (SIGNALGATE_ADMIN_URL)
  token     token new --admin | --api-key [--out FILE]: print a fresh,
            checksummed admin token or API key, or write it to a new file
            only you can read (offline)
  seal      seal --config sgc1_...: print an sgo1 envelope sealed with the
            public key of a collector config (offline)
  send      send --config sgc1_... --api-key-file PATH --method M: seal an
            envelope and POST it to /v1/check or /v1/log (SIGNALGATE_URL)
  keys      keys list | rotate | retire <kid>: manage the RSA keyring
            directory (SIGNALGATE_RSA_KEYS_DIR); retire first asks the
            server whether the key is still in use
  healthcheck
            healthcheck [server | worker]: probe /readyz of a server or the
            ops /healthz of a worker (for container healthchecks)
  doctor    doctor [--strict] [-o table|json]: check a running deployment
            (readiness, keyring, envelope shares, clock, retention, drops,
            worker headroom, a sealed round trip) and print a fix for each
            finding (SIGNALGATE_ADMIN_URL, SIGNALGATE_URL,
            SIGNALGATE_WORKER_OPS_URL)
  version   version [--require-collector]: print the build version; with
            the flag, fail unless the browser collector is embedded
            (make collector before the build)
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// runServe, runWorker and runMigrate are the roles behind `signalgate serve`,
// `signalgate worker` and `signalgate migrate`. Variables so the tests can
// replace a role without its datastores.
var (
	runServe   = app.RunServe
	runWorker  = app.RunWorker
	runMigrate = app.RunMigrate
)

// stdin is what `signalgate seal --fp-file -` (and send, and the --file -
// of admin) reads (a test seam).
var stdin io.Reader = os.Stdin

// run dispatches one subcommand and returns the process exit code: 0 on
// success, 1 when a role fails, 2 for a usage error (no or unknown
// subcommand, unexpected arguments). -h, -help and --help print the usage and
// exit 0.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch cmd, rest := args[0], args[1:]; cmd {
	case "serve":
		return runRole("serve", runServe, rest, stderr)
	case "worker":
		return runRole("worker", runWorker, rest, stderr)
	case "migrate":
		return runRole("migrate", runMigrate, rest, stderr)
	case "bootstrap":
		return runBootstrap(rest, stdout, stderr)
	case "demo":
		return runDemo(rest, stdout, stderr)
	case "admin":
		return cli.Admin(rest, stdin, stdout, stderr)
	case "token":
		return cli.Token(rest, stdout, stderr)
	case "seal":
		return cli.Seal(rest, stdin, stdout, stderr)
	case "send":
		return cli.Send(rest, stdin, stdout, stderr)
	case "keys":
		return cli.Keys(rest, stdout, stderr)
	case "healthcheck":
		return cli.Healthcheck(rest, stdout, stderr)
	case "doctor":
		return runDoctor(rest, stdout, stderr)
	case "version":
		return cli.Version(rest, version, stdout, stderr)
	case "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "signalgate: unknown command %s\n\n%s", redact.Quote(cmd), usage)
		return 2
	}
}

// runBootstrap runs `signalgate bootstrap` with a context that SIGINT and
// SIGTERM cancel (init then stops, between two migrations at the latest).
// Its exit status is the subcommand's: 0, 1 when the step fails, 2 for a
// usage error.
func runBootstrap(rest []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return bootstrap.Main(ctx, rest, version, stdout, stderr)
}

// runDemo runs `signalgate demo` with a context that SIGINT and SIGTERM
// cancel: the demo then stops and still cleans up its tenant. Its exit
// status is the demo's: 0, 1 when a step or (with --assert) a check fails,
// 2 for a usage error.
func runDemo(rest []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return demo.Main(ctx, rest, stdout, stderr)
}

// runDoctor runs `signalgate doctor` with a context that SIGINT and SIGTERM
// cancel. Its exit status is the doctor's: 0 without an error finding, 1
// with one (or, with --strict, a warning), 2 for a usage error.
func runDoctor(rest []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return doctor.Main(ctx, rest, version, stdout, stderr)
}

// runRole runs one role with a context that SIGINT and SIGTERM cancel, so
// every loop (and a migration run, which then releases its lock) exits
// cleanly when the process is stopped. It returns
// 2 for unexpected arguments, 1 when the role fails and 0 otherwise.
func runRole(name string, role func(ctx context.Context, version string) error, rest []string, stderr io.Writer) int {
	if len(rest) != 0 {
		fmt.Fprintf(stderr, "signalgate %s: unexpected arguments %s\n", name, redact.Quotes(rest))
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := role(ctx, version); err != nil {
		fmt.Fprintf(stderr, "signalgate %s: %v\n", name, err)
		return 1
	}
	return 0
}

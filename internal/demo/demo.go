// Package demo is `signalgate demo`: the end-to-end proof of a running
// deployment. On a throwaway tenant it sends seeded human and bot traffic
// through /v1/log, lets the worker mine one flow from it and shows two real
// verdicts of /v1/check: a fresh bot blocked by the mined rule and a fresh
// human allowed.
//
// The demo talks to the server over HTTP only, through the admin plane
// (SIGNALGATE_ADMIN_URL, with the admin token) and the data plane
// (SIGNALGATE_URL, with the API key it makes). It never reads the
// databases or the keyring: it seals every envelope with the public
// collector config the admin plane hands out for its tenant, as a browser
// would. It never touches the tenant default.
//
// The traffic is generated in Go from a fixed seed (Generate): about 2,000
// humans with varied fingerprints, of whom about 30% verify (TargetMethod),
// and 300 bots from three device farms that never verify, each farm holding
// two of the mined fields at values no human has. The flow demo-signup
// (FlowBody) mines those fields with CUBE, so the only cells that convert
// below its threshold are the farms', and its rules block bots and no
// human.
package demo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
)

// Usage is the help text of `signalgate demo`.
const Usage = `usage: signalgate demo [--assert] [--keep] [--url URL] [--admin-url URL] [--timeout D]

Shows SignalGate end to end on a throwaway tenant, through the two planes of
a running signalgate serve (and its worker). It creates the tenant
demo-<8 hex> with an API key, sends about 2,900 seeded events through
/v1/log, each in a real sgo1 envelope sealed with the tenant's collector
config (2,000 humans, about 30% of whom verify, and 300 bots from three
device farms that never do), waits until the event sink has written them,
creates the flow demo-signup (cube, every minute, action block) and waits up
to 45s until the server's rule index holds its mined rules. Then it checks
a fresh bot (expected: block) and a fresh human (expected: allow) through
/v1/check and explains both verdicts. It never touches the tenant default,
the databases or the keyring.

  --assert     exit 1 unless the bot is blocked, the human allowed and both
               checks explained; also when no rule comes within 45s, the
               run trips the blast-radius guard, or the event sink drops
               events (without it, such a problem is a warning)
  --keep       keep the tenant, its key and its flow, and print the tenant;
               without it the demo disables the flow, revokes its key and
               deletes the tenant when it ends (on Ctrl-C too)
  --url        the data listener (default: SIGNALGATE_URL, else
               http://127.0.0.1:8080)
  --admin-url  the admin listener (default: SIGNALGATE_ADMIN_URL, else
               http://127.0.0.1:8081)
  --timeout    the timeout of each request (default 30s)

The admin token comes from SIGNALGATE_ADMIN_TOKEN or
SIGNALGATE_ADMIN_TOKEN_FILE; a value that is not an sga_ admin token with a
valid checksum is refused before any request.

Exit status: 0 on success, 1 when a step fails (with --assert, also a
check), 2 for a usage error or a missing or malformed admin token.
`

// TenantPrefix starts the id of every tenant the demo makes.
const TenantPrefix = "demo-"

// defaultTimeout is the timeout of each request of the demo.
const defaultTimeout = 30 * time.Second

// options is a parsed command line.
type options struct {
	assert   bool
	keep     bool
	dataURL  *url.URL
	adminURL *url.URL
	token    string
	timeout  time.Duration
	// command is what a hint prints before an admin command
	// (SIGNALGATE_CLI_COMMAND, else "signalgate admin").
	command string
}

// usageError is a mistake on the command line or in the CLI's
// configuration: exit 2 with the usage.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

// usagef builds a usage error. Its string and []string arguments print
// through the redactor (redact.Args): a value the user typed is echoed
// quoted, or as <redacted> when it may be a URL with user info or a
// credential.
func usagef(format string, a ...any) error { return &usageError{msg: redact.Sprintf(format, a...)} }

// assertError is a check of --assert that failed: exit 1.
type assertError struct{ msg string }

func (e *assertError) Error() string { return e.msg }

// Main runs `signalgate demo <args>` and returns the exit status: 0 on
// success, 1 when a step fails (or, with --assert, a check), 2 for a usage
// error. Cancelling ctx (SIGINT) stops the demo; the cleanup still runs.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return run(ctx, args, stdout, stderr, defaultSettings())
}

// run is Main with the settings given (the tests shorten the waits and the
// traffic).
func run(ctx context.Context, args []string, stdout, stderr io.Writer, s settings) int {
	o, err := parseArgs(args)
	var ue *usageError
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, Usage)
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "signalgate demo: %v\n\n%s", err, Usage)
		return 2
	case err != nil:
		fmt.Fprintf(stderr, "signalgate demo: %v\n", err)
		return 1
	}
	r := newRunner(o, s, stdout)
	err = r.run(ctx)
	switch {
	case err == nil:
	case ctx.Err() != nil:
		fmt.Fprintln(stderr, "signalgate demo: interrupted")
	default:
		fmt.Fprintf(stderr, "signalgate demo: %v\n", err)
	}
	r.cleanup(ctx)
	if err != nil {
		return 1
	}
	return 0
}

// parseArgs reads the flags, the targets and the admin token; everything is
// checked offline, before any request.
func parseArgs(args []string) (options, error) {
	o := options{timeout: defaultTimeout}
	fs := flag.NewFlagSet("signalgate demo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&o.assert, "assert", false, "fail unless the verdicts are right")
	fs.BoolVar(&o.keep, "keep", false, "keep the tenant")
	dataURL := fs.String("url", "", "data listener URL")
	adminURL := fs.String("admin-url", "", "admin listener URL")
	fs.DurationVar(&o.timeout, "timeout", o.timeout, "per-request timeout")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return o, err
		}
		return o, usagef("%v", redact.FlagError(err))
	}
	if fs.NArg() != 0 {
		return o, usagef("unexpected arguments %q", fs.Args())
	}
	if o.timeout <= 0 {
		return o, usagef("--timeout must be positive")
	}
	cli := config.LoadCLI()
	var err error
	if o.dataURL, err = target("the data-plane URL", *dataURL, cli.URL, "--url", config.EnvURL); err != nil {
		return o, err
	}
	if o.adminURL, err = target("the admin URL", *adminURL, cli.AdminURL, "--admin-url", config.EnvAdminURL); err != nil {
		return o, err
	}
	if o.token, err = adminToken(); err != nil {
		return o, err
	}
	o.command = cli.Command
	return o, nil
}

// target resolves one target URL: the flag, else the variable's value (or
// its default).
func target(name, flagValue, envValue, flagName, envName string) (*url.URL, error) {
	raw := flagValue
	if raw == "" {
		raw = envValue
	}
	u, err := adminclient.ParseBaseURL(name, raw)
	if err != nil {
		return nil, usagef("%v (%s or %s)", err, flagName, envName)
	}
	return u, nil
}

// adminToken reads the admin token and checks it offline: format, kind,
// checksum and the documented example values. A refusal names where the
// value came from and never holds it.
func adminToken() (string, error) {
	token, from, err := config.LoadAdminToken()
	if err != nil {
		return "", usagef("%v", err)
	}
	if token == "" {
		return "", usagef("set %s (or %s) to the deployment's sga_ admin token", config.EnvAdminToken, config.EnvAdminTokenFile)
	}
	if err := credential.Check(credential.AdminToken, token); err != nil {
		return "", usagef("%s is not a usable admin token: %v", from, err)
	}
	return token, nil
}

// newTenantID draws the id of a fresh demo tenant: TenantPrefix and 8
// lower-case hex characters from crypto/rand.
func newTenantID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("draw a tenant id: %w", err)
	}
	return TenantPrefix + hex.EncodeToString(b), nil
}

// Package doctor is `signalgate doctor`: a read-mostly self-diagnosis of a
// running deployment that prints a fix for each finding.
//
// It talks to the deployment over HTTP only: the admin plane
// (SIGNALGATE_ADMIN_URL or --admin-url, with the admin token) for the
// status, the keyring's use, the tenants, their flows and collector
// configs; the data plane (SIGNALGATE_URL or --url) for one sealed
// /v1/check and /v1/log round trip; and the worker's ops listener
// (SIGNALGATE_WORKER_OPS_URL or --worker-ops-url) for its health and
// metrics. Locally it lists the keyring directory (SIGNALGATE_RSA_KEYS_DIR
// or --keyring-dir) by file name and modification time, and never opens a
// key file; and it reads the tenant and the API key of the round trip from
// credentials.json (SIGNALGATE_CREDENTIALS_FILE), never its URLs, or from
// --tenant and --api-key-file.
//
// Each finding has an id, the check it belongs to, a severity (ok, info,
// warn, error, skipped), a message and a fix. An optional source that
// cannot be reached (the worker's ops listener at the default URL, the
// keyring directory, the credentials) is skipped with the reason; a worker
// that does not answer at a URL the flag or the variable names is a
// warning, and an admin plane that does not answer is an error. No output
// holds the admin token or an API key.
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// Usage is the help text of `signalgate doctor`.
const Usage = `usage: signalgate doctor [--admin-url URL] [--url URL] [--worker-ops-url URL]
                         [--keyring-dir DIR] [--tenant ID --api-key-file PATH]
                         [--output table|json] [--strict] [--timeout D]

Checks a running deployment and prints a fix for each finding: the server's
readiness and Valkey's evictions, the server's version and schema, the
keyring directory against the keys the server has loaded and the newest key
its collector config names, each tenant's invalid-envelope share over the
last hour (a warning above 5% over at least 100 checks), requests for the
previous minor's collector in the last 24 hours, this host's clock against
the server's and the replay windows, every flow's analysis_window against
the ClickHouse retention, dropped events and ClickHouse's memory-limit
errors, the worker's health and memory headroom, and one sealed /v1/check
and /v1/log round trip with method signalgate.doctor (read back through
explain when the server stores checks in ClickHouse).

  --admin-url       the admin listener (default: SIGNALGATE_ADMIN_URL, else
                    http://127.0.0.1:8081)
  --url             the data listener of the round trip (default:
                    SIGNALGATE_URL, else http://127.0.0.1:8080)
  --worker-ops-url  the worker's ops listener (default:
                    SIGNALGATE_WORKER_OPS_URL, else http://127.0.0.1:9090);
                    a worker that does not answer is a warning when this
                    flag or the variable names it, and skipped at the default
  --keyring-dir     the keyring directory to compare with the server's keys
                    (default: SIGNALGATE_RSA_KEYS_DIR); skipped when unset or
                    unreadable. Only file names and times are read.
  --tenant          with --api-key-file: the tenant and the file holding its
                    sgk_ API key for the round trip, instead of the tenant
                    and key of credentials.json (SIGNALGATE_CREDENTIALS_FILE;
                    its URLs are never used)
  --api-key-file    see --tenant
  --output, -o      table (default) or json
  --strict          exit 1 on a warning too, such as a worker that does not
                    answer at a URL you named
  --timeout         the timeout of each request (default 10s)

The admin token comes from SIGNALGATE_ADMIN_TOKEN or
SIGNALGATE_ADMIN_TOKEN_FILE; a value that is not an sga_ admin token with a
valid checksum is refused before any request.

Exit status: 0 without an error finding, 1 with one (with --strict, also
with a warning), 2 for a usage error or a missing or malformed admin token.
`

// Method is the method of the round trip's /v1/check and /v1/log.
const Method = "signalgate.doctor"

// The output formats of --output.
const (
	OutputTable = "table"
	OutputJSON  = "json"
)

// defaultTimeout is the timeout of each request.
const defaultTimeout = 10 * time.Second

// options is a parsed command line.
type options struct {
	adminURL     *url.URL
	dataURL      *url.URL
	opsURL       *url.URL
	opsNamed     bool   // the flag or the variable names opsURL, not the default
	keyringDir   string // "" when neither the flag nor the variable is set
	tenant       string // with apiKey: --tenant and --api-key-file
	apiKey       string
	credentials  string // SIGNALGATE_CREDENTIALS_FILE, when --tenant is not given
	output       string
	strict       bool
	timeout      time.Duration
	token        string
	shownKeyring string // the keyring directory as messages print it
}

// usageError is a mistake on the command line or in the configuration:
// exit 2 with the usage.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

// usagef builds a usage error. Its string and []string arguments print
// through the redactor (redact.Args): a value the user typed is echoed
// quoted, or as <redacted> when it may be a URL with user info or a
// credential.
func usagef(format string, a ...any) error { return &usageError{msg: redact.Sprintf(format, a...)} }

// settings are the waits and the clock of a run (the tests shorten them).
type settings struct {
	// explainWait bounds the wait for the round trip's check to become
	// readable through explain; explainPoll is the pause between tries.
	explainWait, explainPoll time.Duration
	now                      func() time.Time
}

func defaultSettings() settings {
	return settings{explainWait: 10 * time.Second, explainPoll: 250 * time.Millisecond, now: time.Now}
}

// Main runs `signalgate doctor <args>` for a doctor built at version and
// returns the exit status: 0 without an error finding, 1 with one (or,
// with --strict, with a warning), 2 for a usage error.
func Main(ctx context.Context, args []string, version string, stdout, stderr io.Writer) int {
	return run(ctx, args, version, stdout, stderr, defaultSettings())
}

// run is Main with the settings given.
func run(ctx context.Context, args []string, version string, stdout, stderr io.Writer, s settings) int {
	o, err := parseArgs(args)
	var ue *usageError
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, Usage)
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "signalgate doctor: %v\n\n%s", err, Usage)
		return 2
	case err != nil:
		fmt.Fprintf(stderr, "signalgate doctor: %v\n", err)
		return 2
	}
	d := newDoctor(o, s, version)
	d.run(ctx)
	r := d.report()
	if o.output == OutputJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			fmt.Fprintf(stderr, "signalgate doctor: write the report: %v\n", err)
			return 1
		}
	} else {
		r.writeTable(stdout)
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "signalgate doctor: interrupted")
		return 1
	}
	return r.exitCode(o.strict)
}

// parseArgs reads the flags, the targets, the admin token and, with
// --tenant, the API key; everything is checked offline, before any
// request.
func parseArgs(args []string) (options, error) {
	o := options{timeout: defaultTimeout, output: OutputTable}
	fs := flag.NewFlagSet("signalgate doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	adminURL := fs.String("admin-url", "", "admin listener URL")
	dataURL := fs.String("url", "", "data listener URL")
	opsURL := fs.String("worker-ops-url", "", "the worker's ops listener URL")
	fs.StringVar(&o.keyringDir, "keyring-dir", "", "keyring directory")
	fs.StringVar(&o.tenant, "tenant", "", "tenant of the round trip")
	keyFile := fs.String("api-key-file", "", "file holding the tenant's API key")
	fs.StringVar(&o.output, "output", o.output, "table or json")
	fs.StringVar(&o.output, "o", o.output, "table or json")
	fs.BoolVar(&o.strict, "strict", false, "exit 1 on a warning")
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
	if o.output != OutputTable && o.output != OutputJSON {
		return o, usagef("--output %q is not table or json", o.output)
	}
	if o.timeout <= 0 {
		return o, usagef("--timeout must be positive")
	}
	if (o.tenant == "") != (*keyFile == "") {
		return o, usagef("--tenant and --api-key-file go together (without both, the round trip uses credentials.json)")
	}
	if o.tenant != "" && (!tenant.ValidID(o.tenant) || redact.Credential(o.tenant)) {
		return o, usagef("--tenant %q is not a tenant id (%s, without sga_ or sgk_ in it)", o.tenant, tenant.IDPattern)
	}
	if *keyFile != "" {
		key, err := readAPIKeyFile(*keyFile)
		if err != nil {
			return o, err
		}
		o.apiKey = key
	}
	cli := config.LoadCLI()
	var err error
	if o.adminURL, err = target("the admin URL", *adminURL, cli.AdminURL, "--admin-url", config.EnvAdminURL); err != nil {
		return o, err
	}
	if o.dataURL, err = target("the data-plane URL", *dataURL, cli.URL, "--url", config.EnvURL); err != nil {
		return o, err
	}
	if o.opsURL, err = target("the worker ops URL", *opsURL, cli.WorkerOpsURL, "--worker-ops-url", config.EnvWorkerOpsURL); err != nil {
		return o, err
	}
	// A URL other than the binary's default names a worker, from the flag or
	// the variable; the default itself names none, however it was given.
	o.opsNamed = o.opsURL.String() != strings.TrimRight(config.DefaultWorkerOpsURL, "/")
	if o.keyringDir == "" {
		o.keyringDir = config.LoadKeys().RSAKeysDir
	}
	o.shownKeyring = redact.Plain(o.keyringDir)
	if o.tenant == "" {
		o.credentials = cli.CredentialsFile
	}
	if o.token, err = adminToken(); err != nil {
		return o, err
	}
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

// readAPIKeyFile reads --api-key-file: the sgk_ key as the _FILE
// variables are read (config.SecretFileValue: without a UTF-8 byte-order
// mark and its trailing line break, and a UTF-16 file refused with that
// cause), checked offline. No error holds the key or the file's content.
func readAPIKeyFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", usagef("--api-key-file: %v", redact.Error(err))
	}
	key, err := config.SecretFileValue("--api-key-file "+redact.Plain(path), data)
	if err != nil {
		return "", usagef("%v", err)
	}
	if err := credential.Check(credential.APIKey, key); err != nil {
		return "", usagef("--api-key-file %s does not hold a usable API key: %v", redact.Plain(path), err)
	}
	return key, nil
}

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
)

// AdminUsage is the help text of `signalgate admin`.
const AdminUsage = `usage: signalgate admin [flags] <command> [arguments]

A thin client for the admin plane (/admin/v1) of a running signalgate serve.

Flags (before or after the command):
  --admin-url URL    the admin listener (default: SIGNALGATE_ADMIN_URL, else
                     http://127.0.0.1:8081)
  --tenant ID        the tenant of the tenant-level commands (default "default")
  --output FORMAT    table (default) or json; -o FORMAT does the same
  --timeout D        the timeout of each request (default 30s)

The admin token comes from SIGNALGATE_ADMIN_TOKEN or
SIGNALGATE_ADMIN_TOKEN_FILE. A value that is not an sga_ admin token with a
valid checksum is refused before any request. The credentials commands read
the local file only: they need no token and send no request.

Commands:
  tenants list
  tenants get <id>
  tenants create <id> [--name NAME] [--invalid-envelope-action dry_run_block|block]
  tenants set <id> [--name NAME] [--invalid-envelope-action dry_run_block|block]
  tenants delete <id>
  api-keys list
  api-keys create --name NAME [--expires-at RFC3339]
  api-keys revoke <id>
  collector-config
  keys                 the keyring the server has loaded, with each key's use
  protect --method M --target T [--prefix P] [--set KEY=VALUE]... [--replace]
                                    (the standard setup: the light, medium and high
                                    flows of one step, in shadow mode; --set gives
                                    all three a value of conversion_threshold,
                                    min_num_el_in_group, analysis_window,
                                    max_blocked_fraction or max_num_rules_flow)
  protect status [<step>]           (each protected step, or one step's three flows)
  protect live <step> [--force]     (the step's three flows block)
  protect shadow <step>             (back to shadow mode: they record, block nothing)
  protect pause <step>              (shadow mode, then the three flows stop mining)
  protect resume <step>             (they mine again, in shadow mode)
  protect delete <step> [--yes]     (the three flows and their mined rules are
                                    deleted, after a question unless --yes;
                                    manual rules stay)
  flows list
  flows get <name>
  flows create <name> --method M --target T [--set KEY=VALUE]... [--disabled]
  flows create --file PATH          (a create body in JSON; - reads stdin)
  flows apply (--recipe NAME | --recipe-file PATH) --method M --target T [--prefix P] [--replace]
                                    (a flow that exists and equals the recipe is
                                    unchanged; --replace replaces one that differs)
  flows preview <name> [--set KEY=VALUE]... [--wait] [--wait-timeout D]
  flows preview <name> --last       (the latest preview, without a new request)
  flows enable <name>
  flows disable <name>
  flows delete <name>
  flows action <name>... block|dry_run_block [--force]
  rules list [--type auto|manual] [--flow NAME] [--method M] [--active true|false]
  rules get <id>
  rules add --method M --pred FIELD=OPERATOR[:VALUE]... --action A --description TEXT
            [--priority N] [--expires-at RFC3339]   (priority 0 to 10000, default 100;
                                                     a flow's is 0 to 1000)
  rules add --file PATH             (a create body in JSON; - reads stdin)
  rules allow --like <id> [--priority N] [--description TEXT] [--expires-at RFC3339]
  rules rm <id>
  explain <check_id>
  evaluate --method M [--user-id U] [--ip IP] [--field NAME=VALUE]...
  export [--out PATH]               (always JSON)
  status
  fields
  credentials show     the credentials.json bootstrap init wrote
                       (SIGNALGATE_CREDENTIALS_FILE, default
                       /var/lib/signalgate/app/credentials.json)
  credentials forget   delete that file (init writes it for a new database
                       only, so it does not come back)

List commands also take --limit N (1 to 500), --cursor C and --all (follow
next_cursor to the end). --set and --field values are JSON when they parse as
JSON and strings otherwise; included_fields also takes a comma-separated list.
A --pred is FIELD=OPERATOR:VALUE, FIELD=in:VALUE,VALUE... (or a JSON array) or
FIELD=missing.

Exit status: 0 on success, 1 when the server refused the request or could not
be reached, when a flow of the step is missing (protect pause, protect
resume), or when a confirmation was refused or could not be asked (protect
delete without --yes), 2 for a usage error or a missing or malformed admin
token.
`

// DefaultTenant is the tenant of the tenant-level commands when --tenant is
// not given: the tenant bootstrap creates.
const DefaultTenant = "default"

// defaultAdminTimeout is the per-request timeout of `signalgate admin`.
const defaultAdminTimeout = 30 * time.Second

// usageError is a mistake in the command line or the CLI's configuration:
// exit 2 with the usage.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

// usagef builds a usage error. Its string and []string arguments print
// through the redactor (redact.Args): a value the user typed is echoed
// quoted, or as <redacted> when it may be a URL with user info or a
// credential.
func usagef(format string, a ...any) error { return &usageError{msg: redact.Sprintf(format, a...)} }

// printUsage writes "<prefix>: <message>" and the help text to stderr and
// returns the usage exit status, 2. The message is built as usagef builds
// one: every string argument goes through the redactor.
func printUsage(stderr io.Writer, prefix, help, format string, a ...any) int {
	fmt.Fprintf(stderr, "%s: %s\n\n%s", prefix, redact.Sprintf(format, a...), help)
	return 2
}

// errReported is a failure the command has already printed: exit 1 with
// nothing more.
var errReported = errors.New("reported")

// tenantFlag is --tenant: it records whether it was given.
type tenantFlag struct {
	value string
	set   bool
}

func (f *tenantFlag) String() string { return f.value }
func (f *tenantFlag) Set(v string) error {
	f.value, f.set = v, true
	return nil
}

// multiFlag is a flag that may be given several times.
type multiFlag []string

func (f *multiFlag) String() string     { return strings.Join(*f, ",") }
func (f *multiFlag) Set(v string) error { *f = append(*f, v); return nil }

// adminRun is one run of `signalgate admin`: the streams, the global flags
// and, once parsed, the client.
type adminRun struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	cmd            string // the command, such as "flows create"

	adminURL string
	tenant   tenantFlag
	output   string
	timeout  time.Duration

	client *adminclient.Client
}

// globalFlags adds the flags every command takes, bound to the run (so a
// flag before the command and one after it set the same value).
func (a *adminRun) globalFlags(fs *flag.FlagSet) {
	fs.StringVar(&a.adminURL, "admin-url", a.adminURL, "admin listener URL")
	fs.Var(&a.tenant, "tenant", "tenant id")
	fs.StringVar(&a.output, "output", a.output, "table or json")
	fs.StringVar(&a.output, "o", a.output, "table or json")
	fs.DurationVar(&a.timeout, "timeout", a.timeout, "per-request timeout")
}

// flags is the flag set of the current command, with the global flags.
func (a *adminRun) flags() *flag.FlagSet {
	fs := flag.NewFlagSet("signalgate admin "+a.cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.globalFlags(fs)
	return fs
}

// parse parses the command's arguments (flags anywhere), checks that it
// got between min and max positional arguments (max < 0: no limit), checks
// the global flags and connects: the admin URL and the admin token are
// resolved and checked offline here, before any request.
func (a *adminRun) parse(fs *flag.FlagSet, args []string, min, max int) ([]string, error) {
	positional, err := a.parseOffline(fs, args, min, max)
	if err != nil {
		return nil, err
	}
	if err := a.connect(); err != nil {
		return nil, err
	}
	return positional, nil
}

// parseOffline is parse for the commands that talk to no server
// (credentials): the arguments and --output are checked, and no admin URL
// or token is read.
func (a *adminRun) parseOffline(fs *flag.FlagSet, args []string, min, max int) ([]string, error) {
	positional, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, &flagError{err: err}
	}
	switch {
	case len(positional) < min:
		return nil, usagef("missing arguments")
	case max >= 0 && len(positional) > max:
		return nil, usagef("unexpected arguments %q", positional[min:])
	}
	if a.output != outputTable && a.output != outputJSON {
		return nil, usagef("--output must be table or json (got %q)", a.output)
	}
	return positional, nil
}

// connect checks the global flags and builds the client.
func (a *adminRun) connect() error {
	if a.timeout <= 0 {
		return usagef("--timeout must be positive")
	}
	if !tenantID(a.tenant.value) {
		return usagef("--tenant %q is not a tenant id ("+tenantIDRule+")", a.tenant.value, tenant.IDPattern)
	}
	raw := a.adminURL
	if raw == "" {
		raw = config.LoadCLI().AdminURL
	}
	base, err := adminclient.ParseBaseURL("the admin URL", raw)
	if err != nil {
		return usagef("%v (--admin-url or %s)", err, config.EnvAdminURL)
	}
	token, err := adminToken()
	if err != nil {
		return err
	}
	a.client = adminclient.New(base, token, a.timeout)
	return nil
}

// adminToken reads the admin token and checks it offline: format, kind,
// checksum and the documented example values. A refusal names the variable
// the value came from (SIGNALGATE_ADMIN_TOKEN, or
// SIGNALGATE_ADMIN_TOKEN_FILE with its path). No error holds the value.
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

// cliCommand is what a hint prints before an admin command:
// SIGNALGATE_CLI_COMMAND, else "signalgate admin". Compose sets it to
// "docker compose run --rm cli", so a hint names the form the user runs.
func cliCommand() string { return config.LoadCLI().Command }

// hintCommand is what a hint of this run prints before an admin command:
// cliCommand, then --tenant and the run's tenant when the operator gave
// --tenant, so a pasted hint acts on the same tenant. The flag goes right
// after the command's form, before the admin command, as every global
// flag may; connect has checked the tenant id, which needs no quoting.
func (a *adminRun) hintCommand() string {
	if !a.tenant.set {
		return cliCommand()
	}
	return cliCommand() + " --tenant " + a.tenant.value
}

// do sends one request and returns the data of the answer.
func (a *adminRun) do(method, path string, query url.Values, body any) (json.RawMessage, error) {
	_, data, err := a.client.Call(context.Background(), method, path, query, body)
	return data, err
}

// doAs sends one request and decodes the data of the answer into a T
// (adminclient.Do).
func doAs[T any](a *adminRun, method, path string, query url.Values, body any) (T, error) {
	return adminclient.Do[T](context.Background(), a.client, method, path, query, body)
}

// tenantPath is the path of the current tenant followed by more segments.
func (a *adminRun) tenantPath(more ...string) string {
	return adminclient.TenantPath(a.tenant.value, more...)
}

// printData writes an answer's data: indented JSON, or describe's
// key-value lines with the members of first at the top.
func (a *adminRun) printData(data json.RawMessage, first ...string) error {
	if a.output == outputJSON {
		return writeJSON(a.stdout, data)
	}
	v, err := decodeValue(data)
	if err != nil {
		return err
	}
	return writeDescribe(a.stdout, v, first...)
}

// say writes a line for table output (json output stays machine-readable:
// it writes nothing for an answer without data).
func (a *adminRun) say(format string, args ...any) {
	if a.output == outputTable {
		fmt.Fprintf(a.stdout, format+"\n", args...)
	}
}

// adminLeaf runs one command with its arguments.
type adminLeaf func(a *adminRun, args []string) error

// adminCommand is a top-level command: its subcommands, or run when it has
// none.
type adminCommand struct {
	sub map[string]adminLeaf
	run adminLeaf
}

var adminCommands = map[string]adminCommand{
	"tenants": {sub: map[string]adminLeaf{
		"list": tenantsList, "get": tenantsGet, "create": tenantsCreate, "set": tenantsSet, "delete": tenantsDelete,
	}},
	"api-keys": {sub: map[string]adminLeaf{
		"list": apiKeysList, "create": apiKeysCreate, "revoke": apiKeysRevoke,
	}},
	"collector-config": {run: collectorConfig},
	"keys":             {sub: map[string]adminLeaf{"list": keysShow}, run: keysShow},
	"protect": {sub: map[string]adminLeaf{
		"status": protectStatus, "live": protectLive, "shadow": protectShadow,
		"pause": protectPause, "resume": protectResume, "delete": protectDelete,
	}, run: protectApply},
	"flows": {sub: map[string]adminLeaf{
		"list": flowsList, "get": flowsGet, "create": flowsCreate, "apply": flowsApply, "preview": flowsPreview,
		"enable": flowsEnable, "disable": flowsDisable, "delete": flowsDelete, "action": flowsAction,
	}},
	"rules": {sub: map[string]adminLeaf{
		"list": rulesList, "get": rulesGet, "add": rulesAdd, "allow": rulesAllow, "rm": rulesRemove,
	}},
	"explain":  {run: explain},
	"evaluate": {run: evaluate},
	"export":   {run: export},
	"status":   {run: status},
	"fields":   {run: fieldTable},
	"credentials": {sub: map[string]adminLeaf{
		"show": credentialsShow, "forget": credentialsForget,
	}},
}

// Admin runs `signalgate admin <args>`: 0 on success, 1 when the server
// refused the request or could not be reached, 2 for a usage error
// (arguments, flags, the admin URL, a missing or malformed admin token).
func Admin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a := &adminRun{stdin: stdin, stdout: stdout, stderr: stderr, output: outputTable, timeout: defaultAdminTimeout,
		tenant: tenantFlag{value: DefaultTenant}}
	// The global flags may come before the command.
	fs := flag.NewFlagSet("signalgate admin", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.globalFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, AdminUsage)
			return 0
		}
		fmt.Fprintf(stderr, "signalgate admin: %v\n\n%s", redact.FlagError(err), AdminUsage)
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprint(stderr, AdminUsage)
		return 2
	}
	name, rest := rest[0], rest[1:]
	cmd, ok := adminCommands[name]
	if !ok {
		fmt.Fprintf(stderr, "signalgate admin: unknown command %s\n\n%s", redact.Quote(name), AdminUsage)
		return 2
	}
	run, label := cmd.run, name
	if len(rest) > 0 {
		if leaf, ok := cmd.sub[rest[0]]; ok {
			run, label, rest = leaf, name+" "+rest[0], rest[1:]
		}
	}
	if run == nil {
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			fmt.Fprintf(stderr, "signalgate admin %s: unknown subcommand %s\n\n%s", name, redact.Quote(rest[0]), AdminUsage)
		} else {
			fmt.Fprintf(stderr, "signalgate admin %s: name a subcommand (%s)\n\n%s", name, subcommandNames(cmd), AdminUsage)
		}
		return 2
	}
	a.cmd = label
	err := run(a, rest)
	var ue *usageError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, AdminUsage)
		return 0
	case errors.As(err, &ue), isFlagError(err):
		fmt.Fprintf(stderr, "signalgate admin %s: %v\n\n%s", label, err, AdminUsage)
		return 2
	case errors.Is(err, errReported):
		return 1
	default:
		fmt.Fprintf(stderr, "signalgate admin %s: %v\n", label, redact.Error(err))
		return 1
	}
}

// flagError marks an error of the flag package (an unknown flag, a bad
// value), already rewritten by redact.FlagError: a usage error.
type flagError struct{ err error }

func (e *flagError) Error() string { return e.err.Error() }

func isFlagError(err error) bool {
	var fe *flagError
	return errors.As(err, &fe)
}

func subcommandNames(cmd adminCommand) string {
	names := make([]string, 0, len(cmd.sub))
	for n := range cmd.sub {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// pageFlags are the pagination flags of a list command.
type pageFlags struct {
	limit  int
	cursor string
	all    bool
}

func addPageFlags(fs *flag.FlagSet) *pageFlags {
	p := &pageFlags{}
	fs.IntVar(&p.limit, "limit", 0, "page size, 1 to 500")
	fs.StringVar(&p.cursor, "cursor", "", "the next_cursor of the previous page")
	fs.BoolVar(&p.all, "all", false, "follow next_cursor to the end")
	return p
}

// maxPageLimit is the largest page the server serves.
const maxPageLimit = 500

func (p *pageFlags) check() error {
	if p.limit != 0 && (p.limit < 1 || p.limit > maxPageLimit) {
		return usagef("--limit must be 1 to %d", maxPageLimit)
	}
	return nil
}

// page is the data of a list answer.
type page struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

// list GETs a list route, one page or, with --all, every page from the
// cursor on, and prints it: the answer's data as JSON (with --all one
// {items, next_cursor: null} for all pages), or a table with a hint for the
// next page on stderr.
func (a *adminRun) list(path string, query url.Values, p *pageFlags, cols []column) error {
	if err := p.check(); err != nil {
		return err
	}
	if query == nil {
		query = url.Values{}
	}
	if p.limit > 0 {
		query.Set("limit", strconv.Itoa(p.limit))
	}
	cursor := p.cursor
	var items []json.RawMessage
	var next *string
	var first json.RawMessage
	for {
		q := cloneValues(query)
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		data, err := a.do("GET", path, q, nil)
		if err != nil {
			return err
		}
		var pg page
		if err := json.Unmarshal(data, &pg); err != nil {
			return fmt.Errorf("GET %s: the answer is not a page: %v", path, err)
		}
		if first == nil {
			first = data
		}
		items = append(items, pg.Items...)
		next = pg.NextCursor
		if !p.all || next == nil || *next == "" {
			break
		}
		cursor = *next
	}
	if a.output == outputJSON {
		if !p.all {
			return writeJSON(a.stdout, first)
		}
		if items == nil {
			items = []json.RawMessage{}
		}
		out, err := marshalJSON(page{Items: items})
		if err != nil {
			return err
		}
		return writeJSON(a.stdout, out)
	}
	values := make([]any, 0, len(items))
	for _, it := range items {
		v, err := decodeValue(it)
		if err != nil {
			return err
		}
		values = append(values, v)
	}
	if err := writeTable(a.stdout, cols, values); err != nil {
		return err
	}
	if next != nil && *next != "" && !p.all {
		fmt.Fprintf(a.stderr, "more: add --cursor %s (or --all)\n", *next)
	}
	return nil
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vals := range v {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

// checkRFC3339 checks a time flag offline.
func checkRFC3339(flagName, v string) error {
	if _, err := time.Parse(time.RFC3339, v); err != nil {
		return usagef("--%s must be an RFC 3339 time such as 2027-01-31T00:00:00Z (got %q)", flagName, v)
	}
	return nil
}

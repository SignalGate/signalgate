package cli

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/core/fields"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/fsperm"
)

// The tables of the list commands.
var (
	tenantColumns = []column{
		col("ID", "id"), col("NAME", "name"), col("COLLECTOR_ID", "collector_id"),
		col("INVALID_ENVELOPE_ACTION", "invalid_envelope_action"), col("CREATED_AT", "created_at"),
	}
	apiKeyColumns = []column{
		col("ID", "id"), col("NAME", "name"), col("PREFIX", "prefix"), col("STATUS", "status"),
		col("CREATED_AT", "created_at"), col("EXPIRES_AT", "expires_at"), col("REVOKED_AT", "revoked_at"),
	}
	keyColumns = []column{
		col("KID", "kid"), col("NEWEST", "newest"), col("RETIRED", "retired"), col("CREATED_AT", "created_at"),
		col("LAST_OPENED_AT", "last_opened_at"), col("OPENED_SINCE_BOOT", "opened_since_boot"),
	}
	fieldColumns = []column{
		col("NAME", "name"), col("TYPE", "type"), col("MINABLE", "minable"),
		{header: "RANGE", cell: func(item map[string]any) string {
			if lookup(item, "range") == nil {
				return "-"
			}
			return formatValue(lookup(item, "range.min")) + " to " + formatValue(lookup(item, "range.max"))
		}},
	}
)

// tenantMembers is the order describe prints a tenant in.
var tenantMembers = []string{"id", "name", "collector_id", "invalid_envelope_action", "created_at"}

func tenantsList(a *adminRun, args []string) error {
	fs := a.flags()
	p := addPageFlags(fs)
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	return a.list("/admin/v1/tenants", nil, p, tenantColumns)
}

// tenantIDRule is how the refusals describe a tenant id of the command
// line.
const tenantIDRule = "%s, without sga_ or sgk_ in it"

// tenantArg checks a tenant id given as an argument.
func tenantArg(id string) error {
	if !tenantID(id) {
		return usagef("%q is not a tenant id ("+tenantIDRule+")", id, tenant.IDPattern)
	}
	return nil
}

// tenantID reports whether id may name a tenant on the command line: it
// matches tenant.IDPattern and holds no "sga_" or "sgk_", the prefixes of
// an admin token and an API key, which the pattern admits. A credential
// typed where a tenant id goes, whole or with a character too many or too
// few (still enough to recover the key from its checksum), is refused
// before any request, so it is never sent and never printed in a request
// path or in the server's answer.
func tenantID(id string) bool {
	return tenant.ValidID(id) && !redact.Credential(id)
}

// idArg checks the id of an API key, a rule or a check given as an
// argument: the canonical form of a UUID (8-4-4-4-12 hex digits), which is
// what the API documents for each. A value of another shape (a key or a
// URL typed in the wrong place) is refused before any request, so it is
// never sent, and never printed in a request path.
func idArg(what, id string) error {
	if _, err := uuid.Parse(id); err != nil || len(id) != 36 {
		return usagef("%q is not %s id (a UUID such as 0190a8b2-7c4e-7d1a-9b2c-3d4e5f607182)", id, what)
	}
	return nil
}

func tenantsGet(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := tenantArg(pos[0]); err != nil {
		return err
	}
	data, err := a.do("GET", adminclient.TenantPath(pos[0]), nil, nil)
	if err != nil {
		return err
	}
	return a.printData(data, tenantMembers...)
}

// tenantFields are the optional members of a tenant create or change.
type tenantFields struct {
	name, action string
	nameSet      bool
}

func addTenantFlags(a *adminRun) (*tenantFields, func([]string) ([]string, error)) {
	fs := a.flags()
	f := &tenantFields{}
	fs.Func("name", "the tenant's display name", func(v string) error { f.name, f.nameSet = v, true; return nil })
	fs.StringVar(&f.action, "invalid-envelope-action", "", "dry_run_block or block")
	return f, func(args []string) ([]string, error) { return a.parse(fs, args, 1, 1) }
}

func (f *tenantFields) body(into map[string]any) error {
	if f.nameSet {
		into["name"] = f.name
	}
	if f.action != "" {
		if !tenant.ValidInvalidEnvelopeAction(rule.Action(f.action)) {
			return usagef("--invalid-envelope-action must be dry_run_block or block (got %q)", f.action)
		}
		into["invalid_envelope_action"] = f.action
	}
	return nil
}

func tenantsCreate(a *adminRun, args []string) error {
	f, parse := addTenantFlags(a)
	pos, err := parse(args)
	if err != nil {
		return err
	}
	if err := tenantArg(pos[0]); err != nil {
		return err
	}
	body := map[string]any{"id": pos[0]}
	if err := f.body(body); err != nil {
		return err
	}
	data, err := a.do("POST", "/admin/v1/tenants", nil, body)
	if err != nil {
		return err
	}
	return a.printData(data, tenantMembers...)
}

func tenantsSet(a *adminRun, args []string) error {
	f, parse := addTenantFlags(a)
	pos, err := parse(args)
	if err != nil {
		return err
	}
	if err := tenantArg(pos[0]); err != nil {
		return err
	}
	body := map[string]any{}
	if err := f.body(body); err != nil {
		return err
	}
	if len(body) == 0 {
		return usagef("name what to change: --name or --invalid-envelope-action")
	}
	data, err := a.do("PATCH", adminclient.TenantPath(pos[0]), nil, body)
	if err != nil {
		return err
	}
	return a.printData(data, tenantMembers...)
}

func tenantsDelete(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := tenantArg(pos[0]); err != nil {
		return err
	}
	if _, err := a.do("DELETE", adminclient.TenantPath(pos[0]), nil, nil); err != nil {
		return err
	}
	a.say("deleted tenant %s (its API keys are revoked, its flows removed and its rules deleted)", pos[0])
	return nil
}

func apiKeysList(a *adminRun, args []string) error {
	fs := a.flags()
	p := addPageFlags(fs)
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	return a.list(a.tenantPath("api-keys"), nil, p, apiKeyColumns)
}

func apiKeysCreate(a *adminRun, args []string) error {
	fs := a.flags()
	name := fs.String("name", "", "the key's name")
	expires := fs.String("expires-at", "", "RFC 3339 expiry")
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *name == "" {
		return usagef("--name is required")
	}
	body := map[string]any{"name": *name}
	if *expires != "" {
		if err := checkRFC3339("expires-at", *expires); err != nil {
			return err
		}
		body["expires_at"] = *expires
	}
	data, err := a.do("POST", a.tenantPath("api-keys"), nil, body)
	if err != nil {
		return err
	}
	if err := a.printData(data, "key", "id", "name", "prefix", "status", "created_at", "expires_at"); err != nil {
		return err
	}
	fmt.Fprintln(a.stderr, "the raw key is shown only in this answer: store it in your backend's secrets now")
	return nil
}

func apiKeysRevoke(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := idArg("an API key", pos[0]); err != nil {
		return err
	}
	if _, err := a.do("DELETE", a.tenantPath("api-keys", pos[0]), nil, nil); err != nil {
		return err
	}
	a.say("revoked API key %s of tenant %s", pos[0], a.tenant.value)
	return nil
}

func collectorConfig(a *adminRun, args []string) error {
	if _, err := a.parse(a.flags(), args, 0, 0); err != nil {
		return err
	}
	data, err := a.do("GET", a.tenantPath("collector-config"), nil, nil)
	if err != nil {
		return err
	}
	return a.printData(data, "tenant_id", "collector_id", "kid", "config", "script_tag", "warning")
}

// keysShow is `admin keys`: GET /admin/v1/keys, the keyring the server
// has loaded (and the retired kids still on record) with each key's use.
func keysShow(a *adminRun, args []string) error {
	if _, err := a.parse(a.flags(), args, 0, 0); err != nil {
		return err
	}
	data, err := a.do("GET", "/admin/v1/keys", nil, nil)
	if err != nil {
		return err
	}
	if a.output == outputJSON {
		return writeJSON(a.stdout, data)
	}
	var keys struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(data, &keys); err != nil {
		return fmt.Errorf("GET /admin/v1/keys: %v", err)
	}
	values := make([]any, 0, len(keys.Items))
	for _, it := range keys.Items {
		v, err := decodeValue(it)
		if err != nil {
			return err
		}
		values = append(values, v)
	}
	return writeTable(a.stdout, keyColumns, values)
}

func explain(a *adminRun, args []string) error {
	pos, err := a.parse(a.flags(), args, 1, 1)
	if err != nil {
		return err
	}
	if err := idArg("a check", pos[0]); err != nil {
		return err
	}
	data, err := a.do("GET", a.tenantPath("checks", pos[0]), nil, nil)
	if err != nil {
		return err
	}
	return a.printData(data, "check_id", "timestamp", "verdict", "envelope_error", "method", "user_id", "ip", "processing_time_us", "matched")
}

func evaluate(a *adminRun, args []string) error {
	fs := a.flags()
	method := fs.String("method", "", "the method")
	user := fs.String("user-id", "", "the user id")
	ip := fs.String("ip", "", "the IP address")
	var fieldArgs multiFlag
	fs.Var(&fieldArgs, "field", "NAME=VALUE, repeated")
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *method == "" {
		return usagef("--method is required")
	}
	body := map[string]any{"method": *method}
	if *user != "" {
		body["user_id"] = *user
	}
	if *ip != "" {
		body["ip"] = *ip
	}
	if len(fieldArgs) > 0 {
		fp := map[string]any{}
		for _, arg := range fieldArgs {
			name, value, ok := strings.Cut(arg, "=")
			if !ok || name == "" {
				return usagef("--field %q: write NAME=VALUE", arg)
			}
			if _, dup := fp[name]; dup {
				return usagef("--field %s is given twice", name)
			}
			v, err := fieldValue(name, value)
			if err != nil {
				return err
			}
			fp[name] = v
		}
		body["fields"] = fp
	}
	data, err := a.do("POST", a.tenantPath("evaluate"), nil, body)
	if err != nil {
		return err
	}
	return a.printData(data, "action", "matched")
}

// fieldValue types a --field value by the field table: an int, float or
// bool field parses the text, a string_array field takes a JSON array or a
// comma-separated list, a string field the text as it is. A request field
// has its own flag; a name the table does not hold is sent as JSON when it
// parses, else as a string, and the server refuses it.
func fieldValue(name, value string) (any, error) {
	switch name {
	case "user_id", "ip", "method":
		return nil, usagef("--field %s: %s is a request field; use --%s", name, name, strings.ReplaceAll(name, "_", "-"))
	}
	f, ok := fields.Lookup(name)
	if !ok {
		return jsonOrString(value), nil
	}
	switch f.Type {
	case fields.TypeInt:
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return nil, usagef("--field %s is an integer field (got %q)", name, value)
		}
		return n, nil
	case fields.TypeFloat:
		x, err := strconv.ParseFloat(value, 64)
		if err != nil || math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, usagef("--field %s is a number field (got %q)", name, value)
		}
		return json.Number(strconv.FormatFloat(x, 'g', -1, 64)), nil
	case fields.TypeBool:
		b, err := strconv.ParseBool(value)
		if err != nil {
			return nil, usagef("--field %s is true or false (got %q)", name, value)
		}
		return b, nil
	case fields.TypeStringArray:
		return stringList(value)
	default:
		return value, nil
	}
}

// stringList parses a JSON array of strings, or else a comma-separated
// list ("" is the empty list).
func stringList(value string) ([]string, error) {
	if strings.HasPrefix(strings.TrimSpace(value), "[") {
		var list []string
		if err := json.Unmarshal([]byte(value), &list); err != nil {
			return nil, usagef("%q is not a JSON array of strings", value)
		}
		return list, nil
	}
	if value == "" {
		return []string{}, nil
	}
	return strings.Split(value, ","), nil
}

// jsonOrString is value as JSON when it parses (numbers kept as written),
// else the string itself.
func jsonOrString(value string) any {
	if !json.Valid([]byte(value)) {
		return value
	}
	if v, err := decodeValue([]byte(value)); err == nil {
		return v
	}
	return value
}

func export(a *adminRun, args []string) error {
	fs := a.flags()
	out := fs.String("out", "", "write the export to this file instead of stdout")
	if _, err := a.parse(fs, args, 0, 0); err != nil {
		return err
	}
	data, err := a.do("GET", a.tenantPath("export"), nil, nil)
	if err != nil {
		return err
	}
	if *out == "" {
		return writeJSON(a.stdout, data)
	}
	// On Windows a new file takes its folder's access list: the export,
	// personal data, goes to a file created with a private one when the
	// folder lets every local user read.
	f, err := fsperm.CreatePrivate(*out)
	if err != nil {
		return fmt.Errorf("--out: %w", redact.Error(err))
	}
	if err := writeJSON(f, data); err != nil {
		_ = f.Close()
		return fmt.Errorf("--out: %w", redact.Error(err))
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("--out: %w", redact.Error(err))
	}
	fmt.Fprintf(a.stderr, "exported tenant %s to %s (rule values can be personal data: keep the file like the database)\n", a.tenant.value, redact.Plain(*out))
	return nil
}

func status(a *adminRun, args []string) error {
	if _, err := a.parse(a.flags(), args, 0, 0); err != nil {
		return err
	}
	var q url.Values
	if a.tenant.set {
		q = url.Values{"tenant": {a.tenant.value}}
	}
	data, err := a.do("GET", "/admin/v1/status", q, nil)
	if err != nil {
		return err
	}
	return a.printData(data, "version", "ready", "uptime_s", "time", "checks", "schema", "replay_fail_open", "valkey", "replay", "sink", "engine", "collector", "tenants")
}

func fieldTable(a *adminRun, args []string) error {
	if _, err := a.parse(a.flags(), args, 0, 0); err != nil {
		return err
	}
	data, err := a.do("GET", "/admin/v1/schema/fields", nil, nil)
	if err != nil {
		return err
	}
	if a.output == outputJSON {
		return writeJSON(a.stdout, data)
	}
	v, err := decodeValue(data)
	if err != nil {
		return err
	}
	m, _ := v.(map[string]any)
	list, _ := m["fields"].([]any)
	if err := writeTable(a.stdout, fieldColumns, list); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "request fields (rules only): %s\n", formatValue(m["request_fields"]))
	return nil
}

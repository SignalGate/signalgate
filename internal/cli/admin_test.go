package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/docs/recipes"
	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/server/admin"
)

// TestAdmin_TargetAndToken: the target is --admin-url, else
// SIGNALGATE_ADMIN_URL; the token is SIGNALGATE_ADMIN_TOKEN or its _FILE
// form, sent as the bearer; an unset, malformed, mistyped or example token,
// both forms at once and a bad URL are usage errors before any request.
func TestAdmin_TargetAndToken(t *testing.T) {
	f := newFakeAdmin(t)
	f.On("GET", "/admin/v1/tenants/acme", okData(tenantAcme))
	token := os.Getenv("SIGNALGATE_ADMIN_TOKEN")

	if code, out, errOut := runAdmin(nil, "tenants", "get", "acme"); code != 0 || !strings.HasPrefix(out, "id: acme\n") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if r := f.Only(t); r.Auth != "Bearer "+token || r.Path != "/admin/v1/tenants/acme" {
		t.Errorf("request %+v", r)
	}

	// --admin-url wins over the variable.
	t.Setenv("SIGNALGATE_ADMIN_URL", "http://127.0.0.1:1")
	if code, _, errOut := runAdmin(nil, "--admin-url", f.URL(), "tenants", "get", "acme"); code != 0 {
		t.Fatalf("--admin-url: exit %d, stderr %q", code, errOut)
	}
	if code, _, errOut := runAdmin(nil, "tenants", "get", "acme", "--admin-url", f.URL()); code != 0 {
		t.Fatalf("--admin-url after the command: exit %d, stderr %q", code, errOut)
	}
	// The variable is the target without the flag: nothing listens there.
	if code, _, errOut := runAdmin(nil, "tenants", "get", "acme"); code != 1 || !strings.Contains(errOut, "127.0.0.1:1") {
		t.Errorf("unreachable: exit %d, stderr %q", code, errOut)
	}
	t.Setenv("SIGNALGATE_ADMIN_URL", f.URL())

	// The _FILE form.
	file := filepath.Join(t.TempDir(), "admin_token")
	os.WriteFile(file, []byte(token+"\n"), 0o600)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", "")
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", file)
	if code, _, errOut := runAdmin(nil, "tenants", "get", "acme"); code != 0 {
		t.Fatalf("the _FILE form: exit %d, stderr %q", code, errOut)
	}
	before := len(f.Requests())

	refused := map[string]struct {
		token, file string
		args        []string
		want        string
	}{
		"no token":     {"", "", []string{"tenants", "get", "acme"}, "set SIGNALGATE_ADMIN_TOKEN"},
		"both forms":   {token, file, []string{"tenants", "get", "acme"}, "are both set"},
		"bad checksum": {token[:len(token)-1] + otherChar(token[len(token)-1]), "", []string{"tenants", "get", "acme"}, "not a usable admin token"},
		"truncated":    {token[:20], "", []string{"tenants", "get", "acme"}, "not a usable admin token"},
		"an API key":   {mustNew(t, credential.APIKey), "", []string{"tenants", "get", "acme"}, "not a usable admin token"},
		"the example":  {credential.Example(credential.AdminToken), "", []string{"tenants", "get", "acme"}, "not a usable admin token"},
		"bad url":      {token, "", []string{"--admin-url", "ftp://host", "tenants", "get", "acme"}, "scheme must be http or https"},
		"url query":    {token, "", []string{"--admin-url", f.URL() + "?x=1", "tenants", "get", "acme"}, "query"},
	}
	for name, tc := range refused {
		t.Setenv("SIGNALGATE_ADMIN_TOKEN", tc.token)
		t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", tc.file)
		code, out, errOut := runAdmin(nil, tc.args...)
		if code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
		if tc.token != "" && strings.Contains(errOut, tc.token) {
			t.Errorf("%s: stderr echoes the token", name)
		}
	}
	// A malformed value read from the file is refused naming the file
	// variable (and its path), not the unset inline one.
	bad := filepath.Join(t.TempDir(), "bad_token")
	os.WriteFile(bad, []byte("sga_short\n"), 0o600)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", "")
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", bad)
	code, out, errOut := runAdmin(nil, "tenants", "get", "acme")
	if code != 2 || out != "" || !strings.Contains(errOut, "SIGNALGATE_ADMIN_TOKEN_FILE ("+bad+") is not a usable admin token") ||
		strings.Contains(errOut, "sga_short") {
		t.Errorf("a malformed token file: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", "sga_short")
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", "")
	if code, _, errOut := runAdmin(nil, "tenants", "get", "acme"); code != 2 || !strings.Contains(errOut, ": SIGNALGATE_ADMIN_TOKEN is not a usable admin token") {
		t.Errorf("a malformed inline token: exit %d, stderr %q", code, errOut)
	}
	if n := len(f.Requests()); n != before {
		t.Errorf("a refused token or URL still sent %d requests", n-before)
	}
}

// TestCLI_RefusedURLsHideTheirPassword: a URL with user info (refused), a
// password whose unescaped "/", "?" or "#" ends the host early, a password
// whose "@host" was left off (a host name with a ":", or a port of digits
// no listener can have), or a URL that does not parse never has any part
// of its password printed, by admin, keys retire, send and healthcheck
// alike; each refuses it before any request (exit 2, or 1 for the retire
// guard, which keeps the key). Every password is made of parts that each
// hold "secret", or of digits (77777), which parse as a port; a part
// printed alone is caught too. Every probe that names a host names the
// fake admin server's, so a URL accepted by mistake reaches it and the
// request count at the end catches it.
func TestCLI_RefusedURLsHideTheirPassword(t *testing.T) {
	f := newFakeAdmin(t)
	withKeyPool(t)
	dir := t.TempDir()
	old := rotate(t, dir)
	rotate(t, dir)
	fx := newSealFixture(t)
	keyFile := filepath.Join(t.TempDir(), "api_key")
	os.WriteFile(keyFile, []byte(mustNew(t, credential.APIKey)+"\n"), 0o600)
	hp := strings.TrimPrefix(f.URL(), "http://") // the fake's host:port
	_, fakePort, _ := strings.Cut(hp, ":")
	for _, raw := range []string{"http://u:secret@" + hp, "http://secret@" + hp, "http://u:secret%zz@" + hp,
		"u:secret@" + hp, "http://" + hp + "/?token=secret", "http://" + hp + "/#secret",
		"http://u:secretA/secretB@" + hp, "http://u:secretA?secretB@" + hp, "http://u:secretA#secretB@" + hp,
		"http://u:secret", "http://u:secretA/secretB", "http://u:secretA@secretB/secretC@" + hp,
		"http://u:77777/secret@" + hp, "http://u:77777?secret@" + hp, "http://u:77777#secret@" + hp,
		"http://u:77777", "http://u:secret:" + fakePort, "http://127.0.0.1:secret:" + fakePort} {
		for name, run := range map[string]func() (int, string, string){
			"admin": func() (int, string, string) { return runAdmin(nil, "--admin-url", raw, "tenants", "list") },
			"admin env": func() (int, string, string) {
				t.Setenv("SIGNALGATE_ADMIN_URL", raw)
				return runAdmin(nil, "tenants", "list")
			},
			"keys retire": func() (int, string, string) { return runKeys("retire", old, "--dir", dir, "--admin-url", raw) },
			"send": func() (int, string, string) {
				return runSend("--url", raw, "--config", fx.config, "--api-key-file", keyFile, "--method", "login")
			},
			"healthcheck":        func() (int, string, string) { return runHealth("--url", raw) },
			"healthcheck worker": func() (int, string, string) { return runHealth("worker", "--url", raw) },
		} {
			t.Setenv("SIGNALGATE_ADMIN_URL", f.URL())
			code, out, errOut := run()
			if (code != 2 && code != 1) || !strings.Contains(errOut, "URL") {
				t.Errorf("%s %q: exit %d, stderr %q", name, raw, code, errOut)
			}
			for _, part := range []string{"secret", "77777"} {
				if strings.Contains(out, part) || strings.Contains(errOut, part) {
					t.Errorf("%s %q printed (part of) the password: stdout %q, stderr %q", name, raw, out, errOut)
				}
			}
		}
		if _, err := os.Stat(filepath.Join(dir, old+".pem")); err != nil {
			t.Fatalf("%q: the retire guard removed the key: %v", raw, err)
		}
	}
	if n := len(f.Requests()); n != 0 {
		t.Errorf("refused URLs still sent %d requests", n)
	}
}

// TestAdmin_ValuesThatMayBeSecretsAreCheckedOffline: a rule, API key or
// check id that is not a UUID, and a tenant id that holds sga_ or sgk_
// (which the tenant id pattern admits: a whole credential, one with a
// character too few or too many, or one behind a prefix), are usage errors
// before any request, so a key typed in the wrong place is never sent, and
// the refusal does not echo it. A well-formed id is still sent.
func TestAdmin_ValuesThatMayBeSecretsAreCheckedOffline(t *testing.T) {
	f := newFakeAdmin(t)
	key := mustNew(t, credential.APIKey)
	token := mustNew(t, credential.AdminToken)
	for _, v := range []string{key, token, "not-a-uuid", "0190a8b2-7c4e-7d1a-9b2c-3d4e5f60718", "{0190a8b2-7c4e-7d1a-9b2c-3d4e5f607182}"} {
		for _, args := range [][]string{
			{"rules", "get", v}, {"rules", "rm", v}, {"rules", "allow", "--like", v},
			{"api-keys", "revoke", v}, {"explain", v},
		} {
			code, out, errOut := runAdmin(nil, args...)
			if code != 2 || out != "" || !strings.Contains(errOut, "id (a UUID such as") {
				t.Errorf("%v: exit %d, stdout %q, stderr %q", args[:len(args)-1], code, out, errOut)
			}
			if strings.Contains(errOut, key[4:20]) || strings.Contains(errOut, token[4:20]) {
				t.Errorf("%v: the refusal echoes the credential", args[:len(args)-1])
			}
		}
	}
	for _, v := range []string{key, token, key[:len(key)-1], key + "A", "x" + key, "x-" + token[:40], "sgk_team"} {
		for _, args := range [][]string{
			{"tenants", "get", v}, {"tenants", "create", v}, {"tenants", "delete", v}, {"tenants", "set", v, "--name", "x"},
			{"--tenant", v, "flows", "list"}, {"flows", "list", "--tenant", v}, {"--tenant", v, "api-keys", "create", "--name", "n"},
		} {
			code, out, errOut := runAdmin(nil, args...)
			if code != 2 || out != "" || !strings.Contains(errOut, "is not a tenant id") || !strings.Contains(errOut, "<redacted>") {
				t.Errorf("a credential as the tenant: exit %d, stdout %q, stderr %q", code, out, strings.ReplaceAll(errOut, v, "<probe>"))
			}
			if strings.Contains(errOut, v) || strings.Contains(errOut, key[4:20]) || strings.Contains(errOut, token[4:20]) {
				t.Errorf("a credential as the tenant: the refusal echoes it")
			}
		}
	}
	if n := len(f.Requests()); n != 0 {
		t.Fatalf("refused values still sent %d requests", n)
	}
	// Ids of the documented shape are sent, and so is a tenant id with an
	// underscore or "sgk" but without either prefix.
	id := "0190a8b2-7c4e-7d1a-9b2c-3d4e5f607182"
	f.On("DELETE", "/admin/v1/tenants/default/api-keys/"+id, noContent)
	if code, _, errOut := runAdmin(nil, "api-keys", "revoke", id); code != 0 {
		t.Errorf("a UUID: exit %d, stderr %q", code, errOut)
	}
	f.On("GET", "/admin/v1/tenants/sgk-team_1", okData(strings.Replace(tenantAcme, `"acme"`, `"sgk-team_1"`, 1)))
	if code, _, errOut := runAdmin(nil, "tenants", "get", "sgk-team_1"); code != 0 {
		t.Errorf("a tenant id with sgk and an underscore: exit %d, stderr %q", code, errOut)
	}
}

func otherChar(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}

func mustNew(t *testing.T, k credential.Kind) string {
	t.Helper()
	v, err := credential.New(k)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestAdmin_UsageErrors: exit 2 with the usage on stderr and no request;
// --help prints the usage on stdout.
func TestAdmin_UsageErrors(t *testing.T) {
	f := newFakeAdmin(t)
	for name, args := range map[string][]string{
		"nothing":               {},
		"unknown command":       {"tenant"},
		"unknown subcommand":    {"tenants", "remove", "acme"},
		"no subcommand":         {"flows"},
		"missing argument":      {"tenants", "get"},
		"extra argument":        {"tenants", "get", "acme", "globex"},
		"unknown flag":          {"tenants", "list", "--verbose"},
		"bad output":            {"--output", "yaml", "tenants", "list"},
		"bad tenant flag":       {"--tenant", "a:b", "flows", "list"},
		"bad tenant argument":   {"tenants", "get", "a/b"},
		"bad limit":             {"tenants", "list", "--limit", "501"},
		"set nothing":           {"tenants", "set", "acme"},
		"bad envelope action":   {"tenants", "create", "acme", "--invalid-envelope-action", "allow"},
		"key without name":      {"api-keys", "create"},
		"bad expiry":            {"api-keys", "create", "--name", "k", "--expires-at", "tomorrow"},
		"flow without method":   {"flows", "create", "signup-x", "--target", "t"},
		"bad flow name":         {"flows", "get", "Signup"},
		"set the name":          {"flows", "create", "signup-x", "--method", "m", "--target", "t", "--set", "name=y"},
		"set twice":             {"flows", "create", "signup-x", "--method", "m", "--target", "t", "--set", "schedule=1h", "--set", "schedule=2h"},
		"file and flags":        {"flows", "create", "signup-x", "--file", "-"},
		"no recipe":             {"flows", "apply", "--method", "m", "--target", "t"},
		"unknown recipe":        {"flows", "apply", "--recipe", "nope", "--method", "m", "--target", "t"},
		"method with user info": {"flows", "apply", "--recipe", "light-medium-high", "--method", "http://u:p@h", "--target", "t"},
		"method with an @":      {"flows", "apply", "--recipe", "light-medium-high", "--method", "a@b", "--target", "t"},
		"method with a key":     {"flows", "apply", "--recipe", "light-medium-high", "--method", "x_sgk_y", "--target", "t"},
		"target with a token":   {"flows", "apply", "--recipe", "light-medium-high", "--method", "m", "--target", "sga_y"},
		"target with a URL":     {"flows", "apply", "--recipe", "light-medium-high", "--method", "m", "--target", "ftp://h"},
		"action without flow":   {"flows", "action", "block"},
		"bad action":            {"flows", "action", "signup-light", "allow"},
		"last with set":         {"flows", "preview", "signup-light", "--last", "--set", "schedule=1h"},
		"rule without pred":     {"rules", "add", "--method", "m", "--action", "block", "--description", "d"},
		"bad operator":          {"rules", "add", "--method", "m", "--action", "block", "--description", "d", "--pred", "ip=near:x"},
		"missing with value":    {"rules", "add", "--method", "m", "--action", "block", "--description", "d", "--pred", "ip=missing:x"},
		"pred without value":    {"rules", "add", "--method", "m", "--action", "block", "--description", "d", "--pred", "ip=equal"},
		"pred twice":            {"rules", "add", "--method", "m", "--action", "block", "--description", "d", "--pred", "ip=equal:192.0.2.1", "--pred", "ip=equal:192.0.2.2"},
		"bad rule action":       {"rules", "add", "--method", "m", "--action", "score", "--description", "d", "--pred", "ip=equal:192.0.2.1"},
		"bad priority":          {"rules", "allow", "--like", ruleID, "--priority", "10001"},
		"negative priority":     {"rules", "add", "--method", "m", "--action", "allow", "--description", "d", "--pred", "ip=equal:192.0.2.1", "--priority", "-1"},
		"allow without like":    {"rules", "allow"},
		"bad type filter":       {"rules", "list", "--type", "mined"},
		"evaluate no method":    {"evaluate"},
		"int field":             {"evaluate", "--method", "m", "--field", "screen_width=wide"},
		"bool field":            {"evaluate", "--method", "m", "--field", "cookie_enabled=maybe"},
		"request field":         {"evaluate", "--method", "m", "--field", "ip=192.0.2.1"},
		"field twice":           {"evaluate", "--method", "m", "--field", "timezone=UTC", "--field", "timezone=CET"},
		"non-positive timeout":  {"--timeout", "0s", "status"},
		"protect no target":     {"protect", "--method", "otp_send"},
		"protect an argument":   {"protect", "otp-send", "--method", "otp_send", "--target", "otp_verified"},
		"protect a method key":  {"protect", "--method", "x_sgk_y", "--target", "t"},
		"protect a target URL":  {"protect", "--method", "m", "--target", "http://u:p@h"},
		"protect a long prefix": {"protect", "--prefix", strings.Repeat("a", 58), "--method", "m", "--target", "t"},
		"status two steps":      {"protect", "status", "otp-send", "signup"},
		"status bad step":       {"protect", "status", "Otp_Send"},
		"live without step":     {"protect", "live"},
		"live bad step":         {"protect", "live", "otp send"},
		"live long step":        {"protect", "live", strings.Repeat("a", 58)},
		"shadow empty step":     {"protect", "shadow", ""},
		"shadow with force":     {"protect", "shadow", "otp-send", "--force"},
	} {
		code, out, errOut := runAdmin(nil, args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "usage: signalgate admin") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
	}
	if n := len(f.Requests()); n != 0 {
		t.Errorf("usage errors sent %d requests: %+v", n, f.Requests())
	}
	for _, args := range [][]string{{"--help"}, {"-h"}, {"tenants", "list", "--help"}} {
		if code, out, _ := runAdmin(nil, args...); code != 0 || out != AdminUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

// TestAdmin_Tenants: each tenants command sends its route and body and
// prints the answer as a table, key-value lines or JSON.
func TestAdmin_Tenants(t *testing.T) {
	f := newFakeAdmin(t)
	f.On("GET", "/admin/v1/tenants", okData(`{"items":[`+tenantAcme+`],"next_cursor":null}`))
	f.On("POST", "/admin/v1/tenants", created(tenantAcme))
	f.On("PATCH", "/admin/v1/tenants/acme", okData(tenantAcme))
	f.On("DELETE", "/admin/v1/tenants/acme", noContent)

	code, out, errOut := runAdmin(nil, "tenants", "list")
	if code != 0 || errOut != "" {
		t.Fatalf("list: exit %d, stderr %q", code, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 || !regexp.MustCompile(`^ID\s+NAME\s+COLLECTOR_ID\s+INVALID_ENVELOPE_ACTION\s+CREATED_AT$`).MatchString(lines[0]) ||
		!regexp.MustCompile(`^acme\s+Acme\s+AAAAAAAAAAAAAAAAAAAAAA\s+dry_run_block\s+2026-11-01T10:00:00Z$`).MatchString(lines[1]) {
		t.Errorf("list:\n%s", out)
	}
	code, out, _ = runAdmin(nil, "-o", "json", "tenants", "list")
	if code != 0 || !jsonEq(t, out, `{"items":[`+tenantAcme+`],"next_cursor":null}`) {
		t.Errorf("list -o json: exit %d, %s", code, out)
	}

	if code, out, errOut = runAdmin(nil, "tenants", "create", "acme", "--name", "Acme", "--invalid-envelope-action", "block"); code != 0 ||
		!strings.Contains(out, "collector_id: AAAAAAAAAAAAAAAAAAAAAA\n") {
		t.Errorf("create: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code, _, errOut = runAdmin(nil, "tenants", "set", "acme", "--invalid-envelope-action", "block"); code != 0 {
		t.Errorf("set: exit %d, stderr %q", code, errOut)
	}
	if code, _, errOut = runAdmin(nil, "tenants", "set", "acme", "--name", ""); code != 0 {
		t.Errorf("set an empty name: exit %d, stderr %q", code, errOut)
	}
	if code, out, errOut = runAdmin(nil, "tenants", "delete", "acme"); code != 0 || !strings.HasPrefix(out, "deleted tenant acme") {
		t.Errorf("delete: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code, out, _ = runAdmin(nil, "tenants", "delete", "acme", "-o", "json"); code != 0 || out != "" {
		t.Errorf("delete -o json: exit %d, stdout %q (want nothing for a 204)", code, out)
	}

	reqs := f.Requests()
	want := []struct{ method, path, body string }{
		{"GET", "/admin/v1/tenants", ""},
		{"GET", "/admin/v1/tenants", ""},
		{"POST", "/admin/v1/tenants", `{"id":"acme","name":"Acme","invalid_envelope_action":"block"}`},
		{"PATCH", "/admin/v1/tenants/acme", `{"invalid_envelope_action":"block"}`},
		{"PATCH", "/admin/v1/tenants/acme", `{"name":""}`},
		{"DELETE", "/admin/v1/tenants/acme", ""},
		{"DELETE", "/admin/v1/tenants/acme", ""},
	}
	if len(reqs) != len(want) {
		t.Fatalf("%d requests, want %d: %+v", len(reqs), len(want), reqs)
	}
	for i, w := range want {
		r := reqs[i]
		if r.Method != w.method || r.Path != w.path || (w.body == "" && r.Body != "") || (w.body != "" && !jsonEq(t, r.Body, w.body)) {
			t.Errorf("request %d = %s %s %s, want %s %s %s", i, r.Method, r.Path, r.Body, w.method, w.path, w.body)
		}
	}
}

// TestAdmin_Pagination: one page by default with a hint for the next one;
// --limit and --cursor are sent; --all follows next_cursor and prints one
// list (JSON: one page with next_cursor null).
func TestAdmin_Pagination(t *testing.T) {
	f := newFakeAdmin(t)
	globex := strings.ReplaceAll(strings.ReplaceAll(tenantAcme, `"acme"`, `"globex"`), "Acme", "Globex")
	f.On("GET", "/admin/v1/tenants",
		okData(`{"items":[`+tenantAcme+`],"next_cursor":"c1"}`),
		okData(`{"items":[`+globex+`],"next_cursor":null}`))

	code, out, errOut := runAdmin(nil, "tenants", "list", "--limit", "1")
	if code != 0 || strings.Count(out, "\n") != 2 || !strings.Contains(errOut, "--cursor c1") {
		t.Errorf("one page: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	f.On("GET", "/admin/v1/tenants",
		okData(`{"items":[`+tenantAcme+`],"next_cursor":"c1"}`),
		okData(`{"items":[`+globex+`],"next_cursor":null}`))
	code, out, errOut = runAdmin(nil, "tenants", "list", "--limit", "1", "--all", "-o", "json")
	if code != 0 || errOut != "" || !jsonEq(t, out, `{"items":[`+tenantAcme+`,`+globex+`],"next_cursor":null}`) {
		t.Errorf("--all: exit %d, stdout %s, stderr %q", code, out, errOut)
	}
	reqs := f.Requests()
	if len(reqs) != 3 || reqs[0].Query != "limit=1" || reqs[1].Query != "limit=1" || reqs[2].Query != "cursor=c1&limit=1" {
		t.Errorf("queries: %+v", reqs)
	}
}

// TestAdmin_APIKeysAndKeyring: api-keys create sends name and expiry and
// prints the raw key first with a warning; revoke sends the id; the
// keyring and the collector config are read.
func TestAdmin_APIKeysAndKeyring(t *testing.T) {
	f := newFakeAdmin(t)
	rawKey := mustNew(t, credential.APIKey)
	createdKey := strings.TrimSuffix(apiKeyView, "}") + `,"key":"` + rawKey + `"}`
	f.On("POST", "/admin/v1/tenants/acme/api-keys", created(createdKey))
	f.On("GET", "/admin/v1/tenants/acme/api-keys", okData(`{"items":[`+apiKeyView+`],"next_cursor":null}`))
	f.On("DELETE", "/admin/v1/tenants/acme/api-keys/7d9c5f0e-1a2b-4c3d-8e9f-0a1b2c3d4e5f", noContent)
	f.On("GET", "/admin/v1/keys", okData(`{"items":[{"kid":"00112233445566aa","created_at":"2026-11-01T10:00:00Z","newest":true,"retired":false,"last_opened_at":null,"opened_since_boot":0}]}`))
	f.On("GET", "/admin/v1/tenants/acme/collector-config", okData(`{"tenant_id":"acme","collector_id":"AAAAAAAAAAAAAAAAAAAAAA","kid":"00112233445566aa","config":"sgc1_abc","warning":"no collector build"}`))

	code, out, errOut := runAdmin(nil, "--tenant", "acme", "api-keys", "create", "--name", "backend", "--expires-at", "2030-01-01T00:00:00Z")
	if code != 0 || !strings.HasPrefix(out, "key: "+rawKey+"\n") || !strings.Contains(errOut, "shown only in this answer") {
		t.Errorf("create: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code, out, _ = runAdmin(nil, "api-keys", "list", "--tenant", "acme"); code != 0 || !strings.Contains(out, "sgk_AbCdEfGh") {
		t.Errorf("list: exit %d, %q", code, out)
	}
	if code, out, _ = runAdmin(nil, "api-keys", "revoke", "7d9c5f0e-1a2b-4c3d-8e9f-0a1b2c3d4e5f", "--tenant", "acme"); code != 0 || !strings.HasPrefix(out, "revoked API key") {
		t.Errorf("revoke: exit %d, %q", code, out)
	}
	for _, args := range [][]string{{"keys"}, {"keys", "list"}} {
		code, out, _ = runAdmin(nil, args...)
		if code != 0 || !regexp.MustCompile(`(?m)^00112233445566aa\s+true\s+false\s+2026-11-01T10:00:00Z\s+-\s+0$`).MatchString(out) {
			t.Errorf("%v: exit %d:\n%s", args, code, out)
		}
	}
	if code, out, _ = runAdmin(nil, "collector-config", "--tenant", "acme"); code != 0 || !strings.Contains(out, "config: sgc1_abc\n") || !strings.Contains(out, "warning: no collector build") {
		t.Errorf("collector-config: exit %d, %q", code, out)
	}
	if r := f.Requests()[0]; !jsonEq(t, r.Body, `{"name":"backend","expires_at":"2030-01-01T00:00:00Z"}`) {
		t.Errorf("create body %s", r.Body)
	}
}

// TestAdmin_FlowsCreateAndGet: create sends a flat body with the name,
// the method pair and the --set members (JSON where they parse, a list for
// included_fields); --file sends a body as it is; get prints the last run
// first.
func TestAdmin_FlowsCreateAndGet(t *testing.T) {
	f := newFakeAdmin(t)
	f.On("POST", "/admin/v1/tenants/default/flows", created(flowView))
	f.On("GET", "/admin/v1/tenants/default/flows/signup-medium", okData(flowView))

	code, _, errOut := runAdmin(nil, "flows", "create", "signup-medium", "--method", "signup", "--target", "signup_verified",
		"--set", "schedule=1h", "--set", "conversion_threshold=0.01", "--set", "included_fields=gpu_renderer,timezone", "--disabled")
	if code != 0 {
		t.Fatalf("create: exit %d, stderr %q", code, errOut)
	}
	body := `{"name":"signup-medium","method":"signup","target_method":"signup_verified","schedule":"1h",` +
		`"conversion_threshold":0.01,"included_fields":["gpu_renderer","timezone"],"enabled":false}`
	if r := f.Only(t); !jsonEq(t, r.Body, body) || r.Path != "/admin/v1/tenants/default/flows" {
		t.Errorf("create: %s %s", r.Path, r.Body)
	}

	file := filepath.Join(t.TempDir(), "flow.json")
	nested := `{"name":"signup-medium","enabled":true,"spec":{"method":"signup","target_method":"signup_verified"}}`
	os.WriteFile(file, []byte(nested), 0o600)
	if code, _, errOut = runAdmin(nil, "flows", "create", "--file", file); code != 0 {
		t.Fatalf("create --file: exit %d, stderr %q", code, errOut)
	}
	if code, _, errOut = runAdmin(strings.NewReader(nested), "flows", "create", "--file", "-"); code != 0 {
		t.Fatalf("create --file -: exit %d, stderr %q", code, errOut)
	}
	for _, r := range f.Requests()[1:] {
		if r.Body != nested {
			t.Errorf("--file sent %s, want the file as it is", r.Body)
		}
	}

	code, out, _ := runAdmin(nil, "flows", "get", "signup-medium")
	if code != 0 || !strings.HasPrefix(out, "name: signup-medium\nenabled: true\nlast_run_status: guard_tripped\nlast_error: blocked_fraction 0.3 above max_blocked_fraction 0.2\n") ||
		!strings.Contains(out, "last_run_metrics:\n  analysis_window: 96h\n") || !strings.Contains(out, "\nspec:\n  action: dry_run_block\n") {
		t.Errorf("get: exit %d:\n%s", code, out)
	}
}

// TestAdmin_FlowsApplyRecipe: apply expands the recipe client-side and
// POSTs exactly recipes.Expand's bodies, in order; a flow the server
// refuses is reported and the others are still created (exit 1); the
// closing hint names only the flows that run in shadow mode, read from
// each created flow's answer.
func TestAdmin_FlowsApplyRecipe(t *testing.T) {
	f := newFakeAdmin(t)
	f.On("POST", "/admin/v1/tenants/acme/flows", created(flowView))
	code, out, errOut := runAdmin(nil, "flows", "apply", "--recipe", recipes.LightMediumHigh, "--method", "signup", "--target", "signup_verified", "--tenant", "acme")
	if code != 0 {
		t.Fatalf("apply: exit %d, stderr %q", code, errOut)
	}
	r, err := recipes.Load(recipes.LightMediumHigh)
	if err != nil {
		t.Fatal(err)
	}
	bodies, err := r.Expand("", "signup", "signup_verified")
	if err != nil {
		t.Fatal(err)
	}
	reqs := f.Requests()
	if len(reqs) != 3 || len(bodies) != 3 {
		t.Fatalf("%d requests for %d flows", len(reqs), len(bodies))
	}
	for i, b := range bodies {
		if reqs[i].Body != string(b.Body) {
			t.Errorf("flow %d sent %s, want %s", i, reqs[i].Body, b.Body)
		}
	}
	for _, name := range []string{"signup-light", "signup-medium", "signup-high"} {
		if !strings.Contains(out, "created flow "+name+"\n") {
			t.Errorf("stdout does not report %s:\n%s", name, out)
		}
	}
	if !strings.Contains(out, "flows action signup-light signup-medium signup-high block") {
		t.Errorf("no go-live hint:\n%s", out)
	}

	// A recipe file, a prefix and a refused flow.
	file := filepath.Join(t.TempDir(), "two.yaml")
	os.WriteFile(file, []byte("name: two\nversion: 1\ndescription: two flows\nflows:\n  - suffix: a\n    spec: {schedule: 1h}\n  - suffix: b\n    spec: {schedule: 2h}\n"), 0o600)
	f.On("POST", "/admin/v1/tenants/acme/flows",
		apiErr(http.StatusBadRequest, "VALIDATION_FAILED", "flow spec validation failed", `{"field":"schedule","issue":"out_of_range"}`),
		created(flowView))
	code, out, errOut = runAdmin(nil, "flows", "apply", "--recipe-file", file, "--prefix", "pay", "--method", "Checkout.Pay", "--target", "paid", "--tenant", "acme")
	if code != 1 || !strings.Contains(errOut, "flow pay-a: POST /admin/v1/tenants/acme/flows: 400 VALIDATION_FAILED") ||
		!strings.Contains(errOut, "1 of 2 flows were not applied") || !strings.Contains(out, "created flow pay-b") {
		t.Errorf("a refused flow: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if last := f.Requests()[4]; !jsonEq(t, last.Body, `{"name":"pay-b","method":"Checkout.Pay","target_method":"paid","schedule":"2h"}`) {
		t.Errorf("recipe-file body %s", last.Body)
	}
	if strings.Contains(out, "shadow mode") {
		t.Errorf("a failed apply printed the go-live hint:\n%s", out)
	}

	// With --prefix the flow names are the prefix's: a method pair that
	// holds what a secret may is sent as typed, and the table output of a
	// create does not print it (-o json prints the flows as the server
	// answers them; TestAdmin_FlowsApplyRerun has the refusals).
	before := len(f.Requests())
	code, out, errOut = runAdmin(nil, "flows", "apply", "--recipe", recipes.LightMediumHigh, "--prefix", "odd", "--method", "a@b", "--target", "sgk_t", "--tenant", "acme")
	if code != 0 || !strings.Contains(out, "created flow odd-light\n") || strings.Contains(out+errOut, "a@b") || strings.Contains(out+errOut, "sgk_t") {
		t.Errorf("a method pair with --prefix: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if reqs := f.Requests()[before:]; len(reqs) != 3 || !strings.Contains(reqs[0].Body, `"method":"a@b"`) || !strings.Contains(reqs[0].Body, `"target_method":"sgk_t"`) {
		t.Errorf("a method pair with --prefix sent %+v", reqs)
	}

	// The hint follows what was created: a flow live in block and a paused
	// one are not told to go live; only the shadow flow is named.
	mixed := filepath.Join(t.TempDir(), "mixed.yaml")
	os.WriteFile(mixed, []byte("name: mixed\nversion: 1\ndescription: three flows\nflows:\n"+
		"  - suffix: live\n    spec: {action: block}\n"+
		"  - suffix: shadow\n    spec: {schedule: 1h}\n"+
		"  - suffix: paused\n    spec: {enabled: false}\n"), 0o600)
	live := strings.Replace(flowView, `"action":"dry_run_block"`, `"action":"block"`, 1)
	paused := strings.Replace(flowView, `"enabled":true`, `"enabled":false`, 1)
	f.On("POST", "/admin/v1/tenants/acme/flows", created(live), created(flowView), created(paused))
	code, out, errOut = runAdmin(nil, "flows", "apply", "--recipe-file", mixed, "--prefix", "pay", "--method", "pay", "--target", "paid", "--tenant", "acme")
	if code != 0 {
		t.Fatalf("mixed: exit %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "\n  signalgate admin --tenant acme flows action pay-shadow block\n") || strings.Contains(out, "action pay-live") ||
		strings.Contains(out, "pay-paused block") || !strings.Contains(out, "\n  signalgate admin --tenant acme flows enable <name>   (pay-paused)\n") {
		t.Errorf("mixed hint:\n%s", out)
	}
	f.On("POST", "/admin/v1/tenants/acme/flows", created(live))
	onlyLive := filepath.Join(t.TempDir(), "live.yaml")
	os.WriteFile(onlyLive, []byte("name: live\nversion: 1\ndescription: one live flow\nflows:\n  - suffix: live\n    spec: {action: block}\n"), 0o600)
	code, out, errOut = runAdmin(nil, "flows", "apply", "--recipe-file", onlyLive, "--prefix", "pay", "--method", "pay", "--target", "paid", "--tenant", "acme")
	if code != 0 || strings.Contains(out, "shadow mode") || strings.Contains(out, "flows action") {
		t.Errorf("a live recipe: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// Without --tenant the hints name no tenant.
	f.On("POST", "/admin/v1/tenants/default/flows", created(live), created(flowView), created(paused))
	code, out, errOut = runAdmin(nil, "flows", "apply", "--recipe-file", mixed, "--prefix", "pay", "--method", "pay", "--target", "paid")
	if code != 0 || !strings.Contains(out, "\n  signalgate admin flows action pay-shadow block\n") ||
		!strings.Contains(out, "\n  signalgate admin flows enable <name>   (pay-paused)\n") || strings.Contains(out, "--tenant") {
		t.Errorf("mixed hint without --tenant: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// Under compose (SIGNALGATE_CLI_COMMAND set for the cli service) the
	// hints name the cli service in place of the host's binary.
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	f.On("POST", "/admin/v1/tenants/acme/flows", created(live), created(flowView), created(paused))
	code, out, errOut = runAdmin(nil, "flows", "apply", "--recipe-file", mixed, "--prefix", "pay", "--method", "pay", "--target", "paid", "--tenant", "acme")
	if code != 0 || !strings.Contains(out, "\n  docker compose run --rm cli --tenant acme flows action pay-shadow block\n") ||
		!strings.Contains(out, "\n  docker compose run --rm cli --tenant acme flows enable <name>   (pay-paused)\n") || strings.Contains(out, "signalgate admin") {
		t.Errorf("mixed hint under compose: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// storedFlowView is the answer data of a flow the server stored from an
// expanded recipe body: the spec with the defaults the server applies, as
// GET …/flows/{name} shows it.
func storedFlowView(t *testing.T, tenant string, b recipes.FlowBody, mutate func(*flowspec.FlowSpec), enabled bool) string {
	t.Helper()
	var body map[string]json.RawMessage
	if err := json.Unmarshal(b.Body, &body); err != nil {
		t.Fatal(err)
	}
	delete(body, "enabled")
	raw, _ := json.Marshal(body)
	spec, err := flowspec.Decode(flowspec.FlowKey{TenantID: tenant, Name: b.Name}, raw)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(&spec)
	}
	canonical, err := flowspec.Canonical(spec)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"name":%q,"enabled":%t,"spec":%s,"created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-01T10:00:00Z"}`, b.Name, enabled, canonical)
}

// TestAdmin_FlowsApplyRerun: a re-run of apply reads a flow whose name is
// taken (409 CONFLICT): equal to the expansion with the server's defaults,
// it is unchanged and the run succeeds; different, it fails naming the
// differing members and --replace, and sends nothing more; with --replace
// it is replaced by a PUT of the expansion with enabled; a method the
// server refuses to change is still a failure. With --prefix, a method or
// target that may hold a secret prints as <redacted> in the comparison
// and in a server's refusal that quotes it.
func TestAdmin_FlowsApplyRerun(t *testing.T) {
	f := newFakeAdmin(t)
	r, err := recipes.Load(recipes.LightMediumHigh)
	if err != nil {
		t.Fatal(err)
	}
	bodies, err := r.Expand("", "signup", "signup_verified")
	if err != nil {
		t.Fatal(err)
	}
	apply := func(extra ...string) (int, string, string) {
		args := append([]string{"flows", "apply", "--recipe", recipes.LightMediumHigh, "--method", "signup", "--target", "signup_verified", "--tenant", "acme"}, extra...)
		return runAdmin(nil, args...)
	}
	conflict := apiErr(http.StatusConflict, "CONFLICT", "the tenant has a flow named it already")
	f.On("POST", "/admin/v1/tenants/acme/flows", conflict)
	for _, b := range bodies {
		f.On("GET", "/admin/v1/tenants/acme/flows/"+b.Name, okData(storedFlowView(t, "acme", b, nil, true)))
	}
	code, out, errOut := apply()
	if code != 0 {
		t.Fatalf("unchanged re-run: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for _, b := range bodies {
		if !strings.Contains(out, "unchanged flow "+b.Name+"\n") {
			t.Errorf("stdout does not report %s unchanged:\n%s", b.Name, out)
		}
	}
	if !strings.Contains(out, "flows action signup-light signup-medium signup-high block") {
		t.Errorf("unchanged shadow flows lost the go-live hint:\n%s", out)
	}
	for _, req := range f.Requests() {
		if req.Method == "PUT" {
			t.Errorf("an unchanged re-run sent %+v", req)
		}
	}

	// The medium flow went live since, and the high one was paused: both
	// differ from the recipe; the run fails naming them and --replace.
	medium, high := bodies[1], bodies[2]
	f.On("GET", "/admin/v1/tenants/acme/flows/"+medium.Name, okData(storedFlowView(t, "acme", medium, func(s *flowspec.FlowSpec) { s.Action = "block" }, true)))
	f.On("GET", "/admin/v1/tenants/acme/flows/"+high.Name, okData(storedFlowView(t, "acme", high, nil, false)))
	n := len(f.Requests())
	code, out, errOut = apply()
	if code != 1 || !strings.Contains(errOut, "flow signup-medium: the tenant has this flow already, and it differs from the recipe in action: stored \"block\", recipe \"dry_run_block\": pass --replace") ||
		!strings.Contains(errOut, "flow signup-high: the tenant has this flow already, and it differs from the recipe in enabled: stored false, recipe true") ||
		!strings.Contains(errOut, "2 of 3 flows were not applied") || !strings.Contains(out, "unchanged flow signup-light") {
		t.Errorf("a differing re-run: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for _, req := range f.Requests()[n:] {
		if req.Method != "POST" && req.Method != "GET" {
			t.Errorf("a differing re-run without --replace sent %+v", req)
		}
	}

	// --replace PUTs the expansion with enabled to each differing flow.
	f.On("PUT", "/admin/v1/tenants/acme/flows/"+medium.Name, okData(storedFlowView(t, "acme", medium, nil, true)))
	f.On("PUT", "/admin/v1/tenants/acme/flows/"+high.Name, okData(storedFlowView(t, "acme", high, nil, true)))
	n = len(f.Requests())
	code, out, errOut = apply("--replace")
	if code != 0 || !strings.Contains(out, "unchanged flow signup-light\n") || !strings.Contains(out, "replaced flow signup-medium\n") ||
		!strings.Contains(out, "replaced flow signup-high\n") {
		t.Fatalf("--replace: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	var puts []string
	for _, req := range f.Requests()[n:] {
		if req.Method == "PUT" {
			puts = append(puts, req.Path)
			src := medium.Body
			if req.Path == "/admin/v1/tenants/acme/flows/"+high.Name {
				src = high.Body
			}
			var want map[string]any
			json.Unmarshal(src, &want)
			want["enabled"] = true
			wantJSON, _ := json.Marshal(want)
			if !jsonEq(t, req.Body, string(wantJSON)) {
				t.Errorf("PUT %s sent %s, want %s", req.Path, req.Body, wantJSON)
			}
		}
	}
	if fmt.Sprint(puts) != "[/admin/v1/tenants/acme/flows/signup-medium /admin/v1/tenants/acme/flows/signup-high]" {
		t.Errorf("PUTs %v", puts)
	}

	// A stored flow on another method: the replace is refused by the
	// server (method immutable) and reported.
	f.On("GET", "/admin/v1/tenants/acme/flows/"+medium.Name, okData(storedFlowView(t, "acme", medium, func(s *flowspec.FlowSpec) { s.Method = "login" }, true)))
	f.On("PUT", "/admin/v1/tenants/acme/flows/"+medium.Name, apiErr(http.StatusBadRequest, "VALIDATION_FAILED", "flow spec validation failed",
		`{"field":"method","issue":"immutable","message":"method is fixed at create"}`))
	code, _, errOut = apply("--replace")
	if code != 1 || !strings.Contains(errOut, "flow signup-medium: PUT /admin/v1/tenants/acme/flows/signup-medium: 400 VALIDATION_FAILED") ||
		!strings.Contains(errOut, "method: immutable") {
		t.Errorf("a changed method: exit %d, stderr %q", code, errOut)
	}

	// With --prefix the method pair is sent as typed. A re-run whose flows
	// exist on another method or target prints neither side of a pair
	// that may hold a secret (a key, a URL with a password, both drawn at
	// test time), nor a form built from it: the comparison prints it as
	// <redacted>, and so does the line of a server's refusal that quotes
	// it (a replace of the method).
	key := mustNew(t, credential.APIKey)
	password := mustNew(t, credential.AdminToken)[4:20]
	stored, err := r.Expand("p", "signup", "signup_verified")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range stored {
		f.On("GET", "/admin/v1/tenants/acme/flows/"+b.Name, okData(storedFlowView(t, "acme", b, nil, true)))
	}
	for _, probe := range []string{key, "http://alice:" + password + "@h"} {
		parts := []string{probe, strings.ToLower(probe), recipes.Prefix(probe), password, key[4:20], key[20:36], strings.ToLower(key[4:20]), strings.ToLower(key[20:36])}
		leaked := func(out string) bool {
			for _, p := range parts {
				if strings.Contains(out, p) {
					return true
				}
			}
			return false
		}
		for _, c := range []struct{ flag, member, stored string }{{"--method", "method", `"signup"`}, {"--target", "target_method", `"signup_verified"`}} {
			method, target := "signup", "signup_verified"
			if c.flag == "--method" {
				method = probe
			} else {
				target = probe
			}
			args := []string{"flows", "apply", "--recipe", recipes.LightMediumHigh, "--prefix", "p", "--method", method, "--target", target, "--tenant", "acme"}
			code, out, errOut := runAdmin(nil, args...)
			want := "flow p-light: the tenant has this flow already, and it differs from the recipe in " + c.member + ": stored " + c.stored + ", recipe <redacted>: pass --replace"
			if code != 1 || !strings.Contains(errOut, want) || strings.Count(errOut, "recipe <redacted>") != 3 {
				t.Errorf("%s <probe> with --prefix on a taken name: exit %d, stderr without %q three times", c.flag, code, want)
			}
			if leaked(out + errOut) {
				t.Errorf("%s <probe> with --prefix on a taken name: the output holds the probe or a part of it", c.flag)
			}
			if c.flag != "--method" {
				continue
			}
			// The server refuses the replace, quoting the requested method.
			msg, _ := json.Marshal(fmt.Sprintf("cannot change after create (stored %q, requested %q): create a new flow and delete this one", "signup", probe))
			for _, b := range stored {
				f.On("PUT", "/admin/v1/tenants/acme/flows/"+b.Name, apiErr(http.StatusBadRequest, "VALIDATION_FAILED", "flow spec validation failed",
					`{"field":"method","issue":"immutable","message":`+string(msg)+`}`))
			}
			code, out, errOut = runAdmin(nil, append(args, "--replace")...)
			want = `method: immutable: cannot change after create (stored "signup", requested <redacted>)`
			if code != 1 || strings.Count(errOut, want) != 3 {
				t.Errorf("--method <probe> --replace refused by the server: exit %d, stderr without %q three times", code, want)
			}
			if leaked(out + errOut) {
				t.Errorf("--method <probe> --replace refused by the server: the output holds the probe or a part of it")
			}
		}
	}
}

// TestDiffValue: a member of the comparison prints as its JSON, or as
// <redacted> when it may hold a secret, in the JSON text or in the string
// it encodes.
func TestDiffValue(t *testing.T) {
	for raw, want := range map[string]string{
		`"signup"`:                    `"signup"`,
		`["gpu_renderer","timezone"]`: `["gpu_renderer","timezone"]`,
		`20`:                          `20`,
		`"a@b"`:                       redact.Redacted,
		`"http://h/x"`:                redact.Redacted,
		`"x sgk_y"`:                   redact.Redacted,
		`"@"`:                         redact.Redacted,
		`"sga_"`:                      redact.Redacted,
		`["timezone","a@b"]`:          redact.Redacted,
		// JSON escapes: only the decoded-string check sees these.
		`"\u0040"`:     redact.Redacted,
		`"\u0073ga_x"`: redact.Redacted,
	} {
		if got := diffValue(json.RawMessage(raw)); got != want {
			t.Errorf("diffValue(%s) = %s, want %s", raw, got, want)
		}
	}
}

// TestAdmin_FlowsLifecycle: enable, disable and delete send their routes;
// action PATCHes each flow with ?force=true when asked; a guard refusal is
// reported with a hint and the other flows still go (exit 1).
func TestAdmin_FlowsLifecycle(t *testing.T) {
	f := newFakeAdmin(t)
	for _, n := range []string{"signup-light", "signup-medium"} {
		f.On("PATCH", "/admin/v1/tenants/default/flows/"+n, okData(strings.Replace(flowView, `"signup-medium"`, `"`+n+`"`, 1)))
	}
	f.On("DELETE", "/admin/v1/tenants/default/flows/signup-light", noContent)
	if code, out, _ := runAdmin(nil, "flows", "enable", "signup-light"); code != 0 || out != "enabled flow signup-light\n" {
		t.Errorf("enable: exit %d, %q", code, out)
	}
	if code, out, _ := runAdmin(nil, "flows", "disable", "signup-light"); code != 0 || !strings.HasPrefix(out, "paused flow signup-light") {
		t.Errorf("disable: exit %d, %q", code, out)
	}
	if code, out, _ := runAdmin(nil, "flows", "delete", "signup-light"); code != 0 || !strings.HasPrefix(out, "deleted flow signup-light") {
		t.Errorf("delete: exit %d, %q", code, out)
	}
	if code, out, errOut := runAdmin(nil, "flows", "action", "signup-light", "signup-medium", "block", "--force"); code != 0 ||
		out != "flow signup-light: action block\nflow signup-medium: action block\n" {
		t.Errorf("action --force: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	reqs := f.Requests()
	for i, want := range []struct{ method, path, query, body string }{
		{"PATCH", "/admin/v1/tenants/default/flows/signup-light", "", `{"enabled":true}`},
		{"PATCH", "/admin/v1/tenants/default/flows/signup-light", "", `{"enabled":false}`},
		{"DELETE", "/admin/v1/tenants/default/flows/signup-light", "", ""},
		{"PATCH", "/admin/v1/tenants/default/flows/signup-light", "force=true", `{"action":"block"}`},
		{"PATCH", "/admin/v1/tenants/default/flows/signup-medium", "force=true", `{"action":"block"}`},
	} {
		r := reqs[i]
		if r.Method != want.method || r.Path != want.path || r.Query != want.query || (want.body != "" && !jsonEq(t, r.Body, want.body)) {
			t.Errorf("request %d = %+v, want %+v", i, r, want)
		}
	}

	f.On("PATCH", "/admin/v1/tenants/default/flows/signup-light", apiErr(http.StatusConflict, "GUARD_TRIPPED", "the last run tripped the guard",
		`{"field":"action","issue":"guard_tripped","message":"blocked_fraction 0.3 above 0.2"}`))
	code, out, errOut := runAdmin(nil, "flows", "action", "signup-light", "signup-medium", "block")
	if code != 1 || out != "flow signup-medium: action block\n" || !strings.Contains(errOut, "409 GUARD_TRIPPED") ||
		!strings.Contains(errOut, "action: guard_tripped: blocked_fraction 0.3 above 0.2") || !strings.Contains(errOut, "pass --force") {
		t.Errorf("guard: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if last := f.Requests()[len(f.Requests())-1]; last.Query != "" {
		t.Errorf("without --force the query is %q", last.Query)
	}
}

// previewView builds a preview answer.
func previewView(requestedAt, status, extra string) string {
	return `{"name":"signup-medium","requested_at":"` + requestedAt + `","status":"` + status + `","override":{"conversion_threshold":0.01},"spec":` + flowSpec + extra + `}`
}

const previewResult = `,"result":{"metrics":` + runMetrics + `,"budget_cut":false,"guard":{"tripped":false,"reasons":[],"message":""},` +
	`"candidates_total":12,"candidates":[{"method":"signup","predicates":{"gpu_renderer":{"operator":"equal","value":"SwiftShader"},` +
	`"timezone":{"operator":"in","value":"[\"UTC\"]"}},"description":"mined","support":420,"conversion":0.001}]},"ran_at":"2026-11-02T10:01:00Z"`

// TestAdmin_FlowsPreview: preview sends the --set members as the override;
// --wait polls until the request it made is done and prints the summary;
// --last reads without a request; a newer request or a failed pass is
// exit 1.
func TestAdmin_FlowsPreview(t *testing.T) {
	prev := previewPoll
	previewPoll = time.Millisecond
	t.Cleanup(func() { previewPoll = prev })
	f := newFakeAdmin(t)
	path := "/admin/v1/tenants/default/flows/signup-medium/preview"
	at := "2026-11-02T10:00:00.123456Z"
	f.On("POST", path, created(previewView(at, "pending", "")))
	f.On("GET", path, okData(previewView(at, "pending", "")), okData(previewView(at, "pending", "")), okData(previewView(at, "ok", previewResult)))

	code, out, errOut := runAdmin(nil, "flows", "preview", "signup-medium", "--set", "conversion_threshold=0.01", "--wait")
	if code != 0 {
		t.Fatalf("--wait: exit %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "would mine 12 rules · block 8.3% of signup and signup_verified events · conversion 0.4% → 3.1%\n") ||
		!strings.HasPrefix(out, "preview of flow signup-medium: ok (requested "+at+", ran 2026-11-02T10:01:00Z)\n") ||
		!regexp.MustCompile(`(?m)^420\s+0.1%\s+gpu_renderer equal SwiftShader; timezone in \[UTC\]$`).MatchString(out) {
		t.Errorf("--wait:\n%s", out)
	}
	reqs := f.Requests()
	if len(reqs) != 4 || !jsonEq(t, reqs[0].Body, `{"override":{"conversion_threshold":0.01}}`) {
		t.Errorf("requests %+v", reqs)
	}

	// Without --wait: the request only; --last: the read only.
	if code, out, _ = runAdmin(nil, "flows", "preview", "signup-medium"); code != 0 || !strings.HasPrefix(out, "requested a preview of flow signup-medium") {
		t.Errorf("no wait: exit %d, %q", code, out)
	}
	if r := f.Requests()[4]; r.Body != "{}" {
		t.Errorf("no override sent %q", r.Body)
	}
	if code, out, _ = runAdmin(nil, "flows", "preview", "signup-medium", "--last", "-o", "json"); code != 0 || !jsonEq(t, out, previewView(at, "ok", previewResult)) {
		t.Errorf("--last: exit %d, %s", code, out)
	}
	// The request's hint names the host's binary, or under compose the cli
	// service.
	if code, out, _ = runAdmin(nil, "flows", "preview", "signup-medium"); code != 0 ||
		!strings.Contains(out, "\nread it with: signalgate admin flows preview signup-medium --last (or request with --wait)\n") {
		t.Errorf("no wait, the hint: exit %d, %q", code, out)
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	if code, out, _ = runAdmin(nil, "flows", "preview", "signup-medium"); code != 0 ||
		!strings.Contains(out, "\nread it with: docker compose run --rm cli flows preview signup-medium --last (or request with --wait)\n") {
		t.Errorf("no wait, the hint under compose: exit %d, %q", code, out)
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")
	// With --tenant the hint carries it.
	f.On("POST", "/admin/v1/tenants/acme/flows/signup-medium/preview", created(previewView(at, "pending", "")))
	if code, out, _ = runAdmin(nil, "flows", "preview", "signup-medium", "--tenant", "acme"); code != 0 ||
		!strings.Contains(out, "\nread it with: signalgate admin --tenant acme flows preview signup-medium --last (or request with --wait)\n") {
		t.Errorf("no wait, the hint with --tenant: exit %d, %q", code, out)
	}

	// A newer request replaced ours.
	f.On("GET", path, okData(previewView("2026-11-02T10:05:00Z", "pending", "")))
	if code, _, errOut = runAdmin(nil, "flows", "preview", "signup-medium", "--wait", "--wait-timeout", "2s"); code != 1 || !strings.Contains(errOut, "a newer preview request") {
		t.Errorf("superseded: exit %d, stderr %q", code, errOut)
	}
	// The pass failed: printed, exit 1.
	f.On("GET", path, okData(previewView(at, "error", `,"error":"clickhouse: connection refused","ran_at":"2026-11-02T10:01:00Z"`)))
	if code, out, _ = runAdmin(nil, "flows", "preview", "signup-medium", "--wait", "--wait-timeout", "2s"); code != 1 || !strings.Contains(out, "error: clickhouse: connection refused") {
		t.Errorf("failed pass: exit %d, %q", code, out)
	}
	// Still pending at the deadline.
	f.On("GET", path, okData(previewView(at, "pending", "")))
	if code, _, errOut = runAdmin(nil, "flows", "preview", "signup-medium", "--wait", "--wait-timeout", "5ms"); code != 1 || !strings.Contains(errOut, "still pending after 5ms") {
		t.Errorf("deadline: exit %d, stderr %q", code, errOut)
	}
}

// TestAdmin_Rules: add turns --pred into the API's three predicate shapes;
// allow --like copies a rule's method and predicates as an allow rule that
// outranks it; list sends its filters; rm deletes.
func TestAdmin_Rules(t *testing.T) {
	f := newFakeAdmin(t)
	f.On("POST", "/admin/v1/tenants/default/rules", created(manualRul))
	f.On("GET", "/admin/v1/tenants/default/rules/"+ruleID, okData(autoRule))
	f.On("GET", "/admin/v1/tenants/default/rules", okData(`{"items":[`+autoRule+`],"next_cursor":null}`))
	f.On("DELETE", "/admin/v1/tenants/default/rules/"+ruleID, noContent)

	code, _, errOut := runAdmin(nil, "rules", "add", "--method", "login", "--action", "block", "--description", "known bad", "--priority", "200",
		"--pred", "ip=mask:192.0.2.0/24", "--pred", "timezone=in:UTC,Etc/GMT", "--pred", `languages=in:["en","de"]`, "--pred", "gpu_vendor=missing",
		"--expires-at", "2030-01-01T00:00:00Z")
	if code != 0 {
		t.Fatalf("add: exit %d, stderr %q", code, errOut)
	}
	want := `{"method":"login","action":"block","description":"known bad","priority":200,"expires_at":"2030-01-01T00:00:00Z","predicates":{` +
		`"ip":{"operator":"mask","value":"192.0.2.0/24"},"timezone":{"operator":"in","values":["UTC","Etc/GMT"]},` +
		`"languages":{"operator":"in","values":["en","de"]},"gpu_vendor":{"operator":"missing"}}}`
	if r := f.Only(t); !jsonEq(t, r.Body, want) {
		t.Errorf("add sent %s", r.Body)
	}

	code, out, errOut := runAdmin(nil, "rules", "allow", "--like", ruleID)
	if code != 0 || !strings.Contains(out, "action: allow") {
		t.Fatalf("allow --like: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	reqs := f.Requests()
	want = `{"method":"signup","action":"allow","priority":100,"description":"allow, like rule ` + ruleID + ` of flow signup-medium",` +
		`"predicates":{"gpu_renderer":{"operator":"equal","value":"SwiftShader"},"timezone":{"operator":"in","values":["UTC","Etc/GMT"]}}}`
	if reqs[1].Method != "GET" || reqs[2].Method != "POST" || !jsonEq(t, reqs[2].Body, want) {
		t.Errorf("allow --like sent %+v", reqs[1:])
	}
	// After the new rule, once: it lets the source rule's whole group
	// through, and a rule on one user, above every auto rule, lets one
	// customer through instead.
	note := "the new rule allows the whole group rule " + ruleID + " matched, the farm's bots included,\n" +
		"and it outlives rule " + ruleID + " unless you pass --expires-at. To let one customer through,\n" +
		"allow that user or network instead:\n" +
		"  signalgate admin rules add --method signup --action allow --priority 1001 \\\n" +
		"    --pred user_id=equal:<user id> --description \"known customer\"\n"
	if strings.Count(out, note) != 1 || !strings.HasSuffix(out, note) || strings.Contains(out, "--tenant") {
		t.Errorf("allow --like does not end with the note once, without --tenant: %q", out)
	}
	// A high source priority is outranked by one; --priority and
	// --description win; a source at 1000 cannot be outranked.
	f.On("GET", "/admin/v1/tenants/default/rules/"+ruleID, okData(strings.Replace(autoRule, `"priority":20`, `"priority":500`, 1)))
	runAdmin(nil, "rules", "allow", "--like", ruleID)
	if r := f.Requests()[4]; !strings.Contains(r.Body, `"priority":501`) {
		t.Errorf("above 500: %s", r.Body)
	}
	runAdmin(nil, "rules", "allow", "--like", ruleID, "--priority", "900", "--description", "false positive")
	if r := f.Requests()[6]; !strings.Contains(r.Body, `"priority":900`) || !strings.Contains(r.Body, `"description":"false positive"`) {
		t.Errorf("--priority: %s", r.Body)
	}
	// A source at a flow's maximum (1000) is outranked: a manual rule takes
	// up to 10000. Only a manual rule at 10000 cannot be outranked, and
	// nothing is sent then.
	f.On("GET", "/admin/v1/tenants/default/rules/"+ruleID, okData(strings.Replace(autoRule, `"priority":20`, `"priority":1000`, 1)))
	if code, _, errOut = runAdmin(nil, "rules", "allow", "--like", ruleID); code != 0 {
		t.Errorf("above 1000: exit %d, stderr %q", code, errOut)
	}
	if r := f.Requests()[len(f.Requests())-1]; r.Method != "POST" || !strings.Contains(r.Body, `"priority":1001`) {
		t.Errorf("above 1000: %+v", r)
	}
	f.On("GET", "/admin/v1/tenants/default/rules/"+ruleID, okData(strings.Replace(manualRul, `"priority":100`, `"priority":10000`, 1)))
	n := len(f.Requests())
	if code, _, errOut = runAdmin(nil, "rules", "allow", "--like", ruleID); code != 1 || !strings.Contains(errOut, "no allow rule can outrank it") {
		t.Errorf("priority 10000: exit %d, stderr %q", code, errOut)
	}
	if len(f.Requests()) != n+1 {
		t.Errorf("an allow that cannot outrank was still sent")
	}
	if code, _, errOut = runAdmin(nil, "rules", "add", "--method", "login", "--action", "allow", "--description", "top", "--pred", "ip=equal:192.0.2.1", "--priority", "10000"); code != 0 {
		t.Errorf("--priority 10000: exit %d, stderr %q", code, errOut)
	}
	if r := f.Requests()[len(f.Requests())-1]; !strings.Contains(r.Body, `"priority":10000`) {
		t.Errorf("--priority 10000 sent %s", r.Body)
	}
	// The note's rule also outranks a manual source above every auto rule;
	// under compose it names the cli service; JSON output is the rule alone.
	f.On("GET", "/admin/v1/tenants/default/rules/"+ruleID, okData(strings.Replace(manualRul, `"priority":100`, `"priority":5000`, 1)))
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	code, out, errOut = runAdmin(nil, "rules", "allow", "--like", ruleID)
	if code != 0 || !strings.Contains(out, "\n  docker compose run --rm cli rules add --method signup --action allow --priority 5001 \\\n") {
		t.Errorf("note under compose, source at 5000: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	// With --tenant the note's command carries it, under compose too.
	f.On("GET", "/admin/v1/tenants/acme/rules/"+ruleID, okData(autoRule))
	f.On("POST", "/admin/v1/tenants/acme/rules", created(manualRul))
	code, out, errOut = runAdmin(nil, "rules", "allow", "--like", ruleID, "--tenant", "acme")
	if code != 0 || !strings.Contains(out, "\n  docker compose run --rm cli --tenant acme rules add --method signup --action allow --priority 1001 \\\n") {
		t.Errorf("note under compose with --tenant: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")
	code, out, errOut = runAdmin(nil, "--tenant", "acme", "rules", "allow", "--like", ruleID)
	if code != 0 || !strings.Contains(out, "\n  signalgate admin --tenant acme rules add --method signup --action allow --priority 1001 \\\n") {
		t.Errorf("note with --tenant: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, errOut = runAdmin(nil, "-o", "json", "rules", "allow", "--like", ruleID)
	if code != 0 || !json.Valid([]byte(out)) || strings.Contains(out+errOut, "whole group") {
		t.Errorf("-o json: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	code, out, _ = runAdmin(nil, "rules", "list", "--type", "auto", "--flow", "signup-medium", "--method", "signup", "--active", "true")
	if code != 0 || !regexp.MustCompile(`(?m)^`+ruleID+`\s+auto\s+signup\s+block\s+20\s+true\s+signup-medium\s+gpu_renderer equal SwiftShader; timezone in \[UTC, Etc/GMT\]$`).MatchString(out) {
		t.Errorf("list: exit %d:\n%s", code, out)
	}
	if r := f.Requests()[len(f.Requests())-1]; r.Query != "active=true&flow=signup-medium&method=signup&type=auto" {
		t.Errorf("list query %q", r.Query)
	}
	if code, out, _ = runAdmin(nil, "rules", "rm", ruleID); code != 0 || out != "deleted rule "+ruleID+"\n" {
		t.Errorf("rm: exit %d, %q", code, out)
	}
}

// TestAdmin_ExplainEvaluateExportStatus: explain and evaluate print the
// verdict first; evaluate types --field values by the field table; export
// is JSON on stdout or a new 0600 file; status passes ?tenant= only when
// --tenant is given; an error answer is exit 1 with its code, message and
// request id.
func TestAdmin_ExplainEvaluateExportStatus(t *testing.T) {
	f := newFakeAdmin(t)
	checkID := "019a3b4c-5d6e-7f80-9a1b-2c3d4e5f6a7b"
	explainData := `{"check_id":"` + checkID + `","timestamp":"2026-11-02T10:00:00Z","method":"signup","user_id":"u1","ip":"192.0.2.7",` +
		`"verdict":"block","processing_time_us":120,"matched":[{"rule_id":"` + ruleID + `","rule":` + autoRule + `,"values":{"gpu_renderer":"SwiftShader","timezone":"UTC"}}]}`
	f.On("GET", "/admin/v1/tenants/default/checks/"+checkID, okData(explainData))
	f.On("POST", "/admin/v1/tenants/default/evaluate", okData(`{"action":"allow","matched":[]}`))
	exportData := `{"format":"signalgate-export/v1","exported_at":"2026-11-02T10:00:00Z","tenant":{"id":"default","name":"default","invalid_envelope_action":"dry_run_block"},"flows":[],"rules":[]}`
	f.On("GET", "/admin/v1/tenants/default/export", okData(exportData))

	code, out, _ := runAdmin(nil, "explain", checkID)
	if code != 0 || !strings.HasPrefix(out, "check_id: "+checkID+"\ntimestamp: 2026-11-02T10:00:00Z\nverdict: block\n") ||
		!strings.Contains(out, "matched:\n  - rule:\n") {
		t.Errorf("explain: exit %d:\n%s", code, out)
	}

	code, out, errOut := runAdmin(nil, "evaluate", "--method", "signup", "--user-id", "u1", "--ip", "192.0.2.7",
		"--field", "screen_width=1920", "--field", "device_memory=8", "--field", "cookie_enabled=true", "--field", "timezone=1234",
		"--field", "languages=en,de", "--field", "connection_rtt=50")
	if code != 0 || !strings.HasPrefix(out, "action: allow\n") {
		t.Fatalf("evaluate: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	want := `{"method":"signup","user_id":"u1","ip":"192.0.2.7","fields":{"screen_width":1920,"device_memory":8,"cookie_enabled":true,` +
		`"timezone":"1234","languages":["en","de"],"connection_rtt":50}}`
	if r := f.Requests()[1]; !jsonEq(t, r.Body, want) {
		t.Errorf("evaluate sent %s", r.Body)
	}

	if code, out, _ = runAdmin(nil, "export", "-o", "table"); code != 0 || !jsonEq(t, out, exportData) {
		t.Errorf("export: exit %d, %q", code, out)
	}
	file := filepath.Join(t.TempDir(), "export.json")
	if code, out, errOut = runAdmin(nil, "export", "--out", file); code != 0 || out != "" || !strings.Contains(errOut, "exported tenant default to "+file) {
		t.Errorf("export --out: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the export file: %v %v", info, err)
	}
	if data, _ := os.ReadFile(file); !jsonEq(t, string(data), exportData) {
		t.Errorf("the export file holds %s", data)
	}
	if code, _, errOut = runAdmin(nil, "export", "--out", file); code != 1 || !strings.Contains(errOut, "file exists") {
		t.Errorf("an existing file is never overwritten: exit %d, stderr %q", code, errOut)
	}
	// A key or a URL given as --out: the file error and the success line
	// print it as <redacted>.
	key, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	for _, v := range []string{key, "http://alice:s3cret@h", "http://alice:s3cret:8080"} {
		missing := filepath.Join(outDir, "missing") + "/" + v
		created := filepath.Join(outDir, strings.NewReplacer("/", "_", ":", "_").Replace(v)) + "@"
		for _, c := range []struct {
			path, want string
			code       int
		}{
			{missing, "signalgate admin export: --out: open <redacted>: no such file or directory\n", 1},
			{created, "exported tenant default to <redacted> (", 0},
			{created, "signalgate admin export: --out: open <redacted>: file exists\n", 1},
		} {
			code, out, errOut := runAdmin(nil, "export", "--out", c.path)
			if code != c.code || !strings.Contains(errOut, c.want) {
				t.Errorf("export --out <probe>: exit %d, stderr without %q", code, c.want)
			}
			for _, part := range []string{v, "s3cret", key[4:20], key[20:36]} {
				if strings.Contains(out+errOut, part) {
					t.Errorf("export --out <probe>: the output holds the probe or a part of it")
				}
			}
		}
	}

	f.On("GET", "/admin/v1/tenants/default/checks/"+checkID, apiErr(http.StatusNotFound, "NOT_YET_VISIBLE", "the check is not visible yet; retry in a few seconds"))
	code, out, errOut = runAdmin(nil, "explain", checkID)
	if code != 1 || out != "" || errOut != "signalgate admin explain: GET /admin/v1/tenants/default/checks/"+checkID+
		": 404 NOT_YET_VISIBLE: the check is not visible yet; retry in a few seconds (request_id req-1)\n" {
		t.Errorf("an error answer: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// TestAdmin_StatusAndFields: status sends ?tenant= only for an explicit
// --tenant and prints valkey after replay_fail_open; fields prints the
// table with the ranges.
func TestAdmin_StatusAndFields(t *testing.T) {
	f := newFakeAdmin(t)
	statusData := `{"version":"v0.1.0","uptime_s":12,"time":"2026-11-02T10:00:12Z","ready":true,"checks":{"pg":true,"valkey":true,"clickhouse":null,"migrations_applied":true,"first_rule_sync":true},` +
		`"schema":{"pg_version":1,"ch_version":null,"ch_ttl_days":null},"replay_fail_open":false,"valkey":{"used_memory":1048576,"maxmemory":167772160,"evicted_keys":0},` +
		`"replay":{"max_age_s":300,"clock_skew_s":30,"outer_window_s":600},"sink":{"queue_depth":0,"dropped_total":{"buffer_full":0,"insert_failed":0,"invalid_row":0,"shutdown":0,"closed":0},` +
		`"clickhouse_memory_limit_errors":null,"clickhouse_memory_limit_error_last":null},` +
		`"engine":{"loaded":true,"last_reload_at":"2026-11-02T10:00:00Z","rules_total":0,"partitions":[]},` +
		`"collector":{"version":"0.1.0","previous_version":null,"requests_24h":{"0.1.0":4}},"tenants":[]}`
	f.On("GET", "/admin/v1/status", okData(statusData))
	f.On("GET", "/admin/v1/schema/fields", okData(`{"fields":[{"name":"screen_width","type":"int","column":"screen_width","minable":true,"range":{"min":0,"max":65535}},`+
		`{"name":"timezone","type":"string","column":"timezone","minable":true}],"request_fields":["ip","method","tenant_id","user_id"]}`))
	if code, out, errOut := runAdmin(nil, "status"); code != 0 || !strings.HasPrefix(out, "version: v0.1.0\nready: true\n") ||
		!strings.Contains(out, "\ntime: 2026-11-02T10:00:12Z\n") || !strings.Contains(out, "\nreplay:\n") || !strings.Contains(out, "\ncollector:\n") ||
		!strings.Contains(out, "\nreplay_fail_open: false\nvalkey:\n") || !strings.Contains(out, "maxmemory: 167772160\n") {
		t.Errorf("status: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	runAdmin(nil, "status", "--tenant", "acme")
	if reqs := f.Requests(); reqs[0].Query != "" || reqs[1].Query != "tenant=acme" {
		t.Errorf("status queries %q, %q", reqs[0].Query, reqs[1].Query)
	}
	code, out, _ := runAdmin(nil, "fields")
	if code != 0 || !regexp.MustCompile(`(?m)^screen_width\s+int\s+true\s+0 to 65535$`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^timezone\s+string\s+true\s+-$`).MatchString(out) || !strings.Contains(out, "request fields (rules only): ip, method, tenant_id, user_id") {
		t.Errorf("fields: exit %d:\n%s", code, out)
	}
}

// TestAdmin_NoRedirects: a redirect is an error, never followed with the
// token.
func TestAdmin_NoRedirects(t *testing.T) {
	f := newFakeAdmin(t)
	f.On("GET", "/admin/v1/tenants/acme", fakeAnswer{Status: http.StatusFound, Undocumented: true})
	code, _, errOut := runAdmin(nil, "tenants", "get", "acme")
	if code != 1 || !strings.Contains(errOut, "does not follow redirects") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

// TestFlowNamePattern_IsTheAdminPlanes: the offline flow-name check is the
// flow API's pattern.
func TestFlowNamePattern_IsTheAdminPlanes(t *testing.T) {
	if flowNameRe.String() != admin.FlowNamePattern {
		t.Errorf("flowNameRe %s, admin.FlowNamePattern %s", flowNameRe, admin.FlowNamePattern)
	}
}

// protectBodies is the recipe expanded as protect expands it for otp_send.
func protectBodies(t *testing.T) []recipes.FlowBody {
	t.Helper()
	r, err := recipes.Load(recipes.LightMediumHigh)
	if err != nil {
		t.Fatal(err)
	}
	bodies, err := r.Expand("", "otp_send", "otp_verified")
	if err != nil {
		t.Fatal(err)
	}
	return bodies
}

// withLastRun adds a last run to a flow view: its status, time and, when
// metrics is set, the run's metrics.
func withLastRun(view, status, at string, metrics bool) string {
	extra := `,"last_run_status":"` + status + `","last_run_at":"` + at + `"`
	if metrics {
		extra += `,"last_run_metrics":` + runMetrics
	}
	return strings.TrimSuffix(view, "}") + extra + "}"
}

func live(s *flowspec.FlowSpec) { s.Action = "block" }

// tripLastError is the last_error of a run that tripped the guard, as the
// worker writes it.
const tripLastError = "the mined rules would block 0.3 of the loaded events (3000 of 10000), above max_blocked_fraction 0.2"

// withGuardTripped adds a last run that tripped the blast-radius guard to
// a flow view: guard_tripped, its metrics and tripLastError.
func withGuardTripped(view string) string {
	return strings.TrimSuffix(withLastRun(view, "guard_tripped", "2026-11-02T10:00:00Z", true), "}") +
		`,"last_error":"` + tripLastError + `"}`
}

// flowsPage is the one page of a flow list with these views.
func flowsPage(views ...string) fakeAnswer {
	return okData(`{"items":[` + strings.Join(views, ",") + `],"next_cursor":null}`)
}

// TestAdmin_Protect: protect POSTs exactly Expand's bodies of the
// light-medium-high recipe, in order, and ends with the step's name and
// its next commands, in the form the CLI runs in; the method pair is
// refused as flows apply refuses it.
func TestAdmin_Protect(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	var answers []fakeAnswer
	for _, b := range bodies {
		answers = append(answers, created(storedFlowView(t, "acme", b, nil, true)))
	}
	f.On("POST", "/admin/v1/tenants/acme/flows", answers...)
	protect := []string{"protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme"}
	code, out, errOut := runAdmin(nil, protect...)
	if code != 0 {
		t.Fatalf("protect: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	reqs := f.Requests()
	if len(reqs) != 3 {
		t.Fatalf("%d requests, want 3: %+v", len(reqs), reqs)
	}
	for i, b := range bodies {
		if reqs[i].Method != "POST" || reqs[i].Body != string(b.Body) {
			t.Errorf("flow %d sent %s %s, want POST %s", i, reqs[i].Method, reqs[i].Body, b.Body)
		}
	}
	want := "created flow otp-send-light\ncreated flow otp-send-medium\ncreated flow otp-send-high\n" +
		"step otp-send is protected in shadow mode: its three flows mine rules that answer\n" +
		"dry_run_block and block nothing yet. See what they find with\n" +
		"  signalgate admin --tenant acme protect status otp-send\n" +
		"and take the step live with\n" +
		"  signalgate admin --tenant acme protect live otp-send\n"
	if out != want {
		t.Errorf("protect printed\n%s\nwant\n%s", out, want)
	}

	// Without --tenant the next commands name no tenant: they act on the
	// default one, as the run did.
	f.On("POST", "/admin/v1/tenants/default/flows", answers...)
	code, out, errOut = runAdmin(nil, "protect", "--method", "otp_send", "--target", "otp_verified")
	if code != 0 || !strings.HasSuffix(out, "\n  signalgate admin protect status otp-send\n"+
		"and take the step live with\n  signalgate admin protect live otp-send\n") || strings.Contains(out, "--tenant") {
		t.Errorf("protect without --tenant: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// Under compose the hints name the cli service.
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	f.On("POST", "/admin/v1/tenants/acme/flows", answers...)
	code, out, errOut = runAdmin(nil, protect...)
	want = "created flow otp-send-light\ncreated flow otp-send-medium\ncreated flow otp-send-high\n" +
		"step otp-send is protected in shadow mode: its three flows mine rules that answer\n" +
		"dry_run_block and block nothing yet. See what they find with\n" +
		"  docker compose run --rm cli --tenant acme protect status otp-send\n" +
		"and take the step live with\n" +
		"  docker compose run --rm cli --tenant acme protect live otp-send\n"
	if code != 0 || out != want {
		t.Errorf("protect under compose: exit %d, stderr %q, stdout\n%s\nwant\n%s", code, errOut, out, want)
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")

	// -o json prints the created flows as the server answers them.
	f.On("POST", "/admin/v1/tenants/acme/flows", answers...)
	code, out, _ = runAdmin(nil, append(protect, "-o", "json")...)
	var created []struct {
		Name string `json:"name"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &created) != nil || len(created) != 3 || created[2].Name != "otp-send-high" {
		t.Errorf("protect -o json: exit %d, %s", code, out)
	}

	// A refused flow: the others are still created, exit 1, no hint.
	f.On("POST", "/admin/v1/tenants/acme/flows", answers[0],
		apiErr(http.StatusBadRequest, "VALIDATION_FAILED", "flow spec validation failed", `{"field":"schedule","issue":"out_of_range"}`), answers[2])
	code, out, errOut = runAdmin(nil, protect...)
	if code != 1 || !strings.Contains(errOut, "flow otp-send-medium: POST /admin/v1/tenants/acme/flows: 400 VALIDATION_FAILED") ||
		!strings.Contains(errOut, "1 of 3 flows were not applied") || !strings.Contains(out, "created flow otp-send-high\n") || strings.Contains(out, "step otp-send") {
		t.Errorf("a refused flow: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// --prefix names the step; a method pair that may hold a secret needs it.
	n := len(f.Requests())
	f.On("POST", "/admin/v1/tenants/acme/flows", answers...)
	code, out, _ = runAdmin(nil, "protect", "--prefix", "otp", "--method", "a@b", "--target", "otp_verified", "--tenant", "acme")
	if code != 0 || !strings.Contains(out, "\n  signalgate admin --tenant acme protect live otp\n") || strings.Contains(out, "a@b") {
		t.Errorf("--prefix: exit %d, stdout %q", code, out)
	}
	if reqs := f.Requests()[n:]; len(reqs) != 3 || !strings.Contains(reqs[0].Body, `"name":"otp-light"`) {
		t.Errorf("--prefix sent %+v", reqs)
	}
}

// TestAdmin_ProtectRerunKeepsLive: a re-run of protect on a step whose
// flows went live (or were paused) reports them unchanged with their mode
// and sends no PUT, so it never rolls a live step back; a flow that
// differs in another member fails naming it (and not its mode); --replace
// PUTs the recipe's values with the flow's own action and enabled.
func TestAdmin_ProtectRerunKeepsLive(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	protect := func(extra ...string) (int, string, string) {
		return runAdmin(nil, append([]string{"protect", "--method", "otp_send", "--target", "otp_verified", "--tenant", "acme"}, extra...)...)
	}
	f.On("POST", "/admin/v1/tenants/acme/flows", apiErr(http.StatusConflict, "CONFLICT", "the tenant has a flow named it already"))
	for _, b := range bodies {
		f.On("GET", "/admin/v1/tenants/acme/flows/"+b.Name, okData(storedFlowView(t, "acme", b, live, true)))
	}
	code, out, errOut := protect()
	want := "unchanged flow otp-send-light (live)\nunchanged flow otp-send-medium (live)\nunchanged flow otp-send-high (live)\n" +
		"step otp-send is live: a match of any of its three flows blocks. See what they find with\n" +
		"  signalgate admin --tenant acme protect status otp-send\n" +
		"and take the step back to shadow mode with\n" +
		"  signalgate admin --tenant acme protect shadow otp-send\n"
	if code != 0 || out != want {
		t.Errorf("a re-run of a live step: exit %d, stderr %q, stdout\n%s\nwant\n%s", code, errOut, out, want)
	}
	for _, r := range f.Requests() {
		if r.Method != "POST" && r.Method != "GET" {
			t.Errorf("a re-run of a live step sent %s %s", r.Method, r.Path)
		}
	}

	// A paused flow is unchanged too; the step is then mixed.
	f.On("GET", "/admin/v1/tenants/acme/flows/"+bodies[2].Name, okData(storedFlowView(t, "acme", bodies[2], nil, false)))
	code, out, errOut = protect()
	if code != 0 || !strings.Contains(out, "unchanged flow otp-send-medium (live)\nunchanged flow otp-send-high (paused)\n") ||
		!strings.Contains(out, "step otp-send is protected, and its three flows are not in one mode (mixed). See each one with\n  signalgate admin --tenant acme protect status otp-send\n") {
		t.Errorf("a paused flow: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// Another member differs: a failure that names it and --replace, and
	// not the flow's action.
	medium := bodies[1]
	f.On("GET", "/admin/v1/tenants/acme/flows/"+medium.Name, okData(storedFlowView(t, "acme", medium, func(s *flowspec.FlowSpec) {
		s.Action, s.Priority = "block", 30
	}, true)))
	n := len(f.Requests())
	code, out, errOut = protect()
	if code != 1 || !strings.Contains(errOut, "flow otp-send-medium: the tenant has this flow already, and it differs from the recipe in priority: stored 30, recipe 20: pass --replace to put the recipe's values back (its action and enabled stay") ||
		strings.Contains(errOut, "action:") || !strings.Contains(errOut, "1 of 3 flows were not applied") || strings.Contains(out, "step otp-send") {
		t.Errorf("a differing flow: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for _, r := range f.Requests()[n:] {
		if r.Method == "PUT" {
			t.Errorf("a differing flow without --replace sent %s %s", r.Method, r.Path)
		}
	}

	// --replace keeps the stored action and enabled.
	f.On("PUT", "/admin/v1/tenants/acme/flows/"+medium.Name, okData(storedFlowView(t, "acme", medium, live, true)))
	n = len(f.Requests())
	code, out, errOut = protect("--replace")
	if code != 0 || !strings.Contains(out, "replaced flow otp-send-medium (live)\n") {
		t.Fatalf("--replace: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	var puts, putBodies []string
	for _, r := range f.Requests()[n:] {
		if r.Method == "PUT" {
			puts, putBodies = append(puts, r.Path), append(putBodies, r.Body)
		}
	}
	var body map[string]any
	json.Unmarshal(medium.Body, &body)
	body["enabled"], body["action"] = true, "block"
	wantBody, _ := json.Marshal(body)
	if len(puts) != 1 || puts[0] != "/admin/v1/tenants/acme/flows/"+medium.Name || !jsonEq(t, putBodies[0], string(wantBody)) {
		t.Errorf("--replace sent PUT %v %v, want one PUT of %s", puts, putBodies, wantBody)
	}
}

// TestAdmin_ProtectStatus: without a step, one row per step that has any
// of the recipe's flow names (every page of flows read), with its mode,
// its flows' active rules summed and each flow's last run and age; a step
// with one flow is incomplete. With a step: a row per flow, a line for a
// flow that differs from the recipe in more than its mode, the missing
// flows and the next command. -o json carries the server's views and the
// rule counts; a step with none of its flows is exit 1.
func TestAdmin_ProtectStatus(t *testing.T) {
	prev := protectNow
	protectNow = func() time.Time { return time.Date(2026, 11, 2, 10, 4, 0, 0, time.UTC) }
	t.Cleanup(func() { protectNow = prev })
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	r, _ := recipes.Load(recipes.LightMediumHigh)
	signup, _ := r.Expand("", "signup", "signup_verified")
	light := withLastRun(storedFlowView(t, "acme", bodies[0], nil, true), "ok", "2026-11-02T10:00:00Z", true)
	medium := withLastRun(storedFlowView(t, "acme", bodies[1], func(s *flowspec.FlowSpec) { s.Priority = 30 }, true), "zero_rules", "2026-11-02T09:49:00Z", false)
	high := storedFlowView(t, "acme", bodies[2], nil, true)
	other := strings.Replace(flowView, `"signup-medium"`, `"login-guard"`, 1)
	page := func(next string, items ...string) fakeAnswer {
		cursor := "null"
		if next != "" {
			cursor = `"` + next + `"`
		}
		return okData(`{"items":[` + strings.Join(items, ",") + `],"next_cursor":` + cursor + `}`)
	}
	flowsPath, rulesPath := "/admin/v1/tenants/acme/flows", "/admin/v1/tenants/acme/rules"
	f.On("GET", flowsPath, page("c2", light, other, storedFlowView(t, "acme", signup[0], nil, true)), page("", medium, high))
	f.On("GET", rulesPath, page("", autoRule, autoRule), page("", autoRule), page(""), page("", autoRule, autoRule, autoRule))
	code, out, errOut := runAdmin(nil, "protect", "status", "--tenant", "acme")
	if code != 0 {
		t.Fatalf("status: exit %d, stderr %q", code, errOut)
	}
	for _, re := range []string{
		`^STEP\s+METHOD\s+TARGET\s+MODE\s+RULES\s+LIGHT\s+MEDIUM\s+HIGH$`,
		`^otp-send\s+otp_send\s+otp_verified\s+shadow\s+3\s+ok 4m ago\s+zero_rules 15m ago\s+not run yet$`,
		`^signup\s+signup\s+signup_verified\s+incomplete\s+3\s+not run yet\s+-\s+-$`,
	} {
		if !regexp.MustCompile(`(?m)` + re).MatchString(out) {
			t.Errorf("status lacks %s:\n%s", re, out)
		}
	}
	if strings.Contains(out, "login-guard") || strings.Count(out, "\n") != 3 {
		t.Errorf("status lists more than the two steps:\n%s", out)
	}
	reqs := f.Requests()
	if len(reqs) != 6 || reqs[0].Query != "limit=500" || reqs[1].Query != "cursor=c2&limit=500" {
		t.Fatalf("status requests %+v", reqs)
	}
	for i, flow := range []string{"otp-send-light", "otp-send-medium", "otp-send-high", "signup-light"} {
		if r := reqs[2+i]; r.Path != rulesPath || r.Query != "active=true&flow="+flow+"&limit=500" {
			t.Errorf("rules request %d: %s?%s", i, r.Path, r.Query)
		}
	}

	// One step: its flows, the one that differs, the next command.
	f.On("GET", flowsPath, page("", light, medium, high, other))
	f.On("GET", rulesPath, page("", autoRule, autoRule), page("", autoRule), page(""))
	code, out, errOut = runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	if code != 0 {
		t.Fatalf("status otp-send: exit %d, stderr %q", code, errOut)
	}
	for _, re := range []string{
		`^FLOW\s+ENABLED\s+ACTION\s+LAST_RUN_STATUS\s+LAST_RUN_AT\s+RULES\s+BLOCKED_FRACTION$`,
		`^otp-send-light\s+true\s+dry_run_block\s+ok\s+2026-11-02T10:00:00Z\s+2\s+0.083$`,
		`^otp-send-medium\s+true\s+dry_run_block\s+zero_rules\s+2026-11-02T09:49:00Z\s+1\s+-$`,
		`^otp-send-high\s+true\s+dry_run_block\s+-\s+-\s+0\s+-$`,
	} {
		if !regexp.MustCompile(`(?m)` + re).MatchString(out) {
			t.Errorf("status otp-send lacks %s:\n%s", re, out)
		}
	}
	if !strings.Contains(out, "flow otp-send-medium differs from the recipe in priority: stored 30, recipe 20\n") || strings.Contains(out, "otp-send-light differs") ||
		!strings.HasSuffix(out, "take the step live with\n  signalgate admin --tenant acme protect live otp-send\n") {
		t.Errorf("status otp-send:\n%s", out)
	}

	// A live step names protect shadow; under compose in the cli's form.
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	var lives []string
	for _, b := range bodies {
		lives = append(lives, storedFlowView(t, "acme", b, live, true))
	}
	f.On("GET", flowsPath, page("", lives...))
	f.On("GET", rulesPath, page(""))
	code, out, _ = runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "take the step back to shadow mode with\n  docker compose run --rm cli --tenant acme protect shadow otp-send\n") {
		t.Errorf("status of a live step: exit %d:\n%s", code, out)
	}
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")

	// A mixed step with a paused flow: the paused line and both next
	// commands carry --tenant; without --tenant they name no tenant.
	mixedStep := func(tenant string) []string {
		return []string{storedFlowView(t, tenant, bodies[0], live, true), storedFlowView(t, tenant, bodies[1], nil, true),
			storedFlowView(t, tenant, bodies[2], nil, false)}
	}
	mixedNext := "these flows are paused (enabled false); start one with\n  signalgate admin --tenant acme flows enable <name>   (otp-send-high)\n" +
		"its flows are not in one mode: take the step live with\n  signalgate admin --tenant acme protect live otp-send\n" +
		"or back to shadow mode with\n  signalgate admin --tenant acme protect shadow otp-send\n"
	f.On("GET", flowsPath, page("", mixedStep("acme")...))
	f.On("GET", rulesPath, page(""))
	code, out, _ = runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, mixedNext) {
		t.Errorf("status of a mixed step with --tenant: exit %d:\n%s", code, out)
	}
	f.On("GET", "/admin/v1/tenants/default/flows", page("", mixedStep("default")...))
	f.On("GET", "/admin/v1/tenants/default/rules", page(""))
	code, out, _ = runAdmin(nil, "protect", "status", "otp-send")
	if code != 0 || !strings.HasSuffix(out, strings.ReplaceAll(mixedNext, " --tenant acme", "")) || strings.Contains(out, "--tenant") {
		t.Errorf("status of a mixed step without --tenant: exit %d:\n%s", code, out)
	}

	// -o json: the server's views with their active rules.
	f.On("GET", flowsPath, page("", light, medium, high))
	f.On("GET", rulesPath, page("", autoRule, autoRule), page("", autoRule), page(""))
	code, out, _ = runAdmin(nil, "-o", "json", "protect", "status", "otp-send", "--tenant", "acme")
	var st struct {
		Step  string `json:"step"`
		Mode  string `json:"mode"`
		Rules int    `json:"rules"`
		Flows []struct {
			Flow struct {
				Name string `json:"name"`
			} `json:"flow"`
			ActiveRules int `json:"active_rules"`
		} `json:"flows"`
		Missing []string `json:"missing"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &st) != nil || st.Step != "otp-send" || st.Mode != "shadow" || st.Rules != 3 ||
		len(st.Flows) != 3 || st.Flows[0].Flow.Name != "otp-send-light" || st.Flows[0].ActiveRules != 2 || st.Missing == nil || len(st.Missing) != 0 {
		t.Errorf("status -o json: exit %d, %s", code, out)
	}

	// An incomplete step names its missing flows.
	f.On("GET", flowsPath, page("", storedFlowView(t, "acme", signup[0], nil, true)))
	f.On("GET", rulesPath, page(""))
	code, out, _ = runAdmin(nil, "protect", "status", "signup", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "\nstep signup is incomplete: no flow signup-medium or signup-high (protect --method … --target …)\n") {
		t.Errorf("status of an incomplete step: exit %d:\n%s", code, out)
	}

	// A step with none of its flows.
	n := len(f.Requests())
	code, out, errOut = runAdmin(nil, "protect", "status", "checkout", "--tenant", "acme")
	if code != 1 || out != "" || !strings.Contains(errOut,
		"step checkout is not protected: no flow checkout-light, checkout-medium or checkout-high (protect --method … --target …)") {
		t.Errorf("a step that is not protected: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if reqs := f.Requests()[n:]; len(reqs) != 1 || reqs[0].Path != flowsPath {
		t.Errorf("a step that is not protected sent %+v", reqs)
	}
}

// TestAdmin_ProtectLiveAndShadow: live reads the step's flows (every page
// of the list, as protect status does) and, none of them tripped, live
// and shadow PATCH the action of the step's three flows, every flow tried,
// and end with the step's mode as the answers show it (a paused flow
// named, with how to start it); --force reads nothing first and sends
// ?force=true. A guard that trips after the check prints flows action's
// hint with --force, and the flows switched before and after it with
// protect shadow; a missing flow is a failure.
func TestAdmin_ProtectLiveAndShadow(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	var shadows []string
	for _, b := range bodies {
		f.On("PATCH", "/admin/v1/tenants/acme/flows/"+b.Name, okData(storedFlowView(t, "acme", b, live, true)))
		shadows = append(shadows, storedFlowView(t, "acme", b, nil, true))
	}
	f.On("GET", "/admin/v1/tenants/acme/flows", flowsPage(shadows...))
	code, out, errOut := runAdmin(nil, "protect", "live", "otp-send", "--tenant", "acme")
	if code != 0 || out != "flow otp-send-light: action block\nflow otp-send-medium: action block\nflow otp-send-high: action block\n"+
		"step otp-send is live: a match of any of its three flows blocks\n" {
		t.Errorf("live: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, errOut = runAdmin(nil, "protect", "shadow", "otp-send", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "flow otp-send-high: action dry_run_block\nstep otp-send is back in shadow mode\n") {
		t.Errorf("shadow: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, _, errOut = runAdmin(nil, "protect", "live", "otp-send", "--force", "--tenant", "acme")
	if code != 0 {
		t.Errorf("live --force: exit %d, stderr %q", code, errOut)
	}
	reqs := f.Requests()
	if len(reqs) != 10 || reqs[0].Method != "GET" || reqs[0].Path != "/admin/v1/tenants/acme/flows" || reqs[0].Query != "limit=500" {
		t.Fatalf("%d requests, want the flows read and 9 PATCHes: %+v", len(reqs), reqs)
	}
	for i, r := range reqs[1:] {
		b := bodies[i%3]
		action, query := "block", ""
		if i/3 == 1 {
			action = "dry_run_block"
		}
		if i/3 == 2 {
			query = "force=true"
		}
		if r.Method != "PATCH" || r.Path != "/admin/v1/tenants/acme/flows/"+b.Name || r.Query != query || !jsonEq(t, r.Body, `{"action":"`+action+`"}`) {
			t.Errorf("request %d: %+v, want PATCH %s ?%s action %s", i, r, b.Name, query, action)
		}
	}

	// A paused flow mines no new rules, so the step is not live: the
	// closing lines follow the PATCH answers, name the paused flow, say
	// that the rules it has left answer block until the worker deletes
	// them or they expire, and how to start it (with the --tenant given);
	// the exit status is 0.
	acmeFlow := "/admin/v1/tenants/acme/flows/"
	f.On("PATCH", acmeFlow+bodies[2].Name, okData(storedFlowView(t, "acme", bodies[2], live, false)))
	code, out, errOut = runAdmin(nil, "protect", "live", "otp-send", "--tenant", "acme")
	want := "flow otp-send-light: action block\nflow otp-send-medium: action block\nflow otp-send-high: action block\n" +
		"step otp-send's flows are set to block, but otp-send-high is paused (enabled false):\n" +
		"it mines no new rules, and any rules it has left answer block\n" +
		"until the worker deletes them or they expire\n" +
		"these flows are paused (enabled false); start one with\n  signalgate admin --tenant acme flows enable <name>   (otp-send-high)\n"
	if code != 0 || out != want {
		t.Errorf("live, one flow paused: exit %d, stderr %q, stdout\n%s\nwant\n%s", code, errOut, out, want)
	}
	// Shadow says the same of its paused flow: the step is not in shadow
	// mode while a flow is paused.
	f.On("PATCH", acmeFlow+bodies[2].Name, okData(storedFlowView(t, "acme", bodies[2], nil, false)))
	code, out, errOut = runAdmin(nil, "protect", "shadow", "otp-send", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "flow otp-send-high: action dry_run_block\n"+
		"step otp-send's flows are set to dry_run_block, but otp-send-high is paused (enabled false):\n"+
		"it mines no new rules, and any rules it has left answer dry_run_block\n"+
		"until the worker deletes them or they expire\n"+
		"these flows are paused (enabled false); start one with\n  signalgate admin --tenant acme flows enable <name>   (otp-send-high)\n") ||
		strings.Contains(out, "back in shadow mode") {
		t.Errorf("shadow, one flow paused: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	// Every flow paused, without --tenant: the hint names protect resume in
	// place of flows enable, and no tenant.
	var defaults []string
	for _, b := range bodies {
		f.On("PATCH", "/admin/v1/tenants/default/flows/"+b.Name, okData(storedFlowView(t, "default", b, live, false)))
		defaults = append(defaults, storedFlowView(t, "default", b, nil, false))
	}
	f.On("GET", "/admin/v1/tenants/default/flows", flowsPage(defaults...))
	code, out, errOut = runAdmin(nil, "protect", "live", "otp-send")
	if code != 0 || !strings.HasSuffix(out, "flow otp-send-high: action block\n"+
		"step otp-send's flows are set to block, but otp-send-light, otp-send-medium and otp-send-high are paused (enabled false):\n"+
		"they mine no new rules, and any rules they have left answer block\n"+
		"until the worker deletes them or they expire\n"+
		"these flows are paused (enabled false); resume the step with\n  signalgate admin protect resume otp-send\n") ||
		strings.Contains(out, "--tenant") || strings.Contains(out, "is live") || strings.Contains(out, "flows enable") {
		t.Errorf("live, every flow paused: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	f.On("PATCH", acmeFlow+bodies[2].Name, okData(storedFlowView(t, "acme", bodies[2], live, true)))

	// A guard that trips after the check (the flows read untripped, the
	// PATCH refused): the hint, the others still go, and the flows that
	// were switched are named with protect shadow, which undoes them; exit
	// 1.
	f.On("PATCH", "/admin/v1/tenants/acme/flows/otp-send-medium", apiErr(http.StatusConflict, "GUARD_TRIPPED", "the last run tripped the guard",
		`{"field":"action","issue":"guard_tripped","message":"blocked_fraction 0.3 above 0.2"}`))
	n := len(f.Requests())
	code, out, errOut = runAdmin(nil, "protect", "live", "otp-send", "--tenant", "acme")
	if code != 1 || out != "flow otp-send-light: action block\nflow otp-send-high: action block\n" ||
		!strings.Contains(errOut, "flow otp-send-medium: PATCH /admin/v1/tenants/acme/flows/otp-send-medium: 409 GUARD_TRIPPED") ||
		!strings.Contains(errOut, "the last run of otp-send-medium tripped the blast-radius guard; preview the flow, or pass --force to go live anyway") ||
		!strings.HasSuffix(errOut, "\nsignalgate admin protect live: only otp-send-light and otp-send-high were switched to block; "+
			"take the step back to shadow mode with\n  signalgate admin --tenant acme protect shadow otp-send\n") {
		t.Errorf("a tripped guard: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if len(f.Requests())-n != 4 {
		t.Errorf("a tripped guard: %d requests, want the flows read and 3 PATCHes", len(f.Requests())-n)
	}
	// One flow switched: it alone is named.
	f.On("PATCH", "/admin/v1/tenants/acme/flows/otp-send-high", apiErr(http.StatusNotFound, "NOT_FOUND", "no such flow"))
	code, _, errOut = runAdmin(nil, "protect", "live", "otp-send", "--tenant", "acme")
	if code != 1 || !strings.HasSuffix(errOut, "\nsignalgate admin protect live: only otp-send-light was switched to block; "+
		"take the step back to shadow mode with\n  signalgate admin --tenant acme protect shadow otp-send\n") {
		t.Errorf("one flow switched: exit %d, stderr %q", code, errOut)
	}
	// None switched: nothing to undo.
	f.On("PATCH", "/admin/v1/tenants/acme/flows/otp-send-light", apiErr(http.StatusNotFound, "NOT_FOUND", "no such flow"))
	code, out, errOut = runAdmin(nil, "protect", "live", "otp-send", "--tenant", "acme")
	if code != 1 || out != "" || strings.Contains(errOut, "switched") || strings.Contains(errOut, "protect shadow") {
		t.Errorf("no flow switched: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	f.On("PATCH", "/admin/v1/tenants/acme/flows/otp-send-light", okData(storedFlowView(t, "acme", bodies[0], nil, true)))
	f.On("PATCH", "/admin/v1/tenants/acme/flows/otp-send-high", okData(storedFlowView(t, "acme", bodies[2], nil, true)))

	// A flow the step lacks: shadow is unchanged, every flow tried, and
	// it names no flows switched.
	f.On("PATCH", "/admin/v1/tenants/acme/flows/otp-send-medium", apiErr(http.StatusNotFound, "NOT_FOUND", "no such flow"))
	code, out, errOut = runAdmin(nil, "protect", "shadow", "otp-send", "--tenant", "acme")
	if code != 1 || strings.Contains(out, "back in shadow mode") || !strings.Contains(errOut, "flow otp-send-medium: PATCH /admin/v1/tenants/acme/flows/otp-send-medium: 404 NOT_FOUND") ||
		strings.Contains(errOut, "switched") {
		t.Errorf("a missing flow: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// TestAdmin_ProtectLiveGuardTripped: without --force, protect live reads
// the step's flows first (every page of the list), and when the last run
// of any of them tripped the guard it sends no PATCH: it names each such
// flow with its last_error, says no flow was switched and gives the two
// ways on, a preview of each flow and protect live --force, in the form
// the CLI runs in, and exits 1. --force skips the check; protect shadow
// never reads first.
func TestAdmin_ProtectLiveGuardTripped(t *testing.T) {
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	flowsPath := "/admin/v1/tenants/acme/flows"
	for _, b := range bodies {
		f.On("PATCH", flowsPath+"/"+b.Name, okData(storedFlowView(t, "acme", b, live, true)))
	}
	light := withLastRun(storedFlowView(t, "acme", bodies[0], nil, true), "ok", "2026-11-02T10:00:00Z", true)
	medium := storedFlowView(t, "acme", bodies[1], nil, true)
	high := withGuardTripped(storedFlowView(t, "acme", bodies[2], nil, true))
	other := strings.Replace(flowView, `"signup-medium"`, `"login-guard"`, 1)
	// The flow list in two pages, the tripped flow on the second.
	twoPages := []fakeAnswer{okData(`{"items":[` + light + `,` + other + `],"next_cursor":"c1"}`), flowsPage(medium, high)}
	f.On("GET", flowsPath, twoPages...)
	noPatch := func(what string, from int) {
		t.Helper()
		for _, r := range f.Requests()[from:] {
			if r.Method != "GET" || !strings.HasSuffix(r.Path, "/flows") {
				t.Errorf("%s sent %s %s", what, r.Method, r.Path)
			}
		}
	}

	code, out, errOut := runAdmin(nil, "protect", "live", "otp-send", "--tenant", "acme")
	want := "signalgate admin protect live: flow otp-send-high: its last run tripped the blast-radius guard: " + tripLastError + "\n" +
		"signalgate admin protect live: no flow was switched; preview the flow with\n" +
		"  signalgate admin --tenant acme flows preview otp-send-high --wait\n" +
		"or take the step live anyway with\n" +
		"  signalgate admin --tenant acme protect live otp-send --force\n"
	if code != 1 || out != "" || errOut != want {
		t.Errorf("a tripped flow: exit %d, stdout %q, stderr\n%s\nwant\n%s", code, out, errOut, want)
	}
	if reqs := f.Requests(); len(reqs) != 2 || reqs[0].Query != "limit=500" || reqs[1].Query != "cursor=c1&limit=500" {
		t.Errorf("a tripped flow sent %+v, want the flows read alone, both pages", reqs)
	}
	noPatch("a tripped flow", 0)

	// Two tripped flows, under compose and without --tenant: each is named,
	// each has its preview, and the commands are the cli service's.
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	var defaults []string
	for _, b := range bodies {
		defaults = append(defaults, storedFlowView(t, "default", b, nil, true))
	}
	defaults[0], defaults[2] = withGuardTripped(defaults[0]), withGuardTripped(defaults[2])
	f.On("GET", "/admin/v1/tenants/default/flows", flowsPage(defaults...))
	n := len(f.Requests())
	code, out, errOut = runAdmin(nil, "protect", "live", "otp-send")
	want = "signalgate admin protect live: flow otp-send-light: its last run tripped the blast-radius guard: " + tripLastError + "\n" +
		"signalgate admin protect live: flow otp-send-high: its last run tripped the blast-radius guard: " + tripLastError + "\n" +
		"signalgate admin protect live: no flow was switched; preview the flows with\n" +
		"  docker compose run --rm cli flows preview otp-send-light --wait\n" +
		"  docker compose run --rm cli flows preview otp-send-high --wait\n" +
		"or take the step live anyway with\n" +
		"  docker compose run --rm cli protect live otp-send --force\n"
	if code != 1 || out != "" || errOut != want {
		t.Errorf("two tripped flows under compose: exit %d, stdout %q, stderr\n%s\nwant\n%s", code, out, errOut, want)
	}
	noPatch("two tripped flows", n)
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")

	// -o json: the same refusal, nothing on stdout.
	f.On("GET", flowsPath, twoPages...)
	n = len(f.Requests())
	code, out, errOut = runAdmin(nil, "-o", "json", "protect", "live", "otp-send", "--tenant", "acme")
	if code != 1 || out != "" || !strings.Contains(errOut, "no flow was switched") {
		t.Errorf("a tripped flow, -o json: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	noPatch("a tripped flow with -o json", n)

	// --force reads nothing first and PATCHes all three with ?force=true.
	n = len(f.Requests())
	code, out, errOut = runAdmin(nil, "protect", "live", "otp-send", "--force", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "step otp-send is live: a match of any of its three flows blocks\n") || errOut != "" {
		t.Errorf("--force: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	reqs := f.Requests()[n:]
	if len(reqs) != 3 {
		t.Fatalf("--force sent %+v, want 3 PATCHes", reqs)
	}
	for i, r := range reqs {
		if r.Method != "PATCH" || r.Path != flowsPath+"/"+bodies[i].Name || r.Query != "force=true" || !jsonEq(t, r.Body, `{"action":"block"}`) {
			t.Errorf("--force request %d: %+v", i, r)
		}
	}

	// protect shadow is never refused: it reads nothing and PATCHes all
	// three.
	for _, b := range bodies {
		f.On("PATCH", flowsPath+"/"+b.Name, okData(storedFlowView(t, "acme", b, nil, true)))
	}
	n = len(f.Requests())
	code, out, errOut = runAdmin(nil, "protect", "shadow", "otp-send", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "step otp-send is back in shadow mode\n") || errOut != "" {
		t.Errorf("shadow: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if reqs := f.Requests()[n:]; len(reqs) != 3 || reqs[0].Method != "PATCH" || reqs[0].Query != "" {
		t.Errorf("shadow sent %+v, want 3 PATCHes", reqs)
	}

	// The read fails: nothing is switched, exit 1.
	f.On("GET", flowsPath, apiErr(http.StatusInternalServerError, "INTERNAL_ERROR", "the store is down"))
	n = len(f.Requests())
	code, out, errOut = runAdmin(nil, "protect", "live", "otp-send", "--tenant", "acme")
	if code != 1 || out != "" || !strings.Contains(errOut, "signalgate admin protect live: GET /admin/v1/tenants/acme/flows: 500 INTERNAL_ERROR") {
		t.Errorf("a failed read: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	noPatch("a failed read", n)
}

// TestAdmin_ProtectStatusGuardTripped: when a flow of a step in shadow or
// mixed mode tripped the guard on its last run, protect status names the
// flow and its last_error and gives the two ways on, a preview of the
// flow or protect live --force, in place of a plain protect live, below
// one step's flows and below the steps table; a mixed step keeps protect
// shadow, and a live step's advice is unchanged (below the table, a live
// step with a tripped flow adds nothing). -o json keeps its shape.
func TestAdmin_ProtectStatusGuardTripped(t *testing.T) {
	prev := protectNow
	protectNow = func() time.Time { return time.Date(2026, 11, 2, 10, 4, 0, 0, time.UTC) }
	t.Cleanup(func() { protectNow = prev })
	f := newFakeAdmin(t)
	bodies := protectBodies(t)
	flowsPath, rulesPath := "/admin/v1/tenants/acme/flows", "/admin/v1/tenants/acme/rules"
	f.On("GET", rulesPath, flowsPage())
	views := func(mutate [3]func(*flowspec.FlowSpec), tripped ...int) []string {
		var out []string
		for i, b := range bodies {
			v := storedFlowView(t, "acme", b, mutate[i], true)
			for _, j := range tripped {
				if i == j {
					v = withGuardTripped(v)
				}
			}
			out = append(out, v)
		}
		return out
	}
	guard := "flow otp-send-high: its last run tripped the blast-radius guard: " + tripLastError + "\n"
	waysOn := "  signalgate admin --tenant acme flows preview otp-send-high --wait\n" +
		"or take the step live anyway with\n" +
		"  signalgate admin --tenant acme protect live otp-send --force\n"

	// Shadow mode, the high flow tripped.
	f.On("GET", flowsPath, flowsPage(views([3]func(*flowspec.FlowSpec){}, 2)...))
	code, out, errOut := runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	want := guard + "so protect live otp-send is refused; preview the flow with\n" + waysOn
	if code != 0 || !strings.HasSuffix(out, "\n"+want) || strings.Contains(out, "take the step live with") {
		t.Errorf("status of a shadow step with a tripped flow: exit %d, stderr %q, stdout\n%s\nwant the end\n%s", code, errOut, out, want)
	}
	if !regexp.MustCompile(`(?m)^otp-send-high\s+true\s+dry_run_block\s+guard_tripped\s+2026-11-02T10:00:00Z\s+0\s+0.083$`).MatchString(out) {
		t.Errorf("status of a shadow step with a tripped flow lacks its row:\n%s", out)
	}

	// Mixed (light and medium live, high tripped in shadow mode, as a
	// protect live refused on the high flow leaves it): the guard, the two
	// ways on and protect shadow.
	f.On("GET", flowsPath, flowsPage(views([3]func(*flowspec.FlowSpec){live, live, nil}, 2)...))
	code, out, errOut = runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	want = guard + "its flows are not in one mode, and protect live otp-send is refused; preview the flow with\n" + waysOn +
		"or back to shadow mode with\n  signalgate admin --tenant acme protect shadow otp-send\n"
	if code != 0 || !strings.HasSuffix(out, "\n"+want) || strings.Contains(out, "take the step live with") {
		t.Errorf("status of a mixed step with a tripped flow: exit %d, stderr %q, stdout\n%s\nwant the end\n%s", code, errOut, out, want)
	}

	// Live: the advice is protect shadow, as without a trip.
	f.On("GET", flowsPath, flowsPage(views([3]func(*flowspec.FlowSpec){live, live, live}, 2)...))
	code, out, _ = runAdmin(nil, "protect", "status", "otp-send", "--tenant", "acme")
	if code != 0 || !strings.HasSuffix(out, "\ntake the step back to shadow mode with\n  signalgate admin --tenant acme protect shadow otp-send\n") ||
		strings.Contains(out, "blast-radius guard") {
		t.Errorf("status of a live step with a tripped flow: exit %d:\n%s", code, out)
	}

	// The steps table: the rows, then the guard and the two ways on of the
	// step in shadow mode with a tripped flow, and nothing else; a step
	// without one adds nothing, and nor does a live step with one (login,
	// its medium flow tripped).
	r, _ := recipes.Load(recipes.LightMediumHigh)
	signup, _ := r.Expand("", "signup", "signup_verified")
	login, _ := r.Expand("", "login", "login_verified")
	var others []string
	for _, b := range signup {
		others = append(others, storedFlowView(t, "acme", b, nil, true))
	}
	for i, b := range login {
		v := storedFlowView(t, "acme", b, live, true)
		if i == 1 {
			v = withGuardTripped(v)
		}
		others = append(others, v)
	}
	f.On("GET", flowsPath, flowsPage(append(views([3]func(*flowspec.FlowSpec){}, 2), others...)...))
	code, out, errOut = runAdmin(nil, "protect", "status", "--tenant", "acme")
	want = guard + "so protect live otp-send is refused; preview the flow with\n" + waysOn
	// The header and three rows, then otp-send's lines alone.
	if lines := strings.SplitAfterN(out, "\n", 5); code != 0 || len(lines) != 5 || lines[4] != want ||
		strings.Contains(out, "signup-") || strings.Contains(out, "login-") ||
		!regexp.MustCompile(`(?m)^login\s+login\s+login_verified\s+live\s+0\s+not run yet\s+guard_tripped 4m ago\s+not run yet$`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^otp-send\s+otp_send\s+otp_verified\s+shadow\s+0\s+not run yet\s+not run yet\s+guard_tripped 4m ago$`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^signup\s+signup\s+signup_verified\s+shadow\s+0\s+not run yet\s+not run yet\s+not run yet$`).MatchString(out) {
		t.Errorf("the steps table with tripped flows: exit %d, stderr %q, stdout\n%s\nwant after the rows\n%s", code, errOut, out, want)
	}

	// -o json: the same members as without a trip, the views as served.
	for _, args := range [][]string{{"protect", "status", "otp-send"}, {"protect", "status"}} {
		f.On("GET", flowsPath, flowsPage(views([3]func(*flowspec.FlowSpec){live, live, nil}, 2)...))
		code, out, _ = runAdmin(nil, append([]string{"-o", "json", "--tenant", "acme"}, args...)...)
		var doc any
		if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || strings.Contains(out, "refused") {
			t.Fatalf("%v -o json: exit %d, %s", args, code, out)
		}
		step, _ := doc.(map[string]any)
		if items, ok := step["items"].([]any); ok && len(items) == 1 {
			step, _ = items[0].(map[string]any)
		}
		var keys []string
		for k := range step {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if strings.Join(keys, " ") != "flows missing mode rules settings step" || step["mode"] != "mixed" || fmt.Sprint(step["settings"]) != "map[]" ||
			!strings.Contains(out, `"last_error": "`+tripLastError+`"`) {
			t.Errorf("%v -o json: members %v:\n%s", args, keys, out)
		}
	}
}

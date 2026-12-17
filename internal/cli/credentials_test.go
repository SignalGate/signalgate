package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/bootstrap"
	"github.com/SignalGate/signalgate/internal/core/credential"
)

// writeCredentials writes a credentials file as bootstrap init does and
// points SIGNALGATE_CREDENTIALS_FILE at it.
func writeCredentials(t *testing.T) (path string, c bootstrap.Credentials) {
	t.Helper()
	c = bootstrap.Credentials{
		BaseURL: "http://localhost:8080", AdminURL: "http://127.0.0.1:8081", TenantID: "default",
		APIKey: credential.Example(credential.APIKey), CollectorConfig: "sgc1_eyJ2IjoxfQ",
	}
	data, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, data, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", path)
	return path, c
}

// TestCredentials_ShowSendsNothing: `admin credentials show` prints the
// record (-o json: the file's record; table: the five members in order)
// without reading the admin token or sending a request: the fake admin
// plane receives nothing, and a token that is not even well-formed is
// ignored.
func TestCredentials_ShowSendsNothing(t *testing.T) {
	f := newFakeAdmin(t)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", "not-a-token")
	path, c := writeCredentials(t)
	data, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runAdmin(nil, "credentials", "show", "-o", "json")
	if code != 0 || errOut != "" {
		t.Fatalf("show -o json: exit %d, stderr %q", code, errOut)
	}
	if out != string(data) {
		t.Errorf("show -o json printed %q, want the record %q", out, data)
	}

	code, out, errOut = runAdmin(nil, "--admin-url", f.URL(), "credentials", "show")
	if code != 0 || errOut != "" {
		t.Fatalf("show: exit %d, stderr %q", code, errOut)
	}
	want := "base_url: http://localhost:8080\nadmin_url: http://127.0.0.1:8081\ntenant_id: default\napi_key: " +
		c.APIKey + "\ncollector_config: sgc1_eyJ2IjoxfQ\n"
	if out != want {
		t.Errorf("show printed\n%s\nwant\n%s", out, want)
	}
	if reqs := f.Requests(); len(reqs) != 0 {
		t.Errorf("credentials show sent %d requests: %+v", len(reqs), reqs)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("show changed the file: %v", err)
	}
}

// TestCredentials_Forget: `admin credentials forget` deletes the file and
// says init will not write it again and that the key stays valid; a second
// forget has nothing to do (exit 0); show then exits 1 and says how to get
// a key. Neither reads the token or sends a request.
func TestCredentials_Forget(t *testing.T) {
	f := newFakeAdmin(t)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", "")
	path, _ := writeCredentials(t)

	code, out, errOut := runAdmin(nil, "credentials", "forget")
	if code != 0 || errOut != "" {
		t.Fatalf("forget: exit %d, stderr %q", code, errOut)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
	for _, s := range []string{"removed " + path, "does not come back", "stays valid until you revoke it (signalgate admin api-keys list, then api-keys revoke <id>)"} {
		if !strings.Contains(out, s) {
			t.Errorf("forget printed %q, want %q in it", out, s)
		}
	}

	code, out, errOut = runAdmin(nil, "credentials", "forget")
	if code != 0 || errOut != "" || !strings.Contains(out, "nothing to forget") {
		t.Errorf("forget again: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, errOut = runAdmin(nil, "credentials", "show")
	if code != 1 || out != "" || !strings.Contains(errOut, "no credentials file at "+path) ||
		!strings.Contains(errOut, "create an API key with signalgate admin api-keys create --name NAME") {
		t.Errorf("show without the file: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if reqs := f.Requests(); len(reqs) != 0 {
		t.Errorf("credentials forget sent %d requests: %+v", len(reqs), reqs)
	}
}

// TestCredentials_HintsUnderCompose: with SIGNALGATE_CLI_COMMAND set, as
// compose sets it for the cli service, forget and show name the API key
// commands in that form.
func TestCredentials_HintsUnderCompose(t *testing.T) {
	newFakeAdmin(t)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", "")
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	writeCredentials(t)

	code, out, errOut := runAdmin(nil, "credentials", "forget")
	if code != 0 || !strings.Contains(out, "stays valid until you revoke it (docker compose run --rm cli api-keys list, then api-keys revoke <id>)") ||
		strings.Contains(out, "signalgate admin") {
		t.Errorf("forget: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, errOut = runAdmin(nil, "credentials", "show")
	if code != 1 || !strings.Contains(errOut, "create an API key with docker compose run --rm cli api-keys create --name NAME") ||
		strings.Contains(errOut, "signalgate admin api-keys") {
		t.Errorf("show without the file: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// TestCredentials_UsageErrors: a missing subcommand, an extra argument, a
// bad --output and a malformed file are refused; the file's content is
// never echoed.
func TestCredentials_UsageErrors(t *testing.T) {
	newFakeAdmin(t)
	path, _ := writeCredentials(t)
	for _, args := range [][]string{
		{"credentials"}, {"credentials", "show", "extra"}, {"credentials", "forget", "extra"},
		{"credentials", "show", "-o", "yaml"}, {"credentials", "list"},
	} {
		if code, out, _ := runAdmin(nil, args...); code != 2 || out != "" {
			t.Errorf("%v: exit %d, stdout %q; want 2", args, code, out)
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"api_key":"secret-text"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runAdmin(nil, "credentials", "show")
	if code != 1 || !strings.Contains(errOut, "is not a credentials file") || strings.Contains(errOut, "secret-text") {
		t.Errorf("a malformed file: exit %d, stderr %q", code, errOut)
	}
}

// TestAdminUsage_ListsCredentials: the usage names both commands.
func TestAdminUsage_ListsCredentials(t *testing.T) {
	for _, s := range []string{"credentials show", "credentials forget", "SIGNALGATE_CREDENTIALS_FILE"} {
		if !strings.Contains(AdminUsage, s) {
			t.Errorf("AdminUsage lacks %q", s)
		}
	}
}

// TestCredentials_ShowRefusesANullMember: a credentials file whose member
// is null (or any other value that is not a string) is not a credentials
// file: `credentials show` prints nothing on stdout and exits 1, naming
// the member, in both output formats.
func TestCredentials_ShowRefusesANullMember(t *testing.T) {
	newFakeAdmin(t)
	path := filepath.Join(t.TempDir(), "credentials.json")
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", path)
	for member, text := range map[string]string{
		"api_key":  `{"base_url":"a","admin_url":"b","tenant_id":"c","api_key":null,"collector_config":"e"}`,
		"base_url": `{"base_url":null,"admin_url":"b","tenant_id":"c","api_key":"d","collector_config":"e"}`,
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"credentials", "show"}, {"credentials", "show", "-o", "json"}} {
			code, out, errOut := runAdmin(nil, args...)
			if code != 1 || out != "" || !strings.Contains(errOut, "is not a credentials file: "+member+" is not a string") {
				t.Errorf("%v with a null %s: exit %d, stdout %q, stderr %q", args, member, code, out, errOut)
			}
		}
	}
}

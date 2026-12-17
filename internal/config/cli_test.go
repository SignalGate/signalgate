package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadCLI: the CLI targets default to the host's loopback listeners
// and the hints' command to the host's binary, the variables override
// them, and the listen addresses are read as set.
func TestLoadCLI(t *testing.T) {
	for _, k := range []string{EnvAdminURL, EnvURL, EnvWorkerOpsURL, "SIGNALGATE_ADDR", "OPS_ADDR", EnvCredentialsFile, EnvCLICommand} {
		t.Setenv(k, "")
	}
	if got := LoadCLI(); got != (CLI{AdminURL: "http://127.0.0.1:8081", URL: "http://127.0.0.1:8080",
		WorkerOpsURL: "http://127.0.0.1:9090", CredentialsFile: "/var/lib/signalgate/app/credentials.json",
		Command: "signalgate admin"}) {
		t.Errorf("unset: %+v", got)
	}
	t.Setenv("SIGNALGATE_ADMIN_URL", "http://server:8081")
	t.Setenv("SIGNALGATE_URL", "http://server:8080")
	t.Setenv("SIGNALGATE_ADDR", ":8080")
	t.Setenv("OPS_ADDR", ":9090")
	t.Setenv("SIGNALGATE_CREDENTIALS_FILE", "creds.json")
	t.Setenv("SIGNALGATE_WORKER_OPS_URL", "http://worker:9090")
	t.Setenv("SIGNALGATE_CLI_COMMAND", "docker compose run --rm cli")
	want := CLI{AdminURL: "http://server:8081", URL: "http://server:8080", WorkerOpsURL: "http://worker:9090",
		Addr: ":8080", OpsAddr: ":9090", CredentialsFile: "creds.json", Command: "docker compose run --rm cli"}
	if got := LoadCLI(); got != want {
		t.Errorf("set: %+v, want %+v", got, want)
	}
}

// TestLoadAdminToken: the token comes inline or from its file (without the
// trailing line break), neither is "", both is an error naming the two
// variables, and no error holds the value; from names the variable the
// value came from (the file form with its path), for the caller's refusal.
func TestLoadAdminToken(t *testing.T) {
	testSecretLoader(t, EnvAdminToken, LoadAdminToken)
}

// TestLoadAPIKey: the same rules for SIGNALGATE_API_KEY and its _FILE form.
func TestLoadAPIKey(t *testing.T) {
	testSecretLoader(t, EnvAPIKey, LoadAPIKey)
}

func testSecretLoader(t *testing.T, key string, load func() (string, string, error)) {
	t.Helper()
	const value = "sgx_not-checked-here"
	t.Setenv(key, "")
	t.Setenv(key+"_FILE", "")
	if got, from, err := load(); got != "" || from != "" || err != nil {
		t.Errorf("unset: (%q, %q, %v)", got, from, err)
	}
	t.Setenv(key, value)
	if got, from, err := load(); got != value || from != key || err != nil {
		t.Errorf("inline: (%q, %q, %v)", got, from, err)
	}
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte(value+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(key+"_FILE", file)
	if _, _, err := load(); err == nil || !strings.Contains(err.Error(), key+" and "+key+"_FILE are both set") ||
		strings.Contains(err.Error(), value) {
		t.Errorf("both: %v", err)
	}
	t.Setenv(key, "")
	if got, from, err := load(); got != value || from != key+"_FILE ("+file+")" || err != nil {
		t.Errorf("file: (%q, %q, %v)", got, from, err)
	}
	t.Setenv(key+"_FILE", filepath.Join(t.TempDir(), "absent"))
	if _, _, err := load(); err == nil || !strings.HasPrefix(err.Error(), key+"_FILE: ") {
		t.Errorf("unreadable file: %v", err)
	}
}

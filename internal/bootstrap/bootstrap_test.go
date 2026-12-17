package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/migrate"
)

// runMain runs `signalgate bootstrap args…`.
func runMain(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = Main(context.Background(), args, "v-test", &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestMain_Usage: no command and an unknown one are usage errors (exit 2,
// the usage on stderr); --help prints it on stdout; the usage names both
// steps and their flags.
func TestMain_Usage(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"init", "extra"}, {"init", "--bogus"}} {
		code, out, errOut := runMain(t, args...)
		assert.Equal(t, 2, code, "%v", args)
		assert.Empty(t, out, "%v", args)
		assert.Contains(t, errOut, "usage: signalgate bootstrap", "%v", args)
	}
	for _, args := range [][]string{{"--help"}, {"-h"}, {"secrets", "--help"}, {"init", "-h"}} {
		code, out, _ := runMain(t, args...)
		assert.Equal(t, 0, code, "%v", args)
		assert.Equal(t, Usage, out, "%v", args)
	}
	for _, s := range []string{"secrets [--rotate-admin-token]", "--db-dir", "--app-dir", "--keyring-dir", "init [--show-secrets]"} {
		assert.Contains(t, Usage, s)
	}
}

// TestInitCommand_ConfigErrors: a refused init setting fails the command
// with exit 1 before anything is touched, naming the variable and not the
// value.
func TestInitCommand_ConfigErrors(t *testing.T) {
	key, err := credential.New(credential.APIKey)
	require.NoError(t, err)
	for name, tc := range map[string]struct{ key, value, want string }{
		"api key":    {"SIGNALGATE_INIT_API_KEY", key[:20], "SIGNALGATE_INIT_API_KEY is not a usable API key"},
		"public url": {"SIGNALGATE_PUBLIC_URL", "ftp://example.com", "SIGNALGATE_PUBLIC_URL"},
		"admin url":  {"SIGNALGATE_PUBLIC_ADMIN_URL", "http://user:pw@example.com", "SIGNALGATE_PUBLIC_ADMIN_URL"},
		// A password whose "/" ended the host early, or whose "@host" was
		// left off: refused, naming the variable and not the value.
		"public url, a password head": {"SIGNALGATE_PUBLIC_URL", "http://u:77777/PROBE@h", "SIGNALGATE_PUBLIC_URL: the base URL must be"},
		"public url, no @host":        {"SIGNALGATE_PUBLIC_URL", "http://u:PROBE:1", "SIGNALGATE_PUBLIC_URL: the base URL must be"},
		"public url, a port":          {"SIGNALGATE_PUBLIC_URL", "http://u:77777", "SIGNALGATE_PUBLIC_URL: the base URL must be"},
		"admin url, no @host":         {"SIGNALGATE_PUBLIC_ADMIN_URL", "http://u:PROBE:1", `SIGNALGATE_PUBLIC_ADMIN_URL is not a URL (a ":" in the host name)`},
		"admin url, a port of digits": {"SIGNALGATE_PUBLIC_ADMIN_URL", "http://u:77777", "SIGNALGATE_PUBLIC_ADMIN_URL is not a URL (an invalid port)"},
		"admin url, a password head":  {"SIGNALGATE_PUBLIC_ADMIN_URL", "http://u:77777/PROBE@h", `SIGNALGATE_PUBLIC_ADMIN_URL holds an "@"`},
	} {
		t.Run(name, func(t *testing.T) {
			for _, k := range []string{"SIGNALGATE_INIT_API_KEY", "SIGNALGATE_PUBLIC_URL", "SIGNALGATE_PUBLIC_ADMIN_URL"} {
				t.Setenv(k, "")
			}
			// Nothing listens there: a step that got past the checks fails
			// on the connection instead.
			t.Setenv("DB_HOST", "127.0.0.1")
			t.Setenv("DB_PORT", "1")
			t.Setenv(tc.key, tc.value)
			code, out, errOut := runMain(t, "init")
			assert.Equal(t, 1, code)
			assert.Empty(t, out)
			assert.Contains(t, errOut, tc.want)
			assert.NotContains(t, errOut, "pw@", "the URL's password")
			assert.NotContains(t, errOut, "PROBE", "a part of the URL's password")
			assert.NotContains(t, errOut, "77777", "a part of the URL's password")
			if tc.key == "SIGNALGATE_INIT_API_KEY" {
				assert.NotContains(t, errOut, tc.value)
			}
		})
	}
}

// TestMigrateConfig: init migrates with every migration setting of the
// Common section, as `signalgate migrate` does.
func TestMigrateConfig(t *testing.T) {
	c := config.Common{
		DBHost: "pg", DBPort: "5433", DBName: "n", DBUser: "u", DBPassword: "p", DBSSLMode: "require",
		CHHost: "ch", CHPort: "9440", CHDatabase: "d", CHUser: "cu", CHPassword: "cp", CHTLS: true,
		CHManageSchema: true, CHRetentionDays: 7, CHRetentionAllowShrink: true,
	}
	assert.Equal(t, migrate.Config{
		PostgresDSN:      "postgres://u:p@pg:5433/n?connect_timeout=5&sslmode=require",
		ClickHouse:       migrate.ClickHouse{Addr: "ch:9440", Database: "d", User: "cu", Password: "cp", TLS: true},
		ManageClickHouse: true, RetentionDays: 7, AllowShrink: true,
	}, MigrateConfig(c))
}

// TestPaths: the image paths are the default directories and file names
// (compose's _FILE variables name them).
func TestPaths(t *testing.T) {
	assert.Equal(t, "/var/lib/signalgate/db/pg_password", PGPasswordPath)
	assert.Equal(t, "/var/lib/signalgate/db/ch_password", CHPasswordPath)
	assert.Equal(t, "/var/lib/signalgate/db/valkey_password", ValkeyPasswordPath)
	assert.Equal(t, "/var/lib/signalgate/db/valkey.conf", ValkeyConfPath)
	assert.Equal(t, "/var/lib/signalgate/app/admin_token", AdminTokenPath)
	assert.Equal(t, "/var/lib/signalgate/app/credentials.json", CredentialsPath)
	assert.Equal(t, filepath.Join(config.DefaultAppSecretsDir, CredentialsFile), config.DefaultCredentialsFile)
	d := Dirs{DB: config.DefaultDBSecretsDir, App: config.DefaultAppSecretsDir}
	assert.Equal(t, config.SecretTargets{
		"DB_PASSWORD": PGPasswordPath, "CH_PASSWORD": CHPasswordPath, "REDIS_PASSWORD": ValkeyPasswordPath,
		"SIGNALGATE_ADMIN_TOKEN": AdminTokenPath,
	}, d.Targets())
}

// TestCredentials_RoundTrip: the record is indented JSON with the five
// members in order, read back as written; a missing file is
// ErrNoCredentials; a file that is not exactly the record is refused
// without echoing it.
func TestCredentials_RoundTrip(t *testing.T) {
	c := Credentials{
		BaseURL: "http://localhost:8080", AdminURL: "http://127.0.0.1:8081", TenantID: "default",
		APIKey: credential.Example(credential.APIKey), CollectorConfig: "sgc1_x<&>",
	}
	data, err := c.Marshal()
	require.NoError(t, err)
	assert.Equal(t, "{\n  \"base_url\": \"http://localhost:8080\",\n  \"admin_url\": \"http://127.0.0.1:8081\",\n"+
		"  \"tenant_id\": \"default\",\n  \"api_key\": \""+c.APIKey+"\",\n  \"collector_config\": \"sgc1_x<&>\"\n}\n", string(data))

	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.json")
	require.NoError(t, os.WriteFile(path, data, 0o400))
	got, err := ReadCredentials(path)
	require.NoError(t, err)
	assert.Equal(t, c, *got)

	_, err = ReadCredentials(filepath.Join(dir, "missing.json"))
	assert.ErrorIs(t, err, ErrNoCredentials)
	assert.ErrorIs(t, err, os.ErrNotExist)

	for name, text := range map[string]string{
		"not JSON":       `secret-text`,
		"an array":       `["secret-text"]`,
		"missing member": `{"base_url":"a","admin_url":"b","tenant_id":"c","api_key":"secret-text"}`,
		"unknown member": `{"base_url":"a","admin_url":"b","tenant_id":"c","api_key":"secret-text","collector_config":"e","extra":"f"}`,
		"not a string":   `{"base_url":"a","admin_url":"b","tenant_id":"c","api_key":["secret-text"],"collector_config":"e"}`,
		"a null member":  `{"base_url":null,"admin_url":"b","tenant_id":"c","api_key":"secret-text","collector_config":"e"}`,
		"a null key":     `{"base_url":"a","admin_url":"b","tenant_id":"c","api_key":null,"collector_config":"secret-text"}`,
		"a number":       `{"base_url":"a","admin_url":"b","tenant_id":7,"api_key":"secret-text","collector_config":"e"}`,
		"trailing data":  `{"base_url":"a","admin_url":"b","tenant_id":"c","api_key":"secret-text","collector_config":"e"} {}`,
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		require.NoError(t, os.WriteFile(p, []byte(text), 0o600))
		_, err := ReadCredentials(p)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "is not a credentials file", name)
		assert.NotContains(t, err.Error(), "secret-text", name)
	}
	for file, member := range map[string]string{"a-null-member": "base_url", "a-null-key": "api_key", "a-number": "tenant_id", "not-a-string": "api_key"} {
		_, err := ReadCredentials(filepath.Join(dir, file))
		assert.EqualError(t, err, filepath.Join(dir, file)+" is not a credentials file: "+member+" is not a string")
	}
}

// builtBundle is a collector build holding a stand-in script.
func builtBundle(t *testing.T) *browser.Bundle {
	t.Helper()
	b, err := browser.Load(fstest.MapFS{browser.ScriptFile: {Data: []byte("var SignalGateOSS={};")}}, nil)
	require.NoError(t, err)
	return b
}

// TestBanner_ScriptTag: with a build and a release version the banner
// carries the versioned tag on SIGNALGATE_PUBLIC_URL with its SRI hash;
// without a build, for a dev binary and for a malformed build it carries a
// warning instead.
func TestBanner_ScriptTag(t *testing.T) {
	cfg := config.BootstrapInit{PublicURL: "https://fraud.example.com", CredentialsFile: "/x/credentials.json"}
	bundle := builtBundle(t)
	b := initEnv{}.banner(InitOptions{Config: cfg, Version: "0.1.0", Collector: func() (*browser.Bundle, error) { return bundle, nil }})
	want, err := bundle.Tag("https://fraud.example.com", "0.1.0")
	require.NoError(t, err)
	assert.Equal(t, want, b.scriptTag)
	assert.Contains(t, b.scriptTag, `src="https://fraud.example.com/v1/collector/0.1.0.js" integrity="sha384-`)
	assert.Empty(t, b.tagWarning)

	for name, tc := range map[string]struct {
		version string
		load    func() (*browser.Bundle, error)
		want    string
	}{
		"not built": {"0.1.0", func() (*browser.Bundle, error) { return &browser.Bundle{}, nil }, "embeds no collector build"},
		"dev":       {"dev", func() (*browser.Bundle, error) { return bundle, nil }, `version "dev" is not a release version`},
		"malformed": {"0.1.0", func() (*browser.Bundle, error) { return nil, errors.New("previous/.DS_Store is not a file") }, "malformed (previous/.DS_Store"},
	} {
		b := initEnv{}.banner(InitOptions{Config: cfg, Version: tc.version, Collector: tc.load})
		assert.Empty(t, b.scriptTag, name)
		assert.Contains(t, b.tagWarning, tc.want, name)
	}
}

// TestBanner_Text: the first run's banner names the tenant and the file,
// holds the API key only when it is given (a terminal or --show-secrets)
// and otherwise points to credentials show; every banner has the client
// installs with both base URLs, the collector config or the command that
// prints it, the tag or its warning, the recipe, the curl smoke and the
// demo; a re-run says already initialised, and how to get a key when the
// file is missing. The host-process lines use SIGNALGATE_PUBLIC_URL
// (HostBaseURL, its default, when unset). A banner names no environment
// variable but the four it sets or documents (bannerVariables).
func TestBanner_Text(t *testing.T) {
	key := credential.Example(credential.APIKey)
	render := func(b banner) string {
		var out bytes.Buffer
		require.NoError(t, b.write(&out))
		return out.String()
	}
	first := banner{created: true, tenant: "default", credentialsFile: "/x/credentials.json", credentialsPresent: true,
		collectorConfig: "sgc1_config", scriptTag: `<script src="s"></script>`}

	hidden := render(first)
	assert.Contains(t, hidden, `SignalGate is initialised: tenant "default" with one API key, "bootstrap".`)
	assert.Contains(t, hidden, "/x/credentials.json")
	assert.Contains(t, hidden, "docker compose run --rm cli credentials show")
	assert.NotContains(t, hidden, "sgk_")
	assert.Contains(t, hidden, "sgc1_config")
	assert.Contains(t, hidden, `<script src="s"></script>`)

	first.apiKey = key
	shown := render(first)
	assert.Contains(t, shown, "  "+key+"\n")
	assert.Contains(t, shown, "export SIGNALGATE_OSS_API_KEY="+key)
	assert.NotContains(t, shown, "credentials show")

	again := banner{credentialsFile: "/x/credentials.json", credentialsPresent: true, tagWarning: "this binary embeds no collector build."}
	rerun := render(again)
	assert.Contains(t, rerun, "SignalGate is already initialised")
	assert.Contains(t, rerun, "docker compose run --rm cli credentials show")
	assert.Contains(t, rerun, "docker compose run --rm cli collector-config")
	assert.Contains(t, rerun, "Note: this binary embeds no collector build.\n")
	again.credentialsPresent = false
	missing := render(again)
	assert.Contains(t, missing, "/x/credentials.json is missing")
	assert.Contains(t, missing, "docker compose run --rm cli api-keys create --name <name>")

	// The only variables a banner may name: the smoke test's key, the
	// host-process base URL and, on a re-run, the init setting.
	bannerVariables := []string{"SIGNALGATE_OSS_API_KEY", "SIGNALGATE_INIT_API_KEY", "SIGNALGATE_PUBLIC_URL"}
	variable := regexp.MustCompile(`SIGNALGATE_[A-Z_]+`)
	for _, text := range []string{hidden, shown, rerun, missing} {
		for _, s := range []string{
			"pip install signalgate-oss", `Client(base_url="http://localhost:8080", api_key=api_key)`,
			"npm install @signalgate/oss-node @signalgate/oss-browser", `new Client({ baseUrl: "http://localhost:8080", apiKey })`,
			"go get github.com/SignalGate/signalgate/clients/go", `signalgate.New("http://localhost:8080", apiKey)`,
			"base_url explicitly: http://localhost:8080\n   (SIGNALGATE_PUBLIC_URL) from a process on this host,",
			"http://server:8080 from a\n   container on the docker network signalgate.",
			"3. Protect a step: three flows that start in shadow mode.",
			"docker compose run --rm cli protect --method <m> --target <t>",
			"curl -sS http://localhost:8080/v1/check", `$(date -u +%Y-%m-%dT%H:%M:%SZ)`,
			// The server refuses a body without its media type (curl -d
			// alone sends a form type).
			"-H \"Content-Type: application/json\" \\\n       -d '{",
			"docker compose run --rm demo",
		} {
			assert.Contains(t, text, s)
		}
		for _, name := range variable.FindAllString(text, -1) {
			assert.Contains(t, bannerVariables, name, "a banner names a variable it does not set or document")
		}
		assert.NotContains(t, text, "%!", "a formatting slip")
	}

	// The host-process snippets and the curl smoke follow
	// SIGNALGATE_PUBLIC_URL (its trailing slash dropped); the container
	// line does not.
	first.publicURL = "https://fraud.example.com/sg/"
	public := render(first)
	for _, s := range []string{
		"base_url explicitly: https://fraud.example.com/sg\n", `Client(base_url="https://fraud.example.com/sg", api_key=api_key)`,
		`new Client({ baseUrl: "https://fraud.example.com/sg", apiKey })`, `signalgate.New("https://fraud.example.com/sg", apiKey)`,
		"curl -sS https://fraud.example.com/sg/v1/check", "http://server:8080 from a\n",
	} {
		assert.Contains(t, public, s)
	}
	assert.NotContains(t, public, "localhost")
}

package bootstrap

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/release"
	"github.com/SignalGate/signalgate/internal/testinfra"
)

// compose.yml and .env.example against the constants the binary and the
// tests use: the image every service runs, the path of every secret, the
// network, and the settings .env.example documents. compose.yml is read
// with yaml.v3 (merge keys resolved). Nothing here needs Docker; the smoke
// runs the stack.

// dbSecretsMount is where the datastores mount sg-db-secrets.
const dbSecretsMount = "/run/sg-db"

// signalgateServices run the signalgate image; datastores run their own.
var signalgateServices = []string{"cli", "demo", "doctor", "init", "keys", "secrets", "server", "worker"}

// composeDoc is the part of compose.yml these tests read.
type composeDoc struct {
	Services map[string]composeService  `yaml:"services"`
	Networks map[string]*composeNetwork `yaml:"networks"`
}

type composeNetwork struct {
	Name     string `yaml:"name"`
	External bool   `yaml:"external"`
}

type composeService struct {
	Image       string            `yaml:"image"`
	Build       any               `yaml:"build"`
	PullPolicy  string            `yaml:"pull_policy"`
	NetworkMode string            `yaml:"network_mode"`
	Networks    []string          `yaml:"networks"`
	Environment map[string]string `yaml:"environment"`
	Volumes     []string          `yaml:"volumes"`
}

// composeFile is one parsed compose file: its decoded form and its text.
type composeFile struct {
	doc  composeDoc
	text string
}

// readRepoFile reads a file at the repository root.
func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(envelopetest.RepoRoot(), name))
	require.NoError(t, err)
	return string(data)
}

// loadCompose parses a compose file of the repository root.
func loadCompose(t *testing.T, name string) composeFile {
	t.Helper()
	f := composeFile{text: readRepoFile(t, name)}
	require.NoError(t, yaml.Unmarshal([]byte(f.text), &f.doc), "%s", name)
	return f
}

// interpolate expands compose's variable syntax with env: $$ is a dollar,
// ${VAR} and $VAR the value, ${VAR:-default} the default when VAR is unset
// or empty, ${VAR-default} when it is unset; a default may hold further
// references.
func interpolate(s string, env map[string]string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", fmt.Errorf("%q: a lone $ at the end", s)
		}
		switch next := s[i+1]; {
		case next == '$':
			b.WriteByte('$')
			i++
		case next == '{':
			end, err := closingBrace(s, i+2)
			if err != nil {
				return "", err
			}
			expr := s[i+2 : end]
			name, rest := expr, ""
			if k := strings.IndexAny(expr, ":-?+"); k >= 0 {
				name, rest = expr[:k], expr[k:]
			}
			value, set := env[name]
			switch {
			case rest == "":
				b.WriteString(value)
			case strings.HasPrefix(rest, ":-"), strings.HasPrefix(rest, "-"):
				def := strings.TrimPrefix(strings.TrimPrefix(rest, ":"), "-")
				if (strings.HasPrefix(rest, ":-") && value == "") || !set {
					expanded, err := interpolate(def, env)
					if err != nil {
						return "", err
					}
					value = expanded
				}
				b.WriteString(value)
			default:
				return "", fmt.Errorf("%q: unsupported form ${%s}", s, expr)
			}
			i = end
		case next == '_' || (next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z'):
			j := i + 1
			for j < len(s) && (s[j] == '_' || (s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= 'a' && s[j] <= 'z') || (s[j] >= '0' && s[j] <= '9')) {
				j++
			}
			b.WriteString(env[s[i+1:j]])
			i = j - 1
		default:
			return "", fmt.Errorf("%q: a $ that starts no reference (write $$)", s)
		}
	}
	return b.String(), nil
}

// closingBrace finds the } that closes the ${ whose body starts at from.
func closingBrace(s string, from int) (int, error) {
	depth := 1
	for j := from; j < len(s); j++ {
		switch {
		case s[j] == '$' && j+1 < len(s) && s[j+1] == '{':
			depth++
			j++
		case s[j] == '}':
			depth--
			if depth == 0 {
				return j, nil
			}
		}
	}
	return 0, fmt.Errorf("%q: an unclosed ${", s)
}

// defaults expands s with no variable set: what the file means when the
// operator sets nothing.
func defaults(t *testing.T, s string) string {
	t.Helper()
	v, err := interpolate(s, nil)
	require.NoError(t, err)
	return v
}

// referencedVariables returns every variable a text references, with the
// default it gives each (the last one wins when a variable is referenced
// with several, which the lint refuses elsewhere).
var referenceRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^${}]*(?:\$\{[^}]*\}[^${}]*)*))?\}`)

func referencedVariables(text string) map[string][]string {
	out := map[string][]string{}
	for _, m := range referenceRE.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(out[m[1]], m[2]) {
			out[m[1]] = append(out[m[1]], m[2])
		}
	}
	return out
}

func serviceNames(services map[string]composeService) []string {
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// TestCompose_Images: every SignalGate service runs the one image
// reference, which defaults to the release, pulled: the image repository at
// the release version, which `make set-version` writes and the release gate
// (make release-check) checks against the tag. The datastores run the
// images the integration tests run (testinfra), ClickHouse's overridable by
// CH_IMAGE.
func TestCompose_Images(t *testing.T) {
	f := loadCompose(t, "compose.yml")
	m := regexp.MustCompile(`(?m)^x-signalgate-image: &signalgate-image \$\{SG_IMAGE:-` + regexp.QuoteMeta(release.ImageRepository) + `:([^}\s]*)\}$`).FindStringSubmatch(f.text)
	require.NotNil(t, m, "compose.yml's x-signalgate-image line names the release image")
	released, err := browser.ReleaseVersion(m[1])
	require.NoError(t, err, "compose.yml's default image tag is a release version")
	require.Equal(t, m[1], released, "compose.yml's default image tag is spelt X.Y.Z")
	releasedImage := release.ImageRepository + ":" + m[1]
	for _, name := range signalgateServices {
		s := f.doc.Services[name]
		assert.Equal(t, "${SG_IMAGE:-"+releasedImage+"}", s.Image, name)
		assert.Nil(t, s.Build, name)
		assert.Empty(t, s.PullPolicy, name)
	}
	assert.Equal(t, testinfra.PostgresImage, f.doc.Services["postgres"].Image)
	assert.Equal(t, testinfra.ValkeyImage, f.doc.Services["valkey"].Image)
	assert.Equal(t, "${CH_IMAGE:-"+testinfra.ClickHouseImage+"}", f.doc.Services["clickhouse"].Image)
}

// mount is one short-syntax volume mount.
type mount struct {
	volume, target string
	readOnly       bool
}

func parseMounts(t *testing.T, service string, specs []string) []mount {
	t.Helper()
	var out []mount
	for _, spec := range specs {
		parts := strings.Split(spec, ":")
		require.True(t, len(parts) == 2 || (len(parts) == 3 && parts[2] == "ro"), "%s: mount %q is volume:target[:ro]", service, spec)
		out = append(out, mount{volume: parts[0], target: parts[1], readOnly: len(parts) == 3})
	}
	return out
}

// TestCompose_SecretPaths: every secret reaches a process as a file: each
// _FILE variable, the keyring and the credentials file name the path the
// bootstrap step writes (its constants), inside a volume the service
// mounts; no service is given a secret inline.
func TestCompose_SecretPaths(t *testing.T) {
	f := loadCompose(t, "compose.yml")
	paths := map[string]string{
		config.EnvDBPassword + "_FILE":    PGPasswordPath,
		config.EnvCHPassword + "_FILE":    CHPasswordPath,
		config.EnvRedisPassword + "_FILE": ValkeyPasswordPath,
		config.EnvAdminTokenFile:          AdminTokenPath,
		config.EnvCredentialsFile:         CredentialsPath,
		config.EnvRSAKeysDir:              config.DefaultKeyringDir,
		"POSTGRES_PASSWORD_FILE":          dbSecretsMount + "/" + PGPasswordFile,
		"CLICKHOUSE_PASSWORD_FILE":        dbSecretsMount + "/" + CHPasswordFile,
	}
	inline := []string{
		config.EnvDBPassword, config.EnvCHPassword, config.EnvRedisPassword,
		config.EnvAdminToken, config.EnvInitAPIKey, config.EnvAPIKey, config.EnvAPIKeyFile,
		"POSTGRES_PASSWORD", "CLICKHOUSE_PASSWORD",
	}
	seen := map[string]bool{}
	for _, name := range serviceNames(f.doc.Services) {
		s := f.doc.Services[name]
		targets := map[string]bool{}
		for _, m := range parseMounts(t, name, s.Volumes) {
			targets[m.target] = true
		}
		for key, value := range s.Environment {
			for _, bad := range inline {
				assert.NotEqual(t, bad, key, "%s is given a secret inline", name)
			}
			want, ok := paths[key]
			if !ok {
				assert.False(t, strings.HasSuffix(key, "_FILE"), "%s: %s is a _FILE variable this lint does not know", name, key)
				continue
			}
			seen[key] = true
			assert.Equal(t, want, value, "%s %s", name, key)
			dir := value
			if key != config.EnvRSAKeysDir {
				dir = filepath.Dir(value)
			}
			assert.True(t, targets[dir], "%s: %s=%s is not in a volume the service mounts", name, key, value)
		}
	}
	for key := range paths {
		assert.True(t, seen[key], "no service sets %s", key)
	}
	// The secrets step writes to the image paths, its defaults: compose
	// passes it no directory flag and no supplied value.
	assert.Empty(t, f.doc.Services["secrets"].Environment)
	assert.Equal(t, "none", f.doc.Services["secrets"].NetworkMode, "the secrets step needs no network")
}

// TestCompose_Network: every service but secrets joins the default
// network, named signalgate, which a containerised app joins as an
// external network to call the server's container URL. No service takes
// another network mode: on the host's network the server's admin and ops
// listeners (bound to every interface inside the container, with the remote
// flag set) would answer on every interface of the host, past the
// loopback-only published ports.
func TestCompose_Network(t *testing.T) {
	f := loadCompose(t, "compose.yml")
	require.Len(t, f.doc.Networks, 1)
	def := f.doc.Networks["default"]
	require.NotNil(t, def)
	assert.Equal(t, ComposeNetwork, def.Name)
	assert.False(t, def.External)
	for _, name := range serviceNames(f.doc.Services) {
		assert.Empty(t, f.doc.Services[name].Networks, name)
		want := ""
		if name == "secrets" {
			want = "none"
		}
		assert.Equal(t, want, f.doc.Services[name].NetworkMode,
			"%s: network_mode %q is refused: only secrets runs with network_mode none, every other service joins the default network", name, f.doc.Services[name].NetworkMode)
	}
	for _, tool := range []string{"cli", "keys", "doctor", "demo"} {
		env := f.doc.Services[tool].Environment
		assert.Equal(t, ContainerBaseURL, env[config.EnvURL], tool)
		assert.Equal(t, "http://server:8081", env[config.EnvAdminURL], tool)
		assert.Equal(t, AdminTokenPath, env[config.EnvAdminTokenFile], tool)
	}
	// doctor reads the worker's ops listener by its service name, on the
	// port the worker listens on inside the network (never published).
	doctor := f.doc.Services["doctor"].Environment
	assert.Equal(t, "http://worker:9090", doctor[config.EnvWorkerOpsURL])
	_, opsPort, err := net.SplitHostPort(f.doc.Services["worker"].Environment["OPS_ADDR"])
	require.NoError(t, err)
	assert.Equal(t, "http://worker:"+opsPort, doctor[config.EnvWorkerOpsURL], "doctor's worker ops URL is the worker's OPS_ADDR port")
	for _, name := range serviceNames(f.doc.Services) {
		if name != "doctor" {
			assert.NotContains(t, f.doc.Services[name].Environment, config.EnvWorkerOpsURL, "%s: only doctor reads the worker's ops listener", name)
		}
	}
}

// TestEnvExample: .env.example documents every variable compose.yml reads,
// each with its default, and holds no secret: no password, token or key
// variable, and nothing that looks like a credential.
func TestEnvExample(t *testing.T) {
	text := readRepoFile(t, ".env.example")
	documented := map[string]string{}
	assignment := regexp.MustCompile(`^#? ?([A-Z][A-Z0-9_]*)=(.*)$`)
	for _, line := range strings.Split(text, "\n") {
		if m := assignment.FindStringSubmatch(line); m != nil {
			_, dup := documented[m[1]]
			assert.False(t, dup, "%s is documented twice", m[1])
			documented[m[1]] = m[2]
		}
	}
	want := map[string]string{}
	for variable, defs := range referencedVariables(readRepoFile(t, "compose.yml")) {
		assert.Len(t, defs, 1, "compose.yml gives %s one default", variable)
		want[variable] = defaults(t, "${"+variable+":-"+defs[0]+"}")
	}
	assert.Equal(t, sortedKeys(want), sortedKeys(documented), "the variables .env.example documents are those compose.yml reads")
	for variable, def := range want {
		if got, ok := documented[variable]; ok {
			assert.Equal(t, def, got, "%s's default in .env.example", variable)
		}
	}
	for _, secret := range []string{config.EnvDBPassword, config.EnvCHPassword, config.EnvRedisPassword, config.EnvAdminToken, config.EnvInitAPIKey, config.EnvAPIKey} {
		assert.NotRegexp(t, `(?m)^#? ?`+secret+`(_FILE)?=`, text, ".env.example sets %s", secret)
	}
	assert.NotRegexp(t, `sg[ak]_[A-Za-z0-9_-]{8}|sgc1_[A-Za-z0-9_-]{8}|-----BEGIN`, text)
	assert.Contains(t, text, "AVX2", "the note on amd64 hosts whose CPU the default ClickHouse image does not support")
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

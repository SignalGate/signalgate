//go:build smoke

package smoke

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	browser "github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/bootstrap"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
)

// The names compose.yml fixes: the project (its top-level name), and so the
// prefix of its containers and volumes, and the network.
const (
	project = "signalgate"
	network = bootstrap.ComposeNetwork
)

// runLabel is the label key of every throwaway object of a smoke run; its
// value is the run's id.
const runLabel = "sgsmoke.run"

// defaultImage is the image `make image` builds; `make smoke` passes its
// IMAGE through SG_IMAGE.
const defaultImage = "signalgate-local:0.1.0-dev"

// toolImage runs the throwaway containers that look into the volumes (the
// signalgate image has no shell). It is never pulled with --platform: under
// the containerd image store that re-pulls the tag's index and moves the
// shared tag.
const toolImage = "alpine:3.21"

// minCompose is the oldest Docker Compose that runs compose.yml (the
// healthchecks' start_interval, inline configs).
var minCompose = [2]int{2, 23}

// The volumes compose.yml declares: the secrets, then the data.
var (
	secretVolumes = []string{"sg-db-secrets", "sg-app-secrets", "sg-keyring"}
	dataVolumes   = []string{"sg-pg-data", "sg-ch-data"}
)

// mountOf is where a throwaway container mounts each secret volume.
var mountOf = map[string]string{"sg-db-secrets": "/v/db", "sg-app-secrets": "/v/app", "sg-keyring": "/v/keyring"}

// The services `up` starts and keeps running, and the one-shots that run to
// completion on every `up`.
var (
	longRunning = []string{"clickhouse", "postgres", "server", "valkey", "worker"}
	oneShots    = []string{"init", "secrets"}
)

// passEnv is all of the caller's environment that reaches docker: what the
// CLI needs to find its daemon and plugins. Nothing else does, so neither
// an SG_*, CH_IMAGE or SIGNALGATE_* setting nor COMPOSE_PROJECT_NAME or
// COMPOSE_FILE of the caller's shell changes the stack; the smoke's own
// settings are in the --env-file, which also keeps compose from reading a
// .env in the checkout.
var passEnv = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL",
	"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
	"XDG_RUNTIME_DIR", "XDG_CONFIG_HOME",
}

// stack is the compose project under test and what the steps learned.
type stack struct {
	root    string // the checkout: compose.yml and the module
	envFile string // the settings compose interpolates
	env     []string
	image   string
	version string // the image's version label, which the binary reports
	port    int    // SG_PORT: the data plane on the host's loopback
	admin   int    // SG_ADMIN_PORT: the admin plane on the host's loopback
	run     string // this run's id, in the name and label of every throwaway object
	snap    string // the volume that holds round 1's copy of the secret files; "" once it is removed
	seq     int    // numbers the throwaway containers

	creds   bootstrap.Credentials
	kid     string         // the first key's id
	initial tenantSnapshot // tenant default before the first demo
	times   []string
}

// newStack checks that the stack can run here without touching anything
// that is not its own. It refuses (fails the test before any change) when
// the image is missing or not native, when Compose is too old, or when a
// project, network or volume of compose.yml's names exists (those may be
// someone's real deployment; checkLeftovers).
func newStack(t *testing.T) *stack {
	t.Helper()
	s := &stack{root: envelopetest.RepoRoot(), image: os.Getenv("SG_IMAGE")}
	if s.image == "" {
		s.image = defaultImage
	}
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			s.env = append(s.env, k+"="+v)
		}
	}
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	s.run = hex.EncodeToString(id[:])

	server := s.quiet(t, time.Minute, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
	platform := strings.TrimSpace(server.stdout)
	if platform == "" {
		t.Fatalf("preflight: docker version names no server platform:\n%s", server.combined())
	}
	cv := s.quiet(t, time.Minute, "compose", "version", "--short")
	if !composeAtLeast(strings.TrimSpace(cv.stdout), minCompose) {
		t.Fatalf("preflight: Docker Compose %q is older than %d.%d", strings.TrimSpace(cv.stdout), minCompose[0], minCompose[1])
	}

	img, err := s.exec(time.Minute, "image", "inspect", "--format",
		`{{.Os}}/{{.Architecture}}|{{index .Config.Labels "org.opencontainers.image.version"}}`, s.image)
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if img.code != 0 {
		t.Fatalf("preflight: no image %s on this host: build it with `make image` (make smoke passes IMAGE through SG_IMAGE)", s.image)
	}
	imgPlatform, version, _ := strings.Cut(strings.TrimSpace(img.stdout), "|")
	if imgPlatform != platform {
		t.Fatalf("preflight: the image %s is %s, the Docker server %s: the smoke runs a native image", s.image, imgPlatform, platform)
	}
	if _, err := browser.ReleaseVersion(version); err != nil {
		t.Fatalf("preflight: the image %s reports version %q: the collector's versioned script needs a release or pre-release version (make image sets 0.1.0-dev)", s.image, version)
	}
	s.version = version

	if err := checkLeftovers(s.exec, project, network); err != nil {
		t.Fatal(err)
	}

	s.port, s.admin = freePort(t), freePort(t)
	for s.admin == s.port {
		s.admin = freePort(t)
	}
	s.envFile = filepath.Join(t.TempDir(), "smoke.env")
	settings := fmt.Sprintf("SG_IMAGE=%s\nSG_PORT=%d\nSG_ADMIN_PORT=%d\n", s.image, s.port, s.admin)
	if err := os.WriteFile(s.envFile, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	s.snap = s.name("secrets")
	return s
}

// composeAtLeast reports whether a `docker compose version --short` (2.29.1,
// v2.29.1, 5.3.1-desktop.1) is at least min.
func composeAtLeast(v string, min [2]int) bool {
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if err1 != nil || err2 != nil {
		return false
	}
	return major > min[0] || major == min[0] && minor >= min[1]
}

// freePort is a TCP port free on the host's loopback right now.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// name is the name of a throwaway object of this run.
func (s *stack) name(what string) string { return "sgsmoke-" + s.run + "-" + what }

// label marks every throwaway object of this run, for the cleanup.
func (s *stack) label() string { return runLabel + "=" + s.run }

// volume is the name compose gives one of compose.yml's volumes.
func volume(v string) string { return project + "_" + v }

// exec runs a docker command (args after "docker"), the stack's docker.
func (s *stack) exec(timeout time.Duration, args ...string) (output, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = s.root
	cmd.Env = s.env
	cmd.WaitDelay = 10 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	o := output{stdout: stdout.String(), stderr: stderr.String(), took: time.Since(start)}
	if ctx.Err() != nil {
		return o, fmt.Errorf("docker %s: no exit within %s", s.shown(args), timeout)
	}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		o.code = exit.ExitCode()
	case err != nil:
		return o, fmt.Errorf("docker %s: %v", s.shown(args), err)
	}
	return o, nil
}

func (o output) combined() string { return o.stdout + o.stderr }

// shown is a docker command line as the log prints it: compose's own
// arguments (the env file and compose.yml) are left out.
func (s *stack) shown(args []string) string {
	if len(args) > 5 && args[0] == "compose" && args[1] == "--env-file" {
		args = append([]string{"compose"}, args[5:]...)
	}
	return strings.Join(args, " ")
}

// quiet runs a docker command and fails the test unless it exits 0; it
// logs nothing.
func (s *stack) quiet(t *testing.T, timeout time.Duration, args ...string) output {
	t.Helper()
	o, err := s.exec(timeout, args...)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if o.code != 0 {
		t.Fatalf("docker %s: exit %d\n%s", s.shown(args), o.code, indent(redact(o.combined())))
	}
	return o
}

// docker runs a docker command and logs it with its exit status and time;
// the caller checks the exit status.
func (s *stack) docker(t *testing.T, timeout time.Duration, args ...string) output {
	t.Helper()
	o, err := s.exec(timeout, args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, indent(redact(o.combined())))
	}
	t.Logf("$ docker %s  (exit %d, %.1fs)", s.shown(args), o.code, o.took.Seconds())
	return o
}

// composeArgs prefixes compose's arguments: the smoke's env file and
// compose.yml, with no project name, so that compose.yml's own name holds.
func (s *stack) composeArgs(args ...string) []string {
	return append([]string{"compose", "--env-file", s.envFile, "-f", filepath.Join(s.root, "compose.yml")}, args...)
}

// compose runs a compose command and logs it.
func (s *stack) compose(t *testing.T, timeout time.Duration, args ...string) output {
	t.Helper()
	return s.docker(t, timeout, s.composeArgs(args...)...)
}

// must fails the test unless o exited 0, with what it printed.
func must(t *testing.T, o output, what string) output {
	t.Helper()
	if o.code != 0 {
		t.Fatalf("%s: exit %d\n%s", what, o.code, indent(redact(o.combined())))
	}
	return o
}

// tool runs `docker compose run --rm -T <service> args...` and fails the
// test unless it exits 0. With secret, the command's stdout holds a secret:
// it is never logged or printed, also on a failure.
func (s *stack) tool(t *testing.T, secret bool, service string, args ...string) output {
	t.Helper()
	o := s.compose(t, 3*time.Minute, append([]string{"run", "--rm", "-T", service}, args...)...)
	if o.code != 0 {
		shown := o.combined()
		if secret {
			shown = o.stderr
		}
		t.Fatalf("%s %s: exit %d\n%s", service, strings.Join(args, " "), o.code, indent(redact(shown)))
	}
	return o
}

// throwaway runs a container of this run that removes itself: its name,
// label and options, then the image and its arguments.
func (s *stack) throwaway(t *testing.T, what string, opts []string, image string, args ...string) output {
	t.Helper()
	s.seq++
	cmd := append([]string{"run", "--rm", "--name", s.name(fmt.Sprintf("%s-%d", what, s.seq)), "--label", s.label()}, opts...)
	cmd = append(append(cmd, image), args...)
	return s.docker(t, 3*time.Minute, cmd...)
}

// secretMounts are the options that mount the three secret volumes read-only
// at mountOf.
func secretMounts() []string {
	var opts []string
	for _, v := range secretVolumes {
		opts = append(opts, "-v", volume(v)+":"+mountOf[v]+":ro")
	}
	return opts
}

// psEntry is one container of `docker compose ps --format json`.
type psEntry struct {
	ID         string
	Name       string
	Service    string
	State      string
	Health     string
	ExitCode   int
	Publishers []struct {
		URL           string
		TargetPort    int
		PublishedPort int
		Protocol      string
	}
}

// ps lists the project's containers by service (every one, stopped ones
// too). quiet leaves the command out of the log (for polling).
func (s *stack) ps(t *testing.T, quiet bool) map[string]psEntry {
	t.Helper()
	args := s.composeArgs("ps", "-a", "--format", "json")
	var o output
	if quiet {
		o = s.quiet(t, time.Minute, args...)
	} else {
		o = must(t, s.docker(t, time.Minute, args...), "docker compose ps")
	}
	var entries []psEntry
	text := strings.TrimSpace(o.stdout)
	if strings.HasPrefix(text, "[") {
		if err := json.Unmarshal([]byte(text), &entries); err != nil {
			t.Fatalf("docker compose ps: %v", err)
		}
	} else {
		dec := json.NewDecoder(strings.NewReader(text))
		for dec.More() {
			var e psEntry
			if err := dec.Decode(&e); err != nil {
				t.Fatalf("docker compose ps: %v", err)
			}
			entries = append(entries, e)
		}
	}
	out := map[string]psEntry{}
	for _, e := range entries {
		if _, dup := out[e.Service]; dup {
			t.Fatalf("docker compose ps: two containers of service %s", e.Service)
		}
		out[e.Service] = e
	}
	return out
}

// waitHealthy polls the service until its container is running and healthy.
func (s *stack) waitHealthy(t *testing.T, service string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		e, ok := s.ps(t, true)[service]
		if ok && e.State == "running" && e.Health == "healthy" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is not healthy within %s (state %q, health %q)", service, within, e.State, e.Health)
		}
		time.Sleep(time.Second)
	}
}

// logs is what a service's container printed (stdout and stderr), without
// compose's prefixes.
func (s *stack) logs(t *testing.T, service string) string {
	t.Helper()
	o := s.quiet(t, time.Minute, s.composeArgs("logs", "--no-color", "--no-log-prefix", service)...)
	return o.combined()
}

// record is one slog JSON line of a signalgate service.
type record struct {
	Level  string `json:"level"`
	Msg    string `json:"msg"`
	Status int    `json:"status"`
	Route  string `json:"route"`
	Method string `json:"method"`
	Error  string `json:"error"`
}

// records decodes the slog JSON lines of a log; other lines are left out.
func records(log string) []record {
	var out []record
	for _, line := range strings.Split(log, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var r record
		if json.Unmarshal([]byte(line), &r) == nil && r.Msg != "" {
			out = append(out, r)
		}
	}
	return out
}

// errorRecords are the ERROR records of a log, one line each.
func errorRecords(log string) []string {
	var out []string
	for _, r := range records(log) {
		if r.Level == "ERROR" {
			out = append(out, redact(strings.TrimSpace(r.Msg+" "+r.Error)))
		}
	}
	return out
}

// accessStatuses counts the access log's answers by status. The access log
// writes every answer of 400 or more (and a sample of the others).
func accessStatuses(log string) map[int]int {
	out := map[int]int{}
	for _, r := range records(log) {
		if r.Msg == "request" && r.Status != 0 {
			out[r.Status]++
		}
	}
	return out
}

// credentialLike finds anything shaped like an admin token or API key.
var credentialLike = regexp.MustCompile(`sg[ak]_[A-Za-z0-9_-]{8,}`)

// longToken finds runs as long as the generated passwords and keys.
var longToken = regexp.MustCompile(`[A-Za-z0-9_-]{40,}`)

// redact hides credential-shaped values and long base64url runs before
// anything is printed: the services print no secret, and if one ever did,
// the smoke must not pass it on.
func redact(s string) string {
	s = credentialLike.ReplaceAllString(s, "<redacted>")
	return longToken.ReplaceAllString(s, "<redacted>")
}

// indent indents text for an error message, keeping only its last 60 lines.
func indent(text string) string {
	ls := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(ls) > 60 {
		ls = append([]string{fmt.Sprintf("(%d lines before)", len(ls)-60)}, ls[len(ls)-60:]...)
	}
	return "    " + strings.Join(ls, "\n    ")
}

// tenantSnapshot is what the smoke reads of tenant default through the CLI,
// each answer as the JSON the CLI printed: the record (`tenants get default`),
// its API keys, its flows and its rules (`api-keys list`, `flows list` and
// `rules list`, each -o json). The demo works on a tenant of its own and
// must never touch default, so the snapshot taken before the first demo
// equals the one read after the last.
type tenantSnapshot struct {
	Tenant, Keys, Flows, Rules string
}

// same reports whether two snapshots hold the same JSON values, whatever
// their formatting. A malformed answer is an error.
func (before tenantSnapshot) same(after tenantSnapshot) (bool, error) {
	equal := true
	for _, part := range []struct{ name, a, b string }{
		{"tenant", before.Tenant, after.Tenant},
		{"api-keys", before.Keys, after.Keys},
		{"flows", before.Flows, after.Flows},
		{"rules", before.Rules, after.Rules},
	} {
		a, err := decodeJSON(part.a)
		if err != nil {
			return false, fmt.Errorf("%s, before: %v", part.name, err)
		}
		b, err := decodeJSON(part.b)
		if err != nil {
			return false, fmt.Errorf("%s, after: %v", part.name, err)
		}
		equal = equal && reflect.DeepEqual(a, b)
	}
	return equal, nil
}

// shown is a snapshot as a failure prints it, redacted: each answer
// compacted onto a line of its own.
func (s tenantSnapshot) shown() string {
	var b bytes.Buffer
	for _, part := range []struct{ name, text string }{
		{"tenant", s.Tenant}, {"api-keys", s.Keys}, {"flows", s.Flows}, {"rules", s.Rules},
	} {
		b.WriteString(part.name + ": ")
		_ = json.Compact(&b, []byte(part.text)) // same has decoded every answer
		b.WriteByte('\n')
	}
	return indent(redact(b.String()))
}

// decodeJSON decodes one JSON value, numbers kept as written.
func decodeJSON(text string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("more than one JSON value")
	}
	return v, nil
}

// cleanup takes down the stack with its volumes and removes the run's copy
// of the secrets when a failed step left it. After a failed test it first
// prints the state and the last lines of every service's log (redacted).
// TestSmoke registers it after the first up.
func (s *stack) cleanup(t *testing.T) {
	if t.Failed() {
		s.diagnose(t)
	}
	report := func(format string, args ...any) { t.Errorf("%s", redact(fmt.Sprintf(format, args...))) }
	if o, err := s.exec(5*time.Minute, s.composeArgs("down", "-v", "--remove-orphans", "--timeout", "30")...); err != nil || o.code != 0 {
		report("cleanup: docker compose down -v: %v exit %d\n%s", err, o.code, strings.TrimSpace(o.combined()))
	}
	o, err := s.exec(time.Minute, "volume", "ls", "-q", "--filter", "label="+s.label())
	if err != nil || o.code != 0 {
		report("cleanup: docker volume ls --filter label=%s: %v exit %d", s.label(), err, o.code)
		return
	}
	if vs := lines(o.stdout); len(vs) > 0 {
		if o, err := s.exec(time.Minute, append([]string{"volume", "rm"}, vs...)...); err != nil || o.code != 0 {
			report("cleanup: docker volume rm %s: %v exit %d", strings.Join(vs, " "), err, o.code)
		}
	}
}

// dropSnapshot removes the volume of round 1's secret copies once its last
// comparison has run, so no copy of a secret outlives the steps that need it.
func (s *stack) dropSnapshot(t *testing.T) {
	must(t, s.docker(t, time.Minute, "volume", "rm", s.snap), "docker volume rm "+s.snap)
	s.snap = ""
}

// diagnose prints the containers and the end of each service's log.
func (s *stack) diagnose(t *testing.T) {
	if o, err := s.exec(time.Minute, s.composeArgs("ps", "-a")...); err == nil {
		t.Logf("docker compose ps -a:\n%s", indent(o.combined()))
	}
	services := slices.Concat(oneShots, longRunning)
	slices.Sort(services)
	for _, svc := range services {
		o, err := s.exec(time.Minute, s.composeArgs("logs", "--no-color", "--no-log-prefix", "--tail", "40", svc)...)
		if err == nil && strings.TrimSpace(o.combined()) != "" {
			t.Logf("docker compose logs --tail 40 %s:\n%s", svc, indent(redact(o.combined())))
		}
	}
}

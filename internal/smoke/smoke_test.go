//go:build smoke

package smoke

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	browser "github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/adminclient"
	"github.com/SignalGate/signalgate/internal/bootstrap"
	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/doctor"
	"github.com/SignalGate/signalgate/internal/envelope"
)

// demoLimit bounds the demo's own elapsed time on this stack.
const demoLimit = 60 * time.Second

// TestSmoke: round 1 starts the stack from nothing and checks it (`doctor
// --strict` finds nothing to fix after the demo); round 2 takes it down
// with its volumes kept, starts it again and checks that nothing changed;
// then a key rotation (doctor names the reload between the rotation and the
// HUP, and not after it) and an admin-token rotation; then `down -v` leaves
// nothing behind. Tenant default is read before the first
// demo and compared after the re-init and after the last demo: neither the
// re-init nor a demo may touch it.
func TestSmoke(t *testing.T) {
	s := newStack(t)
	t.Logf("image %s (version %s); data plane on 127.0.0.1:%d, admin plane on 127.0.0.1:%d; throwaway objects sgsmoke-%s-*",
		s.image, s.version, s.port, s.admin, s.run)

	// The first up makes the stack the run's. Whatever it returns, the
	// cleanup is then registered: it takes the stack down with its volumes
	// and removes the run's copy of the secrets, after a failed step too.
	// An interrupt skips it.
	firstUp := func(u *testing.T) {
		defer t.Cleanup(func() { s.cleanup(t) })
		s.up(u, "round 1")
	}
	step(t, "round 1", func(t *testing.T) {
		step(t, "up", firstUp)
		step(t, "services", s.checkServices)
		step(t, "version", s.checkVersion)
		step(t, "health", s.checkHealth)
		step(t, "ports", s.checkPorts)
		step(t, "credentials", s.readCredentials)
		step(t, "check from the host", func(t *testing.T) { s.checkFromHost(t, s.creds.CollectorConfig) })
		step(t, "collector script", s.checkCollectorScript)
		step(t, "tenant default", s.snapshotTenant)
		step(t, "demo", func(t *testing.T) { s.demo(t, "round 1") })
		step(t, "doctor", s.doctorHealthy)
		step(t, "volumes", func(t *testing.T) { s.checkVolumes(t, 1) })
		step(t, "copy the secrets", s.copySecrets)
		step(t, "logs", func(t *testing.T) { s.checkLogs(t, "round 1") })
	})
	step(t, "round 2", func(t *testing.T) {
		step(t, "stop", func(t *testing.T) { s.stop(t, "round 1") })
		step(t, "down", s.downKeepingVolumes)
		step(t, "up", func(t *testing.T) { s.up(t, "round 2") })
		step(t, "services", s.checkServices)
		step(t, "init", s.checkReinit)
		step(t, "volumes", func(t *testing.T) { s.checkVolumes(t, 1) })
		step(t, "secrets unchanged", func(t *testing.T) { s.compareSecrets(t, nil, 0) })
		step(t, "tenant default after init", func(t *testing.T) { s.checkTenantUnchanged(t, "after the re-init") })
		step(t, "demo", func(t *testing.T) { s.demo(t, "round 2") })
		step(t, "tenant default after the demos", func(t *testing.T) { s.checkTenantUnchanged(t, "after both demos") })
		step(t, "logs", func(t *testing.T) { s.checkLogs(t, "round 2") })
	})
	step(t, "key rotation", s.rotateKey)
	step(t, "admin token rotation", s.rotateAdminToken)
	step(t, "logs", func(t *testing.T) { s.checkLogs(t, "rotations") })
	step(t, "stop", func(t *testing.T) { s.stop(t, "the end") })
	step(t, "down -v", s.downWithVolumes)
	t.Logf("times: %s", strings.Join(s.times, "; "))
}

// step runs f as a subtest and stops the test when it fails: every step
// builds on the state the ones before it left.
func step(t *testing.T, name string, f func(t *testing.T)) {
	t.Helper()
	if !t.Run(name, f) {
		t.FailNow()
	}
}

// up starts the stack and waits until every service is running or healthy
// and the one-shots have completed.
func (s *stack) up(t *testing.T, round string) {
	o := must(t, s.compose(t, 10*time.Minute, "up", "-d", "--wait", "--wait-timeout", "300"), "docker compose up -d --wait")
	s.times = append(s.times, fmt.Sprintf("%s up --wait %.1fs", round, o.took.Seconds()))
	t.Logf("%s: up -d --wait took %.1fs", round, o.took.Seconds())
}

// checkServices: the long-running services are running and healthy, both
// one-shots exited 0, nothing else runs, only the server publishes ports,
// the project is compose.yml's name, and its network and volumes are the
// declared ones (no anonymous volume).
func (s *stack) checkServices(t *testing.T) {
	ps := s.ps(t, false)
	var names []string
	for svc, e := range ps {
		names = append(names, svc)
		if slices.Contains(longRunning, svc) && (e.State != "running" || e.Health != "healthy") {
			t.Errorf("%s: state %q, health %q, want running and healthy", svc, e.State, e.Health)
		}
		if slices.Contains(oneShots, svc) && (e.State != "exited" || e.ExitCode != 0) {
			t.Errorf("%s: state %q, exit %d, want exited with 0", svc, e.State, e.ExitCode)
		}
		for _, p := range e.Publishers {
			if p.PublishedPort != 0 && svc != "server" {
				t.Errorf("%s publishes %d on %s", svc, p.TargetPort, p.URL)
			}
		}
	}
	slices.Sort(names)
	want := slices.Concat(longRunning, oneShots)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("services %v, want %v", names, want)
	}

	labels := s.quiet(t, time.Minute, "network", "inspect", "--format", `{{index .Labels "com.docker.compose.project"}}`, network)
	if got := strings.TrimSpace(labels.stdout); got != project {
		t.Errorf("the network %s belongs to project %q, want %q", network, got, project)
	}
	vols := lines(s.quiet(t, time.Minute, "volume", "ls", "--filter", "label=com.docker.compose.project="+project, "--format", "{{.Name}}").stdout)
	slices.Sort(vols)
	var wantVols []string
	for _, v := range slices.Concat(secretVolumes, dataVolumes) {
		wantVols = append(wantVols, volume(v))
	}
	slices.Sort(wantVols)
	if !slices.Equal(vols, wantVols) {
		t.Errorf("the project's volumes are %v, want %v", vols, wantVols)
	}
	var ids []string
	for _, e := range ps {
		ids = append(ids, e.ID)
	}
	mounts := s.quiet(t, time.Minute, append([]string{"inspect", "--format",
		`{{.Name}}{{range .Mounts}} {{.Type}}:{{.Name}}{{end}}`}, ids...)...)
	for _, l := range lines(mounts.stdout) {
		f := strings.Fields(l)
		for _, m := range f[1:] {
			kind, name, _ := strings.Cut(m, ":")
			if kind != "volume" || !slices.Contains(wantVols, name) {
				t.Errorf("%s mounts %s, not one of compose.yml's volumes", f[0], m)
			}
		}
	}
}

// checkVersion: the image's binary reports the image's version and embeds a
// well-formed collector build.
func (s *stack) checkVersion(t *testing.T) {
	o := must(t, s.compose(t, 3*time.Minute, "run", "--rm", "-T", "--entrypoint", "/usr/local/bin/signalgate", "cli", "version", "--require-collector"),
		"version --require-collector")
	if got := strings.TrimSpace(o.stdout); got != s.version {
		t.Errorf("version --require-collector printed %q, want %q", got, s.version)
	}
}

// hostClient makes the requests from the host.
var hostClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

// get GETs a URL from the host and returns the status and body.
func get(t *testing.T, u string) (int, []byte) {
	t.Helper()
	resp, err := hostClient.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	return resp.StatusCode, body
}

// checkHealth: /healthz answers 200 and /readyz {"status":"ok"} on the
// host's published port.
func (s *stack) checkHealth(t *testing.T) {
	base := fmt.Sprintf("http://127.0.0.1:%d", s.port)
	if code, body := get(t, base+"/healthz"); code != http.StatusOK {
		t.Errorf("GET /healthz: %d %s", code, body)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		code, body := get(t, base+"/readyz")
		var st struct{ Status string }
		_ = json.Unmarshal(body, &st)
		if code == http.StatusOK && st.Status == "ok" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET /readyz: %d %s, want 200 with status ok", code, body)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// checkPorts: the server publishes exactly the data port and the admin port,
// both on the host's loopback; the metrics port is not published; the admin
// plane answers on 127.0.0.1 and neither port answers on another address of
// this host.
func (s *stack) checkPorts(t *testing.T) {
	ps := s.ps(t, true)
	o := s.quiet(t, time.Minute, "inspect", "--format", "{{json .NetworkSettings.Ports}}", ps["server"].ID)
	var ports map[string][]struct{ HostIp, HostPort string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(o.stdout)), &ports); err != nil {
		t.Fatalf("the server's ports: %v\n%s", err, o.stdout)
	}
	published := map[string]string{}
	for port, bindings := range ports {
		for _, b := range bindings {
			published[port] += b.HostIp + ":" + b.HostPort + " "
		}
	}
	want := map[string]string{
		"8080/tcp": fmt.Sprintf("127.0.0.1:%d ", s.port),
		"8081/tcp": fmt.Sprintf("127.0.0.1:%d ", s.admin),
	}
	if fmt.Sprint(published) != fmt.Sprint(want) {
		t.Errorf("the server publishes %v, want %v", published, want)
	}
	if o := s.compose(t, time.Minute, "port", "server", "9090"); o.code == 0 && strings.Contains(o.stdout, ":") && !strings.HasSuffix(strings.TrimSpace(o.stdout), ":0") {
		t.Errorf("docker compose port server 9090 = %q: the metrics port is published", strings.TrimSpace(o.stdout))
	}

	if code, body := get(t, fmt.Sprintf("http://127.0.0.1:%d/admin/v1/status", s.admin)); code != http.StatusUnauthorized {
		t.Errorf("GET /admin/v1/status without a token on 127.0.0.1: %d %s, want 401", code, body)
	}
	ip := otherAddress()
	if ip == "" {
		t.Logf("this host has no other IPv4 address: the loopback-only check is the published bindings alone")
		return
	}
	for _, p := range []int{s.port, s.admin} {
		addr := net.JoinHostPort(ip, strconv.Itoa(p))
		if c, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
			c.Close()
			t.Errorf("%s accepts connections: the port is published beyond the loopback", addr)
		}
	}
	t.Logf("neither port answers on %s", ip)
}

// otherAddress is an IPv4 address of this host outside the loopback and
// link-local ranges, or "".
func otherAddress() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := n.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				return ip4.String()
			}
		}
	}
	return ""
}

// readCredentials: `credentials show -o json` gives exactly the five members,
// tenant default, a valid API key, the host URLs that follow SG_PORT and
// SG_ADMIN_PORT, and a collector config. Its output is never printed.
func (s *stack) readCredentials(t *testing.T) {
	o := s.tool(t, true, "cli", "credentials", "show", "-o", "json")
	dec := json.NewDecoder(strings.NewReader(o.stdout))
	dec.DisallowUnknownFields()
	var c bootstrap.Credentials
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("credentials show -o json is not the credentials record (%s)", redact(err.Error()))
	}
	if c.TenantID != "default" {
		t.Errorf("tenant_id %q, want default", c.TenantID)
	}
	if err := credential.Check(credential.APIKey, c.APIKey); err != nil {
		t.Errorf("api_key: %v", err)
	}
	if want := fmt.Sprintf("http://localhost:%d", s.port); c.BaseURL != want {
		t.Errorf("base_url %q, want %q", c.BaseURL, want)
	}
	if want := fmt.Sprintf("http://127.0.0.1:%d", s.admin); c.AdminURL != want {
		t.Errorf("admin_url %q, want %q", c.AdminURL, want)
	}
	cc, err := collectorconfig.Decode(c.CollectorConfig)
	if err != nil {
		t.Fatalf("collector_config: %v", err)
	}
	s.creds, s.kid = c, cc.KID.String()
	t.Logf("credentials: tenant %s, an API key, collector config of key %s", c.TenantID, s.kid)
}

// checkAnswer is the data of a /v1/check answer.
type checkAnswer struct {
	CheckID       string `json:"check_id"`
	Action        string `json:"action"`
	EnvelopeError string `json:"envelope_error"`
}

// checkFromHost: a /v1/check from the host to the credentials' base_url,
// with their API key and an envelope sealed from config, is allowed with no
// envelope error.
func (s *stack) checkFromHost(t *testing.T, config string) {
	sealer, err := envelope.NewSealer(config)
	if err != nil {
		t.Fatal(err)
	}
	env, err := sealer.Seal(map[string]any{"timezone": "Etc/UTC", "hardware_concurrency": 8}, envelope.SealOptions{})
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(s.creds.BaseURL)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"user_id": "smoke-user", "ip": "198.51.100.7", "method": "smoke.check",
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "envelope": env,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ans, err := adminclient.Do[checkAnswer](ctx, adminclient.New(base, s.creds.APIKey, 10*time.Second), http.MethodPost, "/v1/check", nil, body)
	if err != nil {
		t.Fatalf("POST %s/v1/check: %s", s.creds.BaseURL, redact(err.Error()))
	}
	id, err := uuid.Parse(ans.CheckID)
	if err != nil || id.Version() != 7 {
		t.Errorf("check_id %q is not a UUIDv7", ans.CheckID)
	}
	if ans.Action != "allow" || ans.EnvelopeError != "" {
		t.Errorf("POST /v1/check = action %q, envelope_error %q; want allow and none", ans.Action, ans.EnvelopeError)
	}
	t.Logf("POST %s/v1/check from the host: %s, check %s", s.creds.BaseURL, ans.Action, ans.CheckID)
}

// checkCollectorScript: the collector config of tenant default is the
// credentials' one, and its script tag loads, from the host, a script whose
// SRI hash it carries.
func (s *stack) checkCollectorScript(t *testing.T) {
	o := s.tool(t, false, "cli", "collector-config", "-o", "json")
	var cc struct {
		TenantID  string `json:"tenant_id"`
		KID       string `json:"kid"`
		Config    string `json:"config"`
		ScriptTag string `json:"script_tag"`
		Warning   string `json:"warning"`
	}
	if err := json.Unmarshal([]byte(o.stdout), &cc); err != nil {
		t.Fatalf("collector-config -o json: %v", err)
	}
	if cc.TenantID != "default" || cc.KID != s.kid || cc.Config != s.creds.CollectorConfig || cc.Warning != "" {
		t.Errorf("collector-config: tenant %q, kid %q, warning %q, config equal to the credentials' %v; want default, %s, none, true",
			cc.TenantID, cc.KID, cc.Warning, cc.Config == s.creds.CollectorConfig, s.kid)
	}
	src, err := browser.ScriptURL(s.creds.BaseURL, s.version)
	if err != nil {
		t.Fatal(err)
	}
	code, script := get(t, src)
	if code != http.StatusOK || len(script) == 0 {
		t.Fatalf("GET %s: %d (%d bytes)", src, code, len(script))
	}
	if want := browser.ScriptTag(src, browser.Integrity(script)); cc.ScriptTag != want {
		t.Errorf("script_tag %s, want %s (the SRI hash of the script the server serves)", cc.ScriptTag, want)
	}
	sum := sha512.Sum384(script)
	if !strings.Contains(cc.ScriptTag, base64.StdEncoding.EncodeToString(sum[:])) {
		t.Errorf("script_tag %s does not carry the sha384 of %s", cc.ScriptTag, src)
	}
	t.Logf("GET %s: %d bytes, matching the script tag's SRI hash", src, len(script))
}

// doneIn is the demo's last line: its elapsed time.
var doneIn = regexp.MustCompile(`done in ([0-9]+(?:\.[0-9]+)?)s`)

// demo runs `demo --assert` and records its elapsed time, which must be
// under demoLimit.
func (s *stack) demo(t *testing.T, round string) {
	o := s.tool(t, false, "demo", "--assert")
	t.Logf("demo --assert:\n%s", indent(redact(o.stdout)))
	m := doneIn.FindStringSubmatch(o.stdout)
	if m == nil {
		t.Fatalf("the demo printed no `done in` line")
	}
	secs, _ := strconv.ParseFloat(m[1], 64)
	elapsed := time.Duration(secs * float64(time.Second))
	s.times = append(s.times, fmt.Sprintf("%s demo %.1fs (docker compose run %.1fs)", round, secs, o.took.Seconds()))
	if elapsed >= demoLimit {
		t.Errorf("the demo took %s, want under %s", elapsed, demoLimit)
	}
	for _, want := range []string{"bot   -> BLOCK", "human -> ALLOW", "cleaned up:"} {
		if !strings.Contains(o.stdout, want) {
			t.Errorf("the demo's output has no %q", want)
		}
	}
	if strings.Contains(o.stdout, "warning:") {
		t.Errorf("the demo warned")
	}
}

// keyItem is one API key of `api-keys list -o json`.
type keyItem struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Prefix string `json:"prefix"`
	Status string `json:"status"`
}

// apiKeys lists tenant default's API keys: the raw JSON and the items.
func (s *stack) apiKeys(t *testing.T) (string, []keyItem) {
	o := s.tool(t, false, "cli", "api-keys", "list", "-o", "json")
	var page struct{ Items []keyItem }
	if err := json.Unmarshal([]byte(o.stdout), &page); err != nil {
		t.Fatalf("api-keys list -o json: %v", err)
	}
	return o.stdout, page.Items
}

// readTenant reads tenant default through the CLI: its record, its API
// keys, flows and rules. It fails unless default has exactly one active key,
// the init key with the credentials' prefix, and the collector id of the
// credentials' config.
func (s *stack) readTenant(t *testing.T) tenantSnapshot {
	o := s.tool(t, false, "cli", "tenants", "get", "default", "-o", "json")
	var tn struct {
		ID          string `json:"id"`
		CollectorID string `json:"collector_id"`
	}
	if err := json.Unmarshal([]byte(o.stdout), &tn); err != nil || tn.ID != "default" {
		t.Fatalf("tenants get default -o json: %v %q", err, tn.ID)
	}
	cc, _ := collectorconfig.Decode(s.creds.CollectorConfig)
	if tn.CollectorID != cc.CollectorID {
		t.Errorf("tenant default's collector_id %q, the credentials' config %q", tn.CollectorID, cc.CollectorID)
	}
	raw, keys := s.apiKeys(t)
	if len(keys) != 1 || keys[0].Name != bootstrap.InitKeyName || keys[0].Status != "active" ||
		keys[0].Prefix != credential.DisplayPrefix(s.creds.APIKey) {
		var named []string
		for _, k := range keys {
			named = append(named, fmt.Sprintf("%s (%s, %s, prefix of the credentials' key: %v)", k.ID, k.Name, k.Status,
				k.Prefix == credential.DisplayPrefix(s.creds.APIKey)))
		}
		t.Fatalf("tenant default's API keys are %s; want one active key %q with the credentials' prefix", strings.Join(named, ", "), bootstrap.InitKeyName)
	}
	flows := s.tool(t, false, "cli", "flows", "list", "-o", "json")
	rules := s.tool(t, false, "cli", "rules", "list", "-o", "json")
	return tenantSnapshot{Tenant: o.stdout, Keys: raw, Flows: flows.stdout, Rules: rules.stdout}
}

// snapshotTenant: tenant default as init left it, before any demo ran; kept
// for the comparisons of round 2.
func (s *stack) snapshotTenant(t *testing.T) {
	s.initial = s.readTenant(t)
	if _, err := s.initial.same(s.initial); err != nil {
		t.Fatalf("tenant default's answers are not JSON: %v", err)
	}
	t.Logf("tenant default: one active key (%s), read before the first demo", bootstrap.InitKeyName)
}

// checkTenantUnchanged: tenant default (record, keys, flows, rules) is as it
// was before the first demo.
func (s *stack) checkTenantUnchanged(t *testing.T, when string) {
	now := s.readTenant(t)
	same, err := s.initial.same(now)
	if err != nil {
		t.Fatalf("tenant default %s: %v", when, err)
	}
	if !same {
		t.Errorf("tenant default changed %s; before the first demo:\n%s\n%s:\n%s", when, s.initial.shown(), when, now.shown())
	}
	t.Logf("tenant default %s: record, key, flows and rules as before the first demo", when)
}

// statLine is one entry of a volume: path|uid|gid|mode|type.
func statLine(path string, uid, gid int, mode uint32, kind string) string {
	return fmt.Sprintf("%s|%d|%d|%o|%s", path, uid, gid, mode, kind)
}

// checkVolumes: the secret volumes hold exactly the files the secrets step
// and init write, with their owners and modes (the database files root's
// and world-readable, for the datastores' own users; the app and keyring
// files the image user's and private), and keys RSA keys.
func (s *stack) checkVolumes(t *testing.T, keys int) {
	o := must(t, s.throwaway(t, "stat", append([]string{"--network", "none"}, secretMounts()...), toolImage,
		"sh", "-c", `find /v/db /v/app /v/keyring -exec stat -c '%n|%u|%g|%a|%F' {} + | sort`), "stat the secret volumes")
	got := lines(o.stdout)
	dir, file := "directory", "regular file"
	db, app := uint32(bootstrap.DBDirMode), uint32(bootstrap.AppDirMode)
	dbf, appf := uint32(bootstrap.DBFileMode), uint32(bootstrap.AppFileMode)
	want := []string{
		statLine("/v/db", 0, 0, db, dir),
		statLine("/v/app", bootstrap.AppUID, bootstrap.AppGID, app, dir),
		statLine("/v/keyring", bootstrap.AppUID, bootstrap.AppGID, app, dir),
	}
	for _, f := range []string{bootstrap.PGPasswordFile, bootstrap.CHPasswordFile, bootstrap.ValkeyPasswordFile, bootstrap.ValkeyConfFile} {
		want = append(want, statLine("/v/db/"+f, 0, 0, dbf, file))
	}
	for _, f := range []string{bootstrap.AdminTokenFile, bootstrap.CredentialsFile} {
		want = append(want, statLine("/v/app/"+f, bootstrap.AppUID, bootstrap.AppGID, appf, file))
	}
	pem := regexp.MustCompile(`^/v/keyring/[0-9a-f]{16}\.pem\|`)
	n := 0
	for _, l := range got {
		if pem.MatchString(l) {
			n++
			path, _, _ := strings.Cut(l, "|")
			want = append(want, statLine(path, bootstrap.AppUID, bootstrap.AppGID, appf, file))
		}
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the secret volumes hold\n%s\nwant\n%s", indent(strings.Join(got, "\n")), indent(strings.Join(want, "\n")))
	}
	if n != keys {
		t.Errorf("the keyring holds %d keys, want %d", n, keys)
	}
	if !slices.Contains(got, statLine("/v/keyring/"+s.kid+".pem", bootstrap.AppUID, bootstrap.AppGID, appf, file)) {
		t.Errorf("the keyring has no file for the credentials' key %s", s.kid)
	}
}

// copySecrets copies the three secret volumes, owners and modes kept, into a
// volume of this run, for the comparisons with cmp later. Nothing leaves
// Docker.
func (s *stack) copySecrets(t *testing.T) {
	must(t, s.docker(t, time.Minute, "volume", "create", "--label", s.label(), s.snap), "docker volume create")
	opts := append([]string{"--network", "none"}, secretMounts()...)
	opts = append(opts, "-v", s.snap+":/snap")
	must(t, s.throwaway(t, "copy", opts, toolImage, "sh", "-c", "cp -a /v/db /v/app /v/keyring /snap/"), "copy the secret volumes")
}

// compareSecrets compares every file of the secret volumes with round 1's
// copy, with cmp inside a throwaway container, and prints only the names.
// changed names the files that must differ; added is how many files must be
// new (each a new key in the keyring).
func (s *stack) compareSecrets(t *testing.T, changed []string, added int) {
	opts := append([]string{"--network", "none"}, secretMounts()...)
	opts = append(opts, "-v", s.snap+":/snap:ro")
	script := `cd /snap && find . -type f | sort > /tmp/then
cd /v && find . -type f | sort > /tmp/now
while read -r f; do
  if [ ! -e "/v/$f" ]; then echo "missing $f"; elif cmp -s "/snap/$f" "/v/$f"; then echo "same $f"; else echo "differs $f"; fi
done < /tmp/then
while read -r f; do [ -e "/snap/$f" ] || echo "new $f"; done < /tmp/now`
	o := must(t, s.throwaway(t, "cmp", opts, toolImage, "sh", "-c", script), "compare the secret files")
	var same, differs, missing, fresh []string
	for _, l := range lines(o.stdout) {
		state, f, _ := strings.Cut(l, " ")
		f = strings.TrimPrefix(f, "./")
		switch state {
		case "same":
			same = append(same, f)
		case "differs":
			differs = append(differs, f)
		case "missing":
			missing = append(missing, f)
		case "new":
			fresh = append(fresh, f)
		default:
			t.Fatalf("compare: unexpected line %q", l)
		}
	}
	slices.Sort(changed)
	if !slices.Equal(differs, changed) {
		t.Errorf("changed files %v, want %v", differs, changed)
	}
	if len(missing) > 0 {
		t.Errorf("files gone since round 1: %v", missing)
	}
	if len(fresh) != added {
		t.Errorf("new files %v, want %d", fresh, added)
	}
	for _, f := range fresh {
		if !regexp.MustCompile(`^keyring/[0-9a-f]{16}\.pem$`).MatchString(f) {
			t.Errorf("new file %s is not a key", f)
		}
	}
	if len(same) < 7-len(changed) {
		t.Errorf("only %d files compared equal: %v", len(same), same)
	}
	t.Logf("compared with round 1 (cmp): %d equal, changed %v, new %v", len(same), differs, fresh)
}

// checkLogs: init's output holds no credential (its output is not a
// terminal), neither the server nor the worker logged an error, and the
// server answered no request with 409 or a 5xx.
func (s *stack) checkLogs(t *testing.T, round string) {
	initLog := s.logs(t, "init")
	if credentialLike.MatchString(initLog) {
		t.Errorf("init's output holds a credential-shaped value (not printed)")
	}
	if errs := errorRecords(initLog); len(errs) > 0 {
		t.Errorf("init logged errors:\n%s", indent(strings.Join(errs, "\n")))
	}
	for _, svc := range []string{"server", "worker"} {
		if errs := errorRecords(s.logs(t, svc)); len(errs) > 0 {
			t.Errorf("%s logged errors:\n%s", svc, indent(strings.Join(errs, "\n")))
		}
	}
	statuses := accessStatuses(s.logs(t, "server"))
	for code, n := range statuses {
		if code == http.StatusConflict || code >= 500 {
			t.Errorf("the server answered %d %d times", code, n)
		}
	}
	t.Logf("%s: the server's access log has %v (every answer of 400 or more, a sample of the rest)", round, statuses)
}

// stop: `stop` ends the server and the worker within their grace period,
// each exiting 0 on SIGTERM, with no error logged on the way down (the
// HTTP shutdown, the event sink's drain, the key-usage flush). `down`
// removes the containers, and their logs with them, so this runs first.
func (s *stack) stop(t *testing.T, when string) {
	o := must(t, s.compose(t, 5*time.Minute, "stop"), "docker compose stop")
	s.times = append(s.times, fmt.Sprintf("%s stop %.1fs", when, o.took.Seconds()))
	ps := s.ps(t, true)
	for _, svc := range []string{"server", "worker"} {
		if e := ps[svc]; e.State != "exited" || e.ExitCode != 0 {
			t.Errorf("%s after stop: state %q, exit %d, want exited with 0", svc, e.State, e.ExitCode)
		}
		if errs := errorRecords(s.logs(t, svc)); len(errs) > 0 {
			t.Errorf("%s logged errors:\n%s", svc, indent(strings.Join(errs, "\n")))
		}
	}
	t.Logf("stop took %.1fs; the server and the worker exited 0", o.took.Seconds())
}

// downKeepingVolumes: `down` removes the containers and the network and
// keeps every volume.
func (s *stack) downKeepingVolumes(t *testing.T) {
	must(t, s.compose(t, 5*time.Minute, "down"), "docker compose down")
	if left := lines(s.quiet(t, time.Minute, "ps", "-a", "--filter", "label=com.docker.compose.project="+project, "--format", "{{.Names}}").stdout); len(left) > 0 {
		t.Errorf("containers left after down: %v", left)
	}
	vols := lines(s.quiet(t, time.Minute, "volume", "ls", "--format", "{{.Name}}").stdout)
	for _, v := range slices.Concat(secretVolumes, dataVolumes) {
		if !slices.Contains(vols, volume(v)) {
			t.Errorf("down removed the volume %s", volume(v))
		}
	}
}

// checkReinit: the second up's secrets step kept every file and init found
// the database initialised and wrote nothing.
func (s *stack) checkReinit(t *testing.T) {
	secrets := s.logs(t, "secrets")
	kept := 0
	for _, l := range lines(secrets) {
		switch strings.Fields(l)[0] {
		case "kept":
			kept++
		case "generated", "written", "rotated":
			t.Errorf("secrets on the re-run: %s", redact(l))
		}
	}
	if kept < 6 {
		t.Errorf("secrets kept %d files on the re-run, want every one:\n%s", kept, indent(redact(secrets)))
	}
	if strings.Contains(secrets, "not running as root") {
		t.Errorf("the secrets step did not run as root")
	}
	initLog := s.logs(t, "init")
	if !strings.Contains(initLog, "SignalGate is already initialised") ||
		!slices.ContainsFunc(records(initLog), func(r record) bool { return strings.HasPrefix(r.Msg, "bootstrap init: already initialised") }) {
		t.Errorf("init did not report the deployment as already initialised:\n%s", indent(redact(initLog)))
	}
	if strings.Contains(initLog, "SignalGate is initialised:") {
		t.Errorf("init initialised the database again")
	}
	t.Logf("secrets kept %d files; init: already initialised, nothing written", kept)
}

// keyView is one key of `keys -o json`.
type keyView struct {
	KID    string `json:"kid"`
	Newest bool   `json:"newest"`
}

// rotateKey: `keys rotate` writes a second key, SIGHUP makes the running
// server load it (the same container, not restarted), the collector config
// moves to it, and envelopes sealed for either key open.
func (s *stack) rotateKey(t *testing.T) {
	o := s.tool(t, false, "keys", "rotate")
	m := regexp.MustCompile(`added key ([0-9a-f]{16})`).FindStringSubmatch(o.stdout)
	if m == nil {
		t.Fatalf("keys rotate printed no new key:\n%s", indent(o.stdout))
	}
	newKID := m[1]
	// Before the reload, doctor names the key the server has not loaded
	// and the HUP.
	pending := s.doctorJSON(t)
	f := pending.only(t, "keyring.not_reloaded")
	if f.Severity != doctor.SeverityWarn || !strings.Contains(f.Message, "the server has not loaded "+newKID) ||
		!strings.Contains(f.Fix, "docker compose kill -s HUP server") {
		t.Errorf("doctor before the HUP: %+v", f)
	}
	before := s.serverState(t)
	must(t, s.compose(t, time.Minute, "kill", "-s", "HUP", "server"), "docker compose kill -s HUP server")

	var keys []keyView
	deadline := time.Now().Add(30 * time.Second)
	for {
		out := s.tool(t, false, "cli", "keys", "-o", "json")
		var page struct{ Items []keyView }
		if err := json.Unmarshal([]byte(out.stdout), &page); err != nil {
			t.Fatalf("keys -o json: %v", err)
		}
		if keys = page.Items; len(keys) == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	var kids []string
	newest := ""
	for _, k := range keys {
		kids = append(kids, k.KID)
		if k.Newest {
			newest = k.KID
		}
	}
	slices.Sort(kids)
	want := []string{s.kid, newKID}
	slices.Sort(want)
	if !slices.Equal(kids, want) || newest != newKID {
		t.Fatalf("after SIGHUP the server lists keys %v (newest %q), want %v (newest %s)", kids, newest, want, newKID)
	}
	if after := s.serverState(t); after != before {
		t.Errorf("the server container changed under SIGHUP: %s, then %s", before, after)
	}
	s.waitHealthy(t, "server", 30*time.Second)

	cc := s.tool(t, false, "cli", "collector-config", "-o", "json")
	var c struct {
		KID    string `json:"kid"`
		Config string `json:"config"`
	}
	if err := json.Unmarshal([]byte(cc.stdout), &c); err != nil || c.KID != newKID {
		t.Fatalf("collector-config after the rotation: kid %q (%v), want %s", c.KID, err, newKID)
	}
	s.checkFromHost(t, c.Config)
	s.checkFromHost(t, s.creds.CollectorConfig)
	s.checkVolumes(t, 2)
	// After it, the keyring finding is gone, and doctor's round trip seals
	// with the new key.
	reloaded := s.doctorJSON(t)
	if len(reloaded.find("keyring.not_reloaded")) != 0 || len(reloaded.find("keyring.ok")) != 1 {
		t.Errorf("doctor after the HUP still names the keyring:\n%s", indent(reloaded.describe()))
	}
	if len(reloaded.find("round_trip.ok")) != 1 {
		t.Errorf("doctor's round trip after the HUP:\n%s", indent(reloaded.describe()))
	}
	t.Logf("key %s added; the server loaded it on SIGHUP and opens envelopes for %s and %s", newKID, s.kid, newKID)
}

// serverState is the server container's id, start time and restart count.
func (s *stack) serverState(t *testing.T) string {
	o := s.quiet(t, time.Minute, "inspect", "--format", "{{.Id}} {{.State.StartedAt}} {{.RestartCount}} {{.State.Running}}", s.ps(t, true)["server"].ID)
	return strings.TrimSpace(o.stdout)
}

// rotateAdminToken: `secrets --rotate-admin-token` replaces only the admin
// token; after a server restart the CLI works with the new token and the
// old one (round 1's copy) gets 401.
func (s *stack) rotateAdminToken(t *testing.T) {
	o := s.tool(t, false, "secrets", "--rotate-admin-token")
	if !regexp.MustCompile(`(?m)^rotated +` + regexp.QuoteMeta(bootstrap.AdminTokenPath) + `$`).MatchString(o.stdout) {
		t.Fatalf("secrets --rotate-admin-token did not rotate %s:\n%s", bootstrap.AdminTokenPath, indent(redact(o.stdout)))
	}
	s.compareSecrets(t, []string{"app/" + bootstrap.AdminTokenFile}, 1)
	must(t, s.compose(t, 3*time.Minute, "restart", "server"), "docker compose restart server")
	s.waitHealthy(t, "server", 2*time.Minute)

	s.tool(t, false, "cli", "tenants", "get", "default", "-o", "json")
	tokenAt := func(mount, file string) []string {
		return []string{"--network", network, "-v", mount,
			"-e", "SIGNALGATE_ADMIN_URL=http://server:8081", "-e", "SIGNALGATE_ADMIN_TOKEN_FILE=" + file}
	}
	cur := s.throwaway(t, "new-token", tokenAt(volume("sg-app-secrets")+":/app:ro", "/app/"+bootstrap.AdminTokenFile), s.image,
		"admin", "tenants", "get", "default")
	must(t, cur, "admin with the current token from a container")
	old := s.throwaway(t, "old-token", tokenAt(s.snap+":/snap:ro", "/snap/app/"+bootstrap.AdminTokenFile), s.image,
		"admin", "tenants", "get", "default")
	if old.code != 1 || !strings.Contains(old.stderr, ": 401") {
		t.Errorf("admin with round 1's token: exit %d, want 1 with a 401\n%s", old.code, indent(redact(old.combined())))
	}
	if statuses := accessStatuses(s.logs(t, "server")); statuses[http.StatusUnauthorized] == 0 {
		t.Errorf("the server's access log has no 401 after the old token was refused: %v", statuses)
	}
	t.Logf("the new admin token works; round 1's token gets 401")
	// That was the last use of round 1's copy of the secrets.
	s.dropSnapshot(t)
}

// downWithVolumes: `down -v` leaves no container, volume or network of the
// project.
func (s *stack) downWithVolumes(t *testing.T) {
	must(t, s.compose(t, 5*time.Minute, "down", "-v"), "docker compose down -v")
	var left []string
	left = append(left, lines(s.quiet(t, time.Minute, "ps", "-a", "--filter", "label=com.docker.compose.project="+project, "--format", "{{.Names}}").stdout)...)
	for _, v := range lines(s.quiet(t, time.Minute, "volume", "ls", "--format", "{{.Name}}").stdout) {
		if strings.HasPrefix(v, project+"_") {
			left = append(left, "volume "+v)
		}
	}
	for _, n := range lines(s.quiet(t, time.Minute, "network", "ls", "--format", "{{.Name}}").stdout) {
		if n == network {
			left = append(left, "network "+n)
		}
	}
	if len(left) > 0 {
		t.Errorf("left after down -v: %v", left)
	}
}

// doctorHealthy: `docker compose run --rm doctor --strict` exits 0 on the
// running stack: every check reached its source (the admin and data
// planes, the worker's ops listener, the keyring volume and
// credentials.json) and found nothing to fix. Its table is logged (it holds
// no secret) for the docs.
func (s *stack) doctorHealthy(t *testing.T) {
	o := s.tool(t, false, "doctor", "--strict")
	t.Logf("doctor --strict:\n%s", indent(redact(o.stdout)))
	if want := fmt.Sprintf("%d findings: %d ok, 0 info, 0 warn, 0 error, 0 skipped", len(doctor.Checks()), len(doctor.Checks())); !strings.Contains(o.stdout, want) {
		t.Errorf("doctor --strict: no %q in its output", want)
	}
	if credentialLike.MatchString(o.stdout + o.stderr) {
		t.Errorf("doctor's output holds a credential-shaped value (not printed)")
	}
	r := s.doctorJSON(t)
	if r.report.ServerVersion != s.version || r.report.Version != s.version {
		t.Errorf("doctor %s, server %s; want both %s", r.report.Version, r.report.ServerVersion, s.version)
	}
	if f := r.only(t, "round_trip.ok"); !strings.Contains(f.Message, "explain found the check") {
		t.Errorf("doctor's round trip: %s", f.Message)
	}
}

// doctorReport is one `doctor -o json` run.
type doctorReport struct{ report doctor.Report }

// doctorJSON runs `docker compose run --rm doctor -o json` (its exit
// status not checked: a warning is exit 0, an error exit 1) and decodes the
// report.
func (s *stack) doctorJSON(t *testing.T) doctorReport {
	t.Helper()
	o := s.compose(t, 3*time.Minute, "run", "--rm", "-T", "doctor", "-o", "json")
	var r doctorReport
	if err := json.Unmarshal([]byte(o.stdout), &r.report); err != nil {
		t.Fatalf("doctor -o json: exit %d, the report does not decode: %v\n%s", o.code, err, indent(redact(o.combined())))
	}
	if credentialLike.MatchString(o.stdout + o.stderr) {
		t.Errorf("doctor's output holds a credential-shaped value (not printed)")
	}
	t.Logf("doctor -o json: exit %d\n%s", o.code, indent(r.describe()))
	return r
}

// find returns the report's findings of id.
func (r doctorReport) find(id string) []doctor.Finding {
	var out []doctor.Finding
	for _, f := range r.report.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

// only returns the one finding of id, failing the test otherwise.
func (r doctorReport) only(t *testing.T, id string) doctor.Finding {
	t.Helper()
	got := r.find(id)
	if len(got) != 1 {
		t.Fatalf("doctor gave %d findings %s, want 1:\n%s", len(got), id, indent(r.describe()))
	}
	return got[0]
}

// describe prints the findings one per line (they hold no secret).
func (r doctorReport) describe() string {
	var b strings.Builder
	for _, f := range r.report.Findings {
		fmt.Fprintf(&b, "%-7s %-26s %s\n", f.Severity, f.ID, redact(f.Message))
	}
	return b.String()
}

//go:build clientst1

// The clients' T1 harness: every client of clients/ against one real
// signalgate serve. It is behind the build tag clientst1 (run it with
// `make test-clients-t1`), so the default `go test ./...` never compiles it
// and needs neither Node, Python, Java, PHP nor .NET.

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// t1ScenariosVar names the file of resolved scenarios a client's T1 runner
// reads.
const t1ScenariosVar = "SIGNALGATE_T1_SCENARIOS"

// t1ResultsVar names the file a client's T1 runner appends the name of each
// scenario it completed to, one per line, once every check of the scenario
// passed: a scenario that was skipped, left out or failed is not written.
const t1ResultsVar = "SIGNALGATE_T1_RESULTS"

// t1Resolved is the file the harness writes for one client: each scenario
// of t1-scenarios.v1.json, in the fixture's order, with the client's base
// URL and API key and the event, every directive replaced by its value for
// this run (the language in user_id, envelopes sealed when the file is
// written). The runner reads the expectations from the fixture itself.
type t1Resolved struct {
	Contract  string               `json:"contract"`
	Version   int                  `json:"version"`
	Lang      string               `json:"lang"`
	Scenarios []t1ResolvedScenario `json:"scenarios"`
}

type t1ResolvedScenario struct {
	Name    string              `json:"name"`
	BaseURL string              `json:"base_url"`
	APIKey  string              `json:"api_key"`
	Event   apitest.ClientEvent `json:"event"`
}

// t1Runner is one client's T1 runner, run as a subprocess in the client's
// directory.
type t1Runner struct {
	lang string
	dir  string
	// env is added to the subprocess's cleaned environment.
	env []string
	// prepare runs before the scenarios are sealed (so a slow build does
	// not age the envelopes) and returns the command line of the run.
	prepare func(t *testing.T, r *t1Runner) []string
	// ran checks the output of a run that exited 0: the runner ran its
	// scenarios rather than nothing.
	ran func(out string) error
}

// t1Runners are the clients' runners in apitest.ClientLangs order. Every
// tool they need is checked before anything boots.
func t1Runners(t *testing.T, root string) []*t1Runner {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the Go runner needs the go command: %v", err)
	}
	python := filepath.Join(root, "clients", "python", ".venv", "bin", "python3")
	if _, err := os.Stat(python); err != nil {
		if python, err = exec.LookPath("python3"); err != nil {
			t.Fatalf("the Python runner needs python3 (with requests and pytest): %v", err)
		}
	}
	vitest := filepath.Join(root, "clients", "node", "node_modules", ".bin", "vitest")
	if _, err := os.Stat(vitest); err != nil {
		t.Fatalf("the Node runner needs the client's dev dependencies: run npm ci in clients/node (make test-clients-t1 does): %v", err)
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatalf("the Node runner needs node: %v", err)
	}
	mvn, err := exec.LookPath("mvn")
	if err != nil {
		t.Fatalf("the Java runner needs Maven (mvn) and a JDK 17 or later: %v", err)
	}
	if _, err := exec.LookPath("java"); err != nil {
		t.Fatalf("the Java runner needs a JDK 17 or later (java): %v", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatalf("the PHP runner needs PHP 8.1 or later with ext-curl (php): %v", err)
	}
	phpunit := filepath.Join(root, "clients", "php", "vendor", "bin", "phpunit")
	if _, err := os.Stat(phpunit); err != nil {
		t.Fatalf("the PHP runner needs the client's dev dependencies: run composer install in clients/php (make test-clients-t1 does): %v", err)
	}
	dotnet, err := t1DotnetHost()
	if err != nil {
		t.Fatalf("the .NET runner needs the .NET 10 SDK (dotnet): %v", err)
	}
	byLang := map[string]*t1Runner{
		"go": {
			lang: "go",
			dir:  filepath.Join(root, "clients", "go"),
			env:  []string{"GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local"},
			prepare: func(t *testing.T, r *t1Runner) []string {
				bin := filepath.Join(t.TempDir(), "clients-go-t1.test")
				out, err := runT1Command(t, r.dir, r.childEnv(), 5*time.Minute, goTool, "test", "-c", "-race", "-tags", "t1", "-o", bin, ".")
				if err != nil {
					t.Fatalf("build the Go client's T1 runner: %v\n%s", err, out)
				}
				return []string{bin, "-test.run", "^TestT1_Scenarios$", "-test.count", "1", "-test.v"}
			},
			ran: func(out string) error {
				if !strings.Contains(out, "--- PASS: TestT1_Scenarios (") {
					return errors.New("the run passed without running TestT1_Scenarios")
				}
				return nil
			},
		},
		"node": {
			lang: "node",
			dir:  filepath.Join(root, "clients", "node"),
			// No NODE_OPTIONS (childEnv drops an inherited one): the Node
			// client never touches Web Storage, and Node 20 to 24 exit 9 on
			// --no-webstorage in NODE_OPTIONS, a flag only Node 25+ knows.
			env: []string{"NO_COLOR=1"},
			prepare: func(*testing.T, *t1Runner) []string {
				return []string{vitest, "run", "--config", "vitest.t1.config.ts"}
			},
		},
		"python": {
			lang: "python",
			dir:  filepath.Join(root, "clients", "python"),
			env:  []string{"PYTHONDONTWRITEBYTECODE=1"},
			prepare: func(*testing.T, *t1Runner) []string {
				return []string{python, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests_t1"}
			},
		},
		"java": {
			lang: "java",
			dir:  filepath.Join(root, "clients", "java"),
			// MAVEN_SKIP_RC: no ~/.mavenrc or /etc/mavenrc adds options.
			// Every run takes the client's own empty settings file (-s), so
			// a settings.xml of the user's never applies; the profile t1
			// runs T1ScenariosTest alone, which the default suite leaves out.
			env: []string{"MAVEN_SKIP_RC=1"},
			prepare: func(t *testing.T, r *t1Runner) []string {
				// The test phase with a group no test has: Maven resolves and
				// forks Surefire and its JUnit Platform provider, and runs no
				// test, so everything the run needs is fetched before the
				// envelopes are sealed; the run itself is offline (-o), so a
				// missing artifact fails here, loudly, and not as a T1 result.
				out, err := runT1Command(t, r.dir, r.childEnv(), 5*time.Minute, mvn, "-B", "-s", "maven-settings.xml", "-Pt1", "test",
					"-Dsignalgate.test.groups=t1-prepare-runs-no-test")
				if err != nil {
					t.Fatalf("build the Java client's T1 runner: %v\n%s", err, out)
				}
				return []string{mvn, "-B", "-o", "-s", "maven-settings.xml", "-Pt1", "test"}
			},
			ran: func(out string) error {
				if !t1JavaRan.MatchString(out) {
					return errors.New("the run passed without running T1ScenariosTest")
				}
				return nil
			},
		},
		"php": {
			lang: "php",
			dir:  filepath.Join(root, "clients", "php"),
			// phpunit.t1.xml runs tests-t1/ alone, which the default suite
			// (phpunit.xml) leaves out; it fails on a skipped or incomplete
			// test.
			prepare: func(*testing.T, *t1Runner) []string {
				return []string{php, phpunit, "-c", "phpunit.t1.xml", "--no-progress"}
			},
			ran: func(out string) error {
				if !t1PHPRan.MatchString(out) {
					return errors.New("the run passed without running the T1 scenarios")
				}
				return nil
			},
		},
		"dotnet": {
			lang: "dotnet",
			dir:  filepath.Join(root, "clients", "dotnet"),
			// The opt-outs (childEnv keeps an inherited one but sets none),
			// and English output for the regex of ran. The client's
			// nuget.config names nuget.org alone; the runner is a program of
			// its own (tests/SignalGate.Oss.T1), which the client's default
			// suite does not hold.
			env: []string{"DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_NOLOGO=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1",
				"DOTNET_GENERATE_ASPNET_CERTIFICATE=false", "DOTNET_ADD_GLOBAL_TOOLS_TO_PATH=false",
				"TESTINGPLATFORM_TELEMETRY_OPTOUT=1", "DOTNET_CLI_UI_LANGUAGE=en"},
			prepare: func(t *testing.T, r *t1Runner) []string {
				out := t.TempDir()
				// No build server outlives the build: a node or compiler
				// server left running would hold the output pipes open.
				o, err := runT1Command(t, r.dir, r.childEnv(), 5*time.Minute, dotnet, "build", filepath.Join("tests", "SignalGate.Oss.T1", "SignalGate.Oss.T1.csproj"),
					"-c", "Release", "-warnaserror", "--disable-build-servers", "-o", out)
				if err != nil {
					t.Fatalf("build the .NET client's T1 runner: %v\n%s", err, o)
				}
				return []string{dotnet, filepath.Join(out, "SignalGate.Oss.T1.dll")}
			},
			ran: func(out string) error {
				if !t1DotnetRan.MatchString(out) {
					return errors.New("the run passed without running the T1 scenarios")
				}
				return nil
			},
		},
	}
	var out []*t1Runner
	for _, lang := range apitest.ClientLangs {
		r, ok := byLang[lang]
		if !ok {
			t.Fatalf("no T1 runner for the client language %q", lang)
		}
		out = append(out, r)
	}
	if len(out) != len(byLang) {
		t.Fatalf("%d T1 runners but %d client languages in apitest.ClientLangs %v: a runner's language is missing from it", len(byLang), len(out), apitest.ClientLangs)
	}
	return out
}

// t1JavaRan is Surefire's line for a T1ScenariosTest run that ran tests
// and none failed, erred or was skipped.
var t1JavaRan = regexp.MustCompile(`Tests run: [1-9][0-9]*, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: [^\n]* in ai\.signalgate\.oss\.T1ScenariosTest`)

// t1PHPRan is PHPUnit's summary of a run whose every test passed.
var t1PHPRan = regexp.MustCompile(`(?m)^OK \([1-9][0-9]* tests?, [0-9]+ assertions?\)$`)

// t1DotnetRan is the .NET runner's last line when every scenario passed.
var t1DotnetRan = regexp.MustCompile(`(?m)^T1 PASS: [1-9][0-9]* scenarios$`)

// t1DotnetHost finds the dotnet command: on PATH, else in DOTNET_ROOT (the
// variable of this process; a runner inherits no DOTNET_ROOT), else in the
// home directory's .dotnet, where the SDK's install script puts it.
func t1DotnetHost() (string, error) {
	if p, err := exec.LookPath("dotnet"); err == nil {
		return p, nil
	}
	name := "dotnet"
	if runtime.GOOS == "windows" {
		name = "dotnet.exe"
	}
	dirs := []string{os.Getenv("DOTNET_ROOT")}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".dotnet"))
	}
	var tried []string
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
		tried = append(tried, p)
	}
	return "", fmt.Errorf("not on PATH, nor at %s", strings.Join(tried, " or "))
}

// childEnv is this process's environment without the server's settings
// (the variables RunServe reads, every SIGNALGATE_*), without proxies (the
// server is on loopback) and without the variables that change how a
// runner's tool builds or imports, plus the runner's own.
func (r *t1Runner) childEnv(extra ...string) []string {
	return t1CleanEnv(os.Environ(), append(slices.Clone(r.env), extra...))
}

// t1DroppedVars are the inherited variables no runner sees, in either
// case: the proxies, and those that change how a runner's tool builds,
// resolves or imports (Go, Node and Python; Maven and the JVM; PHP's ini
// files; Composer's credentials).
var t1DroppedVars = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY",
	"GOFLAGS", "GOWORK", "GOTOOLCHAIN", "NODE_OPTIONS", "PYTHONPATH", "PYTEST_ADDOPTS",
	"MAVEN_OPTS", "MAVEN_ARGS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "PHPRC", "PHP_INI_SCAN_DIR",
	"COMPOSER_AUTH",
}

// t1KeptDotnetVars are the only DOTNET_* variables a runner inherits: the
// telemetry and first-run switches (the banner, the first-run experience,
// the development certificate and the global tools' PATH entry). Every
// other DOTNET_* (a different SDK root or roll-forward, a host trace, a
// NuGet or MSBuild setting) is dropped; a runner that needs one sets it in
// its own env.
var t1KeptDotnetVars = []string{"DOTNET_CLI_TELEMETRY_OPTOUT", "DOTNET_NOLOGO", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE",
	"DOTNET_GENERATE_ASPNET_CERTIFICATE", "DOTNET_ADD_GLOBAL_TOOLS_TO_PATH"}

// t1CleanEnv is environ (KEY=value lines) without the server's settings,
// t1DroppedVars and the DOTNET_* variables but t1KeptDotnetVars, then
// loopback as the only proxy exception, then own (the runner's
// variables, which come last and so win).
func t1CleanEnv(environ, own []string) []string {
	drop := map[string]bool{}
	for _, k := range serveVars {
		drop[k] = true
	}
	for _, k := range t1DroppedVars {
		drop[k] = true
		drop[strings.ToLower(k)] = true
	}
	var env []string
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if drop[k] || strings.HasPrefix(k, "SIGNALGATE_") {
			continue
		}
		if up := strings.ToUpper(k); strings.HasPrefix(up, "DOTNET_") && !slices.Contains(t1KeptDotnetVars, up) {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
	return append(env, own...)
}

// runT1Command runs one command in dir with env and returns its combined
// output.
func runT1Command(t *testing.T, dir string, env []string, timeout time.Duration, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.WaitDelay = 10 * time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if ctx.Err() != nil {
		err = fmt.Errorf("%w (stopped after %v)", err, timeout)
	}
	return out.String(), err
}

// t1Completed reads a runner's results file and checks that it names
// exactly the fixture's scenarios, in the fixture's order.
func t1Completed(path string, want []string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("the runner reported no completed scenario (%s is unreadable: %v)", t1ResultsVar, err)
	}
	got := strings.Fields(string(data))
	if slices.Equal(got, want) {
		return nil
	}
	var missing, extra []string
	for _, n := range want {
		if !slices.Contains(got, n) {
			missing = append(missing, n)
		}
	}
	for _, n := range got {
		if !slices.Contains(want, n) {
			extra = append(extra, n)
		}
	}
	return fmt.Errorf("the runner completed %d scenarios %q, want the fixture's %d in its order (not completed: %q; not in the fixture: %q)",
		len(got), got, len(want), missing, extra)
}

// t1RowCount is what ClickHouse holds for one user_id in one table.
type t1RowCount struct {
	n        uint64
	codes    []string // the distinct envelope_error values
	verdicts []string // the distinct verdicts (checks only)
}

// TestClients_T1 runs the Go, Node, Python, Java, PHP and .NET clients
// against one real signalgate serve with ClickHouse as the event sink,
// through each client's own T1 runner (clients/go t1_test.go under the
// build tag t1, clients/python/tests_t1, clients/node/test/t1 with
// vitest.t1.config.ts, clients/java T1ScenariosTest in the Maven profile
// t1, clients/php tests-t1 with phpunit.t1.xml, the program
// clients/dotnet/tests/SignalGate.Oss.T1), with the scenarios of
// testdata/contract/clients/t1-scenarios.v1.json:
//
//   - setup, through the admin API: the fixture's tenant, its rules (the
//     test waits until a check sees the block rule) and an API key;
//   - for each client, the scenarios resolved into a file: the server's
//     data URL, the key and an envelope sealed per scenario with the
//     deployment key and the setup tenant's collector_id, written when that
//     client's run starts;
//   - the runner as a subprocess with SIGNALGATE_T1_SCENARIOS naming the
//     file and SIGNALGATE_T1_RESULTS a file it appends each completed
//     scenario's name to: it fails the harness unless it exits 0, the Go,
//     Java, PHP and .NET ones ran their tests, and the results name every
//     scenario of the fixture, in its order (so a skipped or left-out
//     scenario fails the run);
//   - once the server has stopped and drained its sink, the rows of every
//     scenario's user_id in the checks and events tables of ClickHouse: the
//     fixture's counts, the raw envelope_error of every row, the verdict
//     each check answered, no row for a replayed envelope and no row for a
//     user_id the fixture does not expect.
func TestClients_T1(t *testing.T) {
	ctx := t.Context()
	f := apitest.LoadClientT1(t)
	root := envelopetest.RepoRoot()
	runners := t1Runners(t, root)

	chDB := chDatabaseName(t)
	serveEnv(t, withClickHouse(chDB, map[string]string{"EVENT_SINK": "clickhouse"}))
	if err := RunMigrate(ctx, "v-test"); err != nil {
		t.Fatalf("RunMigrate: %v", err)
	}
	tenant, _ := f.SetupTenant()

	// The block scenario's ip and method, which the setup rule must block.
	var blockIP, blockMethod string
	for _, sc := range f.Scenarios {
		if r := sc.Expect.Result; sc.Call == apitest.RouteCheck && r != nil && r.Action.Value == "block" {
			blockIP, blockMethod = sc.Event.IP, sc.Event.Method
			break
		}
	}
	if blockIP == "" {
		t.Fatal("the fixture has no check scenario answered block")
	}

	started := time.Now()
	// The server runs in a sub-test so that its cleanup (cancel, then a
	// clean return, which drains the sink) has finished before the tables
	// are read.
	t.Run("serve", func(t *testing.T) {
		served := launchServe(t)

		status, resp := adminCall(t, served, http.MethodPost, "/admin/v1/tenants", f.Setup.Tenant)
		if status != http.StatusCreated {
			t.Fatalf("create the setup tenant: %d %+v", status, resp)
		}
		var tn struct {
			ID          string `json:"id"`
			CollectorID string `json:"collector_id"`
		}
		if err := json.Unmarshal(resp.Data, &tn); err != nil || tn.ID != tenant || tn.CollectorID == "" {
			t.Fatalf("the setup tenant: %s (%v)", resp.Data, err)
		}
		status, resp = adminCall(t, served, http.MethodPost, "/admin/v1/tenants/"+tenant+"/api-keys", []byte(`{"name":"t1-clients"}`))
		if status != http.StatusCreated {
			t.Fatalf("create the API key: %d %+v", status, resp)
		}
		var created struct {
			Key string `json:"key"`
		}
		if err := json.Unmarshal(resp.Data, &created); err != nil || !apiKeyRE.MatchString(created.Key) {
			t.Fatalf("the created API key does not have the sgk_ form (%v)", err)
		}
		apiKey := created.Key
		for i, rule := range f.Setup.Rules {
			if status, resp := adminCall(t, served, http.MethodPost, "/admin/v1/tenants/"+tenant+"/rules", rule); status != http.StatusCreated {
				t.Fatalf("create setup rule %d: %d %+v", i, status, resp)
			}
		}

		// Wait until a check sees the block rule (it reaches the engine
		// through the Valkey invalidation).
		deadline := time.Now().Add(10 * time.Second)
		for {
			now := time.Now()
			body, err := json.Marshal(map[string]any{
				"user_id": "probe-t1-setup-rule", "ip": blockIP, "method": blockMethod,
				"timestamp": now.UTC().Format(time.RFC3339Nano), "envelope": sealFor(t, tn.CollectorID, now, ""),
			})
			if err != nil {
				t.Fatal(err)
			}
			if verdict(t, served.base, apiKey, body).Action == "block" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the setup rule does not block within 10s")
			}
			time.Sleep(50 * time.Millisecond)
		}

		sealers := apitest.Sealers{Own: envelopetest.DeploymentSealer(t, tn.CollectorID)}
		redact := strings.NewReplacer(apiKey, "<the scenarios' API key>")
		names := make([]string, len(f.Scenarios))
		for i, sc := range f.Scenarios {
			names[i] = sc.Name
		}
		for _, r := range runners {
			t.Run(r.lang, func(t *testing.T) {
				command := r.prepare(t, r)

				now := time.Now()
				out := t1Resolved{Contract: "client-t1-resolved", Version: 1, Lang: r.lang}
				for _, sc := range f.Scenarios {
					url, key := sc.ResolveClient(served.base, apiKey)
					if url == "" || key == "" {
						t.Fatalf("scenario %s: base_url %q or api_key %q has no value", sc.Name, sc.BaseURL, sc.APIKey)
					}
					out.Scenarios = append(out.Scenarios, t1ResolvedScenario{
						Name: sc.Name, BaseURL: url, APIKey: key, Event: sc.ResolveEvent(t, r.lang, sealers, now),
					})
				}
				data, err := json.MarshalIndent(out, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				dir := t.TempDir()
				file := filepath.Join(dir, "t1-scenarios."+r.lang+".json")
				if err := os.WriteFile(file, data, 0o600); err != nil {
					t.Fatal(err)
				}
				results := filepath.Join(dir, "t1-results."+r.lang)

				begun := time.Now()
				output, err := runT1Command(t, r.dir, r.childEnv(t1ScenariosVar+"="+file, t1ResultsVar+"="+results), 5*time.Minute, command[0], command[1:]...)
				if err == nil && r.ran != nil {
					err = r.ran(output)
				}
				if err == nil {
					err = t1Completed(results, names)
				}
				if err != nil {
					t.Fatalf("the %s client's T1 runner: %v\n%s", r.lang, err, redact.Replace(output))
				}
				t.Logf("the %s client completed all %d scenarios of the fixture, in its order (its results file names each), in %v",
					r.lang, len(names), time.Since(begun).Round(time.Millisecond))
			})
		}
	})
	if t.Failed() {
		return
	}

	conn, err := testCH.Open(ctx)
	if err != nil {
		t.Fatalf("open clickhouse: %v", err)
	}
	defer func() { _ = conn.Close() }()
	read := func(table string) map[string]t1RowCount {
		t.Helper()
		verdicts := "CAST([], 'Array(String)')"
		if table == "checks" {
			verdicts = "arraySort(groupUniqArray(toString(verdict)))"
		}
		rows, err := conn.Query(ctx, `SELECT user_id, count(), arraySort(groupUniqArray(toString(envelope_error))), `+verdicts+
			` FROM `+chDB+`.`+table+` WHERE tenant_id = ? AND startsWith(user_id, 't1-') GROUP BY user_id`, tenant)
		if err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		defer func() { _ = rows.Close() }()
		got := map[string]t1RowCount{}
		for rows.Next() {
			var user string
			var c t1RowCount
			if err := rows.Scan(&user, &c.n, &c.codes, &c.verdicts); err != nil {
				t.Fatalf("scan %s: %v", table, err)
			}
			got[user] = c
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		return got
	}
	checks, events := read("checks"), read("events")
	var total [2]uint64
	for _, lang := range apitest.ClientLangs {
		for _, sc := range f.Scenarios {
			user := strings.ReplaceAll(sc.Event.UserID, "$lang", lang)
			code := sc.Stored.EnvelopeError.Value
			for i, tbl := range []struct {
				name string
				got  map[string]t1RowCount
				want int
			}{{"checks", checks, sc.Stored.Checks.Value}, {"events", events, sc.Stored.Events.Value}} {
				c := tbl.got[user]
				delete(tbl.got, user)
				total[i] += c.n
				if c.n != uint64(tbl.want) {
					t.Errorf("%s %s: %d %s rows of %s, want %d", lang, sc.Name, c.n, tbl.name, user, tbl.want)
					continue
				}
				if c.n > 0 && !slices.Equal(c.codes, []string{code}) {
					t.Errorf("%s %s: the %s rows carry envelope_error %q, want %q", lang, sc.Name, tbl.name, c.codes, code)
				}
				if r := sc.Expect.Result; tbl.name == "checks" && c.n > 0 && r != nil && !slices.Equal(c.verdicts, []string{r.Action.Value}) {
					t.Errorf("%s %s: the stored verdicts are %q, the client was answered %q", lang, sc.Name, c.verdicts, r.Action.Value)
				}
			}
		}
	}
	for name, left := range map[string]map[string]t1RowCount{"checks": checks, "events": events} {
		for user, c := range left {
			t.Errorf("%d unexpected %s rows of %s", c.n, name, user)
		}
	}
	if !t.Failed() {
		t.Logf("%d clients x %d scenarios: %d checks rows and %d events rows as the fixture says, in %v",
			len(apitest.ClientLangs), len(f.Scenarios), total[0], total[1], time.Since(started).Round(time.Millisecond))
	}
}

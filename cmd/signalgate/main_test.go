package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/docs/recipes"
	"github.com/SignalGate/signalgate/internal/cli"
	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/demo"
	"github.com/SignalGate/signalgate/internal/envelope"
)

func runCmd(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRun_Version(t *testing.T) {
	code, out, errOut := runCmd("version")
	if code != 0 {
		t.Fatalf("version exit code = %d, want 0 (stderr %q)", code, errOut)
	}
	if out != version+"\n" {
		t.Errorf("version output = %q, want %q", out, version+"\n")
	}
	if errOut != "" {
		t.Errorf("version wrote to stderr: %q", errOut)
	}
}

func TestRun_VersionDefaultIsDev(t *testing.T) {
	if version != "dev" {
		t.Fatalf("version without ldflags = %q, want %q", version, "dev")
	}
}

func TestRun_VersionRejectsArguments(t *testing.T) {
	code, out, errOut := runCmd("version", "--bogus")
	if code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "unexpected arguments") {
		t.Errorf("stderr = %q, want an unexpected-arguments message", errOut)
	}
}

// TestRun_VersionRequireCollector: `signalgate version --require-collector`
// is dispatched to the version command, which answers for the collector
// build this test binary embeds, whatever the gitignored dist/ and previous/
// hold (TestBinary_RequireCollector builds each state on purpose): a build,
// no build, or a malformed one (a stray file in previous/ such as Finder's
// .DS_Store, which the release check refuses, naming the file).
func TestRun_VersionRequireCollector(t *testing.T) {
	b, err := browser.Embedded()
	code, out, errOut := runCmd("version", "--require-collector")
	if err != nil {
		if !errors.Is(err, browser.ErrBadBuild) && !errors.Is(err, browser.ErrBadSlot) {
			t.Fatalf("browser.Embedded: %v, want a build, no build or a malformed one", err)
		}
		if code != 1 || out != "" || !strings.Contains(errOut, err.Error()) {
			t.Errorf("with a malformed collector build (%v): exit %d, stdout %q, stderr %q; want 1 and the reason", err, code, out, errOut)
		}
		return
	}
	if b.Built() {
		if code != 0 || out != version+"\n" || errOut != "" {
			t.Errorf("with a collector build: exit %d, stdout %q, stderr %q", code, out, errOut)
		}
		return
	}
	if code != 1 || out != "" || !strings.Contains(errOut, "no collector build is embedded") {
		t.Errorf("without a collector build: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestRun_UsageErrors(t *testing.T) {
	for name, args := range map[string][]string{
		"no command":      nil,
		"unknown command": {"frobnicate"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCmd(args...)
			if code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, "usage: signalgate") {
				t.Errorf("stderr = %q, want the usage text", errOut)
			}
		})
	}
	_, _, errOut := runCmd("frobnicate")
	if !strings.Contains(errOut, `unknown command "frobnicate"`) {
		t.Errorf("stderr = %q, want it to name the unknown command", errOut)
	}
}

func TestRun_HelpFlags(t *testing.T) {
	for _, flag := range []string{"-h", "-help", "--help"} {
		code, out, errOut := runCmd(flag)
		if code != 0 || !strings.Contains(out, "usage: signalgate") || errOut != "" {
			t.Errorf("%s: code %d, stdout %q, stderr %q", flag, code, out, errOut)
		}
	}
	// "help" is not a subcommand.
	if code, _, _ := runCmd("help"); code != 2 {
		t.Errorf("help: exit code = %d, want 2 (unknown command)", code)
	}
}

// TestBinary_VersionFromLdflags builds the real binary with -X main.version
// and checks that `signalgate version` prints the injected value.
func TestBinary_VersionFromLdflags(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	bin := filepath.Join(t.TempDir(), "signalgate")
	build := exec.Command(gobin, "build", "-trimpath", "-ldflags", "-X main.version=v9.9.9-test", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("signalgate version: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "v9.9.9-test" {
		t.Errorf("signalgate version = %q, want %q", got, "v9.9.9-test")
	}
}

// TestBinary_RequireCollector builds the real binary twice with a build
// overlay over collector/browser: once with every file of dist/ and
// previous/ but the placeholders hidden (what a clean checkout embeds) and
// once with a stand-in collector build added, so the outcomes of
// `signalgate version --require-collector` are checked whatever state this
// tree's dist/ is in (go build reads go:embed files through the overlay).
func TestBinary_RequireCollector(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	collectorDir, err := filepath.Abs(filepath.Join("..", "..", "collector", "browser"))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	clean := map[string]string{}
	for _, sub := range []string{"dist", "previous"} {
		err := filepath.WalkDir(filepath.Join(collectorDir, sub), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() == ".gitkeep" {
				return err
			}
			clean[path] = "" // the build sees no such file
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	stub := filepath.Join(tmp, "index.iife.js")
	if err := os.WriteFile(stub, []byte(`var SignalGateOSS=(()=>{"use strict";return{}})();`), 0o600); err != nil {
		t.Fatal(err)
	}
	withBuild := maps.Clone(clean)
	withBuild[filepath.Join(collectorDir, "dist", "index.iife.js")] = stub

	build := func(name string, replace map[string]string) string {
		t.Helper()
		overlay, err := json.Marshal(map[string]any{"Replace": replace})
		if err != nil {
			t.Fatal(err)
		}
		overlayFile := filepath.Join(tmp, name+".json")
		if err := os.WriteFile(overlayFile, overlay, 0o600); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(tmp, name)
		cmd := exec.Command(gobin, "build", "-trimpath", "-overlay", overlayFile, "-ldflags", "-X main.version=v0.1.0", "-o", bin, ".")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build (%s): %v\n%s", name, err, out)
		}
		return bin
	}
	exitOf := func(bin string, args ...string) (int, string, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		cmd := exec.Command(bin, args...)
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		var exit *exec.ExitError
		switch {
		case err == nil:
			return 0, out.String(), errOut.String()
		case errors.As(err, &exit):
			return exit.ExitCode(), out.String(), errOut.String()
		default:
			t.Fatalf("%s %v: %v", bin, args, err)
			return -1, "", ""
		}
	}

	none := build("signalgate-no-collector", clean)
	if code, out, errOut := exitOf(none, "version", "--require-collector"); code != 1 || out != "" || !strings.Contains(errOut, "no collector build is embedded") {
		t.Errorf("without a collector: --require-collector exit %d, stdout %q, stderr %q; want 1 and the reason", code, out, errOut)
	}
	if code, out, _ := exitOf(none, "version"); code != 0 || out != "v0.1.0\n" {
		t.Errorf("without a collector: version exit %d, stdout %q", code, out)
	}

	with := build("signalgate-with-collector", withBuild)
	if code, out, errOut := exitOf(with, "version", "--require-collector"); code != 0 || out != "v0.1.0\n" || errOut != "" {
		t.Errorf("with a collector: --require-collector exit %d, stdout %q, stderr %q; want 0 and the version", code, out, errOut)
	}
}

// stubWorker replaces the worker role for one test.
func stubWorker(t *testing.T, fn func(ctx context.Context, version string) error) {
	t.Helper()
	prev := runWorker
	runWorker = fn
	t.Cleanup(func() { runWorker = prev })
}

func TestRun_WorkerRejectsArguments(t *testing.T) {
	stubWorker(t, func(context.Context, string) error {
		t.Fatal("the role must not run on a usage error")
		return nil
	})
	code, out, errOut := runCmd("worker", "--bogus")
	if code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "unexpected arguments") {
		t.Errorf("stderr = %q, want an unexpected-arguments message", errOut)
	}
}

// TestRun_WorkerRunsTheRole: `signalgate worker` runs the worker role with
// the build version and a live context, exits 0 when the role returns nil
// and 1 (with the error on stderr) when it fails.
func TestRun_WorkerRunsTheRole(t *testing.T) {
	var gotVersion string
	stubWorker(t, func(ctx context.Context, v string) error {
		if ctx.Err() != nil {
			t.Errorf("the role got a done context: %v", ctx.Err())
		}
		gotVersion = v
		return nil
	})
	code, out, errOut := runCmd("worker")
	if code != 0 || out != "" || errOut != "" {
		t.Errorf("success: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	if gotVersion != version {
		t.Errorf("role version = %q, want %q", gotVersion, version)
	}

	stubWorker(t, func(context.Context, string) error { return errors.New("boom") })
	code, out, errOut = runCmd("worker")
	if code != 1 {
		t.Errorf("failure: exit code = %d, want 1", code)
	}
	if out != "" || !strings.Contains(errOut, "signalgate worker: boom") {
		t.Errorf("failure: stdout %q, stderr %q", out, errOut)
	}
}

// TestRun_WorkerBoundsConfigError: the real worker role refuses a mining
// bound it cannot honour (no mine slot at all) before it opens any
// connection.
func TestRun_WorkerBoundsConfigError(t *testing.T) {
	t.Setenv("MAX_CONCURRENT_MINES", "0")
	code, _, errOut := runCmd("worker")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errOut, "MAX_CONCURRENT_MINES must be an integer >= 1") {
		t.Errorf("stderr = %q, want the config error", errOut)
	}
}

// TestRun_WorkerFailsFastWithoutPostgres: the real worker role exits 1 at
// once when Postgres cannot be reached, instead of starting the orchestrator.
func TestRun_WorkerFailsFastWithoutPostgres(t *testing.T) {
	t.Setenv("DB_HOST", "127.0.0.1")
	t.Setenv("DB_PORT", "1") // nothing listens there: connection refused
	t.Setenv("LOG_LEVEL", "error")

	type result struct {
		code   int
		errOut string
	}
	done := make(chan result, 1)
	go func() {
		code, _, errOut := runCmd("worker")
		done <- result{code, errOut}
	}()
	select {
	case r := <-done:
		if r.code != 1 {
			t.Errorf("exit code = %d, want 1", r.code)
		}
		if !strings.Contains(r.errOut, "ping pg") {
			t.Errorf("stderr = %q, want the Postgres ping error", r.errOut)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("signalgate worker did not fail fast without Postgres")
	}
}

// stubServe replaces the serve role for one test.
func stubServe(t *testing.T, fn func(ctx context.Context, version string) error) {
	t.Helper()
	prev := runServe
	runServe = fn
	t.Cleanup(func() { runServe = prev })
}

func TestRun_ServeRejectsArguments(t *testing.T) {
	stubServe(t, func(context.Context, string) error {
		t.Fatal("the role must not run on a usage error")
		return nil
	})
	code, out, errOut := runCmd("serve", "--port", "1")
	if code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "signalgate serve: unexpected arguments") {
		t.Errorf("stderr = %q, want an unexpected-arguments message", errOut)
	}
}

// TestRun_ServeRunsTheRole: `signalgate serve` runs the serve role with the
// build version and a live context, exits 0 when the role returns nil and 1
// (with the error on stderr) when it fails.
func TestRun_ServeRunsTheRole(t *testing.T) {
	var gotVersion string
	stubServe(t, func(ctx context.Context, v string) error {
		if ctx.Err() != nil {
			t.Errorf("the role got a done context: %v", ctx.Err())
		}
		gotVersion = v
		return nil
	})
	code, out, errOut := runCmd("serve")
	if code != 0 || out != "" || errOut != "" {
		t.Errorf("success: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	if gotVersion != version {
		t.Errorf("role version = %q, want %q", gotVersion, version)
	}

	stubServe(t, func(context.Context, string) error { return errors.New("boom") })
	code, out, errOut = runCmd("serve")
	if code != 1 {
		t.Errorf("failure: exit code = %d, want 1", code)
	}
	if out != "" || !strings.Contains(errOut, "signalgate serve: boom") {
		t.Errorf("failure: stdout %q, stderr %q", out, errOut)
	}
}

// serveEnv clears the server variables a test does not set itself, so the
// caller's environment cannot change the outcome.
func serveEnv(t *testing.T, set map[string]string) {
	t.Helper()
	for _, k := range []string{"EVENT_SINK", "CH_TLS",
		"SIGNALGATE_ENV", "SIGNALGATE_ADDR", "SIGNALGATE_RSA_KEYS_DIR",
		"SIGNALGATE_ADMIN_ADDR", "SIGNALGATE_ADMIN_TOKEN", "SIGNALGATE_ADMIN_TOKEN_FILE", "SIGNALGATE_ADMIN_ALLOW_REMOTE",
		"SIGNALGATE_PUBLIC_URL",
		"DB_PASSWORD_FILE", "CH_PASSWORD_FILE", "REDIS_PASSWORD_FILE",
		"REPLAY_MAX_AGE", "REPLAY_CLOCK_SKEW"} {
		t.Setenv(k, "")
	}
	t.Setenv("LOG_LEVEL", "error")
	for k, v := range set {
		t.Setenv(k, v)
	}
}

// TestRun_ServeConfigError: the real serve role refuses an invalid
// configuration (a removed sink) before it opens any connection.
func TestRun_ServeConfigError(t *testing.T) {
	serveEnv(t, map[string]string{"EVENT_SINK": "kafka"})
	code, _, errOut := runCmd("serve")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errOut, "signalgate serve: config: EVENT_SINK must be") {
		t.Errorf("stderr = %q, want the config error", errOut)
	}
}

// TestRun_ServeReplayConfigError: the real serve role refuses a zero or
// negative replay window before it opens any connection.
func TestRun_ServeReplayConfigError(t *testing.T) {
	for key, v := range map[string]string{"REPLAY_MAX_AGE": "0s", "REPLAY_CLOCK_SKEW": "-30s"} {
		serveEnv(t, map[string]string{key: v, "DB_HOST": "127.0.0.1", "DB_PORT": "1"})
		code, _, errOut := runCmd("serve")
		if code != 1 {
			t.Errorf("%s=%s: exit code = %d, want 1", key, v, code)
		}
		if !strings.Contains(errOut, "signalgate serve: config: "+key+" must be a duration > 0") {
			t.Errorf("%s=%s: stderr = %q, want the config error", key, v, errOut)
		}
		t.Setenv(key, "")
	}
}

// TestRun_ServeSecurityConfigError: the real serve role's security check
// refuses a missing admin token outside dev mode.
func TestRun_ServeSecurityConfigError(t *testing.T) {
	serveEnv(t, nil)
	code, _, errOut := runCmd("serve")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errOut, "security config: SIGNALGATE_ADMIN_TOKEN (or SIGNALGATE_ADMIN_TOKEN_FILE) is not set") {
		t.Errorf("stderr = %q, want the admin token error", errOut)
	}
}

// testAdminToken is a fresh, valid admin token.
func testAdminToken(t *testing.T) string {
	t.Helper()
	tok, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestRun_ServeRefusesTheAdminToken: the real serve role exits 1 before it
// opens any connection when SIGNALGATE_ADMIN_TOKEN is missing (outside dev
// mode), is the documented example or fails its checksum, and the error
// never holds the value.
func TestRun_ServeRefusesTheAdminToken(t *testing.T) {
	good := testAdminToken(t)
	last := byte('A')
	if good[len(good)-1] == last {
		last = 'B'
	}
	for name, tc := range map[string]struct{ token, want string }{
		"unset":            {"", "SIGNALGATE_ADMIN_TOKEN (or SIGNALGATE_ADMIN_TOKEN_FILE) is not set"},
		"example":          {credential.Example(credential.AdminToken), "the documented example"},
		"bad checksum":     {good[:len(good)-1] + string(last), "truncated, mistyped"},
		"not a token":      {"changeme", "expected an admin token"},
		"an API key value": {credential.Example(credential.APIKey), "expected an admin token"},
	} {
		serveEnv(t, map[string]string{"SIGNALGATE_ADMIN_TOKEN": tc.token,
			"DB_HOST": "127.0.0.1", "DB_PORT": "1"})
		code, _, errOut := runCmd("serve")
		if code != 1 {
			t.Errorf("%s: exit code = %d, want 1", name, code)
		}
		if !strings.Contains(errOut, "signalgate serve: security config:") || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: stderr = %q, want the admin token refusal %q", name, errOut, tc.want)
		}
		if len(tc.token) > 8 && strings.Contains(errOut, tc.token) {
			t.Errorf("%s: stderr holds the token", name)
		}
	}
}

// TestRun_ServeRefusesARemoteAdminAddress: a non-loopback
// SIGNALGATE_ADMIN_ADDR without SIGNALGATE_ADMIN_ALLOW_REMOTE=true stops the
// real serve role at load, naming the flag.
func TestRun_ServeRefusesARemoteAdminAddress(t *testing.T) {
	for _, addr := range []string{":8081", "0.0.0.0:8081", "192.0.2.10:8081"} {
		serveEnv(t, map[string]string{"SIGNALGATE_ADMIN_TOKEN": testAdminToken(t),
			"SIGNALGATE_ADMIN_ADDR": addr, "DB_HOST": "127.0.0.1", "DB_PORT": "1"})
		code, _, errOut := runCmd("serve")
		if code != 1 || !strings.Contains(errOut, "signalgate serve: config: SIGNALGATE_ADMIN_ADDR must be a loopback address") ||
			!strings.Contains(errOut, "SIGNALGATE_ADMIN_ALLOW_REMOTE=true") {
			t.Errorf("SIGNALGATE_ADMIN_ADDR=%s: code %d, stderr %q", addr, code, errOut)
		}
	}
}

// TestRun_ServeFailsWithoutKeyring: with a valid configuration but no
// SIGNALGATE_RSA_KEYS_DIR, or one that holds no key, the real serve role
// exits 1 before it connects to Postgres (DB_PORT points at a closed port,
// so a connection attempt would show up as a Postgres error instead).
func TestRun_ServeFailsWithoutKeyring(t *testing.T) {
	for name, dir := range map[string]string{"unset": "", "empty": t.TempDir()} {
		serveEnv(t, map[string]string{
			"SIGNALGATE_ADMIN_TOKEN":  testAdminToken(t),
			"DB_HOST":                 "127.0.0.1",
			"DB_PORT":                 "1",
			"SIGNALGATE_RSA_KEYS_DIR": dir,
		})
		code, _, errOut := runCmd("serve")
		if code != 1 {
			t.Errorf("%s: exit code = %d, want 1", name, code)
		}
		if !strings.Contains(errOut, "signalgate serve: keyring:") || !strings.Contains(errOut, "SIGNALGATE_RSA_KEYS_DIR") {
			t.Errorf("%s: stderr = %q, want the keyring error naming the variable", name, errOut)
		}
	}
}

// stubMigrate replaces the migrate role for one test.
func stubMigrate(t *testing.T, fn func(ctx context.Context, version string) error) {
	t.Helper()
	prev := runMigrate
	runMigrate = fn
	t.Cleanup(func() { runMigrate = prev })
}

// TestRun_MigrateRunsTheRole: `signalgate migrate` runs the migrate role with
// the build version and a live context, exits 0 when it returns nil and 1
// (with the error on stderr) when it fails, and refuses arguments with 2.
func TestRun_MigrateRunsTheRole(t *testing.T) {
	var gotVersion string
	stubMigrate(t, func(ctx context.Context, v string) error {
		if ctx.Err() != nil {
			t.Errorf("the role got a done context: %v", ctx.Err())
		}
		gotVersion = v
		return nil
	})
	code, out, errOut := runCmd("migrate")
	if code != 0 || out != "" || errOut != "" {
		t.Errorf("success: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	if gotVersion != version {
		t.Errorf("role version = %q, want %q", gotVersion, version)
	}

	stubMigrate(t, func(context.Context, string) error { return errors.New("boom") })
	code, out, errOut = runCmd("migrate")
	if code != 1 || out != "" || !strings.Contains(errOut, "signalgate migrate: boom") {
		t.Errorf("failure: code %d, stdout %q, stderr %q", code, out, errOut)
	}

	stubMigrate(t, func(context.Context, string) error {
		t.Fatal("the role must not run on a usage error")
		return nil
	})
	code, _, errOut = runCmd("migrate", "--up")
	if code != 2 || !strings.Contains(errOut, "signalgate migrate: unexpected arguments") {
		t.Errorf("arguments: code %d, stderr %q", code, errOut)
	}
}

// TestRun_MigrateConfigError: the real migrate role refuses a malformed
// schema flag before it opens any connection.
func TestRun_MigrateConfigError(t *testing.T) {
	t.Setenv("CH_MANAGE_SCHEMA", "")
	t.Setenv("CH_RETENTION_ALLOW_SHRINK", "perhaps")
	t.Setenv("LOG_LEVEL", "error")
	code, _, errOut := runCmd("migrate")
	if code != 1 || !strings.Contains(errOut, "signalgate migrate: config: CH_RETENTION_ALLOW_SHRINK must be true or false") {
		t.Errorf("code %d, stderr %q, want the config error", code, errOut)
	}
}

// TestRun_MigrateFailsFastWithoutPostgres: the real migrate role exits 1 at
// once when Postgres (which holds the migration lock) cannot be reached.
func TestRun_MigrateFailsFastWithoutPostgres(t *testing.T) {
	for _, k := range []string{"CH_MANAGE_SCHEMA", "CH_RETENTION_ALLOW_SHRINK", "CH_RETENTION_DAYS"} {
		t.Setenv(k, "")
	}
	t.Setenv("DB_HOST", "127.0.0.1")
	t.Setenv("DB_PORT", "1")
	t.Setenv("LOG_LEVEL", "error")
	done := make(chan struct {
		code   int
		errOut string
	}, 1)
	go func() {
		code, _, errOut := runCmd("migrate")
		done <- struct {
			code   int
			errOut string
		}{code, errOut}
	}()
	select {
	case r := <-done:
		if r.code != 1 || !strings.Contains(r.errOut, "migration lock: connect to postgres") {
			t.Errorf("code %d, stderr %q, want the Postgres error", r.code, r.errOut)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("signalgate migrate did not fail fast without Postgres")
	}
}

// TestUsage_ListsEveryCommand: the usage text lists exactly the 13
// subcommands run dispatches, in this order, one entry each, and run
// dispatches each of them (none is an unknown command).
func TestUsage_ListsEveryCommand(t *testing.T) {
	want := []string{"serve", "worker", "migrate", "bootstrap", "demo", "admin", "token", "seal", "send", "keys", "healthcheck", "doctor", "version"}
	var listed []string
	entry := regexp.MustCompile(`^  ([a-z]+)(?: |$)`)
	for _, line := range strings.Split(usage, "\n") {
		if m := entry.FindStringSubmatch(line); m != nil {
			listed = append(listed, m[1])
		}
	}
	if !slices.Equal(listed, want) {
		t.Errorf("usage lists %d commands %v, want the %d %v", len(listed), listed, len(want), want)
	}
	for _, cmd := range want {
		if _, _, errOut := runCmd(cmd, "--bogus-flag-for-the-usage-test"); strings.HasPrefix(errOut, "signalgate: unknown command") {
			t.Errorf("%s is listed but not dispatched", cmd)
		}
	}
}

// TestRun_Demo: `signalgate demo` is dispatched to the demo: --help prints
// its usage (which offers no page server), and an unknown flag is refused
// with exit 2 before any request (the admin URL points at a server that
// fails the test on any request).
func TestRun_Demo(t *testing.T) {
	if code, out, _ := runCmd("demo", "--help"); code != 0 || out != demo.Usage {
		t.Errorf("demo --help: exit %d", code)
	}
	if strings.Contains(usage, "serve-ui") || strings.Contains(demo.Usage, "serve-ui") {
		t.Error("a usage text offers --serve-ui")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("the demo sent %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SIGNALGATE_ADMIN_URL", srv.URL)
	t.Setenv("SIGNALGATE_URL", srv.URL)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", testAdminToken(t))
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", "")
	code, out, errOut := runCmd("demo", "--no-such-flag", "--assert")
	if code != 2 || out != "" || !strings.Contains(errOut, "flag provided but not defined: -no-such-flag") || !strings.Contains(errOut, "usage: signalgate demo") {
		t.Errorf("demo --no-such-flag: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// TestRun_Bootstrap: `signalgate bootstrap` is dispatched to the bootstrap
// steps: secrets writes the three directories it is given (the keyring
// then loads), and a missing or unknown step is a usage error (exit 2).
func TestRun_Bootstrap(t *testing.T) {
	for _, k := range []string{"DB_PASSWORD", "CH_PASSWORD", "REDIS_PASSWORD", "SIGNALGATE_ADMIN_TOKEN", "SIGNALGATE_RSA_KEYS_DIR"} {
		t.Setenv(k, "")
		t.Setenv(k+"_FILE", "")
	}
	root := t.TempDir()
	db, app, keyring := filepath.Join(root, "db"), filepath.Join(root, "app"), filepath.Join(root, "keyring")
	code, out, errOut := runCmd("bootstrap", "secrets", "--db-dir", db, "--app-dir", app, "--keyring-dir", keyring)
	if code != 0 || errOut != "" {
		t.Fatalf("bootstrap secrets: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if !strings.Contains(out, "generated "+filepath.Join(app, "admin_token")) {
		t.Errorf("bootstrap secrets printed %q", out)
	}
	if _, err := envelope.LoadDir(keyring); err != nil {
		t.Errorf("the keyring bootstrap secrets wrote: %v", err)
	}
	for _, args := range [][]string{{"bootstrap"}, {"bootstrap", "bogus"}, {"bootstrap", "init", "extra"}} {
		if code, out, errOut := runCmd(args...); code != 2 || out != "" || !strings.Contains(errOut, "usage: signalgate bootstrap") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want 2 and the usage", args, code, out, errOut)
		}
	}
}

// TestRun_TokenNew: `signalgate token new` is dispatched to the token
// command, which prints one checksummed credential of the asked kind; a
// usage error exits 2.
func TestRun_TokenNew(t *testing.T) {
	for flag, kind := range map[string]credential.Kind{"--admin": credential.AdminToken, "--api-key": credential.APIKey} {
		code, out, errOut := runCmd("token", "new", flag)
		if code != 0 || errOut != "" {
			t.Fatalf("token new %s: exit %d, stderr %q", flag, code, errOut)
		}
		if err := credential.Check(kind, strings.TrimSuffix(out, "\n")); err != nil || !strings.HasSuffix(out, "\n") {
			t.Errorf("token new %s printed a line that fails Check(%s): %v", flag, kind, err)
		}
	}
	for _, args := range [][]string{{"token"}, {"token", "new"}, {"token", "new", "--admin", "--api-key"}} {
		if code, out, _ := runCmd(args...); code != 2 || out != "" {
			t.Errorf("%v: exit %d, stdout %q; want 2 and nothing on stdout", args, code, out)
		}
	}
}

// TestRun_KeysAndSeal: `signalgate keys` and `signalgate seal` are
// dispatched to their commands: a rotated key lists as the newest, an
// envelope sealed from its collector config (the fingerprint read from
// stdin) opens with the directory's keyring, and a usage error exits 2.
func TestRun_KeysAndSeal(t *testing.T) {
	dir := t.TempDir()
	if code, out, errOut := runCmd("keys", "rotate", "--dir", dir); code != 0 || !strings.Contains(out, "docker compose kill -s HUP server") {
		t.Fatalf("keys rotate: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	ring, err := envelope.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	kid := ring.Newest().KID.String()
	if code, out, _ := runCmd("keys", "list", "--dir", dir); code != 0 || !strings.Contains(out, kid) || !strings.Contains(out, "newest") {
		t.Errorf("keys list: exit %d, stdout %q", code, out)
	}
	cid, _ := tenant.NewCollectorID()
	cfg, err := ring.Newest().CollectorConfig(cid)
	if err != nil {
		t.Fatal(err)
	}
	prev := stdin
	stdin = strings.NewReader(`{"screen_width":1920}`)
	t.Cleanup(func() { stdin = prev })
	code, out, errOut := runCmd("seal", "--config", cfg.String(), "--fp-file", "-")
	if code != 0 || errOut != "" {
		t.Fatalf("seal: exit %d, stderr %q", code, errOut)
	}
	g, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	op, err := envelope.NewOpener(ring, g).Open(context.Background(), strings.TrimSuffix(out, "\n"), envelope.Tenant{ID: "default", CollectorID: cid})
	if err != nil || op.Fields["screen_width"] != int64(1920) {
		t.Fatalf("the sealed envelope: (%+v, %v)", op, err)
	}
	for _, args := range [][]string{{"keys"}, {"keys", "list"}, {"keys", "retire", "--dir", dir}, {"seal"}, {"seal", "--config", "x"}} {
		t.Setenv("SIGNALGATE_RSA_KEYS_DIR", "")
		if code, out, _ := runCmd(args...); code != 2 || out != "" {
			t.Errorf("%v: exit %d, stdout %q; want 2 and nothing on stdout", args, code, out)
		}
	}
}

// TestRun_AdminSendHealthcheck: `signalgate admin`, `send` and
// `healthcheck` are dispatched to their commands: --help prints each
// usage, a usage error exits 2, and an admin command against a fake admin
// listener sends the deployment's token and prints the answer.
func TestRun_AdminSendHealthcheck(t *testing.T) {
	for cmd, want := range map[string]string{"admin": cli.AdminUsage, "send": cli.SendUsage, "healthcheck": cli.HealthcheckUsage} {
		if code, out, _ := runCmd(cmd, "--help"); code != 0 || out != want {
			t.Errorf("%s --help: exit %d", cmd, code)
		}
	}
	for _, args := range [][]string{{"admin"}, {"send"}, {"healthcheck", "cache"}} {
		if code, out, errOut := runCmd(args...); code != 2 || out != "" || !strings.Contains(errOut, "usage: signalgate "+args[0]) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	token, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"status":"not_ready"}`))
			return
		}
		auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"data":{"items":[],"next_cursor":null}}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", token)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", "")
	if code, out, errOut := runCmd("admin", "--admin-url", srv.URL, "-o", "json", "tenants", "list"); code != 0 || !strings.Contains(out, `"next_cursor": null`) || auth != "Bearer "+token {
		t.Errorf("admin tenants list: exit %d, stdout %q, stderr %q, bearer sent %t", code, out, errOut, auth == "Bearer "+token)
	}
	if code, _, errOut := runCmd("healthcheck", "--url", srv.URL); code != 1 || !strings.Contains(errOut, "503 (not_ready)") {
		t.Errorf("healthcheck of a server that is not ready: exit %d, stderr %q", code, errOut)
	}
}

// echoProbes are the values the echo tests type where they do not
// belong: a URL with user info, a password whose "@host" was left off
// (http://alice:s3cret:8080), a runtime-generated API key, and that key
// as a URL's host (alone and with a port: a request to it would fail with
// a resolver error that names the host). parts are the texts none of the
// commands may print: each probe, the password, two slices of the key and
// one of the admin token the tests configure.
func echoProbes(t *testing.T) (probes, parts []string, key, token string) {
	t.Helper()
	key, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	token, err = credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	probes = []string{"http://alice:s3cret@127.0.0.1:1", "http://alice:s3cret:8080", key, "http://" + key, "http://" + key + ":8080"}
	return probes, append(slices.Clone(probes), "s3cret", key[4:20], key[20:36], token[4:20]), key, token
}

// checkNoEcho reports a run whose stdout or stderr holds one of parts, or
// whose stderr is empty; name is the command line with the probe masked.
func checkNoEcho(t *testing.T, name string, parts []string, out, errOut string) {
	t.Helper()
	for _, part := range parts {
		if strings.Contains(out, part) || strings.Contains(errOut, part) {
			t.Errorf("%s: the output holds the probe or a part of it", name)
			break
		}
	}
	if errOut == "" {
		t.Errorf("%s: nothing on stderr", name)
	}
}

// maskParts is s with every one of parts in it replaced, longest first, so
// that a failure message never prints a probe or a form built from one.
func maskParts(s string, parts []string) string {
	sorted := slices.Clone(parts)
	slices.SortFunc(sorted, func(a, b string) int { return len(b) - len(a) })
	for _, p := range sorted {
		s = strings.ReplaceAll(s, p, "<probe part>")
	}
	return s
}

// echoCollectorConfig is a valid collector config of a fresh keyring, so
// that seal and send get past --config to the flags after it.
func echoCollectorConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	priv, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envelope.WriteKeyFile(dir, priv); err != nil {
		t.Fatal(err)
	}
	ring, err := envelope.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	cid, _ := tenant.NewCollectorID()
	cfg, err := ring.Newest().CollectorConfig(cid)
	if err != nil {
		t.Fatal(err)
	}
	return cfg.String()
}

// TestRun_UsageErrorsEchoNoSecret: a URL with user info, a password whose
// "@host" was left off (http://alice:s3cret:8080), a runtime-generated
// API key and URLs whose host is that key, typed where a command does not
// take them (a positional argument, a wrong flag's value or name, a tenant
// id, a flow name, a kid, a rule or check id, an unknown command or
// subcommand, a file or recipe flag, a URL flag, a flow-name prefix, a
// fingerprint member's name, a method or target of flows apply or protect
// without a prefix, a protected step), are refused as usage errors (exit 2)
// by every command, and none of them, nor any part of the password or the
// key, nor a form built from one (lower-cased, or as the default flow-name
// prefix), is printed on stdout or stderr. So is a tenant id that holds the
// key with a character too few or too many, or behind a prefix, and a URL
// that holds the key in its path.
func TestRun_UsageErrorsEchoNoSecret(t *testing.T) {
	probes, parts, key, token := echoProbes(t)
	// A valid token and an admin URL where nothing listens: the commands
	// that check their arguments after connecting get that far, and
	// nothing can answer them.
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", token)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", "")
	t.Setenv("SIGNALGATE_ADMIN_URL", "http://127.0.0.1:1")
	t.Setenv("SIGNALGATE_URL", "http://127.0.0.1:1")
	t.Setenv("SIGNALGATE_API_KEY", "")
	t.Setenv("SIGNALGATE_API_KEY_FILE", "")
	keysDir := t.TempDir()
	missing := filepath.Join(t.TempDir(), "missing") + "/"
	cfg := echoCollectorConfig(t)
	// The forms a value takes when it is built into a name: lower-cased,
	// and as flows apply's default prefix (lower-cased, every other
	// character a dash), whole and as slices of the key's.
	derived := []string{strings.ToLower(key)[4:20], strings.ToLower(key)[20:36], recipes.Prefix(key)[4:20], recipes.Prefix(key)[20:36]}
	for _, v := range probes {
		derived = append(derived, strings.ToLower(v), recipes.Prefix(v))
	}
	for _, v := range probes {
		for _, args := range [][]string{
			// main
			{v}, {"serve", v}, {"worker", v}, {"migrate", v}, {"-" + v},
			// healthcheck
			{"healthcheck", v}, {"healthcheck", "server", v}, {"healthcheck", "--timeout", v}, {"healthcheck", "-" + v},
			// send
			{"send", v, "--method", "login"}, {"send", "--method", "login", "--timeout", v}, {"send", "--log=" + v},
			// admin
			{"admin", v}, {"admin", "flows", v}, {"admin", "tenants", "list", v}, {"admin", "--timeout", v, "tenants", "list"},
			{"admin", "--tenant", v, "tenants", "list"}, {"admin", "tenants", "get", v}, {"admin", "tenants", "delete", v},
			{"admin", "flows", "get", v}, {"admin", "flows", "enable", v}, {"admin", "--output", v, "status"},
			{"admin", "rules", "get", v}, {"admin", "rules", "rm", v}, {"admin", "rules", "allow", "--like", v},
			{"admin", "api-keys", "revoke", v}, {"admin", "explain", v}, {"admin", "tenants", "list", "--limit", v},
			{"admin", "credentials", "show", v},
			// keys
			{"keys", v}, {"keys", "list", v, "--dir", keysDir}, {"keys", "retire", v, "--dir", keysDir},
			{"keys", "rotate", "--force=" + v, "--dir", keysDir},
			// seal
			{"seal", v}, {"seal", "--ts", v}, {"seal", "--raw=" + v},
			// token
			{"token", v}, {"token", "new", v}, {"token", "new", "--admin=" + v},
			// version
			{"version", v}, {"version", "--require-collector=" + v},
			// demo
			{"demo", v}, {"demo", "--timeout", v}, {"demo", "--assert=" + v},
			// doctor
			{"doctor", v}, {"doctor", "--timeout", v}, {"doctor", "--output", v}, {"doctor", "-o", v},
			{"doctor", "--strict=" + v}, {"doctor", "-" + v}, {"doctor", "--tenant", v, "--api-key-file", missing + "key"},
			{"doctor", "--tenant", "acme"}, {"doctor", "--api-key-file", v},
			{"doctor", "--tenant", "acme", "--api-key-file", v}, {"doctor", "--tenant", "acme", "--api-key-file", missing + v},
			// bootstrap
			{"bootstrap", v}, {"bootstrap", "init", v}, {"bootstrap", "init", "--show-secrets=" + v},
			{"bootstrap", "secrets", v}, {"bootstrap", "secrets", "--rotate-admin-token=" + v},
			// file flags: the value, and a path that ends in it
			{"send", "--method", "login", "--api-key-file", v}, {"send", "--method", "login", "--api-key-file", missing + v},
			{"seal", "--config", cfg, "--fp-file", v}, {"seal", "--config", cfg, "--fp-file", missing + v},
			{"send", "--api-key", key, "--method", "login", "--config", cfg, "--fp-file", v},
			{"admin", "flows", "create", "--file", v}, {"admin", "flows", "create", "--file", missing + v},
			{"admin", "rules", "add", "--file", v}, {"admin", "rules", "add", "--file", missing + v},
			{"admin", "flows", "apply", "--recipe-file", v, "--method", "login", "--target", "user_id"},
			{"admin", "flows", "apply", "--recipe-file", missing + v, "--method", "login", "--target", "user_id"},
			// a recipe name, a flow-name prefix, a fingerprint member's name, a collector config
			{"admin", "flows", "apply", "--recipe", v, "--method", "login", "--target", "user_id"},
			{"admin", "flows", "apply", "--recipe", "light-medium-high", "--prefix", v, "--method", "login", "--target", "user_id"},
			{"admin", "flows", "apply", "--recipe", "light-medium-high", "--prefix", "a" + v, "--method", "login", "--target", "user_id"},
			// a method or target the flow names would be built from
			{"admin", "flows", "apply", "--recipe", "light-medium-high", "--method", v, "--target", "user_id"},
			{"admin", "flows", "apply", "--recipe", "light-medium-high", "--method", "login", "--target", v},
			{"seal", "--config", cfg, "--fp", `{"` + v + `":1,"` + v + `":2}`}, {"seal", "--config", v},
			// protect: an argument, the method pair its step is named after, a step
			{"admin", "protect", v}, {"admin", "protect", "--method", v, "--target", "user_id"},
			{"admin", "protect", "--method", "login", "--target", v},
			{"admin", "protect", "--prefix", v, "--method", "login", "--target", "user_id"},
			{"admin", "protect", "--prefix", "a" + v, "--method", "login", "--target", "user_id"},
			{"admin", "protect", "status", v}, {"admin", "protect", "live", v}, {"admin", "protect", "shadow", v},
			// URL flags
			{"send", "--api-key", key, "--method", "login", "--url", v}, {"admin", "--admin-url", v, "tenants", "list"},
			{"healthcheck", "--url", v}, {"healthcheck", "worker", "--url", v},
			{"demo", "--url", v}, {"demo", "--admin-url", v},
			{"doctor", "--admin-url", v}, {"doctor", "--url", v}, {"doctor", "--worker-ops-url", v},
		} {
			code, out, errOut := runCmd(args...)
			name := strings.NewReplacer(v, "<probe>", missing, "<missing>/", cfg, "<config>").Replace(strings.Join(args, " "))
			all := append(slices.Clone(parts), derived...)
			if code != 2 {
				t.Errorf("%s: exit %d, want 2 (stderr %q)", name, code, maskParts(errOut, all))
			}
			checkNoEcho(t, name, all, out, errOut)
		}
	}
	// A tenant id that holds a credential without being one (a character
	// too few or too many, a prefix, the demo's prefix), which the tenant
	// id pattern admits, and a URL that holds one in its path.
	for _, v := range []string{key[:len(key)-1], key + "A", "x" + key, "demo-" + key, "x-" + token[:40]} {
		for _, args := range [][]string{
			{"admin", "tenants", "get", v}, {"admin", "tenants", "delete", v}, {"admin", "tenants", "create", v},
			{"admin", "tenants", "set", v, "--name", "n"}, {"admin", "--tenant", v, "flows", "list"},
			{"admin", "--tenant", v, "api-keys", "create", "--name", "n"},
			{"doctor", "--tenant", v, "--api-key-file", "key"},
		} {
			code, out, errOut := runCmd(args...)
			name := strings.ReplaceAll(strings.Join(args, " "), v, "<tenant holding a credential>")
			if code != 2 || !strings.Contains(errOut, "is not a tenant id") {
				t.Errorf("%s: exit %d, want 2 and a tenant id refusal", name, code)
			}
			checkNoEcho(t, name, append(parts, v), out, errOut)
		}
	}
	for _, args := range [][]string{
		{"healthcheck", "--url", "http://127.0.0.1:1/" + key}, {"healthcheck", "worker", "--url", "http://127.0.0.1:1/x/" + key},
		{"send", "--api-key", key, "--method", "login", "--config", cfg, "--url", "http://127.0.0.1:1/" + key},
		{"admin", "--admin-url", "http://127.0.0.1:1/" + token, "tenants", "list"},
		{"admin", "--admin-url", "http://" + token + ".example.invalid", "status"},
		{"demo", "--url", "http://127.0.0.1:1/" + key}, {"demo", "--admin-url", "http://x" + key + ":8081"},
		{"doctor", "--url", "http://127.0.0.1:1/" + key}, {"doctor", "--worker-ops-url", "http://127.0.0.1:1/" + key},
		{"doctor", "--admin-url", "http://127.0.0.1:1/" + token},
	} {
		code, out, errOut := runCmd(args...)
		name := strings.NewReplacer(key, "<key>", token, "<token>", cfg, "<config>").Replace(strings.Join(args, " "))
		if code != 2 || !strings.Contains(errOut, "holds an sga_ or sgk_ credential") {
			t.Errorf("%s: exit %d, want 2 and the credential refusal (stderr %q)", name, code, strings.NewReplacer(key, "<key>", token, "<token>").Replace(errOut))
		}
		checkNoEcho(t, name, append(parts, token), out, errOut)
	}
}

// TestRun_EnvValuesEchoNoSecret: the same probes set as the URL and file
// variables of the operator commands (SIGNALGATE_URL, SIGNALGATE_ADMIN_URL,
// SIGNALGATE_API_KEY_FILE, SIGNALGATE_ADMIN_TOKEN_FILE) are refused as
// usage errors (exit 2); as SIGNALGATE_PUBLIC_URL or
// SIGNALGATE_PUBLIC_ADMIN_URL they stop bootstrap init (exit 1) naming the
// variable; as the name of a directory at SIGNALGATE_CREDENTIALS_FILE, or of
// a path below a regular file, they stop bootstrap init (exit 1) naming the
// variable, and as a missing SIGNALGATE_CREDENTIALS_FILE admin credentials
// show refuses (exit 1) and forget says there is nothing to forget (exit
// 0); as SIGNALGATE_RSA_KEYS_DIR below a regular file they stop bootstrap
// secrets (exit 1). None of them, nor any part of one, is printed.
func TestRun_EnvValuesEchoNoSecret(t *testing.T) {
	probes, parts, key, token := echoProbes(t)
	missing := filepath.Join(t.TempDir(), "missing") + "/"
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dbDir, appDir := t.TempDir(), t.TempDir()
	keyring := t.TempDir()
	priv, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envelope.WriteKeyFile(keyring, priv); err != nil {
		t.Fatal(err)
	}
	for _, v := range probes {
		// The path as the variable gives it, not cleaned: a URL probe keeps
		// its "://".
		dir := t.TempDir() + "/" + v
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			env      map[string]string
			args     []string
			code     int
			want     string
			onStdout bool
		}{
			{map[string]string{"SIGNALGATE_URL": v}, []string{"send", "--api-key", key, "--method", "login"}, 2, "(--url or SIGNALGATE_URL)", false},
			{map[string]string{"SIGNALGATE_URL": v}, []string{"demo"}, 2, "SIGNALGATE_URL", false},
			{map[string]string{"SIGNALGATE_ADMIN_URL": v}, []string{"admin", "tenants", "list"}, 2, "(--admin-url or SIGNALGATE_ADMIN_URL)", false},
			{map[string]string{"SIGNALGATE_ADMIN_URL": v}, []string{"demo"}, 2, "SIGNALGATE_ADMIN_URL", false},
			{map[string]string{"SIGNALGATE_ADMIN_URL": v}, []string{"doctor"}, 2, "(--admin-url or SIGNALGATE_ADMIN_URL)", false},
			{map[string]string{"SIGNALGATE_URL": v}, []string{"doctor"}, 2, "(--url or SIGNALGATE_URL)", false},
			{map[string]string{"SIGNALGATE_WORKER_OPS_URL": v}, []string{"doctor"}, 2, "(--worker-ops-url or SIGNALGATE_WORKER_OPS_URL)", false},
			{map[string]string{"SIGNALGATE_ADMIN_TOKEN": "", "SIGNALGATE_ADMIN_TOKEN_FILE": v}, []string{"doctor"}, 2, "SIGNALGATE_ADMIN_TOKEN_FILE", false},
			{map[string]string{"SIGNALGATE_API_KEY_FILE": v}, []string{"send", "--method", "login"}, 2, "SIGNALGATE_API_KEY_FILE", false},
			{map[string]string{"SIGNALGATE_API_KEY_FILE": missing + v}, []string{"send", "--method", "login"}, 2, "SIGNALGATE_API_KEY_FILE", false},
			{map[string]string{"SIGNALGATE_ADMIN_TOKEN": "", "SIGNALGATE_ADMIN_TOKEN_FILE": v}, []string{"admin", "tenants", "list"}, 2, "SIGNALGATE_ADMIN_TOKEN_FILE", false},
			{map[string]string{"SIGNALGATE_ADMIN_TOKEN": "", "SIGNALGATE_ADMIN_TOKEN_FILE": missing + v}, []string{"admin", "tenants", "list"}, 2, "SIGNALGATE_ADMIN_TOKEN_FILE", false},
			{map[string]string{"SIGNALGATE_PUBLIC_URL": v}, []string{"bootstrap", "init"}, 1, "SIGNALGATE_PUBLIC_URL", false},
			{map[string]string{"SIGNALGATE_PUBLIC_ADMIN_URL": v}, []string{"bootstrap", "init"}, 1, "SIGNALGATE_PUBLIC_ADMIN_URL", false},
			{map[string]string{"SIGNALGATE_CREDENTIALS_FILE": dir}, []string{"bootstrap", "init"}, 1, "SIGNALGATE_CREDENTIALS_FILE (<redacted>) is not a regular file", false},
			{map[string]string{"SIGNALGATE_CREDENTIALS_FILE": file + "/" + v}, []string{"bootstrap", "init"}, 1, "SIGNALGATE_CREDENTIALS_FILE (<redacted>): ", false},
			{map[string]string{"SIGNALGATE_CREDENTIALS_FILE": missing + v}, []string{"admin", "credentials", "show"}, 1, "no credentials file at <redacted> (SIGNALGATE_CREDENTIALS_FILE)", false},
			{map[string]string{"SIGNALGATE_CREDENTIALS_FILE": dir}, []string{"admin", "credentials", "show"}, 1, "<redacted>", false},
			{map[string]string{"SIGNALGATE_CREDENTIALS_FILE": missing + v}, []string{"admin", "credentials", "forget"}, 0, "no credentials file at <redacted>: nothing to forget", true},
			{map[string]string{"DB_PASSWORD": "", "CH_PASSWORD": "", "REDIS_PASSWORD": "", "SIGNALGATE_RSA_KEYS_DIR": file + "/" + v},
				[]string{"bootstrap", "secrets", "--db-dir", dbDir, "--app-dir", appDir}, 1, "<redacted>", false},
		} {
			serveEnv(t, map[string]string{
				"SIGNALGATE_ADMIN_TOKEN": token, "SIGNALGATE_ADMIN_TOKEN_FILE": "", "SIGNALGATE_API_KEY": "", "SIGNALGATE_API_KEY_FILE": "",
				"SIGNALGATE_URL": "http://127.0.0.1:1", "SIGNALGATE_ADMIN_URL": "http://127.0.0.1:1", "SIGNALGATE_WORKER_OPS_URL": "",
				"SIGNALGATE_PUBLIC_URL": "http://127.0.0.1:1", "SIGNALGATE_PUBLIC_ADMIN_URL": "http://127.0.0.1:1",
				"SIGNALGATE_RSA_KEYS_DIR": keyring, "SIGNALGATE_CREDENTIALS_FILE": filepath.Join(t.TempDir(), "credentials.json"),
				"SIGNALGATE_INIT_API_KEY": "", "DB_HOST": "127.0.0.1", "DB_PORT": "1", "CH_MANAGE_SCHEMA": "false",
			})
			for k, val := range tc.env {
				t.Setenv(k, val)
			}
			code, out, errOut := runCmd(tc.args...)
			name := strings.NewReplacer(dbDir, "<db>", appDir, "<app>").Replace(strings.Join(tc.args, " "))
			for k, val := range tc.env {
				name = k + "=" + strings.NewReplacer(missing, "<missing>/", dir, "<dir named probe>", file, "<file>", v, "<probe>").Replace(val) + " " + name
			}
			stream := errOut
			if tc.onStdout {
				stream = out
			}
			if code != tc.code || !strings.Contains(stream, tc.want) {
				t.Errorf("%s: exit %d, want %d and %q (stdout %q, stderr %q)", name, code, tc.code, tc.want,
					strings.ReplaceAll(out, v, "<probe>"), strings.ReplaceAll(errOut, v, "<probe>"))
			}
			checkNoEcho(t, name, parts, out, stream)
		}
	}
}

// TestRun_RefusalsEchoNoSecret: a refusal that is no usage error (exit 1)
// prints no probe either: the keyring directory of keys list, rotate and
// retire when it is or ends in a probe, the retire guard's --admin-url
// and SIGNALGATE_ADMIN_URL, and the directories of bootstrap secrets
// (--db-dir, --app-dir, --keyring-dir and SIGNALGATE_RSA_KEYS_DIR) when
// one cannot be made below a regular file or is a regular file; when one
// can be made, the report prints it as <redacted> (exit 0).
func TestRun_RefusalsEchoNoSecret(t *testing.T) {
	probes, parts, _, token := echoProbes(t)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", token)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN_FILE", "")
	t.Setenv("SIGNALGATE_ADMIN_URL", "http://127.0.0.1:1")
	t.Setenv("SIGNALGATE_RSA_KEYS_DIR", "")
	// Two keys: the older one may be retired, so the guard asks the server.
	ring := t.TempDir()
	var older string
	for i := 0; i < 2; i++ {
		priv, err := envelope.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		k, err := envelope.WriteKeyFile(ring, priv)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			older = k.KID.String()
		}
	}
	if err := os.Chtimes(filepath.Join(ring, envelope.KeyFileName(mustKID(t, older))), time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, v := range probes {
		root := t.TempDir()
		for _, args := range [][]string{
			{"keys", "list", "--dir", root + "/missing/" + v}, {"keys", "list", "--dir", v},
			{"keys", "retire", older, "--dir", root + "/missing/" + v},
			{"keys", "rotate", "--dir", root + "/" + v},
			{"keys", "retire", older, "--dir", ring, "--admin-url", v},
		} {
			code, out, errOut := runCmd(args...)
			name := strings.NewReplacer(v, "<probe>", root, "<tmp>", ring, "<keyring>").Replace(strings.Join(args, " "))
			if args[1] == "rotate" {
				// The directory is created: the key is written, and its path
				// is printed redacted.
				if code != 0 || !strings.Contains(out, "<redacted>") {
					t.Errorf("%s: exit %d, stdout %q", name, code, strings.ReplaceAll(out, v, "<probe>"))
				}
				checkNoEcho(t, name, parts, out, out)
				continue
			}
			if code != 1 {
				t.Errorf("%s: exit %d, want 1 (stderr %q)", name, code, strings.ReplaceAll(errOut, v, "<probe>"))
			}
			checkNoEcho(t, name, parts, out, errOut)
		}
	}
	// The retire guard's URL from SIGNALGATE_ADMIN_URL.
	for _, v := range probes {
		t.Setenv("SIGNALGATE_ADMIN_URL", v)
		code, out, errOut := runCmd("keys", "retire", older, "--dir", ring)
		if code != 1 || !strings.Contains(errOut, "refusing to retire") {
			t.Errorf("SIGNALGATE_ADMIN_URL=<probe> keys retire: exit %d, want 1 (stderr %q)", code, strings.ReplaceAll(errOut, v, "<probe>"))
		}
		checkNoEcho(t, "SIGNALGATE_ADMIN_URL=<probe> keys retire", parts, out, errOut)
	}
	t.Setenv("SIGNALGATE_ADMIN_URL", "http://127.0.0.1:1")
	// The directories of bootstrap secrets. The three are given as flags
	// (the defaults are the image's paths), each in turn replaced by one
	// that holds the probe.
	for _, k := range []string{"DB_PASSWORD", "CH_PASSWORD", "REDIS_PASSWORD"} {
		t.Setenv(k, "")
		t.Setenv(k+"_FILE", "")
	}
	for _, v := range probes {
		root := t.TempDir()
		file := filepath.Join(root, "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		asFile := root + "/" + v
		if err := os.MkdirAll(filepath.Dir(asFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(asFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		for i, tc := range []struct {
			flag, value string
			code        int
		}{
			{"--db-dir", file + "/" + v, 1}, {"--app-dir", file + "/" + v + "/sub", 1}, {"--keyring-dir", asFile, 1},
			{"SIGNALGATE_RSA_KEYS_DIR", file + "/" + v, 1},
			{"--db-dir", root + "/new/" + v, 0}, {"--keyring-dir", root + "/new2/" + v, 0},
		} {
			dirs := map[string]string{"--db-dir": t.TempDir(), "--app-dir": t.TempDir(), "--keyring-dir": t.TempDir()}
			t.Setenv("SIGNALGATE_RSA_KEYS_DIR", "")
			if tc.flag == "SIGNALGATE_RSA_KEYS_DIR" {
				delete(dirs, "--keyring-dir")
				t.Setenv(tc.flag, tc.value)
			} else {
				dirs[tc.flag] = tc.value
			}
			args := []string{"bootstrap", "secrets"}
			for _, f := range slices.Sorted(maps.Keys(dirs)) {
				args = append(args, f, dirs[f])
			}
			code, out, errOut := runCmd(args...)
			name := fmt.Sprintf("bootstrap secrets, case %d (%s <probe>)", i, tc.flag)
			if code != tc.code || !strings.Contains(out+errOut, "<redacted>") {
				t.Errorf("%s: exit %d, want %d and <redacted> (stdout %q, stderr %q)", name, code, tc.code,
					strings.ReplaceAll(out, v, "<probe>"), strings.ReplaceAll(errOut, v, "<probe>"))
			}
			if tc.code == 0 {
				checkNoEcho(t, name, parts, out, out)
				continue
			}
			checkNoEcho(t, name, parts, out, errOut)
		}
	}
	t.Setenv("SIGNALGATE_RSA_KEYS_DIR", "")
}

// mustKID parses a kid the test wrote.
func mustKID(t *testing.T, s string) collectorconfig.KID {
	t.Helper()
	kid, err := collectorconfig.ParseKID(s)
	if err != nil {
		t.Fatal(err)
	}
	return kid
}

// TestRun_PostgresPasswordIsNeverPrinted: with a database password that
// holds "/", "?", "#", "@", "%" or ":" (which a DSN built without escaping
// split into a port, a database or an escape the parser then quoted) and
// Postgres unreachable, migrate, worker, serve and bootstrap init each exit
// 1 with a Postgres connection error on stderr that holds no part of the
// password. serve reads the embedded collector before it dials Postgres, so
// with a malformed build (a stray file in the gitignored previous/) it
// exits 1 with that refusal instead, still printing no part of it.
func TestRun_PostgresPasswordIsNeverPrinted(t *testing.T) {
	serveWant := "signalgate serve: postgres:"
	if _, err := browser.Embedded(); err != nil {
		serveWant = "signalgate serve: collector: " + err.Error()
	}
	keyring := t.TempDir()
	priv, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envelope.WriteKeyFile(keyring, priv); err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(t.TempDir(), "credentials.json")
	for _, pw := range []string{"PROBEa/PROBEb", "PROBEpw@/PROBE", "PROBEa?PROBEb", "PROBEa#PROBEb", "PROBE%zz", "PROBEa:PROBEb@x/y"} {
		for _, role := range []struct {
			args []string
			want string
		}{
			{[]string{"migrate"}, "migration lock: connect to postgres: failed to connect to"},
			{[]string{"worker"}, "failed to connect to"},
			{[]string{"serve"}, serveWant},
			{[]string{"bootstrap", "init"}, "migration lock: connect to postgres: failed to connect to"},
		} {
			serveEnv(t, map[string]string{
				"DB_HOST": "127.0.0.1", "DB_PORT": "1", "DB_PASSWORD": pw, "DB_USER": "signalgate", "DB_NAME": "signalgate",
				"DB_SSL_MODE": "disable", "SIGNALGATE_ADMIN_TOKEN": testAdminToken(t), "SIGNALGATE_RSA_KEYS_DIR": keyring,
				"SIGNALGATE_CREDENTIALS_FILE": creds, "CH_MANAGE_SCHEMA": "false",
			})
			type result struct {
				code        int
				out, errOut string
			}
			done := make(chan result, 1)
			go func() {
				code, out, errOut := runCmd(role.args...)
				done <- result{code, out, errOut}
			}()
			select {
			case r := <-done:
				name := strings.Join(role.args, " ")
				if r.code != 1 || !strings.Contains(r.errOut, role.want) {
					t.Errorf("%s: exit %d, stderr without %q (%d bytes)", name, r.code, role.want, len(r.errOut))
				}
				if strings.Contains(r.out+r.errOut, "PROBE") {
					t.Errorf("%s: a part of the password is printed: stdout %q, stderr %q", name,
						strings.ReplaceAll(r.out, "PROBE", "<P>"), strings.ReplaceAll(r.errOut, "PROBE", "<P>"))
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("%v did not fail fast without Postgres", role.args)
			}
		}
	}
}

// TestRun_ServeRefusesAPublicURLWithAPassword: a SIGNALGATE_PUBLIC_URL
// that holds a password's head (its "/" ended the host early, or its
// "@host" was left off) is refused at boot, naming the variable and
// printing nothing of the value; it never reaches the boot log or the
// collector tag.
func TestRun_ServeRefusesAPublicURLWithAPassword(t *testing.T) {
	for _, u := range []string{"http://u:77777/PROBE@h", "http://u:PROBE:1", "http://u:77777", "http://u:PROBE@h"} {
		serveEnv(t, map[string]string{"SIGNALGATE_PUBLIC_URL": u, "SIGNALGATE_ADMIN_TOKEN": testAdminToken(t), "DB_HOST": "127.0.0.1", "DB_PORT": "1"})
		code, out, errOut := runCmd("serve")
		if code != 1 || !strings.Contains(errOut, "signalgate serve: config: SIGNALGATE_PUBLIC_URL: the base URL must be") {
			t.Errorf("exit %d, stderr %q, want the refusal naming the variable", code, strings.ReplaceAll(errOut, "PROBE", "<P>"))
		}
		if strings.Contains(out+errOut, "PROBE") || strings.Contains(out+errOut, "77777") {
			t.Errorf("a part of the URL is printed: %q", strings.ReplaceAll(errOut, "PROBE", "<P>"))
		}
	}
}

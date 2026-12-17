package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/ci"
	"github.com/SignalGate/signalgate/internal/core/credential"
)

// probes holds the secrets the test generated; sgci's output is returned
// with them (and their middle parts) replaced, so a failing test never
// prints one. Tests that check for a leak look at the raw output.
var probes []string

func redact(s string) string {
	for _, p := range probes {
		s = strings.ReplaceAll(s, p, "<probe>")
		if len(p) >= 20 {
			s = strings.ReplaceAll(s, p[4:20], "<probe part>")
		}
	}
	return s
}

func sgciRaw(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func sgci(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	code, out, errOut := sgciRaw(t, args...)
	return code, redact(out), redact(errOut)
}

func newProbe(t *testing.T, k credential.Kind) string {
	t.Helper()
	v, err := credential.New(k)
	if err != nil {
		t.Fatal(err)
	}
	probes = append(probes, v)
	return v
}

// TestUsage: no command, an unknown command, an unknown flag and an
// argument are usage errors (exit 2) that never echo what was typed.
func TestUsage(t *testing.T) {
	secret := newProbe(t, credential.APIKey)
	cases := [][]string{
		{},
		{secret},
		{"scan", "--" + secret},
		{"scan", "--tree"},
		{"scan", secret},
		{"skip-budget", "--report", secret},
		{"skip-budget", "--platform", secret, "--baseline", "b.json", "--report", "go=x.json"},
		{"skip-budget", "--baseline", "b.json", "--report", "go=x.json"},
		{"dco"},
		{"root-guard", "--repo=" + secret, "extra-" + secret},
		{"licenses", "--pkg"},
		{"notices", "--out"},
		{"notices", "--collector=" + secret, secret},
		{"scan", "--json=" + secret},
		{"skip-budget", "--baseline", "b.json", "--platform", "linux", "--report", secret + "=x.json"},
	}
	for _, args := range cases {
		code, out, errOut := sgci(t, args...)
		if code != 2 {
			t.Errorf("sgci %d args: exit %d, want 2 (stdout %q, stderr %q)", len(args), code, out, errOut)
		}
		_, rawOut, rawErr := sgciRaw(t, args...)
		if strings.Contains(rawOut+rawErr, secret) || strings.Contains(rawOut+rawErr, secret[4:20]) {
			t.Errorf("sgci with %d args echoes a typed value", len(args))
		}
	}
	if code, out, _ := sgci(t, "help"); code != 0 || !strings.Contains(out, "skip-budget") {
		t.Errorf("help: exit %d, %q", code, out)
	}
}

func goEvents(t *testing.T, pkg string, outcomes map[string]string) string {
	t.Helper()
	var b strings.Builder
	for name, outcome := range outcomes {
		for _, ev := range []map[string]any{
			{"Action": "run", "Package": pkg, "Test": name},
			{"Action": outcome, "Package": pkg, "Test": name},
		} {
			line, _ := json.Marshal(ev)
			b.Write(line)
			b.WriteByte('\n')
		}
	}
	b.WriteString(`{"Action":"pass","Package":"` + pkg + `"}` + "\n")
	return b.String()
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// baselineDoc is a valid baseline allowing the given go-suite skips on
// darwin.
func baselineDoc(t *testing.T, goDarwin ...string) string {
	t.Helper()
	suites := map[string]any{}
	for _, s := range ci.Suites() {
		suites[s] = map[string]any{"darwin": []any{}, "linux": []any{}, "windows": []any{}}
	}
	var allowed []any
	for _, n := range goDarwin {
		allowed = append(allowed, map[string]any{"name": n, "reason": "a test reason"})
	}
	if allowed != nil {
		suites["go"].(map[string]any)["darwin"] = allowed
	}
	data, err := json.Marshal(map[string]any{"format": "signalgate-skip-baseline", "version": 1, "suites": suites})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestSkipBudget: within the baseline exits 0; a new skip, a failed
// test and a malformed report exit 1 and say why.
func TestSkipBudget(t *testing.T) {
	dir := t.TempDir()
	baseline := writeFile(t, dir, "baseline.json", baselineDoc(t, "example.test/a.TestAllowed"))
	ok := writeFile(t, dir, "ok.json", goEvents(t, "example.test/a", map[string]string{"TestA": "pass", "TestAllowed": "skip"}))
	passed := writeFile(t, dir, "passed.json", goEvents(t, "example.test/a", map[string]string{"TestA": "pass"}))
	newSkip := writeFile(t, dir, "new.json", goEvents(t, "example.test/a", map[string]string{"TestA": "skip"}))
	failed := writeFile(t, dir, "failed.json", goEvents(t, "example.test/a", map[string]string{"TestA": "fail"}))
	broken := writeFile(t, dir, "broken.json", "--- SKIP: TestA\n")
	if code, out, errOut := sgci(t, "skip-budget", "--baseline", baseline, "--platform", "darwin", "--report", "go="+ok, "--report", "clients-go="+passed); code != 0 || !strings.Contains(out, "2 suites within the baseline") {
		t.Errorf("within the baseline: exit %d\n%s%s", code, out, errOut)
	}
	cases := []struct{ report, want string }{
		{newSkip, "new skip: example.test/a.TestA skipped once"},
		{failed, "the report records a failure"},
		{broken, "FAIL go on darwin"},
	}
	for _, c := range cases {
		code, out, errOut := sgci(t, "skip-budget", "--baseline", baseline, "--platform", "darwin", "--report", "go="+c.report)
		if code != 1 || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d, want 1 and %q\n%s%s", filepath.Base(c.report), code, c.want, out, errOut)
		}
	}
	if code, out, _ := sgci(t, "skip-budget", "--baseline", baseline, "--platform", "linux", "--report", "go="+ok); code != 1 || !strings.Contains(out, "go on linux") {
		t.Errorf("a darwin-only skip on linux: exit %d\n%s", code, out)
	}
	badBaseline := writeFile(t, dir, "bad.json", `{"format":"signalgate-skip-baseline","version":2,"suites":{}}`)
	if code, _, errOut := sgci(t, "skip-budget", "--baseline", badBaseline, "--platform", "darwin", "--report", "go="+ok); code != 1 || !strings.Contains(errOut, "version 2") {
		t.Errorf("an invalid baseline: exit %d, %q", code, errOut)
	}
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test Author", "GIT_AUTHOR_EMAIL=author@example.com",
		"GIT_COMMITTER_NAME=Test Author", "GIT_COMMITTER_EMAIL=author@example.com")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v\n%s", args[0], err, out)
	}
}

// TestScanRootGuardDCO: the three git checks through the command, on a
// temporary repository.
func TestScanRootGuardDCO(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q", "-b", "main")
	writeFile(t, dir, "a.txt", "clean\n")
	gitIn(t, dir, "add", "a.txt")
	gitIn(t, dir, "commit", "-q", "-m", "first\n\nSigned-off-by: Test Author <author@example.com>")

	if code, out, _ := sgci(t, "scan", "--repo", dir); code != 0 || !strings.Contains(out, "1 files") || !strings.Contains(out, "0 hits") {
		t.Errorf("a clean scan: exit %d\n%s", code, out)
	}
	key := newProbe(t, credential.AdminToken)
	writeFile(t, dir, "b.txt", "token "+key+"\n")
	gitIn(t, dir, "add", "b.txt")
	code, out, errOut := sgci(t, "scan", "--repo", dir)
	if code != 1 || !strings.Contains(out, "HIT credential") || !strings.Contains(out, "b.txt:1:7") {
		t.Errorf("a staged token: exit %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = sgciRaw(t, "scan", "--repo", dir, "--json")
	var h struct{ Rule, Where, Shown string }
	if code != 1 || json.Unmarshal([]byte(strings.SplitN(out, "\n", 2)[0]), &h) != nil || h.Rule != "credential" || h.Where != "b.txt" {
		t.Errorf("--json: exit %d\n%s%s", code, redact(out), redact(errOut))
	}
	if strings.Contains(out+errOut, key) || strings.Contains(out+errOut, key[4:20]) {
		t.Error("the scan prints the token")
	}

	if code, out, _ := sgci(t, "root-guard", "--repo", dir); code != 0 || !strings.Contains(out, "one root commit") {
		t.Errorf("root-guard: exit %d\n%s", code, out)
	}
	if code, out, _ := sgci(t, "root-guard", "--repo", dir, "--root", strings.Repeat("0", 40)); code != 1 || !strings.Contains(out, "want "+strings.Repeat("0", 40)) {
		t.Errorf("root-guard with another root: exit %d\n%s", code, out)
	}
	if code, out, _ := sgci(t, "dco", "--repo", dir, "--base", "HEAD"); code != 0 || !strings.Contains(out, "0 commits") {
		t.Errorf("dco of an empty range: exit %d\n%s", code, out)
	}
	gitIn(t, dir, "commit", "-q", "-m", "second, unsigned")
	if code, out, _ := sgci(t, "dco", "--repo", dir, "--base", "HEAD~1"); code != 1 || !strings.Contains(out, "1 of 1 commits") {
		t.Errorf("dco of an unsigned commit: exit %d\n%s", code, out)
	}
}

// TestLicenses: the command passes on this module's binary.
func TestLicenses(t *testing.T) {
	code, out, errOut := sgci(t, "licenses", "--dir", filepath.Join("..", "..", "..", ".."))
	if code != 0 || !strings.Contains(out, "ok   github.com/gin-gonic/gin") || !strings.Contains(out, "licenses: ") {
		t.Errorf("licenses: exit %d\n%s%s", code, out, errOut)
	}
}

// TestNotices: the command writes the binary's notices to --out (making
// its directory) and the same bytes on a second run and to stdout; a
// missing collector notices file writes nothing.
func TestNotices(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	out := filepath.Join(t.TempDir(), "made", "THIRD_PARTY_NOTICES")
	code, stdout, errOut := sgci(t, "notices", "--dir", root, "--out", out)
	if code != 0 || !strings.Contains(stdout, "notices: ") || !strings.Contains(stdout, "wrote ") {
		t.Fatalf("notices: exit %d\n%s%s", code, stdout, errOut)
	}
	first, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(first), "SignalGate Open Source: third-party notices\n") || !strings.Contains(string(first), "github.com/gin-gonic/gin v") {
		t.Errorf("the notices file does not start with its title or lacks gin (%d bytes)", len(first))
	}
	if code, _, _ := sgci(t, "notices", "--dir", root, "--out", out); code != 0 {
		t.Fatalf("second run: exit %d", code)
	}
	if second, err := os.ReadFile(out); err != nil || !bytes.Equal(first, second) {
		t.Errorf("two runs wrote different notices (%v)", err)
	}
	if code, toStdout, _ := sgciRaw(t, "notices", "--dir", root); code != 0 || toStdout != string(first) {
		t.Errorf("notices to stdout: exit %d, %d bytes, want the file's %d", code, len(toStdout), len(first))
	}
	if entries, err := os.ReadDir(filepath.Dir(out)); err != nil || len(entries) != 1 {
		t.Errorf("the output directory holds %d entries (%v), want the notices file alone", len(entries), err)
	}
	missing := filepath.Join(t.TempDir(), "none", "THIRD_PARTY_NOTICES")
	if code, _, _ := sgci(t, "notices", "--dir", root, "--collector", filepath.Join(t.TempDir(), "absent"), "--out", missing); code != 1 {
		t.Errorf("a missing collector notices file: exit %d, want 1", code)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("a failed run left a file (%v)", err)
	}
}

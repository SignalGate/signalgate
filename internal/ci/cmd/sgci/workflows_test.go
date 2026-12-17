package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/ci"
	"github.com/SignalGate/signalgate/internal/core/credential"
)

// TestLintWorkflows: the command passes on the repository and fails,
// naming the problem, on a copy whose ci.yml runs a make target the
// Makefile lacks.
func TestLintWorkflows(t *testing.T) {
	code, out, errOut := sgci(t, "lint-workflows", "--dir", repoDir)
	if code != 0 || !strings.Contains(out, "pass") {
		t.Fatalf("lint-workflows: exit %d\n%s%s", code, out, errOut)
	}
	dir := t.TempDir()
	for _, p := range []string{ci.CIWorkflow, ci.SmokeWorkflow, ci.ReleaseWorkflow, ci.GoReleaserConfig, "Makefile", "LICENSE", "NOTICE", "clients/python/pyproject.toml", ci.JavaPOM, ci.PHPComposer, ci.DotnetGlobalJSON, ci.MavenCentralScript, ci.PHPMirrorScript} {
		data, err := os.ReadFile(filepath.Join(repoDir, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		if p == ci.CIWorkflow {
			data = []byte(strings.Replace(string(data), "run: make test-short", "run: make test-shorter", 1))
		}
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	code, out, _ = sgci(t, "lint-workflows", "--dir", dir)
	if code != 1 || !strings.Contains(out, "job go-t0 step 3: runs make test-shorter, which the Makefile does not have") || !strings.Contains(out, "1 problems") {
		t.Errorf("lint-workflows on a broken copy: exit %d\n%s", code, out)
	}
}

// TestWorkflowCommands_EchoNoTypedValue: a typed value in the flags or the
// arguments of lint-workflows is a usage error that is never printed back.
func TestWorkflowCommands_EchoNoTypedValue(t *testing.T) {
	secret := newProbe(t, credential.AdminToken)
	for _, args := range [][]string{
		{"lint-workflows", secret},
		{"lint-workflows", "--" + secret},
	} {
		code, rawOut, rawErr := sgciRaw(t, args...)
		if code != 2 {
			t.Errorf("sgci %s (%d args): exit %d, want 2", args[0], len(args), code)
		}
		if strings.Contains(rawOut+rawErr, secret) || strings.Contains(rawOut+rawErr, secret[4:20]) {
			t.Errorf("sgci %s with %d args echoes a typed value", args[0], len(args))
		}
	}
}

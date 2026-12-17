package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// repoFS is the repository's files a lint reads, as an in-memory file
// system a test can mutate: the given paths plus the tree's LICENSE and
// NOTICE.
func repoFS(t *testing.T, paths ...string) fstest.MapFS {
	t.Helper()
	root := repoRoot(t)
	fsys := fstest.MapFS{}
	for _, p := range append(paths, "LICENSE", "NOTICE", "Makefile") {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		fsys[p] = &fstest.MapFile{Data: data}
	}
	return fsys
}

// mutate returns a copy of fsys with old replaced by new in path, failing
// the test when old is not there.
func mutate(t *testing.T, fsys fstest.MapFS, path, old, new string) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	for k, v := range fsys {
		out[k] = v
	}
	data := string(fsys[path].Data)
	if !strings.Contains(data, old) {
		t.Fatalf("%s does not hold %q", path, old)
	}
	out[path] = &fstest.MapFile{Data: []byte(strings.Replace(data, old, new, 1))}
	return out
}

func holds(probs []string, want string) bool {
	for _, p := range probs {
		if strings.Contains(p, want) {
			return true
		}
	}
	return false
}

// TestReleaseConfig_GoReleaser: the repository's GoReleaser configuration
// passes the lint (and `goreleaser check` where GoReleaser is installed),
// and each mutation fails it with its own message.
func TestReleaseConfig_GoReleaser(t *testing.T) {
	if probs := LintGoReleaser(os.DirFS(repoRoot(t))); len(probs) > 0 {
		t.Fatalf("the GoReleaser configuration fails its lint:\n%s", strings.Join(probs, "\n"))
	}
	if gr, err := exec.LookPath("goreleaser"); err == nil {
		cmd := exec.Command(gr, "check", "--config", GoReleaserConfig)
		cmd.Dir = repoRoot(t)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("goreleaser check: %v\n%s", err, out)
		}
	} else {
		t.Log("goreleaser is not installed: goreleaser check did not run")
	}

	base := repoFS(t, GoReleaserConfig)
	cases := []struct{ name, old, new, want string }{
		{"a target dropped", "      - windows\n", "", "want the six release targets"},
		{"cgo on", "      - CGO_ENABLED=0\n", "      - CGO_ENABLED=1\n", "want CGO_ENABLED=0 (a static binary)"},
		{"no trimpath", "      - -trimpath\n", "      - -v\n", "lack -trimpath"},
		{"ldflags without the version", "-s -w -X main.version={{ .Version }}", "-s -w", "the build ldflags are"},
		{"go client tags taken", "'clients/go/{{", "'other/{{", "does not ignore the Go client's clients/go/v* tags"},
		{"slot fill left out", "    - make fill-previous VERSION={{ .Version }} PREVIOUS_TARBALL={{ index .Env \"PREVIOUS_TARBALL\" }}\n", "", "before.hooks are"},
		{"a hook the Makefile lacks", "make release-asset VERSION", "make release-assets VERSION", "which the Makefile does not have"},
		{"an archived file the tree lacks", "      - NOTICE\n", "      - NOTICES\n", "NOTICES is neither a file of the tree nor written by a before hook"},
		{"notices from elsewhere", "      - src: bin/THIRD_PARTY_NOTICES\n", "      - src: build/THIRD_PARTY_NOTICES\n", "build/THIRD_PARTY_NOTICES is neither"},
		{"notices with their directory", "        strip_parent: true\n", "", "keeps its directory in the archive"},
		{"a pattern", "      - LICENSE\n", "      - LICENSE*\n", "is a pattern"},
		{"goreleaser publishes", "release:\n  disable: true", "release:\n  disable: false", "GoReleaser must not publish"},
		{"an unknown key", "project_name: signalgate\n", "project_name: signalgate\nsigns: []\n", "field signs not found"},
		{"v1", "version: 2\n", "version: 1\n", "want 2 (GoReleaser v2)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			probs := LintGoReleaser(mutate(t, base, GoReleaserConfig, c.old, c.new))
			if !holds(probs, c.want) {
				t.Errorf("the lint gives %q, want a problem holding %q", probs, c.want)
			}
		})
	}
}

// TestMakeTarget pins how a make command's target is read.
func TestMakeTarget(t *testing.T) {
	for cmd, want := range map[string]string{
		"make collector":                         "collector",
		"make -s previous-pin":                   "previous-pin",
		"make notices NOTICES=bin/x":             "notices",
		"make VERSION=1 set-version":             "set-version",
		"make test-budget SKIP_PLATFORM=linux":   "test-budget",
		"make --no-print-directory scan SCAN=1 ": "scan",
	} {
		if got, ok := makeTarget(cmd); !ok || got != want {
			t.Errorf("makeTarget(%q) = %q, %v; want %q", cmd, got, ok, want)
		}
	}
	for _, cmd := range []string{"go test", "make", "make -C x y", "cmake build"} {
		if got, ok := makeTarget(cmd); ok {
			t.Errorf("makeTarget(%q) = %q", cmd, got)
		}
	}
}

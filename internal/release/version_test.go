package release

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// setVersionScript runs scripts/set-version.sh of the tree at root and
// returns its exit code and output.
func setVersionScript(t *testing.T, root string, args ...string) (int, string) {
	t.Helper()
	out, err := exec.Command("sh", append([]string{filepath.Join(root, "scripts", "set-version.sh")}, args...)...).CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), string(out)
	} else if err != nil {
		t.Fatal(err)
	}
	return 0, string(out)
}

// declarations are the seventeen "file version" lines of set-version.sh --list.
func declarations(t *testing.T, root string) [][]string {
	t.Helper()
	code, out := setVersionScript(t, root, "--list")
	var ds [][]string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		ds = append(ds, strings.Fields(line))
	}
	if code != 0 || len(ds) != 17 {
		t.Fatalf("set-version.sh --list: exit %d, want the seventeen declarations:\n%s", code, out)
	}
	return ds
}

// TestVersions_Agree is the version parity of the repository: the Python,
// Node, Go, Java, PHP and .NET clients and the browser collector declare
// one release version.
func TestVersions_Agree(t *testing.T) {
	ds := declarations(t, repoRoot(t))
	for _, d := range ds {
		if len(d) != 2 || d[1] != ds[0][1] {
			t.Errorf("%v: want %s %s, the version of %s", d, d[0], ds[0][1], ds[0][0])
		}
	}
	if !semver.MatchString(ds[0][1]) {
		t.Errorf("the version %q is not MAJOR.MINOR.PATCH with an optional pre-release", ds[0][1])
	}
}

// TestReleaseCheck: make release-check passes on a tag at HEAD whose
// version every declaration and compose.yml's image tag say, and fails
// naming the file when one marked line says another.
func TestReleaseCheck(t *testing.T) {
	root, dir := repoRoot(t), t.TempDir()
	ds := declarations(t, root)
	version := ds[0][1]
	files := []string{"scripts/set-version.sh", "compose.yml"}
	for _, d := range ds {
		files = append(files, d[0])
	}
	for _, p := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		if p == "compose.yml" {
			data = regexp.MustCompile(regexp.QuoteMeta(ImageRepository)+`:[^}\s]*`).ReplaceAll(data, []byte(ImageRepository+":"+version))
		}
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", args[0], err, out)
		}
	}
	git("init", "-q", "-b", "main")
	git("add", ".")
	git("commit", "-q", "-m", "release")
	git("tag", "v"+version)
	if code, out := setVersionScript(t, dir, "--check", "v"+version); code != 0 || !strings.Contains(out, "compose.yml "+version) {
		t.Fatalf("release-check v%s: exit %d\n%s", version, code, out)
	}

	goClient := filepath.Join(dir, "clients", "go", "signalgate.go")
	data, err := os.ReadFile(goClient)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(data), `"`+version+`" // set by make set-version`, `"9.9.9" // set by make set-version`, 1)
	if err := os.WriteFile(goClient, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	git("commit", "-q", "-am", "a hand edit")
	git("tag", "-f", "v"+version)
	if code, out := setVersionScript(t, dir, "--check", "v"+version); code != 1 || !strings.Contains(out, "clients/go/signalgate.go 9.9.9") {
		t.Errorf("release-check after a hand edit: exit %d, want 1 naming clients/go/signalgate.go\n%s", code, out)
	}
}

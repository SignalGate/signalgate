package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gitAt runs git in dir with no configuration of the host's (no hooks, no
// signing) and a fixed identity, and returns its trimmed output.
func gitAt(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// commitFiles writes files (path to content) in the repository at dir and
// commits them with message.
func commitFiles(t *testing.T, dir, message string, files map[string]string) string {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		gitAt(t, dir, "add", p)
	}
	gitAt(t, dir, "commit", "-q", "-m", message)
	return gitAt(t, dir, "rev-parse", "HEAD")
}

// refs is the refs of a repository, "sha ref" per line.
func refs(t *testing.T, dir string) string {
	t.Helper()
	cmd := exec.Command("git", "show-ref")
	cmd.Dir = dir
	out, _ := cmd.Output() // show-ref exits 1 on a repository with no ref
	return strings.TrimSpace(string(out))
}

// TestPHPMirror runs scripts/php-mirror.sh against a local bare mirror: the
// first release creates its main and tag; the next release fast-forwards
// main, with one commit per first-parent change of clients/php (a merge
// included); a re-run, or a run of an older release, pushes nothing; a dry
// run pushes nothing; a diverged main (a commit on top of it included), a
// tag at another commit and a shallow clone fail with nothing pushed.
func TestPHPMirror(t *testing.T) {
	t.Parallel()
	src, mirror := t.TempDir(), t.TempDir()
	gitAt(t, src, "init", "-q")
	gitAt(t, mirror, "init", "-q", "--bare")
	run := func(version string, args ...string) (int, string) {
		t.Helper()
		return runScript(t, src, "php-mirror.sh", nil, append(args, mirror, version)...)
	}
	mirrorMain := func() string { return gitAt(t, mirror, "rev-parse", "main") }
	split := func() int {
		n := 0
		for _, line := range strings.Split(gitAt(t, mirror, "rev-list", "--first-parent", "main"), "\n") {
			if line != "" {
				n++
			}
		}
		return n
	}
	wantTree := func(version string) {
		t.Helper()
		if got, want := gitAt(t, mirror, "rev-parse", "v"+version+"^{tree}"), gitAt(t, src, "rev-parse", "HEAD:clients/php"); got != want {
			t.Errorf("the mirror's v%s holds the tree %s, want clients/php of HEAD, %s", version, got, want)
		}
	}

	commitFiles(t, src, "the PHP client", map[string]string{"clients/php/composer.json": "{}\n", "clients/php/README.md": "one\n", "server.go": "a\n"})
	commitFiles(t, src, "the server alone", map[string]string{"server.go": "b\n"})
	first := gitAt(t, src, "rev-parse", "HEAD")
	if code, out := run("0.1.0", "--dry-run"); code != 0 || refs(t, mirror) != "" {
		t.Fatalf("a dry run: exit %d, the mirror's refs %q\n%s", code, refs(t, mirror), out)
	}
	if code, out := run("0.1.0"); code != 0 {
		t.Fatalf("the first release: exit %d\n%s", code, out)
	}
	wantTree("0.1.0")
	if mirrorMain() != gitAt(t, mirror, "rev-parse", "v0.1.0") || split() != 1 {
		t.Errorf("after the first release the mirror is %q, want main and v0.1.0 at one commit", refs(t, mirror))
	}
	one := mirrorMain()
	if msg := gitAt(t, mirror, "log", "-1", "--format=%an <%ae> %s", "main"); msg != "Test <test@example.com> the PHP client" {
		t.Errorf("the mirror's commit is %q, want the source commit's author and message", msg)
	}

	commitFiles(t, src, "a PHP change", map[string]string{"clients/php/README.md": "two\n"})
	gitAt(t, src, "checkout", "-q", "-b", "feature")
	commitFiles(t, src, "a PHP change on a branch", map[string]string{"clients/php/src.php": "<?php\n"})
	commitFiles(t, src, "a second one", map[string]string{"clients/php/src.php": "<?php\n// two\n"})
	gitAt(t, src, "checkout", "-q", "main")
	gitAt(t, src, "merge", "-q", "--no-ff", "-m", "the branch, merged", "feature")
	commitFiles(t, src, "the server again", map[string]string{"server.go": "c\n"})
	if code, out := run("0.2.0"); code != 0 {
		t.Fatalf("the second release: exit %d\n%s", code, out)
	}
	wantTree("0.2.0")
	if split() != 3 || gitAt(t, mirror, "merge-base", "--is-ancestor", one, "main") != "" || gitAt(t, mirror, "rev-parse", "v0.1.0") != one {
		t.Errorf("after the second release the mirror's main has %d commits (want 3: the first, the PHP change and the merge), or it did not fast-forward from %s", split(), one)
	}
	two := refs(t, mirror)

	for _, c := range []struct{ name, version string }{{"a re-run", "0.2.0"}, {"a run of an older release", "0.1.0"}} {
		if c.version == "0.1.0" {
			gitAt(t, src, "checkout", "-q", first)
		}
		code, out := run(c.version)
		if code != 0 || !strings.Contains(out, "nothing to push") || refs(t, mirror) != two {
			t.Errorf("%s: exit %d, refs %q (want %q)\n%s", c.name, code, refs(t, mirror), two, out)
		}
	}
	gitAt(t, src, "checkout", "-q", "main")

	// A commit pushed to the mirror's main by hand: the next release fails.
	other := t.TempDir()
	gitAt(t, other, "clone", "-q", mirror, ".")
	commitFiles(t, other, "a commit made on the mirror", map[string]string{"extra.txt": "x\n"})
	gitAt(t, other, "push", "-q", "origin", "main")
	diverged := refs(t, mirror)
	// The release's split is an ancestor of that commit, which no release
	// tag names: a diverged main all the same, and no tag is pushed.
	if code, out := run("0.2.1"); code == 0 || !strings.Contains(out, "no release tag names") || refs(t, mirror) != diverged {
		t.Errorf("a commit on top of the mirror's main: exit %d, refs %q (want %q unchanged)\n%s", code, refs(t, mirror), diverged, out)
	}
	commitFiles(t, src, "a third PHP change", map[string]string{"clients/php/README.md": "three\n"})
	if code, out := run("0.3.0"); code == 0 || !strings.Contains(out, "diverged") || refs(t, mirror) != diverged {
		t.Errorf("a diverged mirror: exit %d, refs %q (want %q unchanged)\n%s", code, refs(t, mirror), diverged, out)
	}

	// A tag at another commit is never moved, and nothing is pushed.
	fresh := t.TempDir()
	gitAt(t, fresh, "init", "-q", "--bare")
	gitAt(t, other, "push", "-q", fresh, "main:refs/tags/v0.3.0")
	tagged := refs(t, fresh)
	code, out := runScript(t, src, "php-mirror.sh", nil, fresh, "0.3.0")
	if code == 0 || !strings.Contains(out, "never moved") || refs(t, fresh) != tagged {
		t.Errorf("a tag at another commit: exit %d, refs %q (want %q)\n%s", code, refs(t, fresh), tagged, out)
	}

	// A shallow clone cannot split, and a version with a v is refused.
	shallow := t.TempDir()
	gitAt(t, shallow, "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(src), ".")
	if code, out := runScript(t, shallow, "php-mirror.sh", nil, fresh, "0.3.0"); code == 0 || !strings.Contains(out, "shallow") {
		t.Errorf("a shallow clone: exit %d\n%s", code, out)
	}
	if code, out := run("v0.3.0"); code == 0 || !strings.Contains(out, "no leading v") {
		t.Errorf("the version v0.3.0: exit %d\n%s", code, out)
	}
}

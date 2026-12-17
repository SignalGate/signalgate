package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// tempRepo is a git repository in a temporary directory, isolated from
// the user's and the system's git configuration and hooks.
type tempRepo struct {
	t   *testing.T
	dir string
}

func newTempRepo(t *testing.T) *tempRepo {
	t.Helper()
	r := &tempRepo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "main")
	return r
}

func gitEnv(extra ...string) []string {
	return append(os.Environ(), append([]string{
		"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test Author", "GIT_AUTHOR_EMAIL=author@example.com",
		"GIT_COMMITTER_NAME=Test Committer", "GIT_COMMITTER_EMAIL=committer@example.com",
	}, extra...)...)
}

func (r *tempRepo) git(args ...string) string {
	r.t.Helper()
	return r.gitEnv(nil, args...)
}

func (r *tempRepo) gitEnv(env []string, args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = gitEnv(env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit writes a file and commits it with message; env overrides the
// author.
func (r *tempRepo) commit(file, content, message string, env ...string) string {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, file), []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
	r.git("add", "--", file)
	r.gitEnv(env, "commit", "-q", "-m", message)
	return r.git("rev-parse", "HEAD")
}

// TestRootGuard_OneRootPasses: a full clone with one root passes, with
// and without the expected root, and the root is returned.
func TestRootGuard_OneRootPasses(t *testing.T) {
	r := newTempRepo(t)
	root := r.commit("a.txt", "a\n", "first")
	r.commit("b.txt", "b\n", "second")
	for _, want := range []string{"", root} {
		got, err := RootGuard(t.Context(), r.dir, want)
		if err != nil || got != root {
			t.Errorf("RootGuard(root %q) = %q, %v; want %q", want, got, err, root)
		}
	}
}

// TestRootGuard_Refusals: two roots, a shallow clone, a different root and
// a malformed expected root each fail with their own message.
func TestRootGuard_Refusals(t *testing.T) {
	r := newTempRepo(t)
	root := r.commit("a.txt", "a\n", "first")
	r.commit("b.txt", "b\n", "second")

	// another root merged in
	two := newTempRepo(t)
	two.commit("a.txt", "a\n", "first")
	two.git("checkout", "-q", "--orphan", "other")
	two.git("rm", "-q", "-rf", ".")
	two.commit("c.txt", "c\n", "unrelated")
	two.git("checkout", "-q", "main")
	two.gitEnv(nil, "merge", "-q", "--allow-unrelated-histories", "-m", "merge", "other")

	// a shallow clone of the one-root repository
	shallowDir := filepath.Join(t.TempDir(), "shallow")
	cmd := exec.Command("git", "clone", "-q", "--depth", "1", "file://"+r.dir, shallowDir)
	cmd.Env = gitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("shallow clone: %v\n%s", err, out)
	}

	other := strings.Repeat("ab", 20)
	cases := []struct {
		name, dir, root, want string
	}{
		{"two roots", two.dir, "", "has 2 root commits"},
		{"shallow", shallowDir, "", "the clone is shallow"},
		{"another root", r.dir, other, "the root commit is " + root + ", want " + other},
		{"short root", r.dir, root[:12], "full commit id"},
		{"upper-case root", r.dir, strings.ToUpper(root), "full commit id"},
	}
	for _, c := range cases {
		if _, err := RootGuard(t.Context(), c.dir, c.root); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one saying %q", c.name, err, c.want)
		}
	}
}

// TestDCO: each commit of the range needs a Signed-off-by equal to its
// author; an empty range passes.
func TestDCO(t *testing.T) {
	r := newTempRepo(t)
	base := r.commit("a.txt", "a\n", "unsigned base, outside the range")
	signed := "add b\n\nSigned-off-by: Test Author <author@example.com>\n"
	r.commit("b.txt", "b\n", signed)

	commits, problems, err := DCO(t.Context(), r.dir, base)
	if err != nil || len(commits) != 1 || len(problems) != 0 {
		t.Fatalf("one signed commit: %d commits, problems %v, err %v", len(commits), problems, err)
	}
	if commits[0].Author != "Test Author <author@example.com>" {
		t.Errorf("author = %q", commits[0].Author)
	}
	commits, problems, err = DCO(t.Context(), r.dir, "HEAD")
	if err != nil || len(commits) != 0 || len(problems) != 0 {
		t.Errorf("the empty range: %d commits, problems %v, err %v; want a pass", len(commits), problems, err)
	}

	missing := r.commit("c.txt", "c\n", "add c without a sign-off")
	wrong := r.commit("d.txt", "d\n", "add d\n\nSigned-off-by: Someone Else <else@example.com>\n")
	r.commit("e.txt", "e\n", "a sign-off above the last paragraph is no trailer\n\nSigned-off-by: Test Author <author@example.com>\n\nThe last paragraph says something else.\n")
	other := r.commit("f.txt", "f\n", "signed by its own author\n\nSigned-off-by: Other Author <other@example.com>\n",
		"GIT_AUTHOR_NAME=Other Author", "GIT_AUTHOR_EMAIL=other@example.com")
	r.commit("g.txt", "g\n", "the committer's sign-off is not the author's\n\nSigned-off-by: Test Committer <committer@example.com>\n")
	commits, problems, err = DCO(t.Context(), r.dir, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(commits) != 6 {
		t.Fatalf("%d commits, want 6", len(commits))
	}
	var bad []string
	for _, p := range problems {
		bad = append(bad, p.Commit.ID)
	}
	if len(bad) != 4 || bad[0] != missing || bad[1] != wrong {
		t.Errorf("problems = %v, want 4 starting with the missing and the wrong sign-off", problems)
	}
	for _, id := range bad {
		if id == other {
			t.Error("a commit signed off by its own (other) author was refused")
		}
	}
	if !strings.Contains(problems[0].String(), "has no Signed-off-by trailer") || !strings.Contains(problems[1].String(), "no Signed-off-by trailer equals its author") {
		t.Errorf("messages: %q, %q", problems[0], problems[1])
	}
	if strings.Contains(problems[1].String(), "else@example.com") {
		t.Errorf("a problem prints a trailer's address: %q", problems[1])
	}
	if _, _, err := DCO(t.Context(), r.dir, "no-such-rev"); err == nil {
		t.Error("an unknown base was accepted")
	}
	if _, _, err := DCO(t.Context(), r.dir, "--all"); err == nil {
		t.Error("an option as the base was accepted")
	}
}

// TestDCO_PullRequestHead: on GitHub's merge of a pull request into its
// base (what a pull_request run checks out by default), base..HEAD holds
// the merge commit, which carries no sign-off, so the check fails; on the
// pull request's head commit (what ci.yml's disclosure job checks out) the
// range is the pull request's own commits and passes.
func TestDCO_PullRequestHead(t *testing.T) {
	r := newTempRepo(t)
	base := r.commit("a.txt", "a\n", "base\n\nSigned-off-by: Test Author <author@example.com>\n")
	r.git("checkout", "-q", "-b", "topic")
	head := r.commit("b.txt", "b\n", "the pull request\n\nSigned-off-by: Test Author <author@example.com>\n")
	r.git("checkout", "-q", "main")
	r.commit("c.txt", "c\n", "main moves on\n\nSigned-off-by: Test Author <author@example.com>\n")
	r.git("merge", "-q", "--no-ff", "-m", "Merge "+head+" into "+base, "topic")
	merge := r.git("rev-parse", "HEAD")

	commits, problems, err := DCO(t.Context(), r.dir, base)
	if err != nil || len(commits) != 3 || len(problems) != 1 || problems[0].Commit.ID != merge {
		t.Fatalf("on the merge: %d commits, problems %v, err %v; want the merge commit refused", len(commits), problems, err)
	}
	r.git("checkout", "-q", "--detach", head)
	commits, problems, err = DCO(t.Context(), r.dir, base)
	if err != nil || len(commits) != 1 || commits[0].ID != head || len(problems) != 0 {
		t.Errorf("on the head: %d commits, problems %v, err %v; want the pull request's commit alone, passing", len(commits), problems, err)
	}
}

// TestDCO_ProductHistoryRangeIsEmpty: `sgci dco --base HEAD` runs on this
// repository's own history (an empty range) when it is a git checkout.
func TestDCO_ProductHistoryRangeIsEmpty(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		t.Logf("no .git at the module root (%v): the range check runs on the temporary repositories only", err)
		return
	}
	commits, problems, err := DCO(t.Context(), root, "HEAD")
	if err != nil || len(commits) != 0 || len(problems) != 0 {
		t.Errorf("--base HEAD: %d commits, problems %v, err %v", len(commits), problems, err)
	}
}

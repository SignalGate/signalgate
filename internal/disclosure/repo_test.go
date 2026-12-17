package disclosure

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// repo is a git repository in a temporary directory, isolated from the
// user's and the system's configuration and hooks.
type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	r := &repo{t: t, dir: t.TempDir()}
	r.git(nil, "init", "-q", "-b", "main")
	return r
}

func (r *repo) git(env []string, args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), append([]string{
		"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test Author", "GIT_AUTHOR_EMAIL=author@example.com",
		"GIT_COMMITTER_NAME=Test Committer", "GIT_COMMITTER_EMAIL=committer@example.com",
	}, env...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *repo) write(name, content string) {
	r.t.Helper()
	p := filepath.Join(r.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) scan(t *testing.T, src Source) Result {
	t.Helper()
	src.Repo = r.dir
	res, err := (&Scanner{}).Scan(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestScan_IndexTreeAndRange: the index scan sees a staged file, the HEAD
// tree does not until it is committed, and a range scan sees each
// commit's added files, message and identities; every hit is masked.
func TestScan_IndexTreeAndRange(t *testing.T) {
	r := newRepo(t)
	r.write("README.md", "clean\n")
	r.git(nil, "add", "README.md")
	r.git(nil, "commit", "-q", "-m", "first")
	base := r.git(nil, "rev-parse", "HEAD")

	key := newCredential(t, credential.APIKey)
	r.write("config/app.txt", "key: "+key+"\n")
	r.git(nil, "add", "config/app.txt")
	if res := r.scan(t, Source{}); len(res.Hits) != 1 || res.Hits[0].Where != "config/app.txt" || res.Hits[0].Line != 1 || res.Files != 2 {
		t.Errorf("the index: %d files, hits %v", res.Files, describe(res.Hits))
	}
	if res := r.scan(t, Source{Tree: "HEAD"}); len(res.Hits) != 0 || res.Files != 1 {
		t.Errorf("HEAD before the commit: %d files, hits %v", res.Files, describe(res.Hits))
	}

	token := newCredential(t, credential.AdminToken)
	r.git([]string{"GIT_AUTHOR_NAME=Name " + token}, "commit", "-q", "-m", "add the config\n\nthe token is "+token)
	r.git(nil, "rm", "-q", "config/app.txt")
	r.git(nil, "commit", "-q", "-m", "remove it again")

	if res := r.scan(t, Source{Tree: "HEAD"}); len(res.Hits) != 0 {
		t.Errorf("HEAD after the removal: hits %v", describe(res.Hits))
	}
	res := r.scan(t, Source{Tree: TreeNone, Base: base})
	if res.Commits != 2 || res.Files != 1 {
		t.Errorf("the range: %d commits, %d files; want 2 and 1", res.Commits, res.Files)
	}
	var places []string
	for _, h := range res.Hits {
		places = append(places, h.Rule+" "+h.Where)
	}
	got := strings.Join(places, "; ")
	for _, want := range []string{"credential commit ", " author", " message", "credential config/app.txt (commit "} {
		if !strings.Contains(got, want) {
			t.Errorf("the range hits %v do not include %q", describe(res.Hits), want)
		}
	}
	if len(res.Hits) != 3 {
		t.Errorf("the range: %d hits, want 3 (author, message, file)", len(res.Hits))
	}
	noLeak(t, res.Hits, key)
	noLeak(t, res.Hits, token)
	if res := r.scan(t, Source{Tree: TreeNone, Base: "HEAD"}); res.Commits != 0 || len(res.Hits) != 0 {
		t.Errorf("an empty range: %d commits, hits %v", res.Commits, describe(res.Hits))
	}
	if _, err := (&Scanner{}).Scan(t.Context(), Source{Repo: r.dir, Tree: TreeNone, Base: "no-such-rev"}); err == nil {
		t.Error("an unknown base was accepted")
	}
	if _, err := (&Scanner{}).Scan(t.Context(), Source{Repo: r.dir, Tree: "--all"}); err == nil {
		t.Error("an option as the tree was accepted")
	}
}

// TestScan_SymlinksGitlinksMessagesIdentities: a symlink's name and
// target, a gitlink's name, a message file and the next commit's
// identities are scanned, and nothing is printed unmasked.
func TestScan_SymlinksGitlinksMessagesIdentities(t *testing.T) {
	r := newRepo(t)
	v := newCredential(t, credential.APIKey)
	if err := os.Symlink("target-"+v, filepath.Join(r.dir, "link-"+v)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", filepath.Join(r.dir, "plain-link")); err != nil {
		t.Fatal(err)
	}
	r.git(nil, "add", "link-"+v, "plain-link")
	sub := strings.Repeat("1", 40)
	r.git(nil, "update-index", "--add", "--cacheinfo", "160000,"+sub+",vendor/"+v)
	res := r.scan(t, Source{})
	var where []string
	for _, h := range res.Hits {
		where = append(where, h.Where)
	}
	if len(res.Hits) != 3 {
		t.Errorf("hits %v, want the symlink's name and target and the gitlink's name", describe(res.Hits))
	}
	for _, w := range where {
		if !strings.Contains(w, "<credential len=52>") {
			t.Error("a hit's place is not masked")
		}
	}
	noLeak(t, res.Hits, v)

	msg := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	if err := os.WriteFile(msg, []byte("subject\n\n"+v+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = r.scan(t, Source{Tree: TreeNone, Messages: []string{msg}})
	if res.Messages != 1 || len(res.Hits) != 1 || res.Hits[0].Where != "commit message" || res.Hits[0].Line != 3 {
		t.Errorf("the message: %d messages, hits %v", res.Messages, describe(res.Hits))
	}
	t.Setenv("GIT_AUTHOR_NAME", "Someone "+v)
	t.Setenv("GIT_AUTHOR_EMAIL", "someone@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "Clean Committer")
	t.Setenv("GIT_COMMITTER_EMAIL", "committer@example.com")
	res = r.scan(t, Source{Tree: TreeNone, GitIdents: true})
	if res.Identities != 2 || len(res.Hits) != 1 || res.Hits[0].Where != "author identity" {
		t.Errorf("the identities: %d identities, hits %v", res.Identities, describe(res.Hits))
	}
	noLeak(t, res.Hits, v)
}

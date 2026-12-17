package credential

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// credentialLike finds anything that looks like a full or nearly full
// admin token or API key.
var credentialLike = regexp.MustCompile(`sg[ak]_[A-Za-z0-9_-]{40,}`)

// repoRoot is the directory of go.mod above this package.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the package")
		}
		dir = parent
	}
}

// TestDocs_ShowOnlyExampleCredentials: the documentation (every Markdown
// file of the repository, everything under docs/ and everything under
// examples/, the code included) shows no admin token or API key other than
// the documented examples, which Check refuses. So a value copied from the
// docs or an example never authenticates, and a real key pasted into one
// fails this test.
func TestDocs_ShowOnlyExampleCredentials(t *testing.T) {
	root := repoRoot(t)
	allowed := map[string]bool{Example(AdminToken): true, Example(APIKey): true}
	skip := map[string]bool{".git": true, "node_modules": true, "dist": true, ".venv": true, "__pycache__": true}
	scanned, examples := 0, 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !strings.HasSuffix(rel, ".md") && !strings.HasPrefix(rel, "docs/") && !strings.HasPrefix(rel, "examples/") {
			return nil
		}
		if strings.HasPrefix(rel, "examples/") {
			examples++
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for _, m := range credentialLike.FindAllString(string(b), -1) {
			if !allowed[m] {
				t.Errorf("%s shows %.12s…, which is not a documented example (use credential.Example)", rel, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 || examples == 0 {
		t.Fatalf("%d documentation files found, %d of them under examples/", scanned, examples)
	}
}

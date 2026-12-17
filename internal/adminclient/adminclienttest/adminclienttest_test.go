package adminclienttest

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// TestImportedByTestsOnly: no non-test Go file of the module imports this
// package: the fake is a test helper.
func TestImportedByTestsOnly(t *testing.T) {
	const path = `"github.com/SignalGate/signalgate/internal/adminclient/adminclienttest"`
	root := apitest.DocFile()
	root = filepath.Dir(filepath.Dir(filepath.Dir(root))) // docs/api/openapi.yaml
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("the module root: %v", err)
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "dist", ".venv":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), path) {
			rel, _ := filepath.Rel(root, p)
			t.Errorf("%s imports adminclienttest outside a test", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

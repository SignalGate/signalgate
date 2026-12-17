package runmetrics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// loadFixture reads testdata/<name> and unmarshals it into out.
func loadFixture(t *testing.T, name string, out any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("unmarshal fixture %s: %v", name, err)
	}
}

package envelopetest

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/tenant"
	"github.com/SignalGate/signalgate/internal/envelope"
)

// TestHelpers: the key is the test-only key, its sealer's envelopes open
// with its ring, and the production loader refuses its directory.
func TestHelpers(t *testing.T) {
	cid, err := tenant.NewCollectorID()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config(t, cid)
	if cfg.KID.String() != envelope.TestOnlyKID || cfg.CollectorID != cid {
		t.Fatalf("Config = %s / %s", cfg.KID, cfg.CollectorID)
	}
	env, err := Sealer(t, cid).Seal(map[string]any{"screen_width": 1920}, envelope.SealOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	op, err := envelope.NewOpener(Ring(t), g).Open(context.Background(), env, envelope.Tenant{ID: "acme", CollectorID: cid})
	if err != nil || op.Fields["screen_width"] != int64(1920) {
		t.Fatalf("Open = (%+v, %v)", op, err)
	}
	if _, err := envelope.LoadDir(filepath.Dir(KeyFile())); !errors.Is(err, envelope.ErrTestOnlyKey) {
		t.Errorf("LoadDir(testdata/keys) = %v, want ErrTestOnlyKey", err)
	}
	if _, err := os.Stat(VectorsFile()); err != nil {
		t.Errorf("VectorsFile: %v", err)
	}
}

// TestImportedByTestsOnly: no non-test Go file of the module imports this
// package, so the test-only key never reaches a binary.
func TestImportedByTestsOnly(t *testing.T) {
	const path = `"github.com/SignalGate/signalgate/internal/envelope/envelopetest"`
	root := RepoRoot()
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
			t.Errorf("%s imports envelopetest outside a test", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestDeploymentKey: the deployment key is drawn once, is not the test-only
// key, loads from KeyDir through the production loader (one key, the
// newest), and the envelopes of DeploymentSealer open with that keyring
// while the test-only ring refuses them as an unknown key.
func TestDeploymentKey(t *testing.T) {
	k := DeploymentKey(t)
	if DeploymentKey(t) != k {
		t.Fatal("DeploymentKey drew a second key")
	}
	dir := KeyDir(t)
	ring, err := envelope.OpenDir(dir)
	if err != nil {
		t.Fatalf("OpenDir(KeyDir) = %v", err)
	}
	if n := ring.Ring().Len(); n != 1 || ring.Newest().KID.String() == envelope.TestOnlyKID {
		t.Fatalf("KeyDir holds %d keys, newest %s; want the one deployment key", n, ring.Newest().KID)
	}
	if other := KeyDir(t); other == dir {
		t.Error("KeyDir reused a directory")
	}
	cid, err := tenant.NewCollectorID()
	if err != nil {
		t.Fatal(err)
	}
	env, err := DeploymentSealer(t, cid).Seal(map[string]any{"screen_width": 800}, envelope.SealOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g, err := envelope.NewReplayGuard(nil, envelope.ReplayConfig{MaxAge: 5 * time.Minute, ClockSkew: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	who := envelope.Tenant{ID: "acme", CollectorID: cid}
	if op, err := envelope.NewOpener(ring, g).Open(ctx, env, who); err != nil || op.Fields["screen_width"] != int64(800) {
		t.Fatalf("Open with the deployment keyring = (%+v, %v)", op, err)
	}
	if _, err := envelope.NewOpener(Ring(t), g).Open(ctx, env, who); !errors.Is(err, envelope.ErrKeyUnknown) {
		t.Errorf("Open with the test-only ring = %v, want ErrKeyUnknown", err)
	}
}

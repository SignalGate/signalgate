// Package envelopetest gives the tests of other packages the test-only
// keypair of testdata/keys: its private key, an in-memory ring, a
// collector config and a sealer. Only tests import it (a test of this
// package checks that). The key is committed and therefore public:
// envelope.LoadDir refuses a keyring that holds it, so it can never serve
// a deployment.
//
// A test that boots a server from a keyring directory cannot use that key,
// so the package also draws a deployment key once per test binary
// (DeploymentKey), writes it where the server reads it (KeyDir) and seals
// for it (DeploymentSealer).
package envelopetest

import (
	"crypto/rsa"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/envelope"
)

// ModulePath is the module whose root RepoRoot finds.
const ModulePath = "github.com/SignalGate/signalgate"

var (
	rootOnce sync.Once
	root     string
)

// RepoRoot is the module root: the nearest directory, from the working
// directory up, whose go.mod declares ModulePath. go test runs each
// package's tests in the package directory, so this works from any package
// and also under -trimpath, where the compiled source paths are
// module-relative and do not exist on disk (the helper must keep working
// there). Only when no such directory is found does it fall back to this
// file's compiled location.
func RepoRoot() string {
	rootOnce.Do(func() { root = findRoot() })
	return root
}

func findRoot() string {
	if dir, err := os.Getwd(); err == nil {
		for {
			if declaresModule(filepath.Join(dir, "go.mod")) {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}

// declaresModule reports whether the go.mod file at path declares
// ModulePath (a nested module such as clients/go does not).
func declaresModule(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "module" {
			return strings.Trim(f[1], `"`) == ModulePath
		}
	}
	return false
}

// KeyFile is the test-only key file, testdata/keys/<TestOnlyKID>.pem.
func KeyFile() string {
	return filepath.Join(RepoRoot(), "testdata", "keys", envelope.TestOnlyKID+".pem")
}

// VectorsFile is the golden vector file of the envelope.
func VectorsFile() string {
	return filepath.Join(RepoRoot(), "testdata", "contract", "envelope", "vectors.v1.json")
}

var (
	once sync.Once
	key  *rsa.PrivateKey
	err  error
)

// PrivateKey returns the test-only private key.
func PrivateKey(tb testing.TB) *rsa.PrivateKey {
	tb.Helper()
	once.Do(func() {
		var data []byte
		if data, err = os.ReadFile(KeyFile()); err == nil {
			key, err = envelope.ParseKeyPEM(data)
		}
	})
	if err != nil {
		tb.Fatalf("envelopetest: the test-only key: %v", err)
	}
	return key
}

// Ring returns an in-memory ring holding the test-only key and then the
// extra keys given (the last one given is the newest).
func Ring(tb testing.TB, extra ...*rsa.PrivateKey) *envelope.Ring {
	tb.Helper()
	r, err := envelope.NewRing(append([]*rsa.PrivateKey{PrivateKey(tb)}, extra...)...)
	if err != nil {
		tb.Fatalf("envelopetest: %v", err)
	}
	return r
}

// Config returns the collector config of the test-only key for a
// collector_id.
func Config(tb testing.TB, collectorID string) collectorconfig.Config {
	tb.Helper()
	c, err := collectorconfig.FromPublicKey(&PrivateKey(tb).PublicKey, collectorID)
	if err != nil {
		tb.Fatalf("envelopetest: %v", err)
	}
	return c
}

// Sealer returns a sealer for the test-only key and a collector_id.
func Sealer(tb testing.TB, collectorID string) *envelope.Sealer {
	tb.Helper()
	return SealerFor(tb, &PrivateKey(tb).PublicKey, collectorID)
}

// SealerFor returns a sealer for a public key and a collector_id: the
// collector config the server would hand out for that key and tenant.
func SealerFor(tb testing.TB, pub *rsa.PublicKey, collectorID string) *envelope.Sealer {
	tb.Helper()
	c, err := collectorconfig.FromPublicKey(pub, collectorID)
	if err != nil {
		tb.Fatalf("envelopetest: %v", err)
	}
	s, err := envelope.NewSealerFor(c)
	if err != nil {
		tb.Fatalf("envelopetest: %v", err)
	}
	return s
}

var (
	deploymentOnce sync.Once
	deploymentKey  *rsa.PrivateKey
	deploymentErr  error
)

// DeploymentKey returns an RSA-2048 key drawn with crypto/rand once per
// test binary and never written anywhere but the test's own directories:
// unlike the test-only key, a keyring directory may hold it.
func DeploymentKey(tb testing.TB) *rsa.PrivateKey {
	tb.Helper()
	deploymentOnce.Do(func() { deploymentKey, deploymentErr = envelope.GenerateKey() })
	if deploymentErr != nil {
		tb.Fatalf("envelopetest: draw the deployment key: %v", deploymentErr)
	}
	return deploymentKey
}

// KeyDir writes DeploymentKey into a fresh directory under tb.TempDir(), as
// signalgate keys rotate would, and returns the directory: the
// SIGNALGATE_RSA_KEYS_DIR of a server under test.
func KeyDir(tb testing.TB) string {
	tb.Helper()
	dir := filepath.Join(tb.TempDir(), "keys")
	if _, err := envelope.WriteKeyFile(dir, DeploymentKey(tb)); err != nil {
		tb.Fatalf("envelopetest: write the deployment key: %v", err)
	}
	return dir
}

// DeploymentSealer seals for DeploymentKey and a collector_id: the
// envelopes a server booted from KeyDir opens.
func DeploymentSealer(tb testing.TB, collectorID string) *envelope.Sealer {
	tb.Helper()
	return SealerFor(tb, &DeploymentKey(tb).PublicKey, collectorID)
}

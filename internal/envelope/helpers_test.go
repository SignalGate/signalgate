package envelope

import (
	"crypto/rsa"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var (
	testKeyOnce sync.Once
	testKeyVal  *rsa.PrivateKey
	testKeyErr  error
)

// testKey is the test-only private key of testdata/keys (the one key
// file there), read once per test binary.
func testKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() {
		matches, err := filepath.Glob(filepath.Join(testKeysDir, "*.pem"))
		if err != nil || len(matches) != 1 {
			testKeyErr = err
			if err == nil {
				testKeyErr = os.ErrNotExist
			}
			return
		}
		data, err := os.ReadFile(matches[0])
		if err != nil {
			testKeyErr = err
			return
		}
		testKeyVal, testKeyErr = ParseKeyPEM(data)
	})
	if testKeyErr != nil {
		t.Fatalf("the test-only key (one *.pem file in %s; draw one with -update): %v", testKeysDir, testKeyErr)
	}
	return testKeyVal
}

var (
	extraKeysOnce sync.Once
	extraKeysVal  []*rsa.PrivateKey
	extraKeysErr  error
)

// extraKeys are three fresh RSA-2048 keys, drawn once per test binary
// (key generation is slow under -race).
func extraKeys(t testing.TB) []*rsa.PrivateKey {
	t.Helper()
	extraKeysOnce.Do(func() {
		for i := 0; i < 3; i++ {
			k, err := GenerateKey()
			if err != nil {
				extraKeysErr = err
				return
			}
			extraKeysVal = append(extraKeysVal, k)
		}
	})
	if extraKeysErr != nil {
		t.Fatal(extraKeysErr)
	}
	return extraKeysVal
}

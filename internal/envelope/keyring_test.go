package envelope

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
)

// writeKey writes priv into dir as <kid>.pem with mtime at (the keyring's
// own writer, then the time set).
func writeKey(t *testing.T, dir string, priv *rsa.PrivateKey, at time.Time) *Key {
	t.Helper()
	k, err := WriteKeyFile(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	if !at.IsZero() {
		if err := os.Chtimes(k.File, at, at); err != nil {
			t.Fatal(err)
		}
	}
	return k
}

// TestTestOnlyKID_IsTheTestdataKey: the committed test-only key is the one
// file of testdata/keys, named after its kid, and that kid is TestOnlyKID.
func TestTestOnlyKID_IsTheTestdataKey(t *testing.T) {
	matches, _ := filepath.Glob(filepath.Join(testKeysDir, "*"))
	if len(matches) != 1 || filepath.Base(matches[0]) != TestOnlyKID+".pem" {
		t.Fatalf("testdata/keys holds %v, want only %s.pem", matches, TestOnlyKID)
	}
	k, err := newKey(testKey(t))
	if err != nil || k.KID.String() != TestOnlyKID {
		t.Fatalf("the test-only key's kid is %v (%v), TestOnlyKID is %s", k, err, TestOnlyKID)
	}
}

// TestLoadDir_RefusesTheTestOnlyKey: the production loaders refuse a
// directory holding the test-only key, alone or beside a real key, and so
// does a reload; only the package's own test seam accepts it.
func TestLoadDir_RefusesTheTestOnlyKey(t *testing.T) {
	if _, err := LoadDir(testKeysDir); !errors.Is(err, ErrTestOnlyKey) {
		t.Errorf("LoadDir(testdata/keys) = %v, want ErrTestOnlyKey", err)
	}
	if _, err := OpenDir(testKeysDir); !errors.Is(err, ErrTestOnlyKey) {
		t.Errorf("OpenDir(testdata/keys) = %v, want ErrTestOnlyKey", err)
	}
	if r, err := loadDir(testKeysDir, true); err != nil || r.Newest().KID.String() != TestOnlyKID {
		t.Errorf("the test seam: (%v, %v)", r, err)
	}

	dir := t.TempDir()
	writeKey(t, dir, extraKeys(t)[0], time.Time{})
	k, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(testKeysDir, TestOnlyKID+".pem"))
	if err := os.WriteFile(filepath.Join(dir, TestOnlyKID+".pem"), data, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir); !errors.Is(err, ErrTestOnlyKey) {
		t.Errorf("LoadDir with the test key beside a real one = %v", err)
	}
	if _, err := k.Reload(); !errors.Is(err, ErrTestOnlyKey) || k.Ring().Len() != 1 {
		t.Errorf("Reload = %v with %d keys, want ErrTestOnlyKey and the old ring", err, k.Ring().Len())
	}
	if !strings.Contains(ErrTestOnlyKey.Error(), "keys rotate") {
		t.Errorf("the refusal does not say how to fix it: %v", ErrTestOnlyKey)
	}
}

// TestWriteKeyFile_AndLoad: written keys load back, each <kid>.pem with mode
// 0400; the newest is the one written last.
func TestWriteKeyFile_AndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys") // created by the writer
	extra := extraKeys(t)
	k1 := writeKey(t, dir, extra[0], time.Time{})
	k2 := writeKey(t, dir, extra[1], time.Time{})
	info, err := os.Stat(k1.File)
	if err != nil || info.Mode().Perm() != 0o400 || filepath.Base(k1.File) != k1.KID.String()+".pem" {
		t.Fatalf("key file %s: mode %v (%v)", k1.File, info.Mode(), err)
	}
	if d, _ := os.Stat(dir); d.Mode().Perm() != 0o700 {
		t.Errorf("the created directory has mode %v, want 0700", d.Mode().Perm())
	}
	ring, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ring.Len() != 2 || ring.Newest().KID != k2.KID || ring.KIDs()[1] != k1.KID.String() {
		t.Errorf("ring %v, want newest %s then %s", ring.KIDs(), k2.KID, k1.KID)
	}
	for _, k := range []*Key{k1, k2} {
		got, ok := ring.PrivateKey(k.KID)
		if !ok || !got.Equal(k.Private) {
			t.Errorf("PrivateKey(%s) = %v", k.KID, ok)
		}
		cfg, err := k.CollectorConfig(vectorCID)
		if err != nil || cfg.KID != k.KID {
			t.Errorf("CollectorConfig: (%v, %v)", cfg, err)
		}
	}
	if _, err := WriteKeyFile(dir, extra[0]); err == nil {
		t.Error("WriteKeyFile replaced an existing key file")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("the directory holds %d entries after the writes, want 2 (no temporary file left)", len(entries))
	}
}

// TestWriteKeyFile_BecomesNewest: a key written after a file with a later
// time (a clock that went back, a copied volume) is still the newest.
func TestWriteKeyFile_BecomesNewest(t *testing.T) {
	dir := t.TempDir()
	extra := extraKeys(t)
	future := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	old := writeKey(t, dir, extra[0], future)
	k := writeKey(t, dir, extra[1], time.Time{})
	if !k.Created.After(future) {
		t.Errorf("the new key's time %v is not past %v", k.Created, future)
	}
	ring, err := LoadDir(dir)
	if err != nil || ring.Newest().KID != k.KID || ring.Keys()[1].KID != old.KID {
		t.Errorf("ring %v (%v), want %s newest", ring.KIDs(), err, k.KID)
	}
}

// TestScanDir_Order: newest first by modification time, then by the greater
// kid when the times are equal; failures last, by name.
func TestScanDir_Order(t *testing.T) {
	dir := t.TempDir()
	extra := extraKeys(t)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := writeKey(t, dir, extra[0], t0)
	b := writeKey(t, dir, extra[1], t0)
	c := writeKey(t, dir, extra[2], t0.Add(-time.Hour))
	os.WriteFile(filepath.Join(dir, "b-broken.pem"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "a-broken.pem"), []byte("x"), 0o600)
	files, err := ScanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, second := a, b
	if b.KID.String() > a.KID.String() {
		first, second = b, a
	}
	want := []string{KeyFileName(first.KID), KeyFileName(second.KID), KeyFileName(c.KID), "a-broken.pem", "b-broken.pem"}
	if len(files) != len(want) {
		t.Fatalf("ScanDir found %d files, want %d", len(files), len(want))
	}
	for i, f := range files {
		if f.Name != want[i] {
			t.Errorf("file %d is %s, want %s", i, f.Name, want[i])
		}
		if (f.Err != nil) != (i >= 3) {
			t.Errorf("%s: err %v", f.Name, f.Err)
		}
		if f.Key != nil && !f.Key.Created.Equal(f.ModTime) {
			t.Errorf("%s: Created %v, ModTime %v", f.Name, f.Key.Created, f.ModTime)
		}
	}
}

// TestScanDir_BadFiles: every .pem file must be one PKCS#8 RSA-2048 key
// named after its kid; anything else is a bad file that fails LoadDir (no
// key is left out silently). Hidden files, other names and directories are
// not keyring files.
func TestScanDir_BadFiles(t *testing.T) {
	extra := extraKeys(t)
	good, err := EncodeKeyPEM(extra[0])
	if err != nil {
		t.Fatal(err)
	}
	goodName := KeyFileName(mustKey(t, extra[0]).KID)
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA " + pemType, Bytes: x509.MarshalPKCS1PrivateKey(extra[0])})
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	smallDER, _ := x509.MarshalPKCS8PrivateKey(small)
	der, _ := x509.MarshalPKCS8PrivateKey(extra[0])
	withHeaders := pem.EncodeToMemory(&pem.Block{Type: pemType, Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: der})
	cases := map[string]struct {
		name string
		data []byte
		why  string
	}{
		"not PEM":            {goodName, []byte("not a key"), "not a PEM file"},
		"PKCS#1":             {goodName, pkcs1, "PKCS#8"},
		"P-256 key":          {goodName, pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: ecDER}), "not an RSA key"},
		"RSA-1024":           {goodName, pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: smallDER}), "RSA-1024"},
		"PEM headers":        {goodName, withHeaders, "headers"},
		"two blocks":         {goodName, append(append([]byte{}, good...), good...), "data after"},
		"text before":        {goodName, append([]byte("my key\n"), good...), "not a PEM file"},
		"garbage DER":        {goodName, pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: []byte{1, 2, 3}}), "not a PKCS#8"},
		"named key.pem":      {"key.pem", good, "must be named " + goodName},
		"upper-case hex":     {"A" + strings.ToUpper(goodName[1:16]) + ".pem", good, "must be named " + goodName},
		"another key's name": {KeyFileName(mustKey(t, extra[1]).KID), good, "must be named " + goodName},
		"too large":          {goodName, append(append([]byte{}, good...), make([]byte, MaxKeyFileSize)...), "larger than"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, c.name), c.data, 0o600); err != nil {
				t.Fatal(err)
			}
			files, err := ScanDir(dir)
			if err != nil || len(files) != 1 {
				t.Fatalf("ScanDir = (%d files, %v)", len(files), err)
			}
			f := files[0]
			if f.Key != nil || !errors.Is(f.Err, ErrBadKeyFile) || !strings.Contains(f.Err.Error(), c.why) {
				t.Errorf("err = %v, want a bad file because %q", f.Err, c.why)
			}
			if strings.Contains(f.Err.Error(), "BEGIN") || strings.Contains(f.Err.Error(), string(good[40:60])) {
				t.Errorf("the error shows file content: %v", f.Err)
			}
			if _, err := LoadDir(dir); !errors.Is(err, ErrBadKeyFile) {
				t.Errorf("LoadDir = %v, want the bad file", err)
			}
		})
	}

	// Not keyring files: ignored.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, goodName), good, 0o400)
	os.WriteFile(filepath.Join(dir, ".hidden.pem"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, ".keyring-1.tmp"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "README"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, goodName+".bak"), []byte("x"), 0o600)
	os.Mkdir(filepath.Join(dir, "old.pem"), 0o700)
	ring, err := LoadDir(dir)
	if err != nil || ring.Len() != 1 {
		t.Errorf("LoadDir with ignorable entries = (%v, %v)", ring, err)
	}
	// A symlink counts as the file it points to.
	link := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, goodName), filepath.Join(link, goodName)); err != nil {
		t.Fatal(err)
	}
	if ring, err := LoadDir(link); err != nil || ring.Len() != 1 {
		t.Errorf("LoadDir through a symlink = (%v, %v)", ring, err)
	}
}

func mustKey(t *testing.T, priv *rsa.PrivateKey) *Key {
	t.Helper()
	k, err := newKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestLoadDir_EmptyOrMissing: a keyring needs at least one key, and a
// missing directory is an error naming it.
func TestLoadDir_EmptyOrMissing(t *testing.T) {
	if _, err := LoadDir(t.TempDir()); !errors.Is(err, ErrNoKeys) {
		t.Errorf("an empty directory: %v, want ErrNoKeys", err)
	}
	if _, err := LoadDir(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing directory: %v", err)
	}
}

// TestNewRing: an in-memory ring, the last key newest; it refuses no key, a
// key given twice and a key that is not RSA-2048.
func TestNewRing(t *testing.T) {
	extra := extraKeys(t)
	r, err := NewRing(extra[0], extra[1])
	if err != nil || r.Newest().Private != extra[1] || r.Len() != 2 {
		t.Fatalf("NewRing = (%v, %v)", r, err)
	}
	if _, ok := r.Key(mustKey(t, extra[2]).KID); ok {
		t.Error("Key found a key outside the ring")
	}
	if _, err := NewRing(); !errors.Is(err, ErrNoKeys) {
		t.Errorf("NewRing() = %v", err)
	}
	if _, err := NewRing(extra[0], extra[0]); err == nil {
		t.Error("NewRing accepted a key twice")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := NewRing(small); err == nil || !strings.Contains(err.Error(), "RSA-1024") {
		t.Errorf("NewRing(RSA-1024) = %v", err)
	}
	if _, err := NewRing(nil); err == nil {
		t.Error("NewRing(nil) succeeded")
	}
}

// TestDirKeyring_Reload: a reload swaps in the directory's keys and reports
// what changed; a reload that fails keeps the loaded ring.
func TestDirKeyring_Reload(t *testing.T) {
	dir := t.TempDir()
	extra := extraKeys(t)
	k1 := writeKey(t, dir, extra[0], time.Time{})
	kr, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if kr.Dir() != dir || kr.Newest().KID != k1.KID {
		t.Fatal("OpenDir did not load the key")
	}
	k2 := writeKey(t, dir, extra[1], time.Time{})
	if kr.Newest().KID != k1.KID {
		t.Error("the ring changed before the reload")
	}
	res, err := kr.Reload()
	if err != nil || res.Keys != 2 || res.Newest != k2.KID.String() || len(res.Added) != 1 || res.Added[0] != k2.KID.String() || len(res.Removed) != 0 {
		t.Fatalf("Reload = (%+v, %v)", res, err)
	}
	if _, ok := kr.PrivateKey(k2.KID); !ok {
		t.Error("the added key does not open envelopes")
	}
	if keys := kr.Keys(); len(keys) != 2 || keys[0].KID != k2.KID || keys[1].KID != k1.KID {
		t.Errorf("Keys after the reload = %v, want the two keys newest first", keys)
	}
	os.Chmod(k1.File, 0o600)
	os.Remove(k1.File)
	if res, err = kr.Reload(); err != nil || res.Keys != 1 || len(res.Removed) != 1 || res.Removed[0] != k1.KID.String() {
		t.Fatalf("Reload after a retire = (%+v, %v)", res, err)
	}
	if _, ok := kr.PrivateKey(k1.KID); ok {
		t.Error("the removed key still opens envelopes")
	}
	// A broken file, then an empty directory: the ring stays.
	os.WriteFile(filepath.Join(dir, "broken.pem"), []byte("x"), 0o600)
	if _, err := kr.Reload(); !errors.Is(err, ErrBadKeyFile) || kr.Ring().Len() != 1 {
		t.Errorf("Reload with a broken file = %v, %d keys", err, kr.Ring().Len())
	}
	os.Remove(filepath.Join(dir, "broken.pem"))
	os.Chmod(k2.File, 0o600)
	os.Remove(k2.File)
	if _, err := kr.Reload(); !errors.Is(err, ErrNoKeys) || kr.Newest().KID != k2.KID {
		t.Errorf("Reload of an empty directory = %v, newest %s", err, kr.Newest().KID)
	}
}

// TestReloadOnSignal: each signal reloads the ring; the loop ends with its
// context.
func TestReloadOnSignal(t *testing.T) {
	dir := t.TempDir()
	extra := extraKeys(t)
	writeKey(t, dir, extra[0], time.Time{})
	kr, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	sig := make(chan os.Signal)
	done := make(chan struct{})
	go func() { ReloadOnSignal(ctx, kr, sig); close(done) }()
	k2 := writeKey(t, dir, extra[1], time.Time{})
	sig <- syscall.SIGHUP
	sig <- syscall.SIGHUP // the second send returns only after the first reload ran
	if kr.Newest().KID != k2.KID {
		t.Errorf("after SIGHUP the newest key is %s, want %s", kr.Newest().KID, k2.KID)
	}
	os.WriteFile(filepath.Join(dir, "broken.pem"), []byte("x"), 0o600)
	sig <- syscall.SIGHUP
	sig <- syscall.SIGHUP
	if kr.Ring().Len() != 2 {
		t.Errorf("a failed reload changed the ring to %d keys", kr.Ring().Len())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ReloadOnSignal did not end with its context")
	}
}

// TestDirKeyring_ConcurrentUse: lookups during reloads are race-free (run
// under -race) and always see a whole ring.
func TestDirKeyring_ConcurrentUse(t *testing.T) {
	dir := t.TempDir()
	extra := extraKeys(t)
	k1 := writeKey(t, dir, extra[0], time.Time{})
	kr, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, ok := kr.PrivateKey(k1.KID); !ok {
					t.Error("the first key vanished during a reload")
					return
				}
				_ = kr.Newest()
			}
		}()
	}
	writeKey(t, dir, extra[1], time.Time{})
	for i := 0; i < 20; i++ {
		if _, err := kr.Reload(); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
}

// TestKeyFileName: the file of a kid is its 16 hex characters and .pem.
func TestKeyFileName(t *testing.T) {
	kid, err := collectorconfig.ParseKID("00112233445566ff")
	if err != nil {
		t.Fatal(err)
	}
	if got := KeyFileName(kid); got != "00112233445566ff.pem" {
		t.Errorf("KeyFileName = %s", got)
	}
}

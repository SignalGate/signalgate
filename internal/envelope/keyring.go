package envelope

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
	"github.com/SignalGate/signalgate/internal/fsperm"
)

// KID is a key id: the first 8 bytes of SHA-256 over the public key's SPKI
// DER, written as 16 lower-case hex characters (collectorconfig.KID).
type KID = collectorconfig.KID

// KeyBits is the size of every keyring key: the sgo1 layout carries a
// 256-byte RSA-OAEP-wrapped key.
const KeyBits = collectorconfig.RSABits

// MaxKeyFileSize bounds a key file (an RSA-2048 PKCS#8 PEM is about 1.7 KB).
const MaxKeyFileSize = 16 << 10

// pemType is the PEM block type of a PKCS#8 private key.
const pemType = "PRIVATE KEY"

// TestOnlyKID is the kid of the test-only keypair under testdata/keys. The
// key is public (it is committed for the tests and the golden vectors), so
// LoadDir and OpenDir refuse a keyring that holds it: no deployment can run
// with it by mistake. Tests use it through an in-memory Ring.
const TestOnlyKID = "1cb2c0269a063adc"

// Keyring errors.
var (
	// ErrNoKeys: the keyring directory holds no key.
	ErrNoKeys = errors.New("the keyring holds no RSA key (run signalgate keys rotate)")
	// ErrTestOnlyKey: the keyring directory holds the test-only key.
	ErrTestOnlyKey = errors.New("the keyring holds the test-only key " + TestOnlyKID +
		", which is public and accepted only by tests (run signalgate keys rotate, then retire " + TestOnlyKID + ")")
	// ErrBadKeyFile: a .pem file of the directory is not a keyring key.
	ErrBadKeyFile = errors.New("bad keyring file")
)

// Key is one RSA-2048 key of a keyring.
type Key struct {
	// KID is the key id of the public key.
	KID KID
	// Private is the private key.
	Private *rsa.PrivateKey
	// SPKI is the public key in SubjectPublicKeyInfo DER form.
	SPKI []byte
	// File is the key file ("" for a key given in memory).
	File string
	// Created is the file's modification time (zero for a key given in
	// memory): the newest key of a directory is the one modified last.
	Created time.Time
}

// PublicKey returns the public half of k.
func (k *Key) PublicKey() *rsa.PublicKey { return &k.Private.PublicKey }

// CollectorConfig returns the collector config naming k for a tenant's
// collector_id.
func (k *Key) CollectorConfig(collectorID string) (collectorconfig.Config, error) {
	return collectorconfig.New(k.SPKI, collectorID)
}

// newKey checks priv (RSA-2048, consistent) and computes its kid.
func newKey(priv *rsa.PrivateKey) (*Key, error) {
	if priv == nil {
		return nil, errors.New("no key")
	}
	if bits := priv.N.BitLen(); bits != KeyBits {
		return nil, fmt.Errorf("an RSA-%d key, the keyring takes RSA-%d only", bits, KeyBits)
	}
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("the RSA key is inconsistent: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Key{KID: collectorconfig.KIDOf(der), Private: priv, SPKI: der}, nil
}

// Keyring is the port the opener reads private keys through: the private
// key with a kid, if the ring holds one. Key material never leaves the
// process.
type Keyring interface {
	PrivateKey(kid KID) (*rsa.PrivateKey, bool)
}

// Ring is an immutable set of keys, one per kid. Every key opens envelopes;
// the newest one is named in collector configs.
type Ring struct {
	byKID map[KID]*Key
	keys  []*Key // newest first
}

// NewRing returns a ring of keys given in memory; the last key is the
// newest. It refuses a key that is not RSA-2048 and a key given twice.
// Unlike LoadDir it accepts the test-only key: tests build their rings
// with it.
func NewRing(keys ...*rsa.PrivateKey) (*Ring, error) {
	list := make([]*Key, 0, len(keys))
	for i := len(keys) - 1; i >= 0; i-- {
		k, err := newKey(keys[i])
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", i, err)
		}
		list = append(list, k)
	}
	return newRing(list)
}

// newRing indexes keys already ordered newest first.
func newRing(keys []*Key) (*Ring, error) {
	if len(keys) == 0 {
		return nil, ErrNoKeys
	}
	r := &Ring{byKID: make(map[KID]*Key, len(keys)), keys: keys}
	for _, k := range keys {
		if _, dup := r.byKID[k.KID]; dup {
			return nil, fmt.Errorf("key %s is given twice", k.KID)
		}
		r.byKID[k.KID] = k
	}
	return r, nil
}

// PrivateKey returns the private key with this kid.
func (r *Ring) PrivateKey(kid KID) (*rsa.PrivateKey, bool) {
	k, ok := r.byKID[kid]
	if !ok {
		return nil, false
	}
	return k.Private, true
}

// Key returns the key with this kid.
func (r *Ring) Key(kid KID) (*Key, bool) {
	k, ok := r.byKID[kid]
	return k, ok
}

// Newest returns the newest key, the one collector configs name.
func (r *Ring) Newest() *Key { return r.keys[0] }

// Keys returns every key, newest first.
func (r *Ring) Keys() []*Key { return append([]*Key(nil), r.keys...) }

// Len returns the number of keys.
func (r *Ring) Len() int { return len(r.keys) }

// KIDs returns the kids, newest first.
func (r *Ring) KIDs() []string {
	out := make([]string, len(r.keys))
	for i, k := range r.keys {
		out[i] = k.KID.String()
	}
	return out
}

// keyFileName is the name of a key file: the kid in hex and .pem.
var keyFileName = regexp.MustCompile(`^[0-9a-f]{16}\.pem$`)

// KeyFileName returns the file name of a kid: <kid hex>.pem.
func KeyFileName(kid KID) string { return kid.String() + ".pem" }

// KeyFile is one .pem file of a keyring directory, as ScanDir found it.
type KeyFile struct {
	// Name is the file name, Path the full path.
	Name, Path string
	// ModTime is the file's modification time.
	ModTime time.Time
	// Key is the parsed key, nil when Err is set.
	Key *Key
	// Err says why the file is not a keyring key (it wraps ErrBadKeyFile).
	Err error
}

// TestOnly reports whether the file holds the test-only key.
func (f KeyFile) TestOnly() bool { return f.Key != nil && f.Key.KID.String() == TestOnlyKID }

// ScanDir reads every *.pem file of dir (hidden files, other names and
// subdirectories are ignored; a symlink counts as the file it points to)
// and parses each as a keyring key: one PKCS#8 "PRIVATE KEY" PEM block and
// nothing else, an RSA-2048 key, named <kid hex>.pem after its own kid. A
// file that fails has Err set. The valid keys come first, newest first
// (latest modification time, then the greater kid), then the failures by
// name. The error is about the directory itself.
func ScanDir(dir string) ([]KeyFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read the keyring directory: %w", err)
	}
	var files []KeyFile
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".pem") {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil {
			files = append(files, KeyFile{Name: name, Path: path, Err: fmt.Errorf("%w %s: %v", ErrBadKeyFile, name, err)})
			continue
		}
		if info.IsDir() {
			continue
		}
		f := KeyFile{Name: name, Path: path, ModTime: info.ModTime()}
		f.Key, f.Err = readKeyFile(path, name, info)
		if f.Key != nil {
			f.Key.Created = f.ModTime
		}
		files = append(files, f)
	}
	sort.SliceStable(files, func(i, j int) bool {
		a, b := files[i], files[j]
		if (a.Err == nil) != (b.Err == nil) {
			return a.Err == nil
		}
		if a.Err != nil {
			return a.Name < b.Name
		}
		return newer(a.Key, b.Key)
	})
	return files, nil
}

// newer orders keys newest first: the later modification time, then the
// greater kid (so the order never depends on the directory listing).
func newer(a, b *Key) bool {
	if !a.Created.Equal(b.Created) {
		return a.Created.After(b.Created)
	}
	return a.KID.String() > b.KID.String()
}

func readKeyFile(path, name string, info os.FileInfo) (*Key, error) {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w %s: %s", ErrBadKeyFile, name, fmt.Sprintf(format, args...))
	}
	if !info.Mode().IsRegular() {
		return nil, bad("not a regular file")
	}
	if info.Size() > MaxKeyFileSize {
		return nil, bad("larger than %d bytes", MaxKeyFileSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, bad("%v", err)
	}
	if len(data) > MaxKeyFileSize {
		return nil, bad("larger than %d bytes", MaxKeyFileSize)
	}
	priv, err := ParseKeyPEM(data)
	if err != nil {
		return nil, bad("%v", err)
	}
	k, err := newKey(priv)
	if err != nil {
		return nil, bad("%v", err)
	}
	if !keyFileName.MatchString(name) || name != KeyFileName(k.KID) {
		return nil, bad("the file of this key must be named %s", KeyFileName(k.KID))
	}
	return k, nil
}

// ParseKeyPEM reads a keyring key file: exactly one PEM block of type
// "PRIVATE KEY" (PKCS#8) with no headers, surrounded by nothing but
// whitespace, holding an RSA key. Errors never contain key material.
func ParseKeyPEM(data []byte) (*rsa.PrivateKey, error) {
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return nil, errors.New("not a PEM file")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, errors.New("not a PEM file")
	}
	if block.Type != pemType {
		return nil, fmt.Errorf("a PEM block of type %q, want %q (PKCS#8)", block.Type, pemType)
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("the PEM block has headers")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("data after the PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("not a PKCS#8 private key")
	}
	priv, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("a %T, not an RSA key", key)
	}
	return priv, nil
}

// EncodeKeyPEM writes priv as a keyring key file (PKCS#8 "PRIVATE KEY").
func EncodeKeyPEM(priv *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}), nil
}

// LoadDir loads the keyring of dir the way serve does: every *.pem file
// must be a valid key (a bad file fails the load, so no key is silently
// left out), at least one key must be present, and the test-only key is
// refused.
func LoadDir(dir string) (*Ring, error) {
	return loadDir(dir, false)
}

func loadDir(dir string, allowTestOnly bool) (*Ring, error) {
	files, err := ScanDir(dir)
	if err != nil {
		return nil, err
	}
	keys := make([]*Key, 0, len(files))
	for _, f := range files {
		if f.Err != nil {
			return nil, f.Err
		}
		if f.TestOnly() && !allowTestOnly {
			return nil, ErrTestOnlyKey
		}
		keys = append(keys, f.Key)
	}
	return newRing(keys)
}

// DirKeyring is the keyring of a directory (SIGNALGATE_RSA_KEYS_DIR): the
// ring loaded at start, replaced as a whole by Reload. It is safe for
// concurrent use; an envelope is opened with the ring that was current
// when its key was looked up.
type DirKeyring struct {
	dir           string
	allowTestOnly bool
	mu            sync.Mutex // serialises Reload
	ring          atomic.Pointer[Ring]
}

// OpenDir loads the keyring of dir with LoadDir.
func OpenDir(dir string) (*DirKeyring, error) {
	return openDir(dir, false)
}

func openDir(dir string, allowTestOnly bool) (*DirKeyring, error) {
	r, err := loadDir(dir, allowTestOnly)
	if err != nil {
		return nil, err
	}
	k := &DirKeyring{dir: dir, allowTestOnly: allowTestOnly}
	k.ring.Store(r)
	return k, nil
}

// Dir returns the directory.
func (k *DirKeyring) Dir() string { return k.dir }

// Ring returns the current ring.
func (k *DirKeyring) Ring() *Ring { return k.ring.Load() }

// PrivateKey implements Keyring with the current ring.
func (k *DirKeyring) PrivateKey(kid KID) (*rsa.PrivateKey, bool) {
	return k.ring.Load().PrivateKey(kid)
}

// Newest returns the newest key of the current ring.
func (k *DirKeyring) Newest() *Key { return k.ring.Load().Newest() }

// Keys returns the keys of the ring loaded now, newest first (Ring.Keys).
func (k *DirKeyring) Keys() []*Key { return k.ring.Load().Keys() }

// Reloaded describes one successful Reload.
type Reloaded struct {
	// Added and Removed are the kids that came and went, in hex.
	Added, Removed []string
	// Newest is the kid of the newest key after the reload.
	Newest string
	// Keys is the number of keys after the reload.
	Keys int
}

// Reload rereads the directory (on SIGHUP). When the directory fails to
// load (a bad file, no key, the test-only key) it keeps the current ring
// and returns the error, so a mistake while editing the keyring never
// leaves the server without keys.
func (k *DirKeyring) Reload() (Reloaded, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	next, err := loadDir(k.dir, k.allowTestOnly)
	if err != nil {
		return Reloaded{}, err
	}
	prev := k.ring.Swap(next)
	out := Reloaded{Newest: next.Newest().KID.String(), Keys: next.Len()}
	for _, key := range next.keys {
		if _, ok := prev.byKID[key.KID]; !ok {
			out.Added = append(out.Added, key.KID.String())
		}
	}
	for _, key := range prev.keys {
		if _, ok := next.byKID[key.KID]; !ok {
			out.Removed = append(out.Removed, key.KID.String())
		}
	}
	return out, nil
}

// ReloadOnSignal reloads k each time a value arrives on signals (wire it
// to SIGHUP with signal.Notify) until ctx ends, logging each outcome: INFO
// with the kids on success, ERROR (keeping the loaded keys) on failure.
func ReloadOnSignal(ctx context.Context, k *DirKeyring, signals <-chan os.Signal) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-signals:
			if !ok {
				return
			}
			res, err := k.Reload()
			if err != nil {
				slog.Error("keyring reload failed; keeping the loaded keys",
					slog.String("dir", k.dir), slog.String("error", err.Error()),
					slog.Any("kids", k.Ring().KIDs()))
				continue
			}
			slog.Info("keyring reloaded", slog.String("dir", k.dir), slog.Int("keys", res.Keys),
				slog.String("newest", res.Newest), slog.Any("added", res.Added), slog.Any("removed", res.Removed))
		}
	}
}

// GenerateKey draws a fresh RSA-2048 keyring key.
func GenerateKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, KeyBits)
}

// WriteKeyFile writes priv into dir as <kid hex>.pem with mode 0400,
// creating dir (0700) when it is missing. On Windows, where a mode does
// not limit who reads, the directory, new or existing, and the key's
// temporary file, before the key reaches it, are restricted to their owner
// (fsperm.RestrictDir and RestrictFile). It never replaces a file: the key
// is written to a temporary file and renamed only when no file of that
// name exists. The written key becomes the newest of the directory: when
// another key file is as recent or more recent, the new file's time is set
// one second past the latest. It returns the key as ScanDir sees it.
func WriteKeyFile(dir string, priv *rsa.PrivateKey) (*Key, error) {
	k, err := newKey(priv)
	if err != nil {
		return nil, err
	}
	data, err := EncodeKeyPEM(priv)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create the keyring directory: %w", err)
	}
	if err := fsperm.RestrictDir(dir); err != nil {
		return nil, fmt.Errorf("the keyring directory: %w", err)
	}
	final := filepath.Join(dir, KeyFileName(k.KID))
	if _, err := os.Lstat(final); err == nil {
		return nil, fmt.Errorf("%s exists already", final)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".keyring-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("write the key file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // a no-op after the rename
	if err := fsperm.RestrictFile(tmpName); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("write the key file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("write the key file: %w", err)
	}
	if err := tmp.Chmod(0o400); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("write the key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("write the key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("write the key file: %w", err)
	}
	if err := os.Rename(tmpName, final); err != nil {
		return nil, fmt.Errorf("write the key file: %w", err)
	}
	syncDir(dir)
	if err := makeNewest(dir, final); err != nil {
		return nil, err
	}
	info, err := os.Stat(final)
	if err != nil {
		return nil, err
	}
	k.File = final
	k.Created = info.ModTime()
	return k, nil
}

// makeNewest moves the modification time of path one second past the
// latest other key file of dir when that one is not older.
func makeNewest(dir, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	files, err := ScanDir(dir)
	if err != nil {
		return err
	}
	latest := time.Time{}
	for _, f := range files {
		if f.Path == path || f.ModTime.IsZero() {
			continue
		}
		if f.ModTime.After(latest) {
			latest = f.ModTime
		}
	}
	if latest.IsZero() || info.ModTime().After(latest) {
		return nil
	}
	t := latest.Add(time.Second)
	return os.Chtimes(path, t, t)
}

// syncDir flushes a directory entry change; best effort (some file systems
// cannot sync a directory).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

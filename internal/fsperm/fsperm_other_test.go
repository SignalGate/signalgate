//go:build !windows

package fsperm

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRestrict_LeavesTheModesOffWindows: outside Windows the modes the
// writers give already say who may read, so RestrictFile and RestrictDir
// change nothing, not even a mode that lets others read.
func TestRestrict_LeavesTheModesOffWindows(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := RestrictFile(file); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o755, file: 0o644} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v %v; want mode %v", path, info, err, want)
		}
	}
}

// TestCreatePrivate_OffWindows: outside Windows CreatePrivate creates a new
// file of mode 0600 open for writing and refuses an existing one with an
// error matching fs.ErrExist, and CreateTemp is os.CreateTemp: a file of
// mode 0600 named after the pattern.
func TestCreatePrivate_OffWindows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin_token")
	f, err := CreatePrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("secret"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%s: %v %v; want mode 0600", path, info, err)
	}
	if f, err := CreatePrivate(path); !errors.Is(err, fs.ErrExist) {
		if f != nil {
			_ = f.Close()
		}
		t.Errorf("CreatePrivate(existing) = %v; want fs.ErrExist", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "secret" {
		t.Errorf("the existing file now holds %q", data)
	}

	tmp, err := CreateTemp(dir, ".credentials.json-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	name := filepath.Base(tmp.Name())
	if filepath.Dir(tmp.Name()) != dir || !strings.HasPrefix(name, ".credentials.json-") || !strings.HasSuffix(name, ".tmp") {
		t.Errorf("the temporary file is %s", tmp.Name())
	}
	if info, err := tmp.Stat(); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the temporary file: %v %v; want mode 0600", info, err)
	}
}

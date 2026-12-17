//go:build windows

package envelope

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SignalGate/signalgate/internal/fsperm/fspermtest"
)

// writeFreshKey writes a fresh key into dir.
func writeFreshKey(t *testing.T, dir string) *Key {
	t.Helper()
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := WriteKeyFile(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestWindowsWriteKeyFile_KeepsTheKeyringPrivate: under a parent that lets
// every local user read (as C:\ProgramData does), a keyring directory that
// WriteKeyFile creates, and one that exists already, end protected and
// readable by no broad group, and so do their keys. A read grant an
// administrator gave a service account on the directory survives a new
// key, which that account can then read.
func TestWindowsWriteKeyFile_KeepsTheKeyringPrivate(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	existing := filepath.Join(parent, "existing")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(parent, "new"), existing} {
		k := writeFreshKey(t, dir)
		acl := fspermtest.Read(t, dir)
		if !acl.Protected || len(acl.BroadEntries()) > 0 {
			t.Errorf("the keyring directory is not private:\n%s", acl)
		}
		if acl := fspermtest.Read(t, k.File); len(acl.BroadEntries()) > 0 {
			t.Errorf("the key file has an entry for a broad group:\n%s", acl)
		}
	}

	fspermtest.Grant(t, existing, fspermtest.LocalService, true)
	k := writeFreshKey(t, existing)
	if acl := fspermtest.Read(t, existing); acl.Grants(fspermtest.LocalService)&fspermtest.ReadData == 0 {
		t.Errorf("a new key dropped the service account's grant on the directory:\n%s", acl)
	}
	acl := fspermtest.Read(t, k.File)
	if acl.Grants(fspermtest.LocalService)&fspermtest.ReadData == 0 {
		t.Errorf("the service account cannot read the new key:\n%s", acl)
	}
	if len(acl.BroadEntries()) > 0 {
		t.Errorf("the new key has an entry for a broad group:\n%s", acl)
	}
	if _, err := LoadDir(existing); err != nil {
		t.Errorf("the keyring does not load: %v", err)
	}
}

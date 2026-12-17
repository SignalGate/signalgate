//go:build windows

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SignalGate/signalgate/internal/fsperm/fspermtest"
)

// checkPrivateFile fails the test unless path has a protected access list
// that the current user can read and that has no entry for a broad group.
func checkPrivateFile(t *testing.T, path string) {
	t.Helper()
	acl := fspermtest.Read(t, path)
	if !acl.Protected || len(acl.BroadEntries()) > 0 || acl.Grants(fspermtest.CurrentUser(t))&fspermtest.ReadData == 0 {
		t.Errorf("%s is not private to its owner:\n%s", path, acl)
	}
}

// TestWindowsTokenNew_OutIsPrivate: in a directory that lets every local
// user read (as C:\ProgramData does), token new --out writes a file only
// its owner, SYSTEM and Administrators can read, with the read-only
// attribute.
func TestWindowsTokenNew_OutIsPrivate(t *testing.T) {
	path := filepath.Join(fspermtest.BroadReadParent(t), "admin_token")
	if code, out, errOut := runToken("new", "--admin", "--out", path); code != 0 || out != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	checkPrivateFile(t, path)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o200 != 0 {
		t.Errorf("the file: %v %v; want it read-only", info, err)
	}
}

// TestWindowsAdminExport_OutIsPrivate: admin export --out, which holds
// personal data, writes a file only its owner, SYSTEM and Administrators
// can read in a directory that lets every local user read.
func TestWindowsAdminExport_OutIsPrivate(t *testing.T) {
	f := newFakeAdmin(t)
	f.On("GET", "/admin/v1/tenants/default/export", okData(`{"format":"signalgate-export/v1","exported_at":"2026-11-02T10:00:00Z","tenant":{"id":"default","name":"default","invalid_envelope_action":"dry_run_block"},"flows":[],"rules":[]}`))
	path := filepath.Join(fspermtest.BroadReadParent(t), "export.json")
	if code, out, errOut := runAdmin(nil, "export", "--out", path); code != 0 || out != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	checkPrivateFile(t, path)
}

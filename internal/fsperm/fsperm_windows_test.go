//go:build windows

package fsperm_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/fsperm"
	"github.com/SignalGate/signalgate/internal/fsperm/fspermtest"
)

// checkOwnerOnly fails the test unless path's access list is protected,
// grants the current user, SYSTEM and Administrators full control (on a
// directory, inherited by what is created in it) and has no entry at all
// for a broad group, not even one without read (C:\ProgramData lets
// Users create files in the folders under it).
func checkOwnerOnly(t *testing.T, path string, dir bool) {
	t.Helper()
	acl := fspermtest.Read(t, path)
	if !acl.Protected {
		t.Errorf("%s still inherits from its parent:\n%s", path, acl)
	}
	if got := acl.BroadEntries(); len(got) > 0 {
		t.Errorf("%s has entries for a broad group %v:\n%s", path, got, acl)
	}
	for _, sid := range []string{fspermtest.CurrentUser(t), fspermtest.System, fspermtest.Administrators} {
		if acl.Grants(sid)&fspermtest.FullControl != fspermtest.FullControl {
			t.Errorf("%s does not give %s full control:\n%s", path, sid, acl)
		}
		if dir && !slices.ContainsFunc(acl.Find(sid), fspermtest.Entry.InheritedByChildren) {
			t.Errorf("%s: the entry for %s is not inherited by files and directories (OI)(CI):\n%s", path, sid, acl)
		}
	}
}

// checkNoBroadReader fails the test when path has an entry for a broad
// group.
func checkNoBroadReader(t *testing.T, path string) {
	t.Helper()
	if acl := fspermtest.Read(t, path); len(acl.BroadEntries()) > 0 {
		t.Errorf("%s has entries for a broad group %v:\n%s", path, acl.BroadEntries(), acl)
	}
}

// TestWindowsRestrictDir_UnderABroadReader: a directory under a parent that
// lets every local user read (as C:\ProgramData does) ends with its
// inheritance off, the current user, SYSTEM and Administrators in full
// control and no entry for Users, Everyone or Authenticated Users; a file
// and a directory created in it after grant no broad group either, and
// RestrictFile then leaves the file as it is.
func TestWindowsRestrictDir_UnderABroadReader(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	dir := filepath.Join(parent, "keyring")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := fspermtest.Read(t, dir).BroadReaders(); !slices.Contains(got, fspermtest.Users) {
		t.Fatalf("the new directory does not inherit the parent's broad read: %v", got)
	}
	if err := fsperm.RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	checkOwnerOnly(t, dir, true)

	file := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(file, []byte("secret"), 0o400); err != nil {
		t.Fatal(err)
	}
	checkNoBroadReader(t, file)
	if acl := fspermtest.Read(t, file); acl.Grants(fspermtest.CurrentUser(t))&fspermtest.ReadData == 0 {
		t.Errorf("the owner cannot read the file:\n%s", acl)
	}
	before := fspermtest.Read(t, file)
	if err := fsperm.RestrictFile(file); err != nil {
		t.Fatal(err)
	}
	if after := fspermtest.Read(t, file); after.Protected || after.String() != before.String() {
		t.Errorf("RestrictFile changed a file that inherits a private list:\nbefore %s\nafter %s", before, after)
	}

	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	checkNoBroadReader(t, sub)

	// A second run finds nothing to do.
	before = fspermtest.Read(t, dir)
	if err := fsperm.RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	if after := fspermtest.Read(t, dir); after.String() != before.String() {
		t.Errorf("a second RestrictDir changed the directory:\nbefore %s\nafter %s", before, after)
	}
}

// TestWindowsRestrictDir_FixesTheFilesInIt: restricting an existing
// directory also takes the broad read off the files already in it that
// inherit from it.
func TestWindowsRestrictDir_FixesTheFilesInIt(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	dir := filepath.Join(parent, "app")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "admin_token")
	if err := os.WriteFile(file, []byte("secret"), 0o400); err != nil {
		t.Fatal(err)
	}
	if got := fspermtest.Read(t, file).BroadReaders(); len(got) == 0 {
		t.Fatalf("the file does not inherit the parent's broad read")
	}
	if err := fsperm.RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	checkNoBroadReader(t, file)
}

// TestWindowsRestrictFile_OutsideARestrictedDirectory: a file in a
// directory that lets every local user read gets a protected list of its
// own; the directory is left as it is.
func TestWindowsRestrictFile_OutsideARestrictedDirectory(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	file := filepath.Join(parent, "admin_token")
	if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := fspermtest.Read(t, parent)
	if err := fsperm.RestrictFile(file); err != nil {
		t.Fatal(err)
	}
	checkOwnerOnly(t, file, false)
	if after := fspermtest.Read(t, parent); after.String() != before.String() {
		t.Errorf("RestrictFile changed the directory:\nbefore %s\nafter %s", before, after)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "secret" {
		t.Errorf("the owner reads %q, %v", data, err)
	}
}

// TestWindowsRestrict_KeepsANamedGrant: a grant to another named account
// (an administrator's icacls <dir> /grant "<account>:(OI)(CI)RX" for a
// service account) survives RestrictDir, and a file created in the
// directory afterwards inherits it.
func TestWindowsRestrict_KeepsANamedGrant(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	dir := filepath.Join(parent, "keyring")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := fsperm.RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	fspermtest.Grant(t, dir, fspermtest.LocalService, true)
	if err := fsperm.RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	if acl := fspermtest.Read(t, dir); acl.Grants(fspermtest.LocalService)&fspermtest.ReadData == 0 {
		t.Errorf("RestrictDir dropped the named grant:\n%s", acl)
	}
	file := filepath.Join(dir, "new.pem")
	if err := os.WriteFile(file, []byte("secret"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := fsperm.RestrictFile(file); err != nil {
		t.Fatal(err)
	}
	acl := fspermtest.Read(t, file)
	if acl.Grants(fspermtest.LocalService)&fspermtest.ReadData == 0 {
		t.Errorf("a new file does not inherit the named grant:\n%s", acl)
	}
	checkNoBroadReader(t, file)
}

// TestWindowsRestrict_LeavesAListWithoutABroadReader: an access list that
// lets no broad group read is left exactly as it is, even one that
// inherits and lacks SYSTEM.
func TestWindowsRestrict_LeavesAListWithoutABroadReader(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := fspermtest.Read(t, dir).BroadReaders(); len(got) > 0 {
		t.Skipf("the temporary directory of this host lets %v read; the test needs a private one", got)
	}
	fspermtest.Grant(t, dir, fspermtest.LocalService, true)
	before := fspermtest.Read(t, dir)
	if err := fsperm.RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	if after := fspermtest.Read(t, dir); after.String() != before.String() {
		t.Errorf("RestrictDir changed a list without a broad reader:\nbefore %s\nafter %s", before, after)
	}
}

// TestWindowsRestrict_MissingPath: a path that does not exist is an
// *fs.PathError naming it.
func TestWindowsRestrict_MissingPath(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for name, restrict := range map[string]func(string) error{"RestrictFile": fsperm.RestrictFile, "RestrictDir": fsperm.RestrictDir} {
		err := restrict(missing)
		var pe *fs.PathError
		if !errors.As(err, &pe) || pe.Path != missing {
			t.Errorf("%s(missing) = %v; want an *fs.PathError naming the path", name, err)
		}
	}
}

// TestWindowsCreatePrivate_UnderABroadReader: in a directory that lets
// every local user read (as C:\ProgramData does), CreatePrivate creates a
// file whose access list is protected and owner-only from the start,
// before a byte is written, so no other account can hold a handle to it;
// the owner writes and reads it, and the directory is left as it is.
func TestWindowsCreatePrivate_UnderABroadReader(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	before := fspermtest.Read(t, parent)
	path := filepath.Join(parent, "admin_token")
	f, err := fsperm.CreatePrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	checkOwnerOnly(t, path, false)
	if _, err := f.WriteString("secret"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	checkOwnerOnly(t, path, false)
	if data, err := os.ReadFile(path); err != nil || string(data) != "secret" {
		t.Errorf("the owner reads %q, %v", data, err)
	}
	if after := fspermtest.Read(t, parent); after.String() != before.String() {
		t.Errorf("CreatePrivate changed the directory:\nbefore %s\nafter %s", before, after)
	}
}

// TestWindowsCreatePrivate_InheritsAPrivateList: in a directory that lets
// no broad group read, CreatePrivate's file inherits the directory's list,
// so a read grant an administrator gave a service account on it reaches
// the file.
func TestWindowsCreatePrivate_InheritsAPrivateList(t *testing.T) {
	dir := filepath.Join(fspermtest.BroadReadParent(t), "app")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := fsperm.RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	fspermtest.Grant(t, dir, fspermtest.LocalService, true)
	path := filepath.Join(dir, "admin_token")
	f, err := fsperm.CreatePrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	acl := fspermtest.Read(t, path)
	if acl.Protected || acl.Grants(fspermtest.LocalService)&fspermtest.ReadData == 0 {
		t.Errorf("the file does not inherit the directory's named grant:\n%s", acl)
	}
	checkNoBroadReader(t, path)
}

// TestWindowsCreatePrivate_RefusesAnExistingFile: CreatePrivate never
// opens a file that exists; the error matches fs.ErrExist and names the
// path, and the file is unchanged.
func TestWindowsCreatePrivate_RefusesAnExistingFile(t *testing.T) {
	path := filepath.Join(fspermtest.BroadReadParent(t), "export.json")
	if err := os.WriteFile(path, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := fsperm.CreatePrivate(path)
	var pe *fs.PathError
	if !errors.Is(err, fs.ErrExist) || !errors.As(err, &pe) || pe.Path != path {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("CreatePrivate(existing) = %v; want an *fs.PathError naming the path and matching fs.ErrExist", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "kept" {
		t.Errorf("the file now holds %q", data)
	}
}

// TestWindowsCreateTemp_UnderABroadReader: CreateTemp names its file after
// the pattern, with a number for its last "*", and creates it owner-only
// in a directory that lets every local user read.
func TestWindowsCreateTemp_UnderABroadReader(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	f, err := fsperm.CreateTemp(parent, ".credentials.json-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if dir, name := filepath.Split(f.Name()); filepath.Clean(dir) != parent || !strings.HasPrefix(name, ".credentials.json-") || !strings.HasSuffix(name, ".tmp") {
		t.Errorf("the file is %s; want .credentials.json-<n>.tmp in %s", f.Name(), parent)
	}
	checkOwnerOnly(t, f.Name(), false)
	if _, err := fsperm.CreateTemp(parent, `sub\x-*`); err == nil {
		t.Error("a pattern with a separator was accepted")
	}
}

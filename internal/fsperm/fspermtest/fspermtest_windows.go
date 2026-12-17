//go:build windows

package fspermtest

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The trustees the tests name, as SID strings.
const (
	Everyone           = "S-1-1-0"
	Users              = "S-1-5-32-545"
	AuthenticatedUsers = "S-1-5-11"
	System             = "S-1-5-18"
	Administrators     = "S-1-5-32-544"
	// LocalService is NT AUTHORITY\LOCAL SERVICE: a named account, not a
	// group, that stands for a service account an administrator grants
	// read to.
	LocalService = "S-1-5-19"
)

// broad are the groups internal/fsperm treats as a broad reader.
var broad = []string{Everyone, Users, AuthenticatedUsers}

// The rights and flags the tests look at.
const (
	// FullControl is FILE_ALL_ACCESS.
	FullControl = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF
	// ReadData is FILE_READ_DATA (FILE_LIST_DIRECTORY on a directory).
	ReadData = windows.FILE_READ_DATA
	// readRights are the rights that hold ReadData.
	readRights = windows.FILE_READ_DATA | windows.GENERIC_READ | windows.GENERIC_ALL
	// readExecute is what icacls grants as (RX).
	readExecute = windows.STANDARD_RIGHTS_READ | windows.SYNCHRONIZE | windows.FILE_READ_DATA |
		windows.FILE_READ_EA | windows.FILE_READ_ATTRIBUTES | windows.FILE_EXECUTE
)

// Entry is one entry of an access list.
type Entry struct {
	// SID is the trustee, as S-1-…; empty for an entry of another layout.
	SID string
	// Allow is true for an access-allowed entry, false for any other.
	Allow bool
	// Mask is the entry's rights.
	Mask uint32
	// Flags are the entry's flags: (OI) 0x1, (CI) 0x2, (IO) 0x8,
	// inherited 0x10.
	Flags uint8
}

// Inherited reports whether the entry came from the parent.
func (e Entry) Inherited() bool { return e.Flags&windows.INHERITED_ACE != 0 }

// InheritedByChildren reports whether files and directories created in
// the directory inherit the entry, (OI)(CI).
func (e Entry) InheritedByChildren() bool {
	return e.Flags&windows.OBJECT_INHERIT_ACE != 0 && e.Flags&windows.CONTAINER_INHERIT_ACE != 0
}

func (e Entry) String() string {
	return fmt.Sprintf("%s allow=%v mask=%#x flags=%#x", e.SID, e.Allow, e.Mask, e.Flags)
}

// ACL is the access list of one file or directory.
type ACL struct {
	Path string
	// Protected is true when the object inherits nothing from its parent.
	Protected bool
	Entries   []Entry
}

func (a ACL) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (protected %v):", a.Path, a.Protected)
	for _, e := range a.Entries {
		b.WriteString("\n  " + e.String())
	}
	return b.String()
}

// Grants returns the rights the allow entries for sid give the object
// itself (the entries only its children inherit left out).
func (a ACL) Grants(sid string) uint32 {
	var mask uint32
	for _, e := range a.Entries {
		if e.Allow && e.SID == sid && e.Flags&windows.INHERIT_ONLY_ACE == 0 {
			mask |= e.Mask
		}
	}
	return mask
}

// Find returns the allow entries for sid.
func (a ACL) Find(sid string) []Entry {
	var out []Entry
	for _, e := range a.Entries {
		if e.Allow && e.SID == sid {
			out = append(out, e)
		}
	}
	return out
}

// BroadEntries returns the entries of any kind, and with any rights, for
// a broad group (Everyone, Users, Authenticated Users).
func (a ACL) BroadEntries() []Entry {
	var out []Entry
	for _, e := range a.Entries {
		if slices.Contains(broad, e.SID) {
			out = append(out, e)
		}
	}
	return out
}

// BroadReaders returns the broad groups (Everyone, Users, Authenticated
// Users) that an allow entry lets read, inherit-only entries included.
func (a ACL) BroadReaders() []string {
	var out []string
	for _, e := range a.Entries {
		if e.Allow && e.Mask&readRights != 0 && slices.Contains(broad, e.SID) && !slices.Contains(out, e.SID) {
			out = append(out, e.SID)
		}
	}
	return out
}

// Read returns the access list of path.
func Read(t testing.TB, path string) ACL {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read the access list of %s: %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("the security descriptor of %s: %v", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("%s has no access list (%v): everyone may do anything", path, err)
	}
	out := ACL{Path: path, Protected: control&windows.SE_DACL_PROTECTED != 0}
	for i := 0; i < int(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatalf("entry %d of %s: %v", i, path, err)
		}
		e := Entry{Allow: ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE, Mask: uint32(ace.Mask), Flags: ace.Header.AceFlags}
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			e.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		out.Entries = append(out.Entries, e)
	}
	runtime.KeepAlive(sd)
	return out
}

// CurrentUser is the SID of the account the test runs as.
func CurrentUser(t testing.TB) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// Grant adds an allow entry giving sid read and execute (icacls's RX) on
// path, inherited by the files and directories created in it when
// inherit ((OI)(CI), on a directory), as `icacls <path> /grant` does: the
// other explicit entries stay, and so does whether the object inherits
// from its parent.
func Grant(t testing.TB, path, sid string, inherit bool) {
	t.Helper()
	inheritance := uint32(windows.NO_INHERITANCE)
	if inherit {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	grant(t, path, sid, readExecute, inheritance)
}

// grant adds an allow entry giving sid mask on path with inheritance (an
// EXPLICIT_ACCESS inheritance), as Grant does.
func grant(t testing.TB, path, sid string, mask, inheritance uint32) {
	t.Helper()
	trustee, err := windows.StringToSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read the access list of %s: %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.ACCESS_MASK(mask),
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(trustee),
		},
	}}, current)
	runtime.KeepAlive(trustee)
	runtime.KeepAlive(sd)
	if err != nil {
		t.Fatalf("build the access list of %s: %v", path, err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, acl, nil); err != nil {
		t.Fatalf("grant %s on %s: %v", sid, path, err)
	}
}

// BroadReadParent returns a new directory whose access list lets
// BUILTIN\Users read and list it and everything created in it, and create
// files and folders in the folders under it, as C:\ProgramData does with
// (OI)(CI)(RX) and (CI)(WD,AD,WEA,WA): the place a machine-wide install
// would use.
func BroadReadParent(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	Grant(t, dir, Users, true)
	grant(t, dir, Users, windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.FILE_WRITE_EA|windows.FILE_WRITE_ATTRIBUTES,
		windows.SUB_CONTAINERS_ONLY_INHERIT)
	if got := Read(t, dir).BroadReaders(); !slices.Contains(got, Users) {
		t.Fatalf("the test's parent directory grants no broad read: %s", Read(t, dir))
	}
	return dir
}

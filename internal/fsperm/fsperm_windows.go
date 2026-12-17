//go:build windows

package fsperm

import (
	"errors"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// RestrictFile gives the file at path a protected access list of the
// process's account, SYSTEM and Administrators when Everyone, Users or
// Authenticated Users can read it, and leaves it as it is otherwise. An
// error is an *fs.PathError naming path.
func RestrictFile(path string) error { return restrict(path, false) }

// RestrictDir is RestrictFile for a directory: its entries are inherited
// by the files and directories created in it (OI)(CI), and a broad group
// counts when it can list the directory or would read what is created in
// it.
func RestrictDir(path string) error { return restrict(path, true) }

// CreatePrivate creates the file at path, which must not exist, open for
// reading and writing. When a file created in its directory would inherit
// an entry that lets a broad group read it, or the directory's access list
// cannot be read, the file is created with RestrictFile's protected list
// already in place: no other account can open it between its creation and
// its first byte, as it could if the list were set afterwards (a handle
// keeps the access it was opened with). Otherwise it inherits its
// directory's list, a named grant included. An existing file is an
// *fs.PathError matching fs.ErrExist.
func CreatePrivate(path string) (*os.File, error) {
	var sa *windows.SecurityAttributes
	if broad, err := broadReader(filepath.Dir(path), inheritedByFiles); err != nil || broad {
		sd, err := privateDescriptor()
		if err != nil {
			return nil, &fs.PathError{Op: "create", Path: path, Err: err}
		}
		sa = &windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(*sa))
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	// The access and sharing of os.CreateTemp's file; the handle is not
	// inherited by child processes.
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	runtime.KeepAlive(sa)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// CreateTemp is os.CreateTemp with CreatePrivate's access list: it creates
// a new file in dir whose name is pattern with its last "*" replaced by a
// random number, open for reading and writing.
func CreateTemp(dir, pattern string) (*os.File, error) {
	if dir == "" {
		dir = os.TempDir()
	}
	if strings.ContainsAny(pattern, `/\`) {
		return nil, &fs.PathError{Op: "createtemp", Path: pattern, Err: errors.New("pattern contains path separator")}
	}
	prefix, suffix := pattern, ""
	if i := strings.LastIndexByte(pattern, '*'); i >= 0 {
		prefix, suffix = pattern[:i], pattern[i+1:]
	}
	for try := 0; ; try++ {
		f, err := CreatePrivate(filepath.Join(dir, prefix+strconv.FormatUint(uint64(rand.Uint32()), 10)+suffix))
		if errors.Is(err, fs.ErrExist) && try < 10000 {
			continue
		}
		return f, err
	}
}

// fileAllAccess is FILE_ALL_ACCESS, every right on a file or a directory.
const fileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF

// readRights are the rights that let a trustee read a file's content or
// list a directory: FILE_READ_DATA (FILE_LIST_DIRECTORY on a directory)
// and the generic rights that hold it.
const readRights = windows.FILE_READ_DATA | windows.GENERIC_READ | windows.GENERIC_ALL

// broadGroups are the groups that hold every local account, or may: a
// grant to one of them is a grant to anyone who can log on.
var broadGroups = []windows.WELL_KNOWN_SID_TYPE{
	windows.WinWorldSid,             // Everyone
	windows.WinBuiltinUsersSid,      // BUILTIN\Users
	windows.WinAuthenticatedUserSid, // NT AUTHORITY\Authenticated Users
}

func restrict(path string, dir bool) error {
	counts := onTheObject
	if dir {
		counts = onTheDirOrInherited
	}
	broad, err := broadReader(path, counts)
	if err != nil {
		return &fs.PathError{Op: "read the access list of", Path: path, Err: err}
	}
	if !broad {
		return nil
	}
	acl, err := ownerOnly(dir)
	if err == nil {
		err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	}
	if err != nil {
		return &fs.PathError{Op: "restrict the access list of", Path: path, Err: err}
	}
	return nil
}

// Which entries of an access list broadReader counts, by their flags.
var (
	// onTheObject: the entries that apply to the file itself.
	onTheObject = func(flags uint8) bool { return flags&windows.INHERIT_ONLY_ACE == 0 }
	// onTheDirOrInherited: a directory's entries, those only its children
	// inherit included (the files written there would inherit them).
	onTheDirOrInherited = func(uint8) bool { return true }
	// inheritedByFiles: the entries of a directory that a file created in
	// it inherits (OI).
	inheritedByFiles = func(flags uint8) bool { return flags&windows.OBJECT_INHERIT_ACE != 0 }
)

// broadReader reports whether the access list of path, its inherited
// entries included, lets a broad group read through an entry whose flags
// counts accepts. A missing or NULL access list grants everyone
// everything.
func broadReader(path string, counts func(flags uint8) bool) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	if sd == nil {
		return true, nil
	}
	dacl, _, err := sd.DACL()
	switch {
	case errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND):
		return true, nil
	case err != nil:
		return false, err
	case dacl == nil:
		return true, nil
	}
	broad := make([]*windows.SID, 0, len(broadGroups))
	for _, g := range broadGroups {
		sid, err := windows.CreateWellKnownSid(g)
		if err != nil {
			return false, err
		}
		broad = append(broad, sid)
	}
	for i := 0; i < int(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return false, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask&readRights == 0 || !counts(ace.Header.AceFlags) {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		for _, b := range broad {
			if sid.Equals(b) {
				return true, nil
			}
		}
	}
	return false, nil
}

// privateDescriptor is a security descriptor holding the protected access
// list RestrictFile sets, for a file CreatePrivate creates.
func privateDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	acl, err := ownerOnly(false)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return nil, err
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, err
	}
	// The self-relative copy holds the access list in one buffer.
	self, err := sd.ToSelfRelative()
	runtime.KeepAlive(acl)
	return self, err
}

// ownerOnly is the access list RestrictFile and RestrictDir set: full
// control for the account of the process token, SYSTEM and Administrators,
// inherited by files and subdirectories when dir.
func ownerOnly(dir bool) (*windows.ACL, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	inherit := uint32(windows.NO_INHERITANCE)
	if dir {
		inherit = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	var entries []windows.EXPLICIT_ACCESS
	for _, sid := range []*windows.SID{user.User.Sid, system, admins} {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: fileAllAccess,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inherit,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	// The entries hold the SIDs as addresses, which the collector does not
	// follow: keep them alive until the access list is built.
	runtime.KeepAlive(user)
	runtime.KeepAlive(system)
	runtime.KeepAlive(admins)
	return acl, err
}

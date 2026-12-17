// Package fsperm keeps the files that hold a secret, and the directories
// that hold them, readable by their owner alone on Windows too.
//
// On Linux and macOS the modes the writers give (0400 files, 0700
// directories) already do that, and RestrictFile and RestrictDir do
// nothing. On Windows a mode means only the read-only attribute: every
// file and directory takes its parent's access list, and under a folder
// such as C:\ProgramData that list lets every local user read. There the
// rule is "no broad reader". When an object's access list lets Everyone,
// BUILTIN\Users or NT AUTHORITY\Authenticated Users read it (its inherited
// entries included), the object gets a protected access list (one that
// inherits nothing) granting full control to the account the process runs
// as, NT AUTHORITY\SYSTEM and BUILTIN\Administrators. On a directory those
// entries are inherited by the files and directories created in it, so a
// file written there is private from the start and RestrictFile finds
// nothing to do. Any other access list is left as it is: a grant an
// administrator gave another account on purpose (a service account's read
// on the keyring directory) survives a new key and a second run.
//
// A file written outside such a directory is created with that protected
// list already in place (CreatePrivate, CreateTemp) when its directory
// would let a broad group read it: set after the file is created, the list
// would come too late for a handle another account opened in between,
// since Windows checks access when a file is opened. Outside Windows the
// two are os.OpenFile with O_EXCL and mode 0600, and os.CreateTemp.
package fsperm

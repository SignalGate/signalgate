//go:build !windows

package fsperm

import "os"

// RestrictFile does nothing outside Windows: the file's mode already says
// who may read it.
func RestrictFile(path string) error { return nil }

// RestrictDir does nothing outside Windows: the directory's mode already
// says who may list and enter it.
func RestrictDir(path string) error { return nil }

// CreatePrivate creates the file at path, which must not exist, open for
// reading and writing with mode 0600 (before the umask): outside Windows
// the mode already keeps it to its owner. An existing file is an
// *fs.PathError matching fs.ErrExist.
func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

// CreateTemp is os.CreateTemp outside Windows, whose file has mode 0600.
func CreateTemp(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }

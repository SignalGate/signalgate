//go:build windows

package bootstrap

import (
	"errors"
	"io/fs"
	"os"
)

// prepareReplace readies final to be replaced by a rename. On Windows a
// rename cannot replace a read-only file, and Go gives a file of mode 0400
// the read-only attribute, so a read-only regular file at final loses it
// here; undo sets it back, for when the rename fails. A missing file, or
// one that is not read-only, needs nothing.
func prepareReplace(final string) (undo func(), err error) {
	info, err := os.Lstat(final)
	if errors.Is(err, fs.ErrNotExist) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o200 != 0 {
		return func() {}, nil
	}
	if err := os.Chmod(final, 0o600); err != nil {
		return nil, err
	}
	return func() { _ = os.Chmod(final, 0o400) }, nil
}

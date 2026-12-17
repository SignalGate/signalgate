package bootstrap

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/fsperm"
)

// stagedFile is a file written next to its final path under a temporary
// name, waiting for commit (a rename) or discard.
type stagedFile struct {
	tmp, final string
}

// tempPattern is the name pattern of a staged file of name: hidden, so the
// keyring scan and a directory listing skip it.
func tempPattern(name string) string { return "." + name + "-*.tmp" }

// stage writes data with mode into a temporary file next to final (whose
// directory must exist), synced to disk. Nothing is visible at final until
// commit. On Windows the temporary file is created private
// (fsperm.CreateTemp) when its directory would let a broad group read it,
// so the final file is never readable by other users, not even for a
// moment.
func stage(final string, data []byte, mode fs.FileMode) (*stagedFile, error) {
	dir, name := filepath.Split(final)
	if dir == "" {
		dir = "."
	}
	tmp, err := fsperm.CreateTemp(dir, tempPattern(name))
	if err != nil {
		return nil, fmt.Errorf("write %s: %w", final, err)
	}
	s := &stagedFile{tmp: tmp.Name(), final: final}
	fail := func(err error) (*stagedFile, error) {
		_ = tmp.Close()
		s.discard()
		return nil, fmt.Errorf("write %s: %w", final, err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		s.discard()
		return nil, fmt.Errorf("write %s: %w", final, err)
	}
	return s, nil
}

// commit renames the staged file to its final path (replacing a file
// there) and syncs the directory. On Windows, where a rename cannot
// replace a read-only file, a read-only file at the final path loses the
// attribute first and gets it back if the rename fails (prepareReplace);
// the staged file brings its own.
func (s *stagedFile) commit() error {
	undo, err := prepareReplace(s.final)
	if err != nil {
		s.discard()
		return fmt.Errorf("write %s: %w", s.final, err)
	}
	if err := os.Rename(s.tmp, s.final); err != nil {
		undo()
		s.discard()
		return fmt.Errorf("write %s: %w", s.final, err)
	}
	syncDir(filepath.Dir(s.final))
	return nil
}

// discard removes the staged file.
func (s *stagedFile) discard() { _ = os.Remove(s.tmp) }

// writeAtomic writes data with mode to path: a temporary file in the same
// directory, renamed over path, so a reader sees the old file or the whole
// new one, never a part.
func writeAtomic(path string, data []byte, mode fs.FileMode) error {
	s, err := stage(path, data, mode)
	if err != nil {
		return err
	}
	return s.commit()
}

// removeStale removes the staged files of name that a run killed between
// stage and commit left in dir (best effort).
func removeStale(dir, name string) {
	matches, err := filepath.Glob(filepath.Join(dir, tempPattern(name)))
	if err != nil {
		return
	}
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

// syncDir flushes a directory entry change; best effort (some file systems
// cannot sync a directory).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// readSecret reads the secret file path: its content without a UTF-8
// byte-order mark and the trailing CR and LF characters (as the _FILE
// readers of internal/config read it, config.SecretFileValue), and whether
// it holds one. A missing or empty file holds none; anything but a regular
// file is an error, and so is a file saved as UTF-16 (wrapping
// config.ErrUTF16), whose message names the path.
func readSecret(path string) (value string, present bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", false, fmt.Errorf("%s is not a regular file", redact.Plain(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false, err
	}
	v, err := config.SecretFileValue(redact.Plain(path), data)
	if err != nil {
		return "", false, err
	}
	return v, v != "", nil
}

// ensureDir creates dir with mode when it is missing and refuses a path
// that is not a directory. It does not change an existing directory's
// mode; the caller does. On Windows it restricts the directory, new or
// existing (fsperm.RestrictDir), so a run repairs an older install's
// directories too: it serves the database, app and keyring directories,
// which hold nothing but secrets. Its messages print dir through
// redact.Plain (a key or a URL typed as a directory flag), and the caller
// prints the error through redact.Error (a parent directory MkdirAll
// names, the path of a failed restriction).
func ensureDir(dir string, mode fs.FileMode) error { return makeDir(dir, mode, true) }

// ensureFileDir is ensureDir for the directory of a file a setting names,
// credentials.json's, which may hold other files (the working directory,
// C:\ProgramData): on Windows it restricts the directory only when it
// creates it. An existing directory is left as it is, as on Linux, since a
// restriction there would also take every other user's access to the files
// in it; the file staged in it is created private on its own (stage).
func ensureFileDir(dir string, mode fs.FileMode) error { return makeDir(dir, mode, false) }

// makeDir is ensureDir, which restricts an existing directory only when
// restrictExisting.
func makeDir(dir string, mode fs.FileMode, restrictExisting bool) error {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, mode); err != nil {
			return fmt.Errorf("create %s: %w", redact.Plain(dir), err)
		}
	case err != nil:
		return err
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory", redact.Plain(dir))
	case !restrictExisting:
		return nil
	}
	return fsperm.RestrictDir(dir)
}

// checkDir refuses a path that exists and is not a directory.
func checkDir(dir string) error {
	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", redact.Plain(dir))
	}
	return nil
}

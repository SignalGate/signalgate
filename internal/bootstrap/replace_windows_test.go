//go:build windows

package bootstrap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/fsperm/fspermtest"
)

// assertReadOnly fails the test unless path has the read-only attribute,
// which Go reports as a mode without 0200.
func assertReadOnly(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Zero(t, info.Mode().Perm()&0o200, "%s is not read-only: %v", path, info.Mode())
}

// TestWindowsWriteAtomic_ReplacesAReadOnlyFile: on Windows a rename cannot
// replace a read-only file, and a 0400 file is one. writeAtomic over a
// 0400 file twice replaces its content each time; the file stays
// read-only and private, and no temporary file is left.
func TestWindowsWriteAtomic_ReplacesAReadOnlyFile(t *testing.T) {
	dir := filepath.Join(fspermtest.BroadReadParent(t), "app")
	require.NoError(t, ensureDir(dir, AppDirMode))
	path := filepath.Join(dir, AdminTokenFile)
	require.NoError(t, os.WriteFile(path, []byte("first\n"), 0o400))
	assertReadOnly(t, path)

	for _, v := range []string{"second\n", "third\n"} {
		require.NoError(t, writeAtomic(path, []byte(v), AppFileMode))
		assert.Equal(t, v, content(t, path))
		assertReadOnly(t, path)
		assertPrivate(t, path)
	}
	left, err := filepath.Glob(filepath.Join(dir, tempPattern(AdminTokenFile)))
	require.NoError(t, err)
	assert.Empty(t, left, "temporary files left behind")
}

// TestWindowsCommit_RestoresTheAttributeWhenTheRenameFails: when the
// rename fails, the file that was to be replaced is read-only again and
// keeps its content.
func TestWindowsCommit_RestoresTheAttributeWhenTheRenameFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, AdminTokenFile)
	require.NoError(t, os.WriteFile(path, []byte("kept\n"), 0o400))
	s, err := stage(path, []byte("new\n"), AppFileMode)
	require.NoError(t, err)
	require.NoError(t, os.Remove(s.tmp)) // the rename now fails
	require.Error(t, s.commit())
	assert.Equal(t, "kept\n", content(t, path))
	assertReadOnly(t, path)
}

// TestWindowsWriteSecrets_RotatesTheAdminTokenTwice: two rotations in a
// row both succeed (the second replaces the 0400 token the first wrote),
// and every directory and file of the run is private under a parent that
// lets every local user read.
func TestWindowsWriteSecrets_RotatesTheAdminTokenTwice(t *testing.T) {
	env, _ := rootEnv(t)
	parent := fspermtest.BroadReadParent(t)
	d := Dirs{DB: filepath.Join(parent, "db"), App: filepath.Join(parent, "app"), Keyring: filepath.Join(parent, "keyring")}
	_, err := env.write(SecretsOptions{Dirs: d})
	require.NoError(t, err)
	tokenPath := filepath.Join(d.App, AdminTokenFile)
	tokens := map[string]bool{content(t, tokenPath): true}
	for i := 0; i < 2; i++ {
		_, err := env.write(SecretsOptions{Dirs: d, RotateAdminToken: true})
		require.NoError(t, err, "rotation %d", i+1)
		token := content(t, tokenPath)
		assert.NoError(t, credential.Check(credential.AdminToken, token))
		assert.False(t, tokens[token], "rotation %d kept the token", i+1)
		tokens[token] = true
		assertReadOnly(t, tokenPath)
	}
	for _, dir := range []string{d.DB, d.App, d.Keyring} {
		acl := fspermtest.Read(t, dir)
		assert.True(t, acl.Protected, "%s", acl)
		assertPrivate(t, dir)
		for _, name := range names(t, dir) {
			assertPrivate(t, filepath.Join(dir, name))
		}
	}
	assert.Equal(t, []string{AdminTokenFile}, names(t, d.App), "no file left behind")
}

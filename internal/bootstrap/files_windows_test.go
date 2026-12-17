//go:build windows

package bootstrap

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/fsperm/fspermtest"
)

// assertPrivate fails the test when path has an entry for a broad group
// (Everyone, Users, Authenticated Users).
func assertPrivate(t *testing.T, path string) {
	t.Helper()
	acl := fspermtest.Read(t, path)
	assert.Empty(t, acl.BroadEntries(), "%s", acl)
}

// TestWindowsWriteSecrets_RepairsAnOlderInstall: directories and files an
// older build left readable by every local user, a key and a token among
// them, are private after a run that keeps them all, including a file
// that holds a broad grant of its own.
func TestWindowsWriteSecrets_RepairsAnOlderInstall(t *testing.T) {
	env, _ := rootEnv(t)
	parent := fspermtest.BroadReadParent(t)
	d := Dirs{DB: filepath.Join(parent, "db"), App: filepath.Join(parent, "app"), Keyring: filepath.Join(parent, "keyring")}
	for _, dir := range []string{d.DB, d.App, d.Keyring} {
		require.NoError(t, os.Mkdir(dir, 0o755))
	}
	token, err := credential.New(credential.AdminToken)
	require.NoError(t, err)
	tokenPath := filepath.Join(d.App, AdminTokenFile)
	require.NoError(t, os.WriteFile(tokenPath, []byte(token+"\n"), 0o400))
	// A key as an older build wrote it: in the keyring directory, which
	// inherits the parent's broad read.
	priv, err := envelope.GenerateKey()
	require.NoError(t, err)
	written, err := envelope.WriteKeyFile(t.TempDir(), priv)
	require.NoError(t, err)
	keyPath := filepath.Join(d.Keyring, filepath.Base(written.File))
	require.NoError(t, os.WriteFile(keyPath, []byte(content(t, written.File)), 0o400))
	require.NotEmpty(t, fspermtest.Read(t, keyPath).BroadReaders(), keyPath)
	// The token also holds a broad grant of its own.
	fspermtest.Grant(t, tokenPath, fspermtest.Users, false)
	require.NotEmpty(t, fspermtest.Read(t, tokenPath).BroadReaders(), tokenPath)

	res, err := env.write(SecretsOptions{Dirs: d})
	require.NoError(t, err)
	assert.Contains(t, res.Files, FileResult{Path: tokenPath, Action: ActionKept})
	for _, dir := range []string{d.DB, d.App, d.Keyring} {
		assertPrivate(t, dir)
		for _, name := range names(t, dir) {
			assertPrivate(t, filepath.Join(dir, name))
		}
	}
	assert.Equal(t, token+"\n", content(t, tokenPath), "the kept token is unchanged")
}

// TestWindowsEnsureDir_RestrictsNewAndExistingDirectories: a database,
// app or keyring directory is private whether bootstrap creates it or
// finds it, and a file staged in it is private before its commit.
func TestWindowsEnsureDir_RestrictsNewAndExistingDirectories(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	existing := filepath.Join(parent, "existing")
	require.NoError(t, os.Mkdir(existing, 0o755))
	require.NotEmpty(t, fspermtest.Read(t, existing).BroadReaders())
	for _, dir := range []string{filepath.Join(parent, "new"), existing} {
		require.NoError(t, ensureDir(dir, AppDirMode))
		assertPrivate(t, dir)
		data := make([]byte, 32)
		_, _ = rand.Read(data)
		s, err := stage(filepath.Join(dir, AdminTokenFile), data, AppFileMode)
		require.NoError(t, err)
		assertPrivate(t, s.tmp)
		require.NoError(t, s.commit())
		assertPrivate(t, filepath.Join(dir, AdminTokenFile))
	}
}

// TestWindowsEnsureFileDir_LeavesAnExistingDirectory: the directory of
// credentials.json (init) is restricted when init creates it. One that
// exists, which may hold other files (the working directory,
// C:\ProgramData), keeps its access list and so do the files in it, while
// credentials.json is staged in a file that is private from its creation
// and stays private after its commit.
func TestWindowsEnsureFileDir_LeavesAnExistingDirectory(t *testing.T) {
	parent := fspermtest.BroadReadParent(t)
	created := filepath.Join(parent, "new")
	require.NoError(t, ensureFileDir(created, AppDirMode))
	assertPrivate(t, created)

	shared := filepath.Join(parent, "shared")
	require.NoError(t, os.Mkdir(shared, 0o755))
	other := filepath.Join(shared, "notes.txt")
	require.NoError(t, os.WriteFile(other, []byte("not ours"), 0o644))
	dirBefore, otherBefore := fspermtest.Read(t, shared), fspermtest.Read(t, other)
	require.NotEmpty(t, dirBefore.BroadReaders())

	require.NoError(t, ensureFileDir(shared, AppDirMode))
	data := make([]byte, 32)
	_, _ = rand.Read(data)
	final := filepath.Join(shared, "credentials.json")
	s, err := stage(final, data, AppFileMode)
	require.NoError(t, err)
	assertPrivate(t, s.tmp)
	assert.True(t, fspermtest.Read(t, s.tmp).Protected, "the staged file has a list of its own")
	require.NoError(t, s.commit())
	assertPrivate(t, final)
	assert.Equal(t, dirBefore.String(), fspermtest.Read(t, shared).String(), "the existing directory's list")
	assert.Equal(t, otherBefore.String(), fspermtest.Read(t, other).String(), "the list of the other file in it")
}

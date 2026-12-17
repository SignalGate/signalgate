package browser

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// embeddedOnDisk returns what go:embed carries of dist/ and previous/,
// read from disk now: the go command's own list of the package's embedded
// files (go list's EmbedFiles), so the files go:embed leaves out (symlinks
// and other irregular files, empty directories, version-control and
// nested-module directories, dotfiles with a name it refuses) are left out
// here too, while every other entry, a stray one included, is kept.
func embeddedOnDisk(t *testing.T) (dist, previous fstest.MapFS) {
	t.Helper()
	gobin, err := exec.LookPath("go") // go test puts its own GOROOT/bin first on PATH
	if err != nil {
		t.Fatalf("the go command lists the embedded files: %v", err)
	}
	cmd := exec.Command(gobin, "list", "-json=EmbedFiles", ".")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -json=EmbedFiles: %v\n%s", err, stderr.String())
	}
	var pkg struct{ EmbedFiles []string }
	if err := json.Unmarshal(out, &pkg); err != nil {
		t.Fatalf("go list -json=EmbedFiles: %v", err)
	}
	dist, previous = fstest.MapFS{}, fstest.MapFS{}
	for _, name := range pkg.EmbedFiles {
		data, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		dir, rest, _ := strings.Cut(name, "/")
		switch dir {
		case DistDir:
			dist[rest] = &fstest.MapFile{Data: data}
		case PreviousDir:
			previous[rest] = &fstest.MapFile{Data: data}
		default:
			t.Fatalf("go list names an embedded file outside %s/ and %s/: %s", DistDir, PreviousDir, name)
		}
	}
	return dist, previous
}

// TestEmbedded_IsTheDirectories: the embedded bundle is exactly what Load
// reads from the files of dist/ and previous/ that go:embed carries, so a
// binary carries the build `make collector` left there, and nothing when
// there is none (a clean checkout). Both states are checked by whichever
// one this tree is in; the signalgate binary test builds both on purpose. A
// symlink or an empty directory in the gitignored directories, which
// the go:embed directive leaves out, changes neither side, and neither does
// a stray regular file in dist/; one in previous/ (Finder's .DS_Store) fails
// both the same way.
func TestEmbedded_IsTheDirectories(t *testing.T) {
	want, wantErr := Load(embeddedOnDisk(t))
	got, err := Embedded()
	if (err == nil) != (wantErr == nil) {
		t.Fatalf("Embedded() error = %v, the directories give %v", err, wantErr)
	}
	if err != nil {
		if err.Error() != wantErr.Error() {
			t.Errorf("Embedded() error = %v, the directories give %v", err, wantErr)
		}
		return
	}
	same := func(name string, g Script, gok bool, w Script, wok bool) {
		if gok != wok || g.Version != w.Version || g.Integrity != w.Integrity || string(g.Body) != string(w.Body) {
			t.Errorf("%s: embedded (%v, %q, %q), on disk (%v, %q, %q)", name, gok, g.Version, g.Integrity, wok, w.Version, w.Integrity)
		}
	}
	g, gok := got.Current()
	w, wok := want.Current()
	same("current", g, gok, w, wok)
	g, gok = got.Previous()
	w, wok = want.Previous()
	same("previous", g, gok, w, wok)
	again, err := Embedded()
	if err != nil || again != got {
		t.Errorf("Embedded() is not read once: %p, then (%p, %v)", got, again, err)
	}
	t.Logf("collector build embedded: %v", got.Built())
}

// TestEmbedded_KeepsThePlaceholders: dist/.gitkeep and previous/.gitkeep
// are committed and embedded; without them a clean checkout has no file for
// the go:embed patterns and the module does not compile.
func TestEmbedded_KeepsThePlaceholders(t *testing.T) {
	for _, tc := range []struct {
		fsys fs.FS
		name string
	}{
		{distFS, DistDir + "/.gitkeep"},
		{previousFS, PreviousDir + "/.gitkeep"},
	} {
		info, err := fs.Stat(tc.fsys, tc.name)
		if err != nil || !info.Mode().IsRegular() {
			t.Errorf("%s: (%v, %v), want an embedded placeholder file", tc.name, info, err)
		}
		if _, err := os.Stat(tc.name); err != nil {
			t.Errorf("%s is missing on disk: %v", tc.name, err)
		}
	}
}

// TestPackage_BuildsTheEmbeddedScript: the npm package's script entry is the
// file this package embeds and serves, and the published files include
// dist/, so the npm tarball and the binary carry the same IIFE.
func TestPackage_BuildsTheEmbeddedScript(t *testing.T) {
	raw, err := os.ReadFile("package.json")
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct {
		Name  string   `json:"name"`
		Unpkg string   `json:"unpkg"`
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	if pkg.Name != "@signalgate/oss-browser" {
		t.Errorf("package name = %q", pkg.Name)
	}
	if want := DistDir + "/" + ScriptFile; pkg.Unpkg != want {
		t.Errorf("package.json unpkg = %q, want %q (the embedded script)", pkg.Unpkg, want)
	}
	if !slices.Contains(pkg.Files, DistDir) {
		t.Errorf("package.json files = %q, want it to include %q", pkg.Files, DistDir)
	}
}

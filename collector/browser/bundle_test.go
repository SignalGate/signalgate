package browser

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

// script is a stand-in IIFE that names the global, as a real build does.
func script(tag string) []byte {
	return []byte(`var SignalGateOSS=(()=>{"use strict";return{tag:"` + tag + `"}})();`)
}

func file(b []byte) *fstest.MapFile { return &fstest.MapFile{Data: b} }

// built is a dist/ as `npm run build` leaves it, plus the committed
// placeholder.
func built(body []byte) fstest.MapFS {
	return fstest.MapFS{
		".gitkeep":      file(nil),
		"index.iife.js": file(body),
		"index.mjs":     file([]byte("export{}")),
		"index.js":      file([]byte("module.exports={}")),
		"index.d.ts":    file([]byte("export {}")),
		"index.d.mts":   file([]byte("export {}")),
	}
}

// slot is a previous-minor slot holding one build.
func slot(version string, body []byte) fstest.MapFS {
	return fstest.MapFS{".gitkeep": file(nil), version + ".js": file(body)}
}

func mustLoad(t *testing.T, dist, previous fstest.MapFS) *Bundle {
	t.Helper()
	var d, p fs.FS // a nil map stays a nil fs.FS (read as empty)
	if dist != nil {
		d = dist
	}
	if previous != nil {
		p = previous
	}
	b, err := Load(d, p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return b
}

// TestLoad_NotBuilt: a clean checkout (the placeholders only), an empty
// directory, a dist with other build files but no IIFE and no directory at
// all give a bundle without a build, which is not an error; every use of
// the build then reports ErrNotBuilt.
func TestLoad_NotBuilt(t *testing.T) {
	for name, tc := range map[string]struct{ dist, previous fstest.MapFS }{
		"placeholders":  {fstest.MapFS{".gitkeep": file(nil)}, fstest.MapFS{".gitkeep": file(nil)}},
		"empty":         {fstest.MapFS{}, fstest.MapFS{}},
		"other formats": {fstest.MapFS{"index.mjs": file([]byte("export{}")), "index.d.ts": file([]byte("export {}"))}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := mustLoad(t, tc.dist, tc.previous)
			if b.Built() {
				t.Error("Built() = true without index.iife.js")
			}
			if _, ok := b.Current(); ok {
				t.Error("Current() reported a build")
			}
			if _, ok := b.Previous(); ok {
				t.Error("Previous() reported a build")
			}
			if err := b.Check("0.1.0"); !errors.Is(err, ErrNotBuilt) {
				t.Errorf("Check = %v, want ErrNotBuilt", err)
			}
			if err := b.Check("dev"); !errors.Is(err, ErrNotBuilt) {
				t.Errorf("Check(dev) = %v, want ErrNotBuilt", err)
			}
			if _, err := b.Tag("http://localhost:8080", "0.1.0"); !errors.Is(err, ErrNotBuilt) {
				t.Errorf("Tag = %v, want ErrNotBuilt", err)
			}
			if _, ok := b.Versioned("0.1.0", "0.1.0"); ok {
				t.Error("Versioned served a build that is not there")
			}
		})
	}
	b, err := Load(nil, nil)
	if err != nil || b.Built() {
		t.Errorf("Load(nil, nil) = (built %v, %v), want an empty bundle", b != nil && b.Built(), err)
	}
}

// TestLoad_Current: the IIFE is the build; the other formats and the
// placeholder are accepted beside it, and its integrity is the SRI value of
// its bytes.
func TestLoad_Current(t *testing.T) {
	body := script("current")
	b := mustLoad(t, built(body), nil)
	if !b.Built() {
		t.Fatal("Built() = false")
	}
	s, ok := b.Current()
	if !ok || string(s.Body) != string(body) || s.Version != "" {
		t.Fatalf("Current() = (%q, %q, %v)", s.Body, s.Version, ok)
	}
	if s.Integrity != Integrity(body) {
		t.Errorf("Integrity = %q, want %q", s.Integrity, Integrity(body))
	}
	if err := b.Check("0.1.0"); err != nil {
		t.Errorf("Check(0.1.0) = %v", err)
	}
	if err := b.Check("dev"); err != nil {
		t.Errorf("Check(dev) = %v", err)
	}
}

// TestLoad_BadBuild: an index.iife.js that is not a collector build fails
// the load with ErrBadBuild and names the file, never as "not built".
func TestLoad_BadBuild(t *testing.T) {
	for name, dist := range map[string]fstest.MapFS{
		"empty":          {"index.iife.js": file(nil)},
		"no global":      {"index.iife.js": file([]byte(`var Other=(()=>{})();`))},
		"a directory":    {"index.iife.js/x.js": file(script("x"))},
		"another global": {"index.iife.js": file([]byte(`var OtherCollector={};`))},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(dist, nil)
			if !errors.Is(err, ErrBadBuild) || errors.Is(err, ErrNotBuilt) {
				t.Fatalf("Load = %v, want ErrBadBuild", err)
			}
			if !strings.Contains(err.Error(), "dist/index.iife.js") {
				t.Errorf("error %q does not name the file", err)
			}
		})
	}
}

// TestLoad_PreviousSlot: one <X.Y.Z>.js build in the slot is the previous
// minor's, with its version taken from the file name; the placeholder does
// not count.
func TestLoad_PreviousSlot(t *testing.T) {
	body := script("previous")
	prev := slot("0.1.3", body)
	b := mustLoad(t, built(script("current")), prev)
	s, ok := b.Previous()
	if !ok || s.Version != "0.1.3" || string(s.Body) != string(body) || s.Integrity != Integrity(body) {
		t.Fatalf("Previous() = (%q, %q, %q, %v)", s.Version, s.Body, s.Integrity, ok)
	}
	// A slot without a current build loads too (Check refuses it).
	b = mustLoad(t, nil, prev)
	if _, ok := b.Previous(); !ok || b.Built() {
		t.Errorf("slot only: Previous ok %v, Built %v", ok, b.Built())
	}
}

// TestLoad_BadSlot: anything in the slot but one well-named collector build
// fails the load with ErrBadSlot.
func TestLoad_BadSlot(t *testing.T) {
	for name, prev := range map[string]fstest.MapFS{
		"two builds":           {"0.1.3.js": file(script("a")), "0.1.4.js": file(script("b"))},
		"v prefix":             {"v0.1.3.js": file(script("a"))},
		"pre-release":          {"0.1.3-rc.1.js": file(script("a"))},
		"two parts":            {"0.1.js": file(script("a"))},
		"leading zero":         {"0.01.3.js": file(script("a"))},
		"the current name":     {"index.iife.js": file(script("a"))},
		"a checksum file":      {"0.1.3.js": file(script("a")), "0.1.3.js.sha384": file([]byte("sha384-x"))},
		"other extension":      {"0.1.3.mjs": file(script("a"))},
		"a directory":          {"0.1.3.js/index.js": file(script("a"))},
		"a subdirectory":       {"old/0.1.3.js": file(script("a"))},
		"empty build":          {"0.1.3.js": file(nil)},
		"not a collector":      {"0.1.3.js": file([]byte("var Other=1;"))},
		"upper-case extension": {"0.1.3.JS": file(script("a"))},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(built(script("current")), prev)
			if !errors.Is(err, ErrBadSlot) {
				t.Fatalf("Load = %v, want ErrBadSlot", err)
			}
			if !strings.Contains(err.Error(), PreviousDir) {
				t.Errorf("error %q does not name the slot", err)
			}
		})
	}
}

// TestLoad_StrayFiles: previous/ is embedded whole, so a file that the
// release does not put there (OS or editor metadata, a source map, an old
// build, an environment file, a directory) fails the load with ErrBadSlot,
// instead of shipping inside the binary.
func TestLoad_StrayFiles(t *testing.T) {
	for name, extra := range map[string]fstest.MapFS{
		"Finder metadata":     {".DS_Store": file([]byte{0, 0, 0, 1})},
		"an editor swap file": {".index.iife.js.swp": file([]byte("x"))},
		"an environment file": {".env": file([]byte("X=1"))},
		"a source map":        {"index.iife.js.map": file([]byte("{}"))},
		"an old bundle name":  {"index.global.js": file(script("old"))},
		"a directory":         {"chunks/a.js": file([]byte("x"))},
		"a hidden directory":  {".cache/x": file([]byte("x"))},
		"a placeholder dir":   {"index.d.mts/x": file([]byte("x"))},
	} {
		t.Run("previous/"+name, func(t *testing.T) {
			for _, prev := range []fstest.MapFS{slot("0.1.3", script("previous")), {".gitkeep": file(nil)}} {
				for k, v := range extra {
					prev[k] = v
				}
				if _, err := Load(built(script("current")), prev); !errors.Is(err, ErrBadSlot) {
					t.Errorf("Load = %v, want ErrBadSlot", err)
				}
			}
		})
	}
	// a placeholder that is not a regular file
	if _, err := Load(nil, fstest.MapFS{".gitkeep/x": file(nil)}); !errors.Is(err, ErrBadSlot) {
		t.Errorf("previous/.gitkeep a directory: Load = %v, want ErrBadSlot", err)
	}
}

// TestCheck_PreviousMinor: a release binary accepts only a build of the
// minor right before its own in the slot; 0.0 and 0.1 have none; a dev
// binary accepts any. From 0.2 on a release binary (a pre-release one too)
// must carry it: an empty slot is ErrBadSlot naming the minor.
func TestCheck_PreviousMinor(t *testing.T) {
	for _, tc := range []struct {
		binary, previous string
		ok               bool
	}{
		{"0.2.0", "0.1.3", true},
		{"v0.2.5", "0.1.0", true},
		{"0.2.0-rc.1", "0.1.9", true},
		{"0.3.1", "0.2.12", true},
		{"1.0.0", "0.7.2", true},
		{"2.0.3", "1.4.0", true},
		{"2.1.0", "2.0.4", true},
		{"dev", "0.5.0", true},
		{"0.1.0", "0.0.9", false},
		{"0.1.4", "0.0.1", false},
		{"0.0.5", "0.0.4", false},
		{"0.2.0", "0.2.0", false},
		{"0.2.1", "0.2.0", false},
		{"0.2.0", "0.0.9", false},
		{"0.3.0", "0.1.0", false},
		{"0.1.0", "0.2.0", false},
		{"1.0.0", "1.0.0", false},
		{"1.2.0", "0.1.0", false},
		{"1.0.0", "2.0.0", false},
		{"2.0.0", "0.9.0", false},
	} {
		b := mustLoad(t, built(script("current")), slot(tc.previous, script("previous")))
		err := b.Check(tc.binary)
		if tc.ok && err != nil {
			t.Errorf("binary %s, slot %s: Check = %v, want nil", tc.binary, tc.previous, err)
		}
		if !tc.ok && !errors.Is(err, ErrBadSlot) {
			t.Errorf("binary %s, slot %s: Check = %v, want ErrBadSlot", tc.binary, tc.previous, err)
		}
	}
	// An empty slot passes for the first minor, before it and for a dev
	// binary, and fails for every later release.
	b := mustLoad(t, built(script("current")), nil)
	for _, v := range []string{"0.0.1", "0.1.0", "v0.1.7", "0.1.0-rc.1", "dev", "", "0.2"} {
		if err := b.Check(v); err != nil {
			t.Errorf("empty slot, %q: Check = %v", v, err)
		}
	}
	for v, want := range map[string]string{
		"0.2.0":      "a 0.2.0 binary must carry a 0.1.* build",
		"v0.2.3":     "a 0.2.3 binary must carry a 0.1.* build",
		"0.2.0-rc.1": "a 0.2.0-rc.1 binary must carry a 0.1.* build",
		"0.10.1":     "a 0.10.1 binary must carry a 0.9.* build",
		"1.0.0":      "a 1.0.0 binary must carry a 0.*.* build",
		"2.3.4":      "a 2.3.4 binary must carry a 2.2.* build",
	} {
		err := b.Check(v)
		if !errors.Is(err, ErrBadSlot) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), PreviousDir+"/") {
			t.Errorf("empty slot, %s: Check = %v, want ErrBadSlot with %q", v, err, want)
		}
	}
	// A slot never excuses a missing current build.
	b = mustLoad(t, nil, slot("0.1.3", script("previous")))
	if err := b.Check("0.2.0"); !errors.Is(err, ErrNotBuilt) {
		t.Errorf("slot without a build: Check = %v, want ErrNotBuilt", err)
	}
}

// TestVersioned: /v1/collector/<v>.js serves the current build for the
// binary's own release and for every earlier patch or pre-release of its
// own X.Y, and the previous minor's build for that build's own version;
// each only under its canonical spelling, and nothing else.
func TestVersioned(t *testing.T) {
	cur, prev := script("current"), script("previous")
	b := mustLoad(t, built(cur), slot("0.1.3", prev))
	for _, tc := range []struct {
		binary, requested string
		want              []byte
	}{
		{"v0.2.0", "0.2.0", cur},
		{"0.2.0", "0.2.0", cur},
		{"0.2.0", "0.1.3", prev},
		{"0.2.0-rc.1", "0.2.0-rc.1", cur},
		// earlier patches and pre-releases of the binary's own minor
		{"0.2.1", "0.2.0", cur},
		{"v0.2.5", "0.2.4", cur},
		{"0.2.5", "0.2.0-rc.1", cur},
		{"0.2.5", "0.2.5-rc.2", cur},
		{"0.2.0", "0.2.0-rc.1", cur},
		{"0.2.0", "0.2.0-alpha", cur},
		{"0.2.0-rc.2", "0.2.0-rc.1", cur},
		{"0.2.0-rc.2", "0.2.0-rc.2", cur},
		{"0.2.0-rc.10", "0.2.0-rc.9", cur},
		{"0.2.0-rc.2", "0.2.0-beta.7", cur},
		// later versions, other minors, other spellings
		{"0.2.0", "v0.2.0", nil},
		{"0.2.1", "v0.2.0", nil},
		{"0.2.1", "0.2.00", nil},
		{"0.2.1", "0.2.0-rc.01", nil},
		{"0.2.0", "0.1.2", nil},
		{"0.2.0", "0.1.4", nil},
		{"0.2.0", "0.2.1", nil},
		{"0.2.0", "0.2.1-rc.1", nil},
		{"0.2.0-rc.1", "0.2.0", nil},
		{"0.2.0-rc.1", "0.2.0-rc.2", nil},
		{"0.2.0-rc.9", "0.2.0-rc.10", nil},
		{"0.2.1", "0.3.0", nil},
		{"0.2.1", "1.2.0", nil},
		{"1.2.1", "0.2.0", nil},
		{"0.2.0", "dev", nil},
		{"0.2.0", "", nil},
		{"0.2.0", "0.2.0.js", nil},
		{"0.2.0", "0.2.0+build", nil},
		{"dev", "dev", nil},
		{"dev", "0.1.3", prev},
		{"dev", "0.0.0", nil},
		{"dev", "0.2.0", nil},
	} {
		s, ok := b.Versioned(tc.binary, tc.requested)
		switch {
		case tc.want == nil && ok:
			t.Errorf("Versioned(%q, %q) served %q, want nothing", tc.binary, tc.requested, s.Body)
		case tc.want != nil && (!ok || string(s.Body) != string(tc.want)):
			t.Errorf("Versioned(%q, %q) = (%q, %v), want %q", tc.binary, tc.requested, s.Body, ok, tc.want)
		}
	}
}

// TestTag: the tag names the versioned URL of the current build under the
// base URL, its SRI hash and crossorigin="anonymous".
func TestTag(t *testing.T) {
	body := script("current")
	b := mustLoad(t, built(body), nil)
	integrity := Integrity(body)
	for _, tc := range []struct{ base, version, src string }{
		{"http://localhost:8080", "v0.1.0", "http://localhost:8080/v1/collector/0.1.0.js"},
		{"http://localhost:8080/", "0.1.0", "http://localhost:8080/v1/collector/0.1.0.js"},
		{"https://fraud.example.com/sg/", "0.2.0-rc.1", "https://fraud.example.com/sg/v1/collector/0.2.0-rc.1.js"},
		{"HTTPS://Example.com", "1.0.0", "https://Example.com/v1/collector/1.0.0.js"},
		{"http://[::1]:8080", "0.1.0", "http://[::1]:8080/v1/collector/0.1.0.js"},
	} {
		got, err := b.Tag(tc.base, tc.version)
		want := `<script src="` + tc.src + `" integrity="` + integrity + `" crossorigin="anonymous"></script>`
		if err != nil || got != want {
			t.Errorf("Tag(%q, %q) = (%q, %v), want %q", tc.base, tc.version, got, err, want)
		}
	}
	if _, err := b.Tag("http://localhost:8080", "dev"); !errors.Is(err, ErrNotReleaseVersion) {
		t.Errorf("Tag at dev = %v, want ErrNotReleaseVersion", err)
	}
	for _, base := range []string{
		"", "localhost:8080", "/relative", "ftp://example.com", "http://", "http:///path",
		"http://user:pass@example.com", "http://example.com?x=1", "http://example.com/?", "http://example.com#",
		"http://example.com/#top", "mailto:ops@example.com", "http://exa mple.com",
	} {
		if got, err := b.Tag(base, "0.1.0"); !errors.Is(err, ErrBadBaseURL) {
			t.Errorf("Tag(%q) = (%q, %v), want ErrBadBaseURL", base, got, err)
		}
	}
	// A path that needs escaping cannot break out of the attribute.
	got, err := b.Tag(`http://example.com/a"b<c>`, "0.1.0")
	if err != nil || strings.ContainsAny(strings.TrimSuffix(strings.TrimPrefix(got, "<script "), "></script>"), "<>") {
		t.Errorf("Tag with a quote in the path = (%q, %v)", got, err)
	}
}

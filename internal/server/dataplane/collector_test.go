package dataplane

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/obs"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

func get(hs *harness, path string, header ...string) *httptest.ResponseRecorder {
	hs.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return hs.serve(req, true)
}

// TestCollectorVersioned: the versioned route serves the current build for
// the binary's own version and for every earlier patch or pre-release of
// its X.Y, the previous-minor slot for that slot's version, with the
// headers of an SRI-pinned, cross-origin script; anything else is 404, and
// each serve counts under the version of the build served.
func TestCollectorVersioned(t *testing.T) {
	bundle := builtBundle(t, "0.1.4")
	hs := newHarness(t, withConfig(Config{Version: "v0.2.1"}), withBundle(bundle))
	current, _ := bundle.Current()
	previous, _ := bundle.Previous()
	for _, tc := range []struct {
		file  string
		body  []byte // nil: 404
		label string
	}{
		{"0.2.1.js", current.Body, "0.2.1"},
		{"0.2.0.js", current.Body, "0.2.1"},
		{"0.2.0-rc.1.js", current.Body, "0.2.1"},
		{"0.1.4.js", previous.Body, "0.1.4"},
		{"0.2.2.js", nil, ""},
		{"0.1.3.js", nil, ""},
		{"v0.2.1.js", nil, ""},
		{"0.2.1", nil, ""},
		{"0.2.1.mjs", nil, ""},
		{"latest.js", nil, ""},
	} {
		before := obs.M.CollectorRequests.Get(tc.label)
		rec := get(hs, "/v1/collector/"+tc.file)
		if tc.body == nil {
			if e := errorAnswer(t, rec); rec.Code != http.StatusNotFound || e.Code != middleware.CodeNotFound {
				t.Errorf("%s: %d %+v, want 404 NOT_FOUND", tc.file, rec.Code, e)
			}
			continue
		}
		h := rec.Header()
		if rec.Code != http.StatusOK || digest(rec.Body.Bytes()) != digest(tc.body) {
			t.Errorf("%s: %d, served the wrong build", tc.file, rec.Code)
		}
		for k, v := range map[string]string{
			"Content-Type":                 "text/javascript; charset=utf-8",
			"Cache-Control":                "public, max-age=31536000, immutable",
			"Access-Control-Allow-Origin":  "*",
			"Cross-Origin-Resource-Policy": "cross-origin",
			"X-Content-Type-Options":       "nosniff",
		} {
			if h.Get(k) != v {
				t.Errorf("%s: %s = %q, want %q", tc.file, k, h.Get(k), v)
			}
		}
		if d := obs.M.CollectorRequests.Get(tc.label) - before; d != 1 {
			t.Errorf("%s: collector_requests_total{%s} rose by %d, want 1", tc.file, tc.label, d)
		}
	}
	// The 24-hour window the admin status reports counts the same serves
	// under the same labels (refusals are not counted).
	if got, want := hs.h.CollectorRequests().Last24h(), map[string]uint64{"0.2.1": 3, "0.1.4": 1}; !maps.Equal(got, want) {
		t.Errorf("the 24-hour window = %v, want %v", got, want)
	}
}

// TestCollectorLatest: the alias serves the current build with no-cache
// and its SRI hash as a strong ETag; a matching If-None-Match (also weak,
// in a list, or *) is 304 without a body; it counts as "latest".
func TestCollectorLatest(t *testing.T) {
	hs := newHarness(t)
	current, _ := hs.h.deps.Collector.Current()
	etag := `"` + current.Integrity + `"`
	before := obs.M.CollectorRequests.Get("latest")
	rec := get(hs, "/v1/collector.js")
	if rec.Code != http.StatusOK || rec.Body.String() != string(current.Body) || rec.Header().Get("ETag") != etag ||
		rec.Header().Get("Cache-Control") != "no-cache" || rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("%d ETag %q Cache-Control %q", rec.Code, rec.Header().Get("ETag"), rec.Header().Get("Cache-Control"))
	}
	for _, inm := range []string{etag, "W/" + etag, `"other", ` + etag, "*"} {
		if rec := get(hs, "/v1/collector.js", "If-None-Match", inm); rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Errorf("If-None-Match %s: %d with %d bytes, want 304", inm, rec.Code, rec.Body.Len())
		}
	}
	if rec := get(hs, "/v1/collector.js", "If-None-Match", `"sha384-stale"`); rec.Code != http.StatusOK {
		t.Errorf("a stale ETag: %d, want 200", rec.Code)
	}
	if d := obs.M.CollectorRequests.Get("latest") - before; d != 6 {
		t.Errorf("collector_requests_total{latest} rose by %d, want 6", d)
	}
	if got := hs.h.CollectorRequests().Last24h(); !maps.Equal(got, map[string]uint64{LatestLabel: 6}) {
		t.Errorf("the 24-hour window = %v, want latest 6", got)
	}
}

// TestCollector_DevBinary: a binary without a release version has no
// versioned build of its own (its slot, if any, still serves); the alias
// serves its build.
func TestCollector_DevBinary(t *testing.T) {
	hs := newHarness(t, withConfig(Config{Version: "dev"}))
	if rec := get(hs, "/v1/collector/0.1.0.js"); rec.Code != http.StatusNotFound {
		t.Errorf("versioned on a dev binary: %d, want 404", rec.Code)
	}
	if rec := get(hs, "/v1/collector.js"); rec.Code != http.StatusOK {
		t.Errorf("the alias on a dev binary: %d, want 200", rec.Code)
	}
}

// TestCollector_NotBuilt: without an embedded build both routes answer 503
// COLLECTOR_NOT_BUILT, whatever the version asked.
func TestCollector_NotBuilt(t *testing.T) {
	hs := newHarness(t, withBundle(emptyBundle(t)))
	for _, path := range []string{"/v1/collector.js", "/v1/collector/0.1.0.js", "/v1/collector/anything"} {
		rec := get(hs, path)
		if e := errorAnswer(t, rec); rec.Code != http.StatusServiceUnavailable || e.Code != middleware.CodeCollectorNotBuilt {
			t.Errorf("%s: %d %+v, want 503 COLLECTOR_NOT_BUILT", path, rec.Code, e)
		}
	}
}

// entryPath matches an entry of the build directory or of the slot as a
// malformed build's error names it: dist/<name> or previous/<name>, the name
// at least one character up to the next separator. The sentinels' own texts
// ("malformed collector build", "malformed previous-minor collector slot")
// name none.
var entryPath = regexp.MustCompile(`(?:^|[\s(,])(?:` + browser.DistDir + `|` + browser.PreviousDir + `)/[^\s/:;,()]+`)

// namesTheEntry is what a malformed build's error must be: it wraps
// ErrBadBuild or ErrBadSlot and names the entry to remove.
func namesTheEntry(err error) error {
	if !errors.Is(err, browser.ErrBadBuild) && !errors.Is(err, browser.ErrBadSlot) {
		return fmt.Errorf("%v: wraps neither ErrBadBuild nor ErrBadSlot", err)
	}
	if !entryPath.MatchString(err.Error()) {
		return fmt.Errorf("a malformed build's error names no entry of %s/ or %s/: %v", browser.DistDir, browser.PreviousDir, err)
	}
	return nil
}

// TestCollector_Embedded: the routes serve whatever this binary embeds: the
// alias answers 200 with a build and 503 without one. A malformed build (a
// stray file such as Finder's .DS_Store in the gitignored previous/) is the
// third state: serve refuses to boot on it, so there is no route to call,
// and the test checks that the error names the entry to remove
// (namesTheEntry).
func TestCollector_Embedded(t *testing.T) {
	b, err := browser.Embedded()
	if err != nil {
		if !errors.Is(err, browser.ErrBadBuild) && !errors.Is(err, browser.ErrBadSlot) {
			t.Fatalf("browser.Embedded: %v, want a build, no build or a malformed one", err)
		}
		if err := namesTheEntry(err); err != nil {
			t.Error(err)
		}
		return
	}
	hs := newHarness(t, withBundle(b))
	want := http.StatusServiceUnavailable
	if b.Built() {
		want = http.StatusOK
	}
	if rec := get(hs, "/v1/collector.js"); rec.Code != want {
		t.Errorf("the embedded bundle (built %v): %d, want %d", b.Built(), rec.Code, want)
	}
}

// unlistable is a directory that cannot be listed.
type unlistable struct{}

func (unlistable) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
}

// TestCollector_MalformedBuildErrorsNameTheEntry: every way the embedded
// directories can be malformed gives an error that passes namesTheEntry with
// the entry's own path, and the check refuses an error that names no entry
// (a bare sentinel, a directory alone, a directory without the slash).
func TestCollector_MalformedBuildErrorsNameTheEntry(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	script := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: iife(s)} }
	build := func(extra fstest.MapFS) fstest.MapFS {
		dist := fstest.MapFS{browser.Placeholder: file(""), browser.ScriptFile: script("current")}
		for k, v := range extra {
			dist[k] = v
		}
		return dist
	}
	for _, tc := range []struct {
		name           string
		dist, previous fs.FS
		want           []string // the entry paths the error names
	}{
		{"an empty IIFE", fstest.MapFS{browser.ScriptFile: file("")}, nil, []string{"dist/index.iife.js"}},
		{"an IIFE of another global", fstest.MapFS{browser.ScriptFile: file("var Other=1;")}, nil, []string{"dist/index.iife.js"}},
		{"the IIFE a directory", fstest.MapFS{browser.ScriptFile + "/x": file("")}, nil, []string{"dist/index.iife.js"}},
		{"an unlistable build directory", unlistable{}, nil, []string{"dist/index.iife.js"}},
		{"a stray dotfile in the slot", build(nil), fstest.MapFS{".DS_Store": file("x")}, []string{"previous/.DS_Store"}},
		{"a hidden directory in the slot", build(nil), fstest.MapFS{".Trashes/x": file("x")}, []string{"previous/.Trashes"}},
		{"a misnamed build in the slot", build(nil), fstest.MapFS{"latest.js": script("old")}, []string{"previous/latest.js"}},
		{"a directory in the slot", build(nil), fstest.MapFS{"old/0.1.3.js": script("old")}, []string{"previous/old"}},
		{"two builds in the slot", build(nil), fstest.MapFS{"0.1.3.js": script("a"), "0.1.4.js": script("b")}, []string{"previous/0.1.3.js", "previous/0.1.4.js"}},
		{"an empty build in the slot", build(nil), fstest.MapFS{"0.1.3.js": file("")}, []string{"previous/0.1.3.js"}},
		{"a slot build a directory", build(nil), fstest.MapFS{"0.1.3.js/index.js": file("")}, []string{"previous/0.1.3.js"}},
		{"the placeholder a directory in the slot", build(nil), fstest.MapFS{browser.Placeholder + "/x": file("")}, []string{"previous/.gitkeep"}},
	} {
		_, err := browser.Load(tc.dist, tc.previous)
		if err == nil {
			t.Errorf("%s: Load accepted it", tc.name)
			continue
		}
		if err := namesTheEntry(err); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		for _, path := range tc.want {
			if !strings.Contains(err.Error(), path) {
				t.Errorf("%s: %q does not name %s", tc.name, err, path)
			}
		}
	}

	_, unlisted := browser.Load(nil, unlistable{})
	for name, err := range map[string]error{
		"ErrBadBuild alone":                  browser.ErrBadBuild,
		"ErrBadSlot alone":                   browser.ErrBadSlot,
		"a slot listing failure":             fmt.Errorf("%w: %v", browser.ErrBadSlot, fs.ErrPermission),
		"the directory without a slash":      fmt.Errorf("%w: %s holds 2 builds (0.1.3.js, 0.1.4.js)", browser.ErrBadSlot, browser.PreviousDir),
		"an unlistable slot":                 unlisted,
		"an entry without the sentinel":      errors.New("previous/.DS_Store is not a file of the slot"),
		"a sentinel naming another path":     fmt.Errorf("%w: /tmp/dist", browser.ErrBadBuild),
		"a sentinel naming the slot's files": fmt.Errorf("%w: previous-minor builds", browser.ErrBadSlot),
	} {
		if namesTheEntry(err) == nil {
			t.Errorf("%s: namesTheEntry accepted %v", name, err)
		}
	}
}

// TestEtagMatches: the If-None-Match comparison.
func TestEtagMatches(t *testing.T) {
	const tag = `"sha384-abc"`
	for header, want := range map[string]bool{
		tag: true, "W/" + tag: true, `"x", ` + tag: true, " " + tag + " ": true, "*": true,
		"": false, `"sha384-abd"`: false, "sha384-abc": false, `"x"`: false,
	} {
		if etagMatches(header, tag) != want {
			t.Errorf("etagMatches(%q) = %v, want %v", header, !want, want)
		}
	}
}

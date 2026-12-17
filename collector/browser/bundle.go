package browser

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
)

// Layout of the embedded builds.
const (
	// DistDir is the build directory of `npm run build` (tsup.config.ts).
	DistDir = "dist"
	// ScriptFile is the IIFE in DistDir: the script that defines the global
	// GlobalName, which the server serves and the SRI hash pins.
	ScriptFile = "index.iife.js"
	// PreviousDir is the previous-minor slot. It holds at most one file,
	// <X.Y.Z>.js, the IIFE of the last patch of the previous minor.
	PreviousDir = "previous"
	// GlobalName is the one global the IIFE defines.
	GlobalName = "SignalGateOSS"
)

var (
	// ErrNotBuilt: the binary holds no collector build (dist/ had no
	// index.iife.js when it was built).
	ErrNotBuilt = errors.New("no collector build is embedded: run make collector, then build the binary again")
	// ErrBadBuild: dist/index.iife.js is there but is not a collector build.
	ErrBadBuild = errors.New("malformed collector build")
	// ErrBadSlot: the previous-minor slot holds something other than one
	// collector build of the previous minor.
	ErrBadSlot = errors.New("malformed previous-minor collector slot")
)

// previousName is the one file name the slot accepts: a release version
// without a pre-release part (the previous minor's last patch) and ".js".
var previousName = regexp.MustCompile(`^((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))\.js$`)

// Placeholder is the committed file that keeps dist/ and previous/ in the
// module on a clean checkout.
const Placeholder = ".gitkeep"

// Script is one servable build of the collector's IIFE.
type Script struct {
	// Version is the release version (X.Y.Z) of the previous-minor build. It
	// is empty for the current build, whose version is the binary's.
	Version string
	// Body is the script. Callers must not modify it.
	Body []byte
	// Integrity is the Subresource Integrity value of Body (see Integrity).
	Integrity string
}

// Bundle is the set of collector builds a binary serves: its own (current)
// and, from the previous-minor slot, at most one older one. A Bundle is
// immutable.
type Bundle struct {
	current  *Script
	previous *Script
}

// Load reads a bundle from a build directory (the contents of dist/) and a
// previous-minor slot (the contents of previous/). Either may be nil, which
// is read as empty. Of dist/ it reads index.iife.js and nothing else, so
// any other file there is embedded but never served.
//
// A dist without index.iife.js gives a bundle that is not built. An
// index.iife.js that cannot be read, is not a regular file, is empty or
// does not name the global SignalGateOSS is ErrBadBuild. The slot is
// embedded whole and must hold nothing but the placeholder .gitkeep and at
// most one regular, non-empty file named <X.Y.Z>.js that names
// SignalGateOSS; anything else is ErrBadSlot. Whether that version is the
// minor before the binary's is checked by Check, which knows the binary's
// version.
//
// Every error names the entry it refuses as dist/index.iife.js or
// previous/<name> (the slot's builds, when it holds several), so
// `signalgate version --require-collector` and a refused serve say which
// file to fix or remove. Only a slot that cannot be listed at all, which the
// embedded one never is, is named as previous/ alone.
func Load(dist, previous fs.FS) (*Bundle, error) {
	b := &Bundle{}
	if dist != nil {
		body, err := readScript(dist, ScriptFile)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, fmt.Errorf("%w: %s/%s: %v", ErrBadBuild, DistDir, ScriptFile, err)
		default:
			b.current = &Script{Body: body, Integrity: Integrity(body)}
		}
	}
	if previous != nil {
		s, err := loadSlot(previous)
		if err != nil {
			return nil, err
		}
		b.previous = s
	}
	return b, nil
}

func loadSlot(slot fs.FS) (*Script, error) {
	entries, err := fs.ReadDir(slot, ".")
	if err != nil {
		return nil, fmt.Errorf("%w: %s/ cannot be listed: %v", ErrBadSlot, PreviousDir, err)
	}
	var found []string
	for _, e := range entries {
		name := e.Name()
		switch {
		case name == Placeholder && e.Type().IsRegular():
			continue
		case name == Placeholder:
			return nil, fmt.Errorf("%w: %s/%s: not a regular file", ErrBadSlot, PreviousDir, name)
		case strings.HasPrefix(name, "."):
			return nil, fmt.Errorf("%w: %s/%s is not a file of the slot; run make collector-clean, which removes it",
				ErrBadSlot, PreviousDir, name)
		case !previousName.MatchString(name):
			return nil, fmt.Errorf("%w: %s/%s is not named <X.Y.Z>.js (the slot holds only the previous minor's build and %s)",
				ErrBadSlot, PreviousDir, name, Placeholder)
		}
		found = append(found, name)
	}
	switch len(found) {
	case 0:
		return nil, nil
	case 1:
	default:
		paths := make([]string, len(found))
		for i, name := range found {
			paths[i] = PreviousDir + "/" + name
		}
		return nil, fmt.Errorf("%w: %s: the slot holds %d builds; keep only the last patch of the previous minor",
			ErrBadSlot, strings.Join(paths, ", "), len(found))
	}
	name := found[0]
	body, err := readScript(slot, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %s/%s: %v", ErrBadSlot, PreviousDir, name, err)
	}
	return &Script{
		Version:   previousName.FindStringSubmatch(name)[1],
		Body:      body,
		Integrity: Integrity(body),
	}, nil
}

// readScript reads one IIFE: a regular, non-empty file that names the
// global. A missing file is fs.ErrNotExist.
func readScript(fsys fs.FS, name string) ([]byte, error) {
	info, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	body, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, errors.New("empty file")
	}
	if !bytes.Contains(body, []byte(GlobalName)) {
		return nil, fmt.Errorf("does not define the global %s", GlobalName)
	}
	return body, nil
}

// Built reports whether the bundle holds the current build.
func (b *Bundle) Built() bool { return b.current != nil }

// Current returns the binary's own build, false when none is embedded.
func (b *Bundle) Current() (Script, bool) {
	if b.current == nil {
		return Script{}, false
	}
	return *b.current, true
}

// Previous returns the previous-minor build, false when the slot is empty.
func (b *Bundle) Previous() (Script, bool) {
	if b.previous == nil {
		return Script{}, false
	}
	return *b.previous, true
}

// Check is what `signalgate version --require-collector` asks of a binary
// built at binaryVersion: the current build must be there (else
// ErrNotBuilt), and when binaryVersion is a release version, the slot must
// hold exactly what that release carries (else ErrBadSlot): for X.Y.Z with
// Y > 0 a release X.(Y-1).*, for X.0.Z with X > 0 a release (X-1).*.*. 0.1
// is the first minor (0.0 was never released), so a 0.0.Z or 0.1.Z binary
// must have an empty slot, and every later release (a pre-release such as
// 0.2.0-rc.1 included) must carry the previous minor's build, so that a tag
// pasted from it keeps loading after the upgrade. A binary without a
// release version (dev) may carry any slot or none.
func (b *Bundle) Check(binaryVersion string) error {
	if b.current == nil {
		return ErrNotBuilt
	}
	cur, err := parseVersion(binaryVersion)
	if err != nil {
		return nil
	}
	if b.previous == nil {
		if want, ok := previousMinor(cur); ok {
			return fmt.Errorf("%w: it is empty, but a %s binary must carry a %s build (the last patch of the previous minor, as %s/<X.Y.Z>.js)",
				ErrBadSlot, cur.String(), want, PreviousDir)
		}
		return nil
	}
	prev, err := parseVersion(b.previous.Version)
	if err != nil {
		return fmt.Errorf("%w: %s/%s.js: %v", ErrBadSlot, PreviousDir, b.previous.Version, err)
	}
	if !isPreviousMinor(prev, cur) {
		return fmt.Errorf("%w: %s/%s.js is not a release of the minor before %s",
			ErrBadSlot, PreviousDir, b.previous.Version, cur.String())
	}
	return nil
}

// previousMinor returns the pattern of the releases a binary at cur carries
// in its slot ("0.1.*" for 0.2.0, "0.*.*" for 1.0.0), false for the first
// minor and before.
func previousMinor(cur semver) (string, bool) {
	switch {
	case cur.major == firstMinor.major && cur.minor <= firstMinor.minor:
		return "", false
	case cur.minor > 0:
		return fmt.Sprintf("%d.%d.*", cur.major, cur.minor-1), true
	default:
		return fmt.Sprintf("%d.*.*", cur.major-1), true
	}
}

// firstMinor is the first released minor line; it has no previous minor.
var firstMinor = semver{major: 0, minor: 1}

func isPreviousMinor(prev, cur semver) bool {
	if cur.major == firstMinor.major && cur.minor <= firstMinor.minor {
		return false
	}
	if cur.minor > 0 {
		return prev.major == cur.major && prev.minor == cur.minor-1
	}
	return cur.major > 0 && prev.major == cur.major-1
}

// Versioned returns the build a request for /v1/collector/<requested>.js
// gets from a binary built at binaryVersion: the current build when
// requested is the binary's own release
// version or any earlier patch or pre-release of its own X.Y (a tag pasted
// from 0.2.0 keeps loading from a 0.2.1 binary, and one from 0.2.0-rc.1
// from 0.2.0), the previous-minor build for that build's own version, and
// false otherwise (a later patch, another minor, the slot minor's other
// patches). Only the canonical X.Y.Z[-pre] spelling (no "v", see
// ReleaseVersion) matches; a binary without a release version serves no
// versioned build of its own.
//
// The current build serves those earlier versions with its own bytes: the
// tag's SRI hash keeps that safe, since a browser refuses a script whose
// bytes changed (a patch that changed the collector), so such a tag must be
// copied again after the upgrade.
func (b *Bundle) Versioned(binaryVersion, requested string) (Script, bool) {
	if b.current != nil {
		cur, err := parseVersion(binaryVersion)
		req, rerr := parseVersion(requested)
		if err == nil && rerr == nil && req.String() == requested &&
			req.major == cur.major && req.minor == cur.minor && compareVersions(req, cur) <= 0 {
			return *b.current, true
		}
	}
	if b.previous != nil && b.previous.Version == requested {
		return *b.previous, true
	}
	return Script{}, false
}

// Tag returns the script tag bootstrap and the collector-config route print
// for a server reachable at baseURL and built at binaryVersion: the
// versioned URL of the current build with its SRI hash, for example
//
//	<script src="http://localhost:8080/v1/collector/0.1.0.js" integrity="sha384-…" crossorigin="anonymous"></script>
//
// It fails with ErrNotBuilt without a build (the caller prints a warning
// instead), with ErrNotReleaseVersion when binaryVersion is not a release
// version and with ErrBadBaseURL for a base URL that is not an absolute
// http or https URL without user info, query or fragment.
func (b *Bundle) Tag(baseURL, binaryVersion string) (string, error) {
	if b.current == nil {
		return "", ErrNotBuilt
	}
	src, err := ScriptURL(baseURL, binaryVersion)
	if err != nil {
		return "", err
	}
	return ScriptTag(src, b.current.Integrity), nil
}

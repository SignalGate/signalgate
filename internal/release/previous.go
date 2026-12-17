package release

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/SignalGate/signalgate/collector/browser"
)

// The previous-minor slot. A binary of X.Y (Y > 0) serves, beside its own
// collector build, the last patch of X.(Y-1) at /v1/collector/<X.Y'.Z>.js,
// so a script tag pasted from that release keeps loading after the
// upgrade (collector/browser, Bundle.Check). The release fills the slot
// from the published npm package of that patch, checked against a pin the
// release-prep commit writes.
const (
	// PreviousLock is the committed pin: the version and the SRI sha384 of
	// the previous minor's last collector build, or none.
	PreviousLock = "collector/browser/previous.lock"
	// PreviousSlot is the slot directory the binary embeds.
	PreviousSlot = "collector/browser/previous"
	// TarballScript is the IIFE build inside the package tarball that
	// `npm pack @signalgate/oss-browser@<version>` writes.
	TarballScript = "package/dist/" + browser.ScriptFile
	// NoPin is the value of both pin lines when there is no previous minor.
	NoPin = "none"
)

// Bounds on what the fill reads from a tarball: the IIFE is tens of
// kilobytes; the package, with its other builds, well under a megabyte.
const (
	maxScriptBytes  = 4 << 20
	maxTarballBytes = 64 << 20
)

// PreviousPin is the content of the lock. Both fields are empty when the
// release carries no previous build (0.1.x).
type PreviousPin struct {
	// Version is X.Y.Z, a final release.
	Version string
	// Integrity is the build's Subresource Integrity value, sha384-<base64>,
	// the form of the .sha384 release asset.
	Integrity string
}

// None reports whether the pin names no build.
func (p PreviousPin) None() bool { return p.Version == "" }

var (
	finalRelease = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	sriSHA384    = regexp.MustCompile(`^sha384-[A-Za-z0-9+/]{64}$`)
	// semver is the form of a release version: MAJOR.MINOR.PATCH without
	// leading zeros, with an optional pre-release and no build metadata.
	semver = regexp.MustCompile(`^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
)

// ParsePreviousLock reads the lock: "#" comment lines, blank lines and
// exactly two entries, "version <X.Y.Z|none>" and "sha384 <sha384-…|none>",
// both none or both set.
func ParsePreviousLock(data []byte) (PreviousPin, error) {
	seen := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(strings.TrimSuffix(sc.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || (f[0] != "version" && f[0] != "sha384") {
			return PreviousPin{}, fmt.Errorf("%s line %d: want \"version <X.Y.Z|none>\" or \"sha384 <sha384-…|none>\"", PreviousLock, n)
		}
		if _, dup := seen[f[0]]; dup {
			return PreviousPin{}, fmt.Errorf("%s line %d: %s given twice", PreviousLock, n, f[0])
		}
		seen[f[0]] = f[1]
	}
	if err := sc.Err(); err != nil {
		return PreviousPin{}, err
	}
	v, okV := seen["version"]
	s, okS := seen["sha384"]
	if !okV || !okS {
		return PreviousPin{}, fmt.Errorf("%s needs both a version and a sha384 line", PreviousLock)
	}
	switch {
	case v == NoPin && s == NoPin:
		return PreviousPin{}, nil
	case v == NoPin || s == NoPin:
		return PreviousPin{}, fmt.Errorf("%s: version and sha384 are both %s or both set", PreviousLock, NoPin)
	case !finalRelease.MatchString(v):
		return PreviousPin{}, fmt.Errorf("%s: version %q is not a final release X.Y.Z", PreviousLock, v)
	case !sriSHA384.MatchString(s):
		return PreviousPin{}, fmt.Errorf("%s: sha384 is not sha384- followed by the 64-character base64 of a SHA-384 digest", PreviousLock)
	}
	return PreviousPin{Version: v, Integrity: s}, nil
}

// ReadPreviousLock reads and parses the lock of the repository at dir.
func ReadPreviousLock(dir string) (PreviousPin, error) {
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(PreviousLock)))
	if err != nil {
		return PreviousPin{}, err
	}
	return ParsePreviousLock(data)
}

type version3 struct{ major, minor, patch uint64 }

// parseRelease reads X.Y.Z of a release version, with or without a leading
// v and a pre-release part.
func parseRelease(v string) (version3, error) {
	v = strings.TrimPrefix(v, "v")
	if !semver.MatchString(v) {
		return version3{}, errors.New("the version is not a release version (X.Y.Z with an optional pre-release)")
	}
	core, _, _ := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	var n [3]uint64
	for i, p := range parts {
		x, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return version3{}, errors.New("the version is not a release version (X.Y.Z with an optional pre-release)")
		}
		n[i] = x
	}
	return version3{n[0], n[1], n[2]}, nil
}

// SlotRequirement says what the slot of a release must hold, as
// browser.Bundle.Check decides: nothing for 0.0.x and 0.1.x (the first
// minor), else a build of the previous minor, X.(Y-1).* for Y > 0 and
// (X-1).*.* for X.0. It returns that pattern and whether a build is
// required.
func SlotRequirement(releaseVersion string) (pattern string, required bool, err error) {
	cur, err := parseRelease(releaseVersion)
	if err != nil {
		return "", false, err
	}
	switch {
	case cur.major == 0 && cur.minor <= 1:
		return "", false, nil
	case cur.minor > 0:
		return fmt.Sprintf("%d.%d.*", cur.major, cur.minor-1), true, nil
	default:
		return fmt.Sprintf("%d.*.*", cur.major-1), true, nil
	}
}

// pinFits reports whether a pinned version is of the previous minor of the
// release.
func pinFits(pin, release string) bool {
	p, err1 := parseRelease(pin)
	c, err2 := parseRelease(release)
	if err1 != nil || err2 != nil {
		return false
	}
	if c.minor > 0 {
		return p.major == c.major && p.minor == c.minor-1
	}
	return c.major > 0 && p.major == c.major-1
}

// FillPrevious fills the slot directory for the release releaseVersion
// from the pinned build. For a release that carries no previous build, the
// pin must be none, and nothing is read or written. Otherwise the pin must
// name a build of the previous minor, and tarball (the npm package of that
// version) must hold TarballScript exactly once, as a regular file whose
// SRI sha384 equals the pin; the slot must hold nothing but .gitkeep (or
// that very build already). The script is written to <slot>/<X.Y.Z>.js
// through a temporary file and checked with browser.Load. It returns the
// path written, "" when nothing was. Any refusal writes nothing.
func FillPrevious(pin PreviousPin, releaseVersion string, tarball io.Reader, slotDir string) (string, error) {
	pattern, required, err := SlotRequirement(releaseVersion)
	if err != nil {
		return "", err
	}
	rel := strings.TrimPrefix(releaseVersion, "v")
	switch {
	case !required && pin.None():
		return "", nil
	case !required:
		return "", fmt.Errorf("a %s release carries no previous-minor build, but %s pins %s: set both lines to %s", rel, PreviousLock, pin.Version, NoPin)
	case pin.None():
		return "", fmt.Errorf("a %s release must carry a %s collector build, but %s pins none: write the previous minor's last patch and its sha384 there in the release-prep commit", rel, pattern, PreviousLock)
	case !pinFits(pin.Version, rel):
		return "", fmt.Errorf("%s pins %s, which is not a %s release: a %s release carries the previous minor's last patch", PreviousLock, pin.Version, pattern, rel)
	case tarball == nil:
		return "", fmt.Errorf("no tarball of the pinned build: run npm pack @signalgate/oss-browser@%s and pass its .tgz", pin.Version)
	}
	script, err := scriptFromTarball(tarball)
	if err != nil {
		return "", err
	}
	if got := browser.Integrity(script); got != pin.Integrity {
		return "", fmt.Errorf("the tarball's %s does not match %s: its sha384 differs from the pin, so it is not the build that %s published", TarballScript, PreviousLock, pin.Version)
	}
	if !bytes.Contains(script, []byte(browser.GlobalName)) {
		return "", fmt.Errorf("the tarball's %s does not define the global %s", TarballScript, browser.GlobalName)
	}
	name := pin.Version + ".js"
	target := filepath.Join(slotDir, name)
	entries, err := os.ReadDir(slotDir)
	if err != nil {
		return "", fmt.Errorf("the slot: %w", err)
	}
	for _, e := range entries {
		switch e.Name() {
		case browser.Placeholder:
			continue
		case name:
			if old, err := os.ReadFile(target); err == nil && bytes.Equal(old, script) && e.Type().IsRegular() {
				return target, nil
			}
		}
		return "", fmt.Errorf("the slot already holds %s/%s: run make collector-clean (or remove the file) first; it holds only .gitkeep before the fill", filepath.Base(slotDir), e.Name())
	}
	if err := replaceFile(target, script, 0o644); err != nil {
		return "", err
	}
	b, err := browser.Load(nil, os.DirFS(slotDir))
	if err == nil {
		if prev, ok := b.Previous(); !ok || prev.Version != pin.Version || prev.Integrity != pin.Integrity {
			err = errors.New("the slot does not load as the pinned build")
		}
	}
	if err != nil {
		os.Remove(target)
		return "", fmt.Errorf("the filled slot: %w", err)
	}
	return target, nil
}

// scriptFromTarball returns the one TarballScript entry of a gzip-compressed
// tar.
func scriptFromTarball(r io.Reader) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("the tarball is not gzip-compressed: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(&capped{r: gz, left: maxTarballBytes})
	var found [][]byte
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the tarball: %w", err)
		}
		if path.Clean(strings.TrimPrefix(h.Name, "./")) != TarballScript {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the tarball's %s is not a regular file", TarballScript)
		}
		if h.Size > maxScriptBytes {
			return nil, fmt.Errorf("the tarball's %s is larger than %d bytes", TarballScript, maxScriptBytes)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("the tarball's %s: %w", TarballScript, err)
		}
		found = append(found, data)
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("the tarball holds no %s", TarballScript)
	case 1:
		return found[0], nil
	default:
		return nil, fmt.Errorf("the tarball holds %d entries named %s, want one", len(found), TarballScript)
	}
}

// capped is a reader that fails past a byte budget, so a compressed
// tarball cannot expand without bound.
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, fmt.Errorf("the tarball expands to more than %d bytes", maxTarballBytes)
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

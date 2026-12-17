// Package browser embeds the build of the browser collector (the npm package
// @signalgate/oss-browser, whose TypeScript sources live in this directory)
// in the signalgate binary, so the server can serve the script at a
// versioned URL and print a script tag that pins it with a Subresource
// Integrity hash.
//
// dist/ is gitignored except dist/.gitkeep, so the module builds, vets and
// tests on a clean checkout without Node: the binary then holds no build,
// (*Bundle).Built reports false and `signalgate version --require-collector`
// fails. `make collector` (make collector-clean, then npm ci && npm run
// build) fills dist/; run it before building a binary that should serve the
// collector.
//
// previous/ is the slot for the last patch of the previous minor, which a
// binary serves beside its own build so that a script tag pasted from that
// patch keeps working across the minor upgrade. The release fills it from
// the published package; it is gitignored except previous/.gitkeep, empty
// for 0.1 (the first minor) and required from 0.2 on.
package browser

import (
	"embed"
	"io/fs"
	"sync"
)

// distFS holds dist/ as `npm run build` left it (dist/.gitkeep alone on a
// clean checkout). The all: prefix embeds the dotfile too, so the pattern
// matches before the first build.
//
//go:embed all:dist
var distFS embed.FS

// previousFS holds the previous-minor slot (previous/.gitkeep alone unless a
// release filled it).
//
//go:embed all:previous
var previousFS embed.FS

// Embedded returns the collector builds compiled into this binary. It reads
// them once. A missing build is not an error (Built reports false); a
// malformed build or slot is, wrapping ErrBadBuild or ErrBadSlot.
func Embedded() (*Bundle, error) { return embedded() }

var embedded = sync.OnceValues(func() (*Bundle, error) {
	dist, err := fs.Sub(distFS, DistDir)
	if err != nil {
		return nil, err
	}
	previous, err := fs.Sub(previousFS, PreviousDir)
	if err != nil {
		return nil, err
	}
	return Load(dist, previous)
})

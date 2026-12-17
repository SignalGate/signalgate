package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/SignalGate/signalgate/internal/release"
)

// fillPrevious fills the collector's previous-minor slot for a release.
func fillPrevious(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("fill-previous", stderr)
	dir := fs.String("dir", ".", "the repository (its "+release.PreviousLock+" is the pin)")
	version := fs.String("version", "", "the release version, X.Y.Z or vX.Y.Z (required)")
	tarball := fs.String("tarball", "", "the npm tarball of the pinned build (npm pack @signalgate/oss-browser@<pinned version>); not needed when the pin is none")
	slot := fs.String("slot", "", "the slot directory (default: "+release.PreviousSlot+" under --dir)")
	printPin := fs.Bool("print-pin", false, "print the pinned version (nothing when the pin is none) and change nothing")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	pin, err := release.ReadPreviousLock(*dir)
	if err != nil {
		return err
	}
	if *printPin {
		if !pin.None() {
			fmt.Fprintln(stdout, pin.Version)
		}
		return nil
	}
	if *version == "" {
		fmt.Fprintln(stderr, "sgci fill-previous: --version is required")
		return errUsage
	}
	if *slot == "" {
		*slot = filepath.Join(*dir, filepath.FromSlash(release.PreviousSlot))
	}
	var r io.Reader
	if *tarball != "" {
		f, err := os.Open(*tarball)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	written, err := release.FillPrevious(pin, *version, r, *slot)
	if err != nil {
		fmt.Fprintf(stdout, "fill-previous: %v\n", err)
		return errFailed
	}
	if written == "" {
		fmt.Fprintf(stdout, "fill-previous: %s carries no previous-minor collector build (the pin is %s); the slot is left empty\n", *version, release.NoPin)
		return nil
	}
	fmt.Fprintf(stdout, "fill-previous: wrote %s (%s, %s)\n", filepath.ToSlash(written), pin.Version, pin.Integrity)
	return nil
}

// releaseAsset writes the collector release asset.
func releaseAsset(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("release-asset", stderr)
	dist := fs.String("dist", "collector/browser/dist", "the collector build (make collector)")
	version := fs.String("version", "", "the release version, X.Y.Z or vX.Y.Z (required)")
	out := fs.String("out", "bin/release", "the directory to write collector-X.Y.Z.js and its .sha384 into")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	if *version == "" {
		fmt.Fprintln(stderr, "sgci release-asset: --version is required")
		return errUsage
	}
	js, sum, err := release.CollectorAsset(*dist, *version, *out)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "release-asset: wrote %s and %s\n", filepath.ToSlash(js), filepath.ToSlash(sum))
	return nil
}

// publishGuard fails while a package still carries a publish guard.
func publishGuard(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("publish-guard", stderr)
	dir := fs.String("dir", ".", "the repository")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	gs, err := release.PublishGuards(os.DirFS(*dir))
	if err != nil {
		return err
	}
	if len(gs) == 0 {
		fmt.Fprintln(stdout, "publish guard: no package carries a publish guard")
		return nil
	}
	for _, g := range gs {
		fmt.Fprintf(stdout, "guard %s\n", g)
	}
	fmt.Fprintf(stdout, "publish guard: %d publish guards remain, so nothing is published; the first public release removes them\n", len(gs))
	return errFailed
}

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/SignalGate/signalgate/internal/ci"
)

// lintWorkflows runs the workflows' house rules and the release-config
// lint (make lint-workflows runs actionlint before it).
func lintWorkflows(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("lint-workflows", stderr)
	dir := fs.String("dir", ".", "the repository")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	fsys := os.DirFS(*dir)
	probs := append(ci.LintWorkflows(fsys), ci.LintReleaseConfig(fsys)...)
	for _, p := range probs {
		fmt.Fprintf(stdout, "lint-workflows: %s\n", p)
	}
	if len(probs) > 0 {
		fmt.Fprintf(stdout, "lint-workflows: %d problems\n", len(probs))
		return errFailed
	}
	fmt.Fprintf(stdout, "lint-workflows: %s, %s, %s and %s pass\n", ci.CIWorkflow, ci.SmokeWorkflow, ci.ReleaseWorkflow, ci.GoReleaserConfig)
	return nil
}

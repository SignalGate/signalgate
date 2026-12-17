// Command sgci runs the repository's CI checks: the skip budget of the test
// suites, the public disclosure scan, the single-root guard, the DCO check
// and the licence check, and it writes the binary's third-party notices.
// It also runs the release plumbing of internal/release (the
// previous-minor collector slot, the collector release asset and the
// publish guard), and the house rules of the GitHub Actions workflows and
// the lint of the GoReleaser configuration.
// It is a development tool, built and run with
// `go run ./internal/ci/cmd/sgci` (the Makefile does), and is never part of
// the image or the release binaries.
//
// It takes every input as a flag or a file and reads no environment
// variable.
//
//	sgci skip-budget --baseline FILE --platform OS --report SUITE=PATH...
//	sgci scan [--repo DIR] [--tree index|none|REV] [--base REV]
//	          [--message FILE]... [--git-idents] [--canaries FILE]... [--json]
//	sgci root-guard [--repo DIR] [--root COMMIT]
//	sgci dco --base REV [--repo DIR]
//	sgci licenses [--dir DIR] [--pkg PATTERN]...
//	sgci notices [--dir DIR] [--pkg PATTERN]... [--collector FILE] [--out FILE]
//	sgci fill-previous --version X.Y.Z [--tarball FILE] [--dir DIR] [--slot DIR]
//	sgci fill-previous --print-pin [--dir DIR]
//	sgci release-asset --version X.Y.Z [--dist DIR] [--out DIR]
//	sgci publish-guard [--dir DIR]
//	sgci lint-workflows [--dir DIR]
//
// The exit code is 0 when the check passes, 1 when it fails and 2 for a
// usage error.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"

	"github.com/SignalGate/signalgate/internal/ci"
	"github.com/SignalGate/signalgate/internal/disclosure"
)

const usage = `usage: sgci <command> [flags]

commands:
  skip-budget  compare test-suite reports with the skip baseline
  scan         the public disclosure scan of the tree, a commit range,
               a commit message and the commit identities
  root-guard   require a full clone whose history has one root commit
  dco          require a Signed-off-by equal to the author on every commit
               of a range
  licenses     check the licences of every module the binary links
  notices      check them and write THIRD_PARTY_NOTICES: every licence and
               notice text of the modules the binary links, the Go
               standard library and the browser collector's vendored code
  fill-previous
               fill the collector's previous-minor slot from the npm
               tarball of the build collector/browser/previous.lock pins
  release-asset
               write the collector release asset, collector-X.Y.Z.js, and
               its SRI sha384
  publish-guard
               fail while a package still carries a publish guard
  lint-workflows
               the house rules of the CI, smoke and release workflows, and
               the lint of the GoReleaser configuration

Run sgci <command> -h for its flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// commands are sgci's subcommands, in the order of its usage text.
var commands = []string{"skip-budget", "scan", "root-guard", "dco", "licenses", "notices",
	"fill-previous", "release-asset", "publish-guard", "lint-workflows"}

// errUsage marks a usage error (exit 2); its message has been printed.
var errUsage = errors.New("usage")

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "skip-budget":
		err = skipBudget(args[1:], stdout, stderr)
	case "scan":
		err = scan(ctx, args[1:], stdout, stderr)
	case "root-guard":
		err = rootGuard(ctx, args[1:], stdout, stderr)
	case "dco":
		err = dco(ctx, args[1:], stdout, stderr)
	case "licenses":
		err = licenses(ctx, args[1:], stdout, stderr)
	case "notices":
		err = notices(ctx, args[1:], stdout, stderr)
	case "fill-previous":
		err = fillPrevious(args[1:], stdout, stderr)
	case "release-asset":
		err = releaseAsset(args[1:], stdout, stderr)
	case "publish-guard":
		err = publishGuard(args[1:], stdout, stderr)
	case "lint-workflows":
		err = lintWorkflows(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "sgci: unknown command (want one of %s)\n\n%s", strings.Join(commands, ", "), usage)
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		return 2
	case errors.Is(err, errFailed):
		return 1
	default:
		fmt.Fprintf(stderr, "sgci %s: %v\n", args[0], err)
		return 1
	}
}

// errFailed marks a check that ran and failed; its report has been
// printed.
var errFailed = errors.New("check failed")

// newFlags is a flag set that prints its errors and usage to stderr
// without echoing the value of a bad flag.
func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("sgci "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parse parses args and turns a parse error into a usage error that names
// the flag only.
func parse(fs *flag.FlagSet, args []string, stderr io.Writer) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(stderr)
			fmt.Fprintf(stderr, "usage of %s:\n", fs.Name())
			fs.PrintDefaults()
			return errUsage
		}
		fmt.Fprintf(stderr, "%s: %s\n", fs.Name(), flagError(err))
		return errUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument (this command takes flags only)\n", fs.Name())
		return errUsage
	}
	return nil
}

// flagError is the flag package's message without the offending value.
func flagError(err error) string {
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "flag provided but not defined: "):
		return "unknown flag"
	case strings.HasPrefix(msg, "invalid value "), strings.HasPrefix(msg, "invalid boolean value "):
		if i := strings.Index(msg, " for flag "); i >= 0 {
			if j := strings.Index(msg[i:], ":"); j >= 0 {
				return "invalid value for flag " + strings.TrimPrefix(msg[i:i+j], " for flag ")
			}
		}
		return "invalid flag value"
	}
	return msg
}

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func skipBudget(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("skip-budget", stderr)
	baseline := fs.String("baseline", "", "the skip baseline (testdata/ci/skip-baseline.json)")
	platform := fs.String("platform", "", "the platform the suites ran on: "+strings.Join(ci.Platforms(), ", "))
	var reports multi
	fs.Var(&reports, "report", "SUITE=PATH: a suite's report ("+strings.Join(ci.Suites(), ", ")+"); repeatable")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	for _, r := range reports {
		if suite, path, _ := strings.Cut(r, "="); !slices.Contains(ci.Suites(), suite) || path == "" {
			fmt.Fprintf(stderr, "sgci skip-budget: --report wants SUITE=PATH with SUITE one of %s\n", strings.Join(ci.Suites(), ", "))
			return errUsage
		}
	}
	if len(reports) == 0 || *baseline == "" || !slices.Contains(ci.Platforms(), *platform) {
		fmt.Fprintf(stderr, "sgci skip-budget: give --baseline, --platform (one of %s) and at least one --report\n", strings.Join(ci.Platforms(), ", "))
		return errUsage
	}
	bf, err := os.Open(*baseline)
	if err != nil {
		return err
	}
	b, err := ci.LoadBaseline(bf)
	bf.Close()
	if err != nil {
		return err
	}
	failed := 0
	for _, r := range reports {
		suite, path, _ := strings.Cut(r, "=")
		res, err := ci.ReadReport(suite, path)
		problems := b.Check(suite, *platform, res)
		if err != nil {
			problems = []string{err.Error()}
		}
		state := "ok"
		if len(problems) > 0 {
			state = "FAIL"
			failed++
		}
		fmt.Fprintf(stdout, "%s %s on %s: %d tests, %d skipped\n", state, suite, *platform, res.Tests, res.Skipped())
		for _, p := range problems {
			fmt.Fprintf(stdout, "  %s\n", p)
		}
	}
	if failed > 0 {
		fmt.Fprintf(stdout, "skip budget: %d of %d suites fail; a skip that is meant to stay needs an entry with its reason in %s\n", failed, len(reports), filepath.ToSlash(*baseline))
		return errFailed
	}
	fmt.Fprintf(stdout, "skip budget: %d suites within the baseline on %s\n", len(reports), *platform)
	return nil
}

func scan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("scan", stderr)
	repo := fs.String("repo", ".", "the repository to scan")
	tree := fs.String("tree", disclosure.TreeIndex, "the tree to scan: index (what the next commit holds), none, or a revision")
	base := fs.String("base", "", "also scan every commit of BASE..HEAD (messages, identities, added files)")
	gitIdents := fs.Bool("git-idents", false, "also scan the author and committer identities of the next commit (git var)")
	asJSON := fs.Bool("json", false, "print each hit as a JSON line")
	var messages, canaryFiles multi
	fs.Var(&messages, "message", "a commit message file to scan; repeatable")
	fs.Var(&canaryFiles, "canaries", "a canary list (one SHA-256 per line, an optional id after it); repeatable")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	s := &disclosure.Scanner{Canaries: disclosure.Canaries{}}
	for _, file := range canaryFiles {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		c, err := disclosure.LoadCanaries(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(file), err)
		}
		for k, v := range c {
			s.Canaries[k] = v
		}
	}
	res, err := s.Scan(ctx, disclosure.Source{Repo: *repo, Tree: *tree, Base: *base, Messages: messages, GitIdents: *gitIdents})
	if err != nil {
		return err
	}
	for _, h := range res.Hits {
		if *asJSON {
			line, err := json.Marshal(h)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "%s\n", line)
			continue
		}
		fmt.Fprintf(stdout, "HIT %s\n", h)
	}
	summary := fmt.Sprintf("scan: %d files, %d commits, %d messages, %d identities, %d canaries: %d hits",
		res.Files, res.Commits, res.Messages, res.Identities, len(s.Canaries), len(res.Hits))
	if *asJSON {
		fmt.Fprintln(stderr, summary)
	} else {
		fmt.Fprintln(stdout, summary)
	}
	if len(res.Hits) > 0 {
		return errFailed
	}
	return nil
}

func rootGuard(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("root-guard", stderr)
	repo := fs.String("repo", ".", "the repository")
	root := fs.String("root", "", "the expected root commit (a full commit id); empty: any single root")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	got, err := ci.RootGuard(ctx, *repo, *root)
	if err != nil {
		fmt.Fprintf(stdout, "root guard: %v\n", err)
		return errFailed
	}
	if *root == "" {
		fmt.Fprintf(stdout, "root guard: a full clone with one root commit, %s (no expected root given)\n", got)
	} else {
		fmt.Fprintf(stdout, "root guard: a full clone whose one root commit is the expected %s\n", got)
	}
	return nil
}

func dco(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("dco", stderr)
	repo := fs.String("repo", ".", "the repository")
	base := fs.String("base", "", "check every commit of BASE..HEAD (required)")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	if *base == "" {
		fmt.Fprintln(stderr, "sgci dco: --base is required")
		return errUsage
	}
	commits, problems, err := ci.DCO(ctx, *repo, *base)
	if err != nil {
		return err
	}
	for _, p := range problems {
		fmt.Fprintf(stdout, "dco: %s\n", p)
	}
	if len(problems) > 0 {
		fmt.Fprintf(stdout, "dco: %d of %d commits are not signed off by their author\n", len(problems), len(commits))
		return errFailed
	}
	fmt.Fprintf(stdout, "dco: %d commits, each signed off by its author\n", len(commits))
	return nil
}

func licenses(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("licenses", stderr)
	dir := fs.String("dir", ".", "the module directory")
	var pkgs multi
	fs.Var(&pkgs, "pkg", "a package pattern whose linked modules are checked (default ./cmd/signalgate); repeatable")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	checked, err := checkLinked(ctx, *dir, pkgs)
	if err != nil {
		return err
	}
	if err := reportLicenses(checked, stdout); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "licenses: %d modules linked by %s on %d targets, each under one of %s\n", len(checked), strings.Join(defaultPkgs(pkgs), " "), len(ci.ReleaseTargets()), strings.Join(ci.AllowedLicenses(), ", "))
	return nil
}

// defaultPkgs is pkgs, or the binary's main package when none is given.
func defaultPkgs(pkgs multi) multi {
	if len(pkgs) == 0 {
		return multi{"./cmd/signalgate"}
	}
	return pkgs
}

// checkLinked lists the modules pkgs link on the release targets and
// checks their licences.
func checkLinked(ctx context.Context, dir string, pkgs multi) ([]ci.ModuleLicenses, error) {
	mods, err := ci.LinkedModules(ctx, dir, defaultPkgs(pkgs), ci.ReleaseTargets())
	if err != nil {
		return nil, err
	}
	return ci.CheckLicenses(mods)
}

// reportLicenses prints one line per module (and its problems), and
// errFailed when any module fails.
func reportLicenses(checked []ci.ModuleLicenses, stdout io.Writer) error {
	failed := 0
	for _, ml := range checked {
		m := ml.Module
		state := "ok  "
		if len(ml.Problems) > 0 {
			state = "FAIL"
			failed++
		}
		fmt.Fprintf(stdout, "%s %s %s  %s  (%s)\n", state, m.Path, m.Version, strings.Join(ml.IDs(), ", "), strings.Join(m.LicenseFiles, ", "))
		for _, p := range ml.Problems {
			fmt.Fprintf(stdout, "     %s\n", p)
		}
		for _, f := range sortedKeys(m.Excluded) {
			fmt.Fprintf(stdout, "     not read: %s: %s\n", f, m.Excluded[f])
		}
	}
	if failed > 0 {
		fmt.Fprintf(stdout, "licenses: %d of %d modules fail (allowed: %s)\n", failed, len(checked), strings.Join(ci.AllowedLicenses(), ", "))
		return errFailed
	}
	return nil
}

// notices checks the licences as `licenses` does and writes the notices
// file: to --out (replaced as a whole, its directory made when missing), or
// to stdout. A failing licence check prints the licence report and writes
// nothing.
func notices(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("notices", stderr)
	dir := fs.String("dir", ".", "the module directory")
	collector := fs.String("collector", "", "the browser collector's notices (default: "+ci.CollectorNotices+" under --dir)")
	out := fs.String("out", "", "the file to write (default: stdout)")
	var pkgs multi
	fs.Var(&pkgs, "pkg", "a package pattern whose linked modules are listed (default ./cmd/signalgate); repeatable")
	if err := parse(fs, args, stderr); err != nil {
		return err
	}
	if *collector == "" {
		*collector = filepath.Join(*dir, filepath.FromSlash(ci.CollectorNotices))
	}
	checked, err := checkLinked(ctx, *dir, pkgs)
	if err != nil {
		return err
	}
	report := stdout
	if *out == "" {
		report = stderr
	}
	var failures bytes.Buffer
	if err := reportLicenses(checked, &failures); err != nil {
		report.Write(failures.Bytes())
		fmt.Fprintln(report, "notices: nothing written")
		return err
	}
	col, err := os.ReadFile(*collector)
	if err != nil {
		return fmt.Errorf("the collector's notices: %w", err)
	}
	var b bytes.Buffer
	if err := ci.WriteNotices(&b, checked, ci.ReleaseTargets(), col); err != nil {
		return err
	}
	if *out == "" {
		_, err := stdout.Write(b.Bytes())
		return err
	}
	if err := writeFileAtomic(*out, b.Bytes()); err != nil {
		return err
	}
	fmt.Fprintf(report, "notices: %d modules (the standard library included) and the collector's vendored code: wrote %s (%d bytes)\n", len(checked), filepath.ToSlash(*out), b.Len())
	return nil
}

// writeFileAtomic replaces path with data through a temporary file in the
// same directory, so a failed run leaves the old file or none.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr == nil {
		werr = os.Chmod(tmp, 0o644)
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		os.Remove(tmp)
	}
	return werr
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

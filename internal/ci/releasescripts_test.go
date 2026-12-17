package ci

import (
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/SignalGate/signalgate/internal/release"
)

// fakeCommand stands in for npm and gh: it records each call as a line
// "call <name>", then "userconfig <NPM_CONFIG_USERCONFIG>", whether the
// user npmrc it names holds a reference to NPM_TOKEN or the token itself,
// then one "arg <value>" line per argument. It never prints a value.
const fakeCommand = `#!/bin/sh
{
  printf 'call %s\n' "${0##*/}"
  printf 'userconfig %s\n' "${NPM_CONFIG_USERCONFIG-}"
  if [ -n "${NPM_CONFIG_USERCONFIG-}" ]; then
    if [ -n "${NPM_TOKEN-}" ] && grep -qF -- "$NPM_TOKEN" "$NPM_CONFIG_USERCONFIG"; then
      printf 'npmrc holds-the-token\n'
    elif [ "$(cat "$NPM_CONFIG_USERCONFIG")" = '//registry.npmjs.org/:_authToken=${NPM_TOKEN}' ]; then
      printf 'npmrc names-NPM_TOKEN\n'
    else
      printf 'npmrc other\n'
    fi
  fi
  for a in "$@"; do printf 'arg %s\n' "$a"; done
} >> "$SG_TEST_CALLS"
`

// releaseCall is one recorded npm or gh call.
type releaseCall struct {
	name, userconfig, npmrc string
	args                    []string
}

// releaseRun is what the release workflow's version-dependent scripts do
// for one version: the npm job's publish step, the image job's tags step
// and the github-release job's release step.
type releaseRun struct {
	npm, gh   []releaseCall
	imageTags string
}

// runReleaseScripts runs those three steps of the release workflow in
// fsys as GitHub runs a run script without a shell key (bash -e), with
// the step's env, whose expressions get the values of a v<version> tag
// and the given NPM_TOKEN, and with npm and gh replaced by fakeCommand.
func runReleaseScripts(t *testing.T, fsys fs.FS, version, npmToken string) releaseRun {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("the release scripts run in bash, which is not installed: %v", err)
	}
	p, err := parseWorkflow(fsys, ReleaseWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	expressions := map[string]string{
		"${{ needs.parity.outputs.version }}": version,
		"${{ github.ref_name }}":              "v" + version,
		"${{ github.token }}":                 "",
		"${{ secrets.NPM_TOKEN }}":            npmToken,
	}
	step := func(job string, match func(wfStep) bool) wfStep {
		t.Helper()
		j := p.job(job)
		if j == nil {
			t.Fatalf("no %s job", job)
		}
		for _, s := range j.Steps {
			if match(s) {
				return s
			}
		}
		t.Fatalf("the %s job has no such step", job)
		return wfStep{}
	}
	tmp := t.TempDir()
	bin, runnerTemp, work := filepath.Join(tmp, "bin"), filepath.Join(tmp, "runner"), filepath.Join(tmp, "work")
	for _, d := range []string{bin, runnerTemp, work} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"npm", "gh"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(fakeCommand), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	calls, output := filepath.Join(tmp, "calls"), filepath.Join(tmp, "output")
	run := func(name string, s wfStep) {
		t.Helper()
		script := filepath.Join(tmp, name+".sh")
		if err := os.WriteFile(script, []byte(s.Run), 0o644); err != nil {
			t.Fatal(err)
		}
		env := []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
			"HOME=" + tmp, "LC_ALL=C", "RUNNER_TEMP=" + runnerTemp, "GITHUB_OUTPUT=" + output, "SG_TEST_CALLS=" + calls,
		}
		for k, v := range s.Env {
			value, ok := expressions[v]
			if !ok {
				t.Fatalf("the %s step's env %s is %q, which this test gives no value", name, k, v)
			}
			env = append(env, k+"="+value)
		}
		cmd := exec.Command(bash, "--noprofile", "--norc", "-e", script)
		cmd.Dir, cmd.Env = work, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the %s step at %s: %v\n%s", name, version, err, out)
		}
	}
	run("npm", step("npm", func(s wfStep) bool { return strings.Contains(s.Run, "npm publish") }))
	run("image-tags", step("image", func(s wfStep) bool { return s.ID == "tags" }))
	run("github-release", step("github-release", func(s wfStep) bool { return strings.Contains(s.Run, "gh release create") }))

	var r releaseRun
	data, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	var cur *releaseCall
	flush := func() {
		if cur == nil {
			return
		}
		if cur.name == "npm" {
			r.npm = append(r.npm, *cur)
		} else {
			r.gh = append(r.gh, *cur)
		}
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		key, value, _ := strings.Cut(line, " ")
		switch key {
		case "call":
			flush()
			cur = &releaseCall{name: value}
		case "userconfig":
			cur.userconfig = value
		case "npmrc":
			cur.npmrc = value
		case "arg":
			cur.args = append(cur.args, value)
		default:
			t.Fatalf("a recorded call has the line kind %q", key)
		}
	}
	flush()
	out, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "tags="); ok {
			r.imageTags = v
		}
	}
	return r
}

// flagValue is the value after a flag in args, and how often the flag is
// there.
func flagValue(args []string, flag string) (string, int) {
	value, n := "", 0
	for i, a := range args {
		if a == flag {
			n++
			if i+1 < len(args) {
				value = args[i+1]
			}
		}
	}
	return value, n
}

// releaseRunProblems checks a releaseRun for a version: both npm tarballs
// are published as packed, a pre-release under the dist-tag next and a
// final release with no --tag, under npm's default latest (an explicit
// --tag latest would skip npm's refusal to move latest back to a lower
// version); the image gets X.Y.Z, plus X.Y and latest for a final release
// only; the GitHub Release is a pre-release exactly when the version is
// one. With a token, npm reads it through a user npmrc that names
// NPM_TOKEN; without one, through no npmrc of the job's.
func releaseRunProblems(r releaseRun, version string, withToken bool) []string {
	var probs []string
	pre := strings.Contains(version, "-")
	var published []string
	for _, c := range r.npm {
		if len(c.args) < 2 || c.args[0] != "publish" {
			probs = append(probs, "npm is called with "+strings.Join(c.args, " ")+", not npm publish")
			continue
		}
		published = append(published, c.args[1])
		switch tag, n := flagValue(c.args, "--tag"); {
		case pre && n == 0:
			probs = append(probs, "npm publish "+c.args[1]+" of a pre-release has no --tag, so npm refuses it (or an older npm makes it latest)")
		case pre && (n > 1 || tag != "next"):
			probs = append(probs, "npm publish "+c.args[1]+" publishes a pre-release under the dist-tag "+tag+", want next")
		case !pre && n > 0:
			probs = append(probs, "npm publish "+c.args[1]+" of a final release passes --tag "+tag+"; it takes npm's default, latest, so npm still refuses to move latest back to a lower version")
		}
		for _, f := range []string{"--provenance", "--ignore-scripts"} {
			if !slices.Contains(c.args, f) {
				probs = append(probs, "npm publish "+c.args[1]+" lacks "+f)
			}
		}
		switch {
		case withToken && c.npmrc == "holds-the-token":
			probs = append(probs, "npm publish "+c.args[1]+" reads a user npmrc that holds the token's value; it must name ${NPM_TOKEN}")
		case withToken && c.npmrc != "names-NPM_TOKEN":
			probs = append(probs, "npm publish "+c.args[1]+" does not read the token through a user npmrc that names ${NPM_TOKEN}")
		case !withToken && c.userconfig != "":
			probs = append(probs, "npm publish "+c.args[1]+" reads a user npmrc of the job's without a token")
		}
	}
	want := []string{
		"bin/packages/npm/signalgate-oss-browser-" + version + ".tgz",
		"bin/packages/npm/signalgate-oss-node-" + version + ".tgz",
	}
	if !slices.Equal(published, want) {
		probs = append(probs, "npm publishes "+strings.Join(published, ", ")+", want "+strings.Join(want, ", "))
	}

	image := release.ImageRepository + ":"
	wantImage := image + version
	if !pre {
		minor := strings.Join(strings.SplitN(version, ".", 3)[:2], ".")
		wantImage += "," + image + minor + "," + image + "latest"
	}
	if r.imageTags != wantImage {
		probs = append(probs, "the image tags are "+r.imageTags+", want "+wantImage)
	}

	if len(r.gh) != 1 || len(r.gh[0].args) < 3 || r.gh[0].args[0] != "release" || r.gh[0].args[1] != "create" || r.gh[0].args[2] != "v"+version {
		probs = append(probs, "gh is not called once as gh release create v"+version)
	} else if got := slices.Contains(r.gh[0].args, "--prerelease"); got != pre {
		if pre {
			probs = append(probs, "gh release create of a pre-release lacks --prerelease")
		} else {
			probs = append(probs, "gh release create of a final release passes --prerelease")
		}
	}
	return probs
}

// TestReleaseWorkflow_PreReleases runs the release workflow's npm
// publish, image tags and GitHub Release scripts, with stand-ins for npm
// and gh, for pre-releases and final releases: a release candidate is
// published to npm under next, pushes no X.Y or latest image tag and is a
// GitHub pre-release; a final release takes latest everywhere (on npm as
// npm's default, with no --tag). A token reaches npm through a user npmrc
// that names it and never holds it. Each mutation of the scripts fails
// with its own message.
func TestReleaseWorkflow_PreReleases(t *testing.T) {
	base := repoFS(t, workflowFiles...)
	token := make([]byte, 24)
	if _, err := rand.Read(token); err != nil {
		t.Fatal(err)
	}
	probe := hex.EncodeToString(token)
	runs := []struct {
		version   string
		withToken bool
	}{{"0.2.0-rc.1", false}, {"0.2.0", false}, {"1.0.0-beta", true}, {"0.1.1", true}}
	for _, c := range runs {
		tok := ""
		if c.withToken {
			tok = probe
		}
		if probs := releaseRunProblems(runReleaseScripts(t, base, c.version, tok), c.version, c.withToken); len(probs) > 0 {
			t.Errorf("v%s (token %v):\n%s", c.version, c.withToken, strings.Join(probs, "\n"))
		}
	}

	replaceAll := func(t *testing.T, old, new string) fstest.MapFS {
		t.Helper()
		out := fstest.MapFS{}
		for k, v := range base {
			out[k] = v
		}
		data := string(base[ReleaseWorkflow].Data)
		if !strings.Contains(data, old) {
			t.Fatalf("%s does not hold %q", ReleaseWorkflow, old)
		}
		out[ReleaseWorkflow] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(data, old, new))}
		return out
	}
	mutations := []struct {
		name, old, new, version string
		withToken               bool
		want                    string
	}{
		{"npm publish without a dist-tag", ` ${dist_tag:+--tag "$dist_tag"}`, "", "0.2.0-rc.1", false, "of a pre-release has no --tag"},
		{"a pre-release under latest", "*-*) dist_tag=next ;;", "*-*) dist_tag=latest ;;", "0.2.0-rc.1", false, "publishes a pre-release under the dist-tag latest, want next"},
		{"a final release under an explicit latest", "dist_tag=\"\"\n", "dist_tag=latest\n", "0.2.0", false, "of a final release passes --tag latest"},
		{"a pre-release moves latest", `*-*) tags="${image}:${VERSION}" ;;`, `*-*) tags="${image}:${VERSION},${image}:latest" ;;`, "0.2.0-rc.1", false, "the image tags are " + release.ImageRepository + ":0.2.0-rc.1," + release.ImageRepository + ":latest"},
		{"a final release without latest", `,${image}:latest" ;;`, `" ;;`, "0.2.0", false, "the image tags are " + release.ImageRepository + ":0.2.0," + release.ImageRepository + ":0.2, want"},
		{"a pre-release as a full release", " $prerelease", "", "0.2.0-rc.1", false, "lacks --prerelease"},
		{"the token written into the npmrc", `echo '//registry.npmjs.org/:_authToken=${NPM_TOKEN}'`, `echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}"`, "0.2.0", true, "holds the token's value"},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			tok := ""
			if m.withToken {
				tok = probe
			}
			probs := releaseRunProblems(runReleaseScripts(t, replaceAll(t, m.old, m.new), m.version, tok), m.version, m.withToken)
			if !holds(probs, m.want) {
				t.Errorf("the check gives %q, want a problem holding %q", probs, m.want)
			}
		})
	}
}

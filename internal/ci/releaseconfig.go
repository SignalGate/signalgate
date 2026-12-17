package ci

import (
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// GoReleaserConfig is the GoReleaser configuration of the release
// binaries.
const GoReleaserConfig = ".goreleaser.yaml"

// The GoReleaser settings the release lint pins.
const (
	// ReleaseLdflags stamp the tag's version into the binary and strip it.
	ReleaseLdflags = "-s -w -X main.version={{ .Version }}"
	// ReleaseDist is where GoReleaser writes, under the gitignored bin/.
	ReleaseDist = "bin/goreleaser"
	// ReleaseNotices is the THIRD_PARTY_NOTICES a before hook writes for
	// the archives.
	ReleaseNotices = "bin/THIRD_PARTY_NOTICES"
)

// releaseHooks are the before hooks, in order: the collector, the
// previous-minor slot, the notices and the collector asset.
var releaseHooks = []string{
	"make collector",
	`make fill-previous VERSION={{ .Version }} PREVIOUS_TARBALL={{ index .Env "PREVIOUS_TARBALL" }}`,
	"make notices NOTICES=" + ReleaseNotices,
	"make release-asset VERSION={{ .Version }}",
}

// archivedLegalFiles are the base names every archive carries.
var archivedLegalFiles = []string{"LICENSE", "NOTICE", NoticesFile}

type goreleaser struct {
	Version     int    `yaml:"version"`
	ProjectName string `yaml:"project_name"`
	Dist        string `yaml:"dist"`
	Git         struct {
		IgnoreTags []string `yaml:"ignore_tags"`
	} `yaml:"git"`
	Before struct {
		Hooks []string `yaml:"hooks"`
	} `yaml:"before"`
	Builds []struct {
		ID           string   `yaml:"id"`
		Main         string   `yaml:"main"`
		Binary       string   `yaml:"binary"`
		Env          []string `yaml:"env"`
		Flags        []string `yaml:"flags"`
		Ldflags      []string `yaml:"ldflags"`
		Goos         []string `yaml:"goos"`
		Goarch       []string `yaml:"goarch"`
		ModTimestamp string   `yaml:"mod_timestamp"`
	} `yaml:"builds"`
	Archives []struct {
		ID              string   `yaml:"id"`
		Formats         []string `yaml:"formats"`
		FormatOverrides []struct {
			Goos    string   `yaml:"goos"`
			Formats []string `yaml:"formats"`
		} `yaml:"format_overrides"`
		NameTemplate string        `yaml:"name_template"`
		Files        []archiveFile `yaml:"files"`
	} `yaml:"archives"`
	Checksum struct {
		NameTemplate string `yaml:"name_template"`
		Algorithm    string `yaml:"algorithm"`
	} `yaml:"checksum"`
	Changelog struct {
		Disable bool `yaml:"disable"`
	} `yaml:"changelog"`
	Release struct {
		Disable bool `yaml:"disable"`
	} `yaml:"release"`
}

// archiveFile is a files entry of an archive: a path, or {src, strip_parent}.
type archiveFile struct {
	Src         string
	StripParent bool
}

func (f *archiveFile) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		f.Src = n.Value
		return nil
	}
	var m struct {
		Src         string `yaml:"src"`
		StripParent bool   `yaml:"strip_parent"`
	}
	if err := n.Decode(&m); err != nil {
		return err
	}
	f.Src, f.StripParent = m.Src, m.StripParent
	return nil
}

// decodeStrict decodes YAML into v, refusing a key v does not name.
func decodeStrict(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// LintGoReleaser checks the GoReleaser configuration of the repository at
// fsys and returns its problems: GoReleaser v2; one build of ./cmd/signalgate
// for exactly the release targets (ReleaseTargets) with CGO_ENABLED=0,
// -trimpath and ReleaseLdflags; the Go client's tags ignored; the before
// hooks of the collector, the previous-minor slot, the notices and the
// collector asset, in that order, each a make target the Makefile has;
// archives holding LICENSE, NOTICE and THIRD_PARTY_NOTICES, each a file of
// the tree or the output of a hook; checksums; and no GoReleaser publish
// (release.yml publishes). A key the lint does not know is refused.
func LintGoReleaser(fsys fs.FS) []string {
	var probs []string
	add := func(format string, a ...any) { probs = append(probs, GoReleaserConfig+": "+fmt.Sprintf(format, a...)) }
	data, err := fs.ReadFile(fsys, GoReleaserConfig)
	if err != nil {
		return []string{GoReleaserConfig + ": " + err.Error()}
	}
	var c goreleaser
	if err := decodeStrict(data, &c); err != nil {
		return []string{GoReleaserConfig + ": " + err.Error()}
	}
	if c.Version != 2 {
		add("version is %d, want 2 (GoReleaser v2)", c.Version)
	}
	if c.ProjectName != "signalgate" {
		add("project_name is %q, want signalgate", c.ProjectName)
	}
	if c.Dist != ReleaseDist {
		add("dist is %q, want %s (gitignored; dist/ is the collector build's name)", c.Dist, ReleaseDist)
	}
	if !slices.ContainsFunc(c.Git.IgnoreTags, func(s string) bool { return strings.HasPrefix(s, "clients/go/") }) {
		add("git.ignore_tags does not ignore the Go client's clients/go/v* tags")
	}
	if !slices.Equal(c.Before.Hooks, releaseHooks) {
		add("before.hooks are %q, want %q", c.Before.Hooks, releaseHooks)
	}
	targets, err := makefileTargets(fsys)
	if err != nil {
		add("%v", err)
	}
	for _, h := range c.Before.Hooks {
		if t, ok := makeTarget(h); ok && targets != nil && !targets[t] {
			add("the before hook %q runs make %s, which the Makefile does not have", h, t)
		}
	}
	if len(c.Builds) != 1 {
		add("%d builds, want one (the signalgate binary)", len(c.Builds))
	} else {
		b := c.Builds[0]
		if b.Main != "./cmd/signalgate" || b.Binary != "signalgate" {
			add("the build is main %q, binary %q; want ./cmd/signalgate and signalgate", b.Main, b.Binary)
		}
		var got []string
		for _, goos := range b.Goos {
			for _, goarch := range b.Goarch {
				got = append(got, goos+"/"+goarch)
			}
		}
		var want []string
		for _, t := range ReleaseTargets() {
			want = append(want, t.GOOS+"/"+t.GOARCH)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			add("the build targets are %v, want the six release targets %v (the licence check and the notices cover those)", got, want)
		}
		cgo := 0
		for _, e := range b.Env {
			if strings.HasPrefix(e, "CGO_ENABLED=") {
				cgo++
				if e != "CGO_ENABLED=0" {
					add("the build sets %s, want CGO_ENABLED=0 (a static binary)", e)
				}
			}
		}
		if cgo != 1 {
			add("the build sets CGO_ENABLED %d times, want CGO_ENABLED=0 once", cgo)
		}
		if !slices.Contains(b.Flags, "-trimpath") {
			add("the build flags %q lack -trimpath", b.Flags)
		}
		if !slices.Equal(b.Ldflags, []string{ReleaseLdflags}) {
			add("the build ldflags are %q, want %q", b.Ldflags, ReleaseLdflags)
		}
	}
	outputs := hookOutputs(c.Before.Hooks)
	if len(c.Archives) == 0 {
		add("no archive")
	}
	for i, a := range c.Archives {
		var names []string
		for _, f := range a.Files {
			if strings.ContainsAny(f.Src, "*?[{") {
				add("archive %d: the file %q is a pattern; name each file", i, f.Src)
				continue
			}
			clean := path.Clean(f.Src)
			if _, err := fs.Stat(fsys, clean); err != nil && !outputs[clean] {
				add("archive %d: %s is neither a file of the tree nor written by a before hook", i, f.Src)
			}
			if path.Dir(clean) != "." && !f.StripParent {
				add("archive %d: %s keeps its directory in the archive; set strip_parent", i, f.Src)
			}
			names = append(names, path.Base(clean))
		}
		for _, want := range archivedLegalFiles {
			if !slices.Contains(names, want) {
				add("archive %d does not carry %s", i, want)
			}
		}
	}
	if c.Checksum.Algorithm != "sha256" || c.Checksum.NameTemplate == "" {
		add("checksum is %+v, want a sha256 checksums file", c.Checksum)
	}
	if !c.Release.Disable {
		add("release.disable is false: GoReleaser must not publish; the release workflow attaches its archives")
	}
	return probs
}

// hookOutputs are the files the before hooks write that an archive may
// carry: the NOTICES of make notices.
func hookOutputs(hooks []string) map[string]bool {
	out := map[string]bool{}
	for _, h := range hooks {
		if t, ok := makeTarget(h); ok && t == "notices" {
			for _, f := range strings.Fields(h) {
				if v, ok := strings.CutPrefix(f, "NOTICES="); ok {
					out[path.Clean(v)] = true
				}
			}
		}
	}
	return out
}

// makeTarget returns the first target of a make command line ("make -s x
// V=1" gives x).
func makeTarget(cmd string) (string, bool) {
	f := strings.Fields(cmd)
	if len(f) == 0 || f[0] != "make" {
		return "", false
	}
	for _, a := range f[1:] {
		switch {
		case strings.HasPrefix(a, "-"):
			if a == "-C" || a == "-f" {
				return "", false
			}
		case strings.Contains(a, "="):
		default:
			return a, true
		}
	}
	return "", false
}

var makeRule = regexp.MustCompile(`(?m)^([A-Za-z0-9][A-Za-z0-9_.-]*)[ \t]*:(?:[^=]|$)`)

// makefileTargets returns the rule targets of the repository's Makefile.
func makefileTargets(fsys fs.FS) (map[string]bool, error) {
	data, err := fs.ReadFile(fsys, "Makefile")
	if err != nil {
		return nil, fmt.Errorf("Makefile: %w", err)
	}
	out := map[string]bool{}
	for _, m := range makeRule.FindAllStringSubmatch(string(data), -1) {
		if !strings.HasPrefix(m[1], ".") {
			out[m[1]] = true
		}
	}
	return out, nil
}

// ReleaseBinaryCheck is the release workflow's check of the linux/amd64
// binary GoReleaser built: it embeds the collector and reports the tag's
// version.
const ReleaseBinaryCheck = ReleaseDist + "/signalgate_linux_amd64_v1/signalgate version --require-collector"

// releaseAssets are what the GitHub Release carries beside the archives,
// as the release workflow's last job names them.
var releaseAssets = []string{
	`"bin/release-files/goreleaser/signalgate_${VERSION}_checksums.txt"`,
	"compose.yml",
	`"bin/release-files/release/collector-${VERSION}.js"`,
	`"bin/release-files/release/collector-${VERSION}.js.sha384"`,
}

// releasePackages are the artifacts the binaries job builds for the
// publish jobs, by name: what it uploads, the job that publishes them and
// where that job downloads them.
var releasePackages = map[string]struct{ upload, job, download string }{
	"npm-packages":   {"bin/packages/npm/*.tgz", "npm", "bin/packages/npm"},
	"python-dists":   {"bin/packages/python/*", "pypi", "bin/packages/python"},
	"maven-files":    {"bin/packages/maven/*", "maven", "bin/packages/maven"},
	"nuget-packages": {"bin/packages/nuget/*.nupkg", "nuget", "bin/packages/nuget"},
}

// MavenCentralEnv are the variables the maven job's publish step gives
// scripts/maven-central.sh: the signing key, its passphrase and its id, and
// the Central Portal user token.
var MavenCentralEnv = []string{"MAVEN_GPG_PRIVATE_KEY", "MAVEN_GPG_PASSPHRASE", "MAVEN_GPG_KEY_ID", "MAVEN_CENTRAL_USERNAME", "MAVEN_CENTRAL_PASSWORD"}

// The release's other publishes, as the jobs write them: the maven job
// runs MavenCentralScript on the files it downloaded, the nuget job pushes
// the package it downloaded to nuget.org with the key its NuGet/login step
// returns, and the php-mirror job runs PHPMirrorScript on the mirror with
// a token scoped to that repository alone.
const (
	mavenPublish = "sh " + MavenCentralScript + ` "$VERSION" bin/packages/maven `
	nugetPush    = `dotnet nuget push "bin/packages/nuget/SignalGate.Oss.${VERSION}.nupkg" --api-key "$NUGET_API_KEY" --source https://api.nuget.org/v3/index.json`
	mirrorPush   = "sh " + PHPMirrorScript + " https://github.com/" + PHPMirrorRepository + `.git "$VERSION"`
)

// npmTarballs are the tarballs the npm job publishes, one per package, as
// make release-packages names them.
var npmTarballs = []string{
	`"bin/packages/npm/signalgate-oss-browser-${VERSION}.tgz"`,
	`"bin/packages/npm/signalgate-oss-node-${VERSION}.tgz"`,
}

// NpmDistTag is how the npm job picks the dist-tag both packages are
// published under, before it publishes them: next for a pre-release (a
// version holding a '-'), none for a final release. npm refuses a
// pre-release without --tag, and an npm without that check would make the
// release candidate latest, what a plain install takes. A final release
// takes npm's default, latest, as the image moves latest only for a final
// release; passing no --tag keeps npm's refusal to move latest back to a
// version below the highest one published (an explicit --tag latest
// would skip it).
const NpmDistTag = "dist_tag=\"\"\ncase \"$VERSION\" in *-*) dist_tag=next ;; esac\n"

// npmDistTagFlag is what each npm publish ends with: --tag next for a
// pre-release, nothing for a final release.
const npmDistTagFlag = ` ${dist_tag:+--tag "$dist_tag"}`

// lintNpmDistTag checks that the npm job publishes each tarball with the
// dist-tag NpmDistTag picks.
func lintNpmDistTag(j *wfJob, add func(string, ...any)) {
	for _, tarball := range npmTarballs {
		found := false
		for _, s := range j.Steps {
			for _, cmd := range shellCommands(s.Run) {
				if !strings.HasPrefix(cmd, "npm publish "+tarball) {
					continue
				}
				found = true
				if !strings.Contains(cmd, npmDistTagFlag) {
					add("the npm job publishes %s without %s: npm refuses a pre-release without a dist-tag, and an npm that does not would make it latest", tarball, strings.TrimSpace(npmDistTagFlag))
				}
				switch i := strings.Index(s.Run, NpmDistTag); {
				case i < 0:
					add("the npm job publishes %s but does not pick the dist-tag from the version (next for a pre-release, npm's default for a final release): want %q before its npm publish", tarball, NpmDistTag)
				case i > strings.Index(s.Run, "npm publish"):
					add("the npm job publishes %s before it picks the dist-tag from the version", tarball)
				}
			}
		}
		if !found {
			add("the npm job does not publish %s", tarball)
		}
	}
}

// LintReleaseWorkflow checks what the release workflow does with
// GoReleaser's output and the packages: the binaries job runs GoReleaser
// with the release tag as GORELEASER_CURRENT_TAG, then the linux/amd64
// binary's `version --require-collector` against the tag's version, builds
// every package (make release-packages), and hands the archives, the
// checksums, the collector asset and the packages on; the npm, pypi, maven
// and nuget jobs publish the packages they download, as built, the npm job
// each tarball under the dist-tag NpmDistTag picks, the maven job through
// MavenCentralScript with every variable of MavenCentralEnv, the nuget job
// with the key of its NuGet/login step (lintNugetJob); the php-mirror job
// pushes clients/php with a token for the mirror alone (lintMirrorJob); the
// github-release job creates the release from the tag with the archives,
// the checksums, compose.yml and collector-X.Y.Z.js with its .sha384.
func LintReleaseWorkflow(fsys fs.FS) []string {
	p, err := parseWorkflow(fsys, ReleaseWorkflow)
	if err != nil {
		return []string{ReleaseWorkflow + ": " + err.Error()}
	}
	var probs []string
	add := func(format string, a ...any) { probs = append(probs, ReleaseWorkflow+": "+fmt.Sprintf(format, a...)) }
	if j := p.job("binaries"); j == nil {
		add("no binaries job")
	} else {
		var goreleaserTag, versionCheck, uploads, packages bool
		handedOn := map[string]bool{}
		for _, s := range j.Steps {
			action := actionOf(s.Uses)
			switch {
			case action == "goreleaser/goreleaser-action":
				goreleaserTag = s.Env["GORELEASER_CURRENT_TAG"] == "${{ github.ref_name }}" && s.with("args") == "release --clean"
			case action == "actions/upload-artifact":
				p := s.with("path")
				if s.with("name") == "release-files" {
					uploads = strings.Contains(p, ReleaseDist+"/*.tar.gz") && strings.Contains(p, ReleaseDist+"/*.zip") &&
						strings.Contains(p, ReleaseDist+"/*_checksums.txt") && strings.Contains(p, "bin/release/collector-*")
				}
				if want, ok := releasePackages[s.with("name")]; ok && p == want.upload {
					handedOn[s.with("name")] = true
				}
			case strings.Contains(s.Run, ReleaseBinaryCheck) && strings.Contains(s.Run, `= "$VERSION"`):
				versionCheck = goreleaserTag
			case runsMake(&wfJob{Steps: []wfStep{s}}, "make release-packages"):
				packages = true
			}
		}
		if !goreleaserTag {
			add("the binaries job does not run GoReleaser (release --clean) with GORELEASER_CURRENT_TAG set to the release tag")
		}
		if !versionCheck {
			add("the binaries job does not run %q against the tag's version after GoReleaser", ReleaseBinaryCheck)
		}
		if !uploads {
			add("the binaries job does not hand on the archives, the checksums and the collector asset")
		}
		if !packages {
			add("the binaries job does not build the packages (make release-packages)")
		}
		for _, name := range slices.Sorted(maps.Keys(releasePackages)) {
			if !handedOn[name] {
				add("the binaries job does not hand on %s as the artifact %s", releasePackages[name].upload, name)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(releasePackages)) {
		want := releasePackages[name]
		j := p.job(want.job)
		if j == nil {
			add("no %s job", want.job)
			continue
		}
		downloaded, published := false, false
		for _, s := range j.Steps {
			action := actionOf(s.Uses)
			switch {
			case action == "actions/download-artifact" && s.with("name") == name && s.with("path") == want.download:
				downloaded = true
			case action == "pypa/gh-action-pypi-publish":
				published = downloaded && s.with("packages-dir") == want.download
			case strings.Contains(s.Run, "npm publish"):
				published = downloaded && strings.Contains(s.Run, "npm publish \""+want.download+"/")
			case strings.Contains(s.Run, MavenCentralScript):
				published = downloaded && strings.HasPrefix(strings.TrimSpace(s.Run), mavenPublish)
			case strings.Contains(s.Run, "nuget push"):
				published = downloaded && strings.HasPrefix(strings.TrimSpace(s.Run), nugetPush)
			}
		}
		if !published {
			add("the %s job does not publish the %s artifact the binaries job built (downloaded into %s)", want.job, name, want.download)
		}
		switch want.job {
		case "npm":
			lintNpmDistTag(j, add)
		case "maven":
			lintMavenJob(j, add)
		case "nuget":
			lintNugetJob(j, add)
		}
	}
	if j := p.job("php-mirror"); j == nil {
		add("no php-mirror job")
	} else {
		lintMirrorJob(j, add)
	}
	if j := p.job("github-release"); j == nil {
		add("no github-release job")
	} else {
		found := false
		for _, s := range j.Steps {
			if !strings.Contains(s.Run, `gh release create "$TAG" --verify-tag`) {
				continue
			}
			found = true
			for _, a := range append([]string{"bin/release-files/goreleaser/*.tar.gz", "bin/release-files/goreleaser/*.zip"}, releaseAssets...) {
				if !strings.Contains(s.Run, a) {
					add("the GitHub Release does not carry %s", a)
				}
			}
		}
		if !found {
			add(`the github-release job does not run gh release create "$TAG" --verify-tag`)
		}
	}
	return probs
}

// lintMavenJob checks the maven job's publish step: it gives the script
// every variable of MavenCentralEnv.
func lintMavenJob(j *wfJob, add func(string, ...any)) {
	for _, s := range j.Steps {
		if !strings.Contains(s.Run, MavenCentralScript) {
			continue
		}
		for _, v := range MavenCentralEnv {
			if s.Env[v] == "" {
				add("the maven job runs %s without %s in its env", MavenCentralScript, v)
			}
		}
	}
}

// stepOutput is the expression of a step's output.
func stepOutput(id, name string) string { return "${{ steps." + id + ".outputs." + name + " }}" }

// lintNugetJob checks the nuget job: it may request an OIDC token, and it
// pushes with the short-lived key of its NuGet/login step (trusted
// publishing), never a stored API key.
func lintNugetJob(j *wfJob, add func(string, ...any)) {
	if !grants(j.Permissions, "id-token") {
		add("the nuget job does not grant id-token: write, which NuGet/login's trusted publishing needs")
	}
	login := ""
	for _, s := range j.Steps {
		if actionOf(s.Uses) == "nuget/login" {
			login = s.ID
		}
	}
	for _, s := range j.Steps {
		if strings.Contains(s.Run, "nuget push") && (login == "" || s.Env["NUGET_API_KEY"] != stepOutput(login, "NUGET_API_KEY")) {
			add("the nuget job pushes without the key of a NuGet/login step that has an id (NUGET_API_KEY: %s)", stepOutput("<id>", "NUGET_API_KEY"))
		}
	}
}

// lintMirrorJob checks the php-mirror job: it checks out the whole history
// (the mirror's history is clients/php's own), takes the release app's
// token for the mirror repository alone, and runs PHPMirrorScript on the
// mirror with that token.
func lintMirrorJob(j *wfJob, add func(string, ...any)) {
	owner, repo, _ := strings.Cut(PHPMirrorRepository, "/")
	token, pushed := "", false
	for _, s := range j.Steps {
		switch {
		case actionOf(s.Uses) == "actions/checkout" && s.with("fetch-depth") != "0":
			add("the php-mirror job checks out a shallow clone; the split needs fetch-depth: 0")
		case actionOf(s.Uses) == "actions/create-github-app-token":
			if s.with("owner") != owner || s.with("repositories") != repo || s.with("permission-contents") != "write" {
				add("the php-mirror job's app token is not scoped to %s alone with contents: write (owner %q, repositories %q)", PHPMirrorRepository, s.with("owner"), s.with("repositories"))
			}
			token = s.ID
		case strings.Contains(s.Run, PHPMirrorScript):
			pushed = strings.TrimSpace(s.Run) == mirrorPush && token != "" && s.Env["PHP_MIRROR_TOKEN"] == stepOutput(token, "token")
		}
	}
	if !pushed {
		add("the php-mirror job does not run %q with PHP_MIRROR_TOKEN set to the mirror-scoped app token", mirrorPush)
	}
}

// LintReleaseConfig is the release-config lint: LintGoReleaser and
// LintReleaseWorkflow.
func LintReleaseConfig(fsys fs.FS) []string {
	return append(LintGoReleaser(fsys), LintReleaseWorkflow(fsys)...)
}

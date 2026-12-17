package ci

import (
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// workflowFiles are the files the workflow lints read.
var workflowFiles = []string{CIWorkflow, SmokeWorkflow, ReleaseWorkflow, "clients/python/pyproject.toml", JavaPOM, PHPComposer, DotnetGlobalJSON, GoReleaserConfig, MavenCentralScript, PHPMirrorScript}

// mutateNth is mutate on the n-th (1-based) occurrence of old.
func mutateNth(t *testing.T, fsys fstest.MapFS, path, old, new string, n int) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	for k, v := range fsys {
		out[k] = v
	}
	data := string(fsys[path].Data)
	idx := -1
	for i, from := 0, 0; i < n; i++ {
		j := strings.Index(data[from:], old)
		if j < 0 {
			t.Fatalf("%s holds %q fewer than %d times", path, old, n)
		}
		idx = from + j
		from = idx + len(old)
	}
	out[path] = &fstest.MapFile{Data: []byte(data[:idx] + new + data[idx+len(old):])}
	return out
}

// stepIn returns the first step of job in file that uses action.
func stepIn(t *testing.T, fsys fs.FS, file, job, action string) wfStep {
	t.Helper()
	p, err := parseWorkflow(fsys, file)
	if err != nil {
		t.Fatal(err)
	}
	if j := p.job(job); j != nil {
		for _, s := range j.Steps {
			if a, _, ok := strings.Cut(s.Uses, "@"); ok && a == action {
				return s
			}
		}
	}
	t.Fatalf("no step of job %s in %s uses %s", job, file, action)
	return wfStep{}
}

// nextPatch is the Go release after v (X.Y.Z+1), another exact release.
func nextPatch(t *testing.T, v string) string {
	t.Helper()
	i := strings.LastIndex(v, ".")
	n, err := strconv.Atoi(v[i+1:])
	if i < 0 || err != nil {
		t.Fatalf("%q is not a Go release X.Y.Z", v)
	}
	return v[:i+1] + strconv.Itoa(n+1)
}

// TestWorkflows: the repository's workflows pass the house rules, and its
// release configuration the release-config lint.
func TestWorkflows(t *testing.T) {
	fsys := os.DirFS(repoRoot(t))
	if probs := LintWorkflows(fsys); len(probs) > 0 {
		t.Errorf("the house rules fail:\n%s", strings.Join(probs, "\n"))
	}
	if probs := LintReleaseConfig(fsys); len(probs) > 0 {
		t.Errorf("the release-config lint fails:\n%s", strings.Join(probs, "\n"))
	}
}

// TestWorkflows_Mutations: a mutation of the workflows, or of a client
// manifest a matrix follows, fails each house rule with its own message.
func TestWorkflows_Mutations(t *testing.T) {
	base := repoFS(t, workflowFiles...)
	if probs := LintWorkflows(base); len(probs) > 0 {
		t.Fatalf("the unmutated copy fails: %q", probs)
	}
	// The Go release every Go setup names, and its input as the files write it.
	goRel := stepIn(t, base, SmokeWorkflow, "smoke", "actions/setup-go").with("go-version")
	goVersion, otherGo := `go-version: "`+goRel+`"`, nextPatch(t, goRel)
	cases := []struct {
		name, file, old, new string
		nth                  int
		want                 string
	}{
		// ci-ok stands for every job.
		{"ci-ok blind to a job", CIWorkflow, "      - vuln\n      - disclosure\n    if: always()", "      - disclosure\n    if: always()", 1, "ci-ok needs [changes fmt-vet-lint go-t0 go-t1 server-windows clients-t1 collector clients-go clients-node clients-python clients-java clients-php clients-php-windows clients-dotnet openapi licenses disclosure]"},
		{"ci-ok accepting a failure", CIWorkflow, "              success|skipped) ;;\n", "              success|skipped|failure) ;;\n", 1, `job ci-ok: its step runs "for r in $RESULTS; do\ncase \"$r\" in\nsuccess|skipped|failure) ;;`},
		// Each client matrix is its manifest's floor plus the latest release.
		{"a Node matrix without 20", CIWorkflow, "        node:\n          - 20\n", "        node:\n", 1, "job collector: the Node matrix is [22 24], want [20 22 24]"},
		{"the Go client without its floor", CIWorkflow, `          - "1.22"` + "\n", "", 1, "job clients-go: the Go matrix is [stable], want [1.22 stable]"},
		{"classifiers that differ from the matrix", "clients/python/pyproject.toml", `    "Programming Language :: Python :: 3.13",` + "\n", "", 1, "job clients-python: the Python matrix [3.10 3.11 3.12 3.13] differs from the pyproject classifiers [3.10 3.11 3.12]"},
		{"a release floor the matrix lacks", JavaPOM, "<maven.compiler.release>17</maven.compiler.release>", "<maven.compiler.release>21</maven.compiler.release>", 1, "job clients-java: the Java matrix is [17 25] (included []), want the pom's release floor and the latest LTS, [21 25]"},
		{"a PHP floor the matrix lacks", PHPComposer, `"php": ">=8.1"`, `"php": ">=8.2"`, 1, "job clients-php: the PHP matrix is [8.1 8.5] (included []), want the composer.json floor and the latest, [8.2 8.5]"},
		{"a .NET SDK the global.json does not name", DotnetGlobalJSON, `"version": "10.0.404"`, `"version": "10.0.405"`, 1, `job go-t1: actions/setup-dotnet dotnet-version "10.0.404", want 10.0.405`},
		// Every make target a workflow runs exists.
		{"a make target the Makefile lacks", CIWorkflow, "run: make test-short", "run: make test-shortest", 1, "runs make test-shortest, which the Makefile does not have"},
		// One concurrency group per workflow, on the ref, cancelling only on
		// a pull request.
		{"a run on main cancelled", CIWorkflow, "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n", "  cancel-in-progress: true\n", 1, `ci.yml: the workflow's concurrency is group "ci-${{ github.ref }}" with cancel-in-progress "true"`},
		{"a group not on the ref", SmokeWorkflow, "  group: smoke-${{ github.ref }}\n", "  group: smoke\n", 1, `smoke.yml: the workflow's concurrency is group "smoke" with cancel-in-progress`},
		{"a job's own group", ReleaseWorkflow, "    timeout-minutes: 10\n", "    timeout-minutes: 10\n    concurrency:\n      group: release-${{ github.ref }}-parity\n      cancel-in-progress: false\n", 1, "release.yml: job parity sets a concurrency of its own"},
		// Every Go setup names the one Go release; release.yml's restore no cache.
		{"a Go setup on another release", ReleaseWorkflow, goVersion, `go-version: "` + otherGo + `"`, 2, "release.yml: job binaries step 2: actions/setup-go installs Go " + otherGo + ", but " + CIWorkflow + ": job fmt-vet-lint step 2 installs Go"},
		{"a release Go setup with its cache", ReleaseWorkflow, "          cache: false\n", "", 3, "release.yml: job image step 2: actions/setup-go without cache: false"},
		// release.yml: v* tags alone, its jobs in order, every publish job
		// in the environment release behind make publish-guard.
		{"release on any tag", ReleaseWorkflow, `      - "v*"`, `      - "*"`, 1, "release.yml must run on pushes of v* tags and nothing else"},
		{"the release out of order", ReleaseWorkflow, "      - parity\n      - npm\n", "      - parity\n      - image\n", 1, "job pypi does not need npm, the job before it"},
		{"a publish job outside the environment", ReleaseWorkflow, "      - image\n    environment: release\n", "      - image\n", 1, "job npm publishes (npm publish) but does not run in the environment release"},
		{"a publish job without its guard", ReleaseWorkflow, "      - name: Publish guard\n        run: make publish-guard\n", "", 1, "job image does not start with make publish-guard"},
		{"a secret outside the release environment", ReleaseWorkflow, "          GORELEASER_CURRENT_TAG: ${{ github.ref_name }}\n", "          GORELEASER_CURRENT_TAG: ${{ github.ref_name }}\n          GITHUB_TOKEN: ${{ secrets.GH_PAT }}\n", 1, "job binaries reads a secret outside the environment release"},
		// lintPrivileged: no install or build beside a publish credential,
		// and a secret in the step that publishes with it alone.
		{"npm ci in a publish job", ReleaseWorkflow, "        run: npm install --global --ignore-scripts npm@11.5.1 # zizmor: ignore[adhoc-packages]\n", "        run: npm install --global --ignore-scripts npm@11.5.1 && npm ci # zizmor: ignore[adhoc-packages]\n", 1, "job npm step 6 runs npm ci beside a publish credential"},
		{"a secret in a step that does not publish", ReleaseWorkflow, "        run: npm install --global --ignore-scripts npm@11.5.1 # zizmor: ignore[adhoc-packages]\n", "        env:\n          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n        run: npm install --global --ignore-scripts npm@11.5.1 # zizmor: ignore[adhoc-packages]\n", 1, "job npm step 6 reads a secret but does not publish"},
		// The Java, .NET and PHP publish jobs: in order, in the environment,
		// building nothing, their scripts included.
		{"the Go tag before the PHP mirror", ReleaseWorkflow, "      - parity\n      - php-mirror\n", "      - parity\n      - nuget\n", 1, "job go-tag does not need php-mirror, the job before it"},
		{"the nuget push outside the environment", ReleaseWorkflow, "      - maven\n    environment: release\n", "      - maven\n", 1, "job nuget publishes (nuget/login) but does not run in the environment release"},
		{"a signing secret in the maven job's env", ReleaseWorkflow, "    timeout-minutes: 195\n    steps:\n", "    timeout-minutes: 195\n    env:\n      GPG: ${{ secrets.MAVEN_GPG_PASSPHRASE }}\n    steps:\n", 1, "job maven sets the secret GPG in its env"},
		{"mvn beside the Central token", ReleaseWorkflow, "        run: sh scripts/maven-central.sh", "        run: mvn -B deploy && sh scripts/maven-central.sh", 1, "job maven step 5 runs mvn beside a publish credential"},
		{"dotnet pack beside the nuget key", ReleaseWorkflow, "        run: dotnet nuget push", "        run: dotnet pack clients/dotnet && dotnet nuget push", 1, "job nuget step 7 runs dotnet pack beside a publish credential"},
		{"a publish script that installs", MavenCentralScript, "\nset -eu\n", "\nset -eu\nnpm ci\n", 1, "job maven step 5 (scripts/maven-central.sh) runs npm ci beside a publish credential"},
		{"a publish script that runs make", PHPMirrorScript, "\nset -eu\n", "\nset -eu\nmake release-packages\n", 1, "job php-mirror step 5 (scripts/php-mirror.sh) runs make release-packages beside a publish credential"},
		{"a publish script the tree lacks", ReleaseWorkflow, "sh scripts/php-mirror.sh", "sh scripts/php-mirrors.sh", 1, "job php-mirror step 5 runs scripts/php-mirrors.sh, which the tree does not have"},
		{"a release .NET setup on another SDK", ReleaseWorkflow, `dotnet-version: "10.0.404"`, `dotnet-version: "10.0.405"`, 1, `release.yml: job binaries step 6: actions/setup-dotnet dotnet-version "10.0.405", want 10.0.404`},
		{"the jar built on another Java", ReleaseWorkflow, `java-version: "17"`, `java-version: "25"`, 1, `release.yml: job binaries step 5: actions/setup-java is temurin "25", want temurin 17`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			probs := LintWorkflows(mutateNth(t, base, c.file, c.old, c.new, c.nth))
			if !holds(probs, c.want) {
				t.Errorf("the lint gives %q, want a problem holding %q", probs, c.want)
			}
		})
	}
}

// TestReleaseConfig_Workflow: the release workflow's use of GoReleaser's
// output is pinned; each mutation fails with its own message.
func TestReleaseConfig_Workflow(t *testing.T) {
	base := repoFS(t, workflowFiles...)
	if probs := LintReleaseWorkflow(base); len(probs) > 0 {
		t.Fatalf("the unmutated copy fails: %q", probs)
	}
	// The npm job's publish script as the file indents it.
	ind := "          "
	distTag := ind + strings.ReplaceAll(strings.TrimSuffix(NpmDistTag, "\n"), "\n", "\n"+ind) + "\n"
	publishBrowser := ind + `npm publish "bin/packages/npm/signalgate-oss-browser-${VERSION}.tgz" --provenance --access public --ignore-scripts ${dist_tag:+--tag "$dist_tag"}` + "\n"
	publishNode := ind + `npm publish "bin/packages/npm/signalgate-oss-node-${VERSION}.tgz" --provenance --access public --ignore-scripts ${dist_tag:+--tag "$dist_tag"}` + "\n"
	cases := []struct{ name, old, new, want string }{
		{"no collector check", "signalgate version --require-collector)", "signalgate version)", "does not run \"bin/goreleaser/signalgate_linux_amd64_v1/signalgate version --require-collector\" against the tag's version"},
		{"no version comparison", `test "$got" = "$VERSION"`, `test -n "$got"`, "against the tag's version"},
		{"no compose.yml on the release", "            compose.yml \\\n", "", "the GitHub Release does not carry compose.yml"},
		{"no collector sha384 on the release", " \\\n            \"bin/release-files/release/collector-${VERSION}.js.sha384\"", "", `does not carry "bin/release-files/release/collector-${VERSION}.js.sha384"`},
		{"no collector asset on the release", "            \"bin/release-files/release/collector-${VERSION}.js\" \\\n", "", `does not carry "bin/release-files/release/collector-${VERSION}.js"`},
		{"GoReleaser picks its own tag", "          GORELEASER_CURRENT_TAG: ${{ github.ref_name }}\n", "", "with GORELEASER_CURRENT_TAG set to the release tag"},
		{"the asset left behind", "            bin/release/collector-*\n", "", "does not hand on the archives, the checksums and the collector asset"},
		{"a release from an unchecked tag", `gh release create "$TAG" --verify-tag`, `gh release create "$TAG"`, "does not run gh release create"},
		{"the packages not built", "          make release-packages PYTHON=python\n", "", "the binaries job does not build the packages (make release-packages)"},
		{"the npm tarballs left behind", "          name: npm-packages\n          path: bin/packages/npm/*.tgz\n", "          name: npm-packages\n          path: bin/packages/npm/*.tar\n", "does not hand on bin/packages/npm/*.tgz as the artifact npm-packages"},
		{"npm publishes another build", "          name: npm-packages\n          path: bin/packages/npm\n", "          name: npm-packages\n          path: bin/other\n", "the npm job does not publish the npm-packages artifact"},
		{"pypi publishes its own build", "          packages-dir: bin/packages/python\n", "          packages-dir: clients/python/dist\n", "the pypi job does not publish the python-dists artifact"},
		{"the browser package without its dist-tag", `signalgate-oss-browser-${VERSION}.tgz" --provenance --access public --ignore-scripts ${dist_tag:+--tag "$dist_tag"}`, `signalgate-oss-browser-${VERSION}.tgz" --provenance --access public --ignore-scripts`, `the npm job publishes "bin/packages/npm/signalgate-oss-browser-${VERSION}.tgz" without ${dist_tag:+--tag "$dist_tag"}`},
		{"the node package without its dist-tag", `signalgate-oss-node-${VERSION}.tgz" --provenance --access public --ignore-scripts ${dist_tag:+--tag "$dist_tag"}`, `signalgate-oss-node-${VERSION}.tgz" --provenance --access public --ignore-scripts`, `the npm job publishes "bin/packages/npm/signalgate-oss-node-${VERSION}.tgz" without ${dist_tag:+--tag "$dist_tag"}`},
		{"a pre-release under latest", distTag, ind + "dist_tag=\"\"\n", "does not pick the dist-tag from the version"},
		{"the dist-tag picked after the publishes", distTag + publishBrowser + publishNode, publishBrowser + publishNode + distTag, `publishes "bin/packages/npm/signalgate-oss-browser-${VERSION}.tgz" before it picks the dist-tag`},
		{"one package left unpublished", publishNode, "", `the npm job does not publish "bin/packages/npm/signalgate-oss-node-${VERSION}.tgz"`},
		// Maven Central: the files the binaries job built, through the
		// script, with every variable it reads.
		{"the Maven files left behind", "          name: maven-files\n          path: bin/packages/maven/*\n", "          name: maven-files\n          path: bin/packages/maven/*.jar\n", "does not hand on bin/packages/maven/* as the artifact maven-files"},
		{"maven publishes another build", "          name: maven-files\n          path: bin/packages/maven\n", "          name: maven-files\n          path: clients/java/target\n", "the maven job does not publish the maven-files artifact"},
		{"a dry run instead of the upload", `sh scripts/maven-central.sh "$VERSION"`, `sh scripts/maven-central.sh --dry-run "$VERSION"`, "the maven job does not publish the maven-files artifact"},
		{"the maven job without the key id", "          MAVEN_GPG_KEY_ID: ${{ vars.MAVEN_GPG_KEY_ID }}\n", "", "runs scripts/maven-central.sh without MAVEN_GPG_KEY_ID in its env"},
		// nuget.org: trusted publishing, the package as packed.
		{"the nuget package left behind", "          path: bin/packages/nuget/*.nupkg\n", "          path: bin/packages/nuget/*.snupkg\n", "does not hand on bin/packages/nuget/*.nupkg as the artifact nuget-packages"},
		{"nuget without OIDC", "      - maven\n    environment: release\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    permissions:\n      contents: read\n      id-token: write\n", "      - maven\n    environment: release\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    permissions:\n      contents: read\n", "the nuget job does not grant id-token: write"},
		{"nuget with a stored key", "NUGET_API_KEY: ${{ steps.login.outputs.NUGET_API_KEY }}", "NUGET_API_KEY: ${{ secrets.NUGET_API_KEY }}", "the nuget job pushes without the key of a NuGet/login step"},
		{"nuget to another feed", "--source https://api.nuget.org/v3/index.json", "--source https://nuget.example.com/v3/index.json", "the nuget job does not publish the nuget-packages artifact"},
		// The PHP mirror: the whole history, a token for the mirror alone.
		{"the mirror split from a shallow clone", "clients/php's own.\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n        with:\n          fetch-depth: 0\n", "clients/php's own.\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n        with:\n", "the php-mirror job checks out a shallow clone"},
		{"an app token for every repository", "          repositories: signalgate-oss-php\n", "", "the php-mirror job's app token is not scoped to SignalGate/signalgate-oss-php alone"},
		{"the mirror pushed with another token", "PHP_MIRROR_TOKEN: ${{ steps.app-token.outputs.token }}", "PHP_MIRROR_TOKEN: ${{ github.token }}", "the php-mirror job does not run"},
		{"another mirror", "sh scripts/php-mirror.sh https://github.com/SignalGate/signalgate-oss-php.git", "sh scripts/php-mirror.sh https://github.com/SignalGate/other.git", "the php-mirror job does not run"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			probs := LintReleaseWorkflow(mutate(t, base, ReleaseWorkflow, c.old, c.new))
			if !holds(probs, c.want) {
				t.Errorf("the lint gives %q, want a problem holding %q", probs, c.want)
			}
		})
	}
}

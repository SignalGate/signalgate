package ci

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// The workflow files the house rules read.
const (
	WorkflowsDir    = ".github/workflows"
	CIWorkflow      = WorkflowsDir + "/ci.yml"
	SmokeWorkflow   = WorkflowsDir + "/smoke.yml"
	ReleaseWorkflow = WorkflowsDir + "/release.yml"
	// ReleaseEnvironment is the GitHub environment of every publish job.
	ReleaseEnvironment = "release"
	// PublishGuardStep is the command every publish job starts with.
	PublishGuardStep = "make publish-guard"
)

// ReleaseJobs are the jobs of release.yml, in their order: each needs the
// one before it.
func ReleaseJobs() []string {
	return []string{"parity", "binaries", "image", "npm", "pypi", "maven", "nuget", "php-mirror", "go-tag", "github-release"}
}

// NodeVersions are the Node majors the collector and the Node client run
// their tests on (20 is the floor of both packages' engines).
func NodeVersions() []string { return []string{"20", "22", "24"} }

// GoClientVersions are the Go versions clients/go runs on: its go.mod
// floor and the current release.
func GoClientVersions() []string { return []string{"1.22", "stable"} }

// JavaLatestLTS is the newest Java LTS release, which the Java client's
// CI matrix runs beside its release floor (pom.xml's
// maven.compiler.release).
const JavaLatestLTS = "25"

// JavaPOM is the Java client's Maven project.
const JavaPOM = "clients/java/pom.xml"

// PHPLatest is the newest PHP release, which the PHP client's CI matrix
// runs beside its floor (composer.json's require.php). The job
// clients-php-windows runs it alone, from a php-version written out in
// ci.yml that no house rule checks: change it there with this one.
const PHPLatest = "8.5"

// PHPComposer is the PHP client's Composer manifest.
const PHPComposer = "clients/php/composer.json"

// DotnetProject is the .NET client's library project.
const DotnetProject = "clients/dotnet/src/SignalGate.Oss/SignalGate.Oss.csproj"

// DotnetGlobalJSON is the .NET client's global.json: the one SDK release
// its builds use, which every CI job that builds it installs.
const DotnetGlobalJSON = "clients/dotnet/global.json"

// workflow is a GitHub Actions workflow file, as far as the house rules
// read it (actionlint checks the rest of its shape).
type workflow struct {
	On   yaml.Node `yaml:"on"`
	Jobs yaml.Node `yaml:"jobs"`
}

type wfJob struct {
	id          string
	Needs       stringList  `yaml:"needs"`
	If          string      `yaml:"if"`
	Permissions yaml.Node   `yaml:"permissions"`
	Environment yaml.Node   `yaml:"environment"`
	Concurrency yaml.Node   `yaml:"concurrency"`
	Strategy    *wfStrategy `yaml:"strategy"`
	Steps       []wfStep    `yaml:"steps"`
}

type wfStrategy struct {
	Matrix yaml.Node `yaml:"matrix"`
}

type wfStep struct {
	ID    string               `yaml:"id"`
	If    string               `yaml:"if"`
	Uses  string               `yaml:"uses"`
	Run   string               `yaml:"run"`
	Shell string               `yaml:"shell"`
	With  map[string]yaml.Node `yaml:"with"`
	Env   map[string]string    `yaml:"env"`
}

// with returns a with input as written.
func (s wfStep) with(key string) string {
	n, ok := s.With[key]
	if !ok {
		return ""
	}
	return n.Value
}

// stringList is a YAML string or list of strings.
type stringList []string

func (l *stringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = []string{n.Value}
		return nil
	}
	var s []string
	if err := n.Decode(&s); err != nil {
		return err
	}
	*l = s
	return nil
}

// parsedWorkflow is a workflow with its jobs in file order, and its YAML
// document as written (doc).
type parsedWorkflow struct {
	file     string
	doc      yaml.Node
	jobs     []*wfJob
	triggers map[string]*yaml.Node
}

func (p *parsedWorkflow) job(id string) *wfJob {
	for _, j := range p.jobs {
		if j.id == id {
			return j
		}
	}
	return nil
}

func parseWorkflow(fsys fs.FS, file string) (*parsedWorkflow, error) {
	data, err := fs.ReadFile(fsys, file)
	if err != nil {
		return nil, err
	}
	p := &parsedWorkflow{file: file, triggers: map[string]*yaml.Node{}}
	if err := yaml.Unmarshal(data, &p.doc); err != nil {
		return nil, err
	}
	var w workflow
	if err := p.doc.Decode(&w); err != nil {
		return nil, err
	}
	switch w.On.Kind {
	case yaml.ScalarNode:
		p.triggers[w.On.Value] = nil
	case yaml.SequenceNode:
		for _, n := range w.On.Content {
			p.triggers[n.Value] = nil
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(w.On.Content); i += 2 {
			p.triggers[w.On.Content[i].Value] = w.On.Content[i+1]
		}
	default:
		return nil, fmt.Errorf("no on: triggers")
	}
	if w.Jobs.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("no jobs")
	}
	for i := 0; i+1 < len(w.Jobs.Content); i += 2 {
		j := &wfJob{id: w.Jobs.Content[i].Value}
		if err := w.Jobs.Content[i+1].Decode(j); err != nil {
			return nil, fmt.Errorf("job %s: %w", j.id, err)
		}
		p.jobs = append(p.jobs, j)
	}
	return p, nil
}

// LintWorkflows checks the house rules of the workflows: the decisions of
// this project that actionlint (make lint-workflows runs it first) and
// zizmor (CI's fmt-vet-lint job runs it) cannot express. It returns their
// problems, each with its own message:
//
//   - ci.yml's ci-ok needs every other job of the file, in order, runs if:
//     always(), and has one step, whose env RESULTS is every result and
//     whose lines fail on any result but success or skipped (lintCIOK), so
//     that the one check a branch ruleset requires stands for every job;
//   - each client matrix is its manifest's floor plus the latest release:
//     NodeVersions for the collector and the Node client, GoClientVersions
//     for clients/go, the pyproject classifiers for clients/python, the
//     pom's release floor and JavaLatestLTS for clients/java, the
//     composer.json floor and PHPLatest for clients/php, and global.json's
//     SDK release in every .NET setup (lintMatrices); release.yml's .NET
//     setups install that SDK release too, and its Java setup the pom's
//     release floor, which builds the jar Maven Central gets
//     (lintReleaseToolchains);
//   - every make target a workflow runs is a target of the Makefile;
//   - each workflow has one concurrency block, at its top, grouped on its
//     name and the ref and cancelling an older run only on a pull request,
//     and no job one of its own (lintConcurrency);
//   - every Go setup but the Go client's matrix names one exact Go release,
//     the same in every workflow, and release.yml's restore no Go cache
//     (lintGoSetup);
//   - release.yml runs on v* tags alone, with the jobs of ReleaseJobs in
//     order, each needing the one before; every publish job runs in the
//     environment release and starts with make publish-guard, and no other
//     job grants more than read or reads a secret (lintRelease); and in a
//     job that holds a publish credential a secret reaches the step that
//     publishes with it alone, and no step installs or builds, nor does
//     any script of scripts/ a step runs (lintPrivileged).
func LintWorkflows(fsys fs.FS) []string {
	var probs []string
	targets, err := makefileTargets(fsys)
	if err != nil {
		probs = append(probs, err.Error())
	}
	var files []*parsedWorkflow
	for _, file := range []string{CIWorkflow, SmokeWorkflow, ReleaseWorkflow} {
		p, err := parseWorkflow(fsys, file)
		if err != nil {
			probs = append(probs, file+": "+err.Error())
			continue
		}
		files = append(files, p)
		probs = append(probs, lintMakeTargets(p, targets)...)
		probs = append(probs, lintConcurrency(p)...)
		switch file {
		case CIWorkflow:
			probs = append(probs, lintCIOK(p)...)
			probs = append(probs, lintMatrices(fsys, p)...)
		case ReleaseWorkflow:
			probs = append(probs, lintRelease(fsys, p)...)
			probs = append(probs, lintReleaseToolchains(fsys, p)...)
		}
	}
	return append(probs, lintGoSetup(files)...)
}

// lintMakeTargets checks that every make target a workflow runs is one the
// Makefile has.
func lintMakeTargets(p *parsedWorkflow, targets map[string]bool) []string {
	var probs []string
	for _, j := range p.jobs {
		for i, s := range j.Steps {
			for _, cmd := range makeCommands(s.Run) {
				for _, t := range makeTargetsOf(cmd) {
					if targets != nil && !targets[t] {
						probs = append(probs, fmt.Sprintf("%s: job %s step %d: runs make %s, which the Makefile does not have", p.file, j.id, i+1, t))
					}
				}
			}
		}
	}
	return probs
}

// lintConcurrency checks that a workflow's one concurrency block, at its
// top, groups its runs on its name and the ref and cancels an older run on a
// pull request alone, never on main or a release tag, and that no job sets
// one of its own.
func lintConcurrency(p *parsedWorkflow) []string {
	var w struct {
		Name        string
		Concurrency struct {
			Group  string
			Cancel string `yaml:"cancel-in-progress"`
		}
	}
	_ = p.doc.Decode(&w) // a concurrency of another shape is left empty
	var probs []string
	group, onPR := w.Name+"-${{ github.ref }}", "${{ github.event_name == 'pull_request' }}"
	if c := w.Concurrency; c.Group != group || (c.Cancel != onPR && c.Cancel != "false") {
		probs = append(probs, fmt.Sprintf("%s: the workflow's concurrency is group %q with cancel-in-progress %q; want group %q, cancelling only on a pull request (%s, or false)", p.file, c.Group, c.Cancel, group, onPR))
	}
	for _, j := range p.jobs {
		if j.Concurrency.Kind != 0 {
			probs = append(probs, fmt.Sprintf("%s: job %s sets a concurrency of its own; the workflow's one group holds every job", p.file, j.id))
		}
	}
	return probs
}

// ciOKResults is the env of ci-ok's one step, RESULTS: the result of
// every job it needs, which is every other job.
const ciOKResults = "${{ join(needs.*.result, ' ') }}"

// ciOKRun are the lines of ci-ok's one step, the spaces and tabs around
// each and blank lines aside: it fails on any result but success, or
// skipped by a path filter.
var ciOKRun = []string{
	"for r in $RESULTS; do",
	`case "$r" in`,
	"success|skipped) ;;",
	`*) echo "a job of this run ended $r"; exit 1 ;;`,
	"esac",
	"done",
}

// stepLines returns the lines of a run script, the spaces and tabs around
// each and the blank lines left out.
func stepLines(run string) []string {
	var out []string
	for _, line := range strings.Split(run, "\n") {
		if line = strings.Trim(line, " \t"); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// lintCIOK checks ci-ok, the verdict over every other job of ci.yml.
func lintCIOK(p *parsedWorkflow) []string {
	var probs []string
	add := func(format string, a ...any) { probs = append(probs, p.file+": "+fmt.Sprintf(format, a...)) }
	ok := p.job("ci-ok")
	if ok == nil {
		return []string{p.file + ": no job ci-ok, the one check that stands for every job"}
	}
	var others []string
	for _, j := range p.jobs {
		if j.id != "ci-ok" {
			others = append(others, j.id)
		}
	}
	if !slices.Equal(ok.Needs, others) || strings.TrimSpace(ok.If) != "always()" {
		add("ci-ok needs %v with if %q; it needs every other job, in order, with if always()", ok.Needs, ok.If)
	}
	if len(ok.Steps) != 1 {
		return append(probs, fmt.Sprintf("%s: job ci-ok has %d steps; it has one, the verdict over every other job's result", p.file, len(ok.Steps)))
	}
	st := ok.Steps[0]
	if st.If != "" || st.Shell != "" || st.Uses != "" {
		add("job ci-ok: its step sets an if, a shell or uses; the verdict runs on every result, in bash, and fails on any result but success or skipped")
	}
	if len(st.Env) != 1 || st.Env["RESULTS"] != ciOKResults {
		add("job ci-ok: its step's env is %v; want RESULTS=%s alone, the result of every other job", st.Env, ciOKResults)
	}
	if got := stepLines(st.Run); !slices.Equal(got, ciOKRun) {
		add("job ci-ok: its step runs %q; want %q alone (the spaces around each line and blank lines aside), which fails on any result but success or skipped", strings.Join(got, "\n"), strings.Join(ciOKRun, "\n"))
	}
	return probs
}

// lintMatrices checks each client matrix of ci.yml against its manifest.
func lintMatrices(fsys fs.FS, p *parsedWorkflow) []string {
	var probs []string
	add := func(format string, a ...any) { probs = append(probs, p.file+": "+fmt.Sprintf(format, a...)) }
	for _, id := range []string{"collector", "clients-node"} {
		if j := p.job(id); j != nil {
			if got, _ := matrixValues(j, "node"); !slices.Equal(got, NodeVersions()) {
				add("job %s: the Node matrix is %v, want %v", id, got, NodeVersions())
			}
		}
	}
	if j := p.job("clients-go"); j != nil {
		if got, _ := matrixValues(j, "go"); !slices.Equal(got, GoClientVersions()) {
			add("job clients-go: the Go matrix is %v, want %v", got, GoClientVersions())
		}
	}
	if j := p.job("clients-python"); j != nil {
		versions, _ := matrixValues(j, "python")
		if classifiers, err := pythonClassifiers(fsys); err != nil {
			add("%v", err)
		} else if !slices.Equal(versions, classifiers) {
			add("job clients-python: the Python matrix %v differs from the pyproject classifiers %v", versions, classifiers)
		}
	}
	if j := p.job("clients-java"); j != nil {
		got, included := matrixValues(j, "java")
		if versions, err := javaVersions(fsys); err != nil {
			add("%v", err)
		} else if !slices.Equal(got, versions) || len(included) > 0 {
			add("job clients-java: the Java matrix is %v (included %v), want the pom's release floor and the latest LTS, %v", got, included, versions)
		}
	}
	if j := p.job("clients-php"); j != nil {
		got, included := matrixValues(j, "php")
		if versions, err := phpVersions(fsys); err != nil {
			add("%v", err)
		} else if !slices.Equal(got, versions) || len(included) > 0 {
			add("job clients-php: the PHP matrix is %v (included %v), want the composer.json floor and the latest, %v", got, included, versions)
		}
	}
	sdk, err := dotnetSDK(fsys)
	if err != nil {
		return append(probs, err.Error())
	}
	for _, j := range p.jobs {
		for _, s := range j.Steps {
			if v := s.with("dotnet-version"); actionOf(s.Uses) == "actions/setup-dotnet" && v != sdk {
				add("job %s: actions/setup-dotnet dotnet-version %q, want %s, the SDK release of %s", j.id, v, sdk, DotnetGlobalJSON)
			}
		}
	}
	return probs
}

// matrixValues returns the scalar values of a matrix key, and the include
// entries' values for it.
func matrixValues(j *wfJob, key string) (values, included []string) {
	if j.Strategy == nil || j.Strategy.Matrix.Kind != yaml.MappingNode {
		return nil, nil
	}
	m := j.Strategy.Matrix
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i].Value, m.Content[i+1]
		switch {
		case k == key && v.Kind == yaml.SequenceNode:
			for _, x := range v.Content {
				values = append(values, x.Value)
			}
		case k == "include" && v.Kind == yaml.SequenceNode:
			for _, entry := range v.Content {
				for e := 0; e+1 < len(entry.Content); e += 2 {
					if entry.Content[e].Value == key {
						included = append(included, entry.Content[e+1].Value)
					}
				}
			}
		}
	}
	return values, included
}

// pythonClassifiers returns the "Programming Language :: Python :: 3.N"
// versions of the Python client's pyproject.toml.
func pythonClassifiers(fsys fs.FS) ([]string, error) {
	data, err := fs.ReadFile(fsys, "clients/python/pyproject.toml")
	if err != nil {
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	re := regexp.MustCompile(`^\s*"Programming Language :: Python :: (3\.[0-9]+)",?\s*$`)
	for sc.Scan() {
		if m := re.FindStringSubmatch(sc.Text()); m != nil {
			out = append(out, m[1])
		}
	}
	return out, sc.Err()
}

// javaVersions are the Java releases of the Java client's CI matrix: the
// floor its pom.xml compiles for (maven.compiler.release) and
// JavaLatestLTS.
func javaVersions(fsys fs.FS) ([]string, error) {
	data, err := fs.ReadFile(fsys, JavaPOM)
	if err != nil {
		return nil, err
	}
	m := regexp.MustCompile(`<maven\.compiler\.release>([1-9][0-9]*)</maven\.compiler\.release>`).FindAllSubmatch(data, -1)
	if len(m) != 1 {
		return nil, fmt.Errorf("%s: %d maven.compiler.release properties, want one", JavaPOM, len(m))
	}
	return []string{string(m[0][1]), JavaLatestLTS}, nil
}

// phpVersions are the PHP releases of the PHP client's CI matrix: the
// floor its composer.json requires (require.php, written ">=X.Y") and
// PHPLatest.
func phpVersions(fsys fs.FS) ([]string, error) {
	data, err := fs.ReadFile(fsys, PHPComposer)
	if err != nil {
		return nil, err
	}
	var c struct {
		Require map[string]string `json:"require"`
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", PHPComposer, err)
	}
	m := regexp.MustCompile(`^>=([1-9][0-9]*\.[0-9]+)$`).FindStringSubmatch(c.Require["php"])
	if m == nil {
		return nil, fmt.Errorf("%s: require.php is %q, want the floor as >=X.Y", PHPComposer, c.Require["php"])
	}
	if m[1] == PHPLatest {
		return []string{PHPLatest}, nil
	}
	return []string{m[1], PHPLatest}, nil
}

// dotnetSDK is the .NET SDK release of the .NET client's CI jobs: the
// version of its global.json.
func dotnetSDK(fsys fs.FS) (string, error) {
	data, err := fs.ReadFile(fsys, DotnetGlobalJSON)
	if err != nil {
		return "", err
	}
	var g struct {
		SDK struct {
			Version string `json:"version"`
		} `json:"sdk"`
	}
	if err := json.Unmarshal(data, &g); err != nil {
		return "", fmt.Errorf("%s: %w", DotnetGlobalJSON, err)
	}
	if g.SDK.Version == "" {
		return "", fmt.Errorf("%s: no sdk.version", DotnetGlobalJSON)
	}
	return g.SDK.Version, nil
}

// goRelease is one exact Go release, as a Go setup step names it.
var goRelease = regexp.MustCompile(`^[1-9][0-9]*\.[0-9]+\.[0-9]+$`)

// lintGoSetup checks the actions/setup-go steps of the workflows. Each but
// the clients-go matrix's (the Go client on GoClientVersions) names one
// exact Go release in go-version, the same release in every workflow, and
// none reads go-version-file: setup-go would take go.mod's go line, the
// module's floor, as an exact release and install it without the fixes of
// its later patches. In
// release.yml each sets cache: false, so no Go cache that another run
// wrote (a main-branch CI run's) reaches a release build or a job holding
// a publish credential.
func lintGoSetup(files []*parsedWorkflow) []string {
	var probs []string
	var first, firstAt string
	for _, p := range files {
		for _, j := range p.jobs {
			for i, s := range j.Steps {
				if actionOf(s.Uses) != "actions/setup-go" {
					continue
				}
				where := fmt.Sprintf("%s: job %s step %d", p.file, j.id, i+1)
				if _, ok := s.With["go-version-file"]; ok {
					probs = append(probs, where+": actions/setup-go reads go-version-file; name the Go release in go-version (setup-go installs go.mod's go line, the module's floor, as written)")
				}
				switch v := s.with("go-version"); {
				case p.file == CIWorkflow && j.id == "clients-go" && v == "${{ matrix.go }}":
				case !goRelease.MatchString(v):
					probs = append(probs, fmt.Sprintf("%s: actions/setup-go go-version %q is not one exact Go release (X.Y.Z)", where, v))
				case first == "":
					first, firstAt = v, where
				case v != first:
					probs = append(probs, fmt.Sprintf("%s: actions/setup-go installs Go %s, but %s installs Go %s; every Go setup names the same release", where, v, firstAt, first))
				}
				if p.file == ReleaseWorkflow && s.with("cache") != "false" {
					probs = append(probs, where+": actions/setup-go without cache: false restores a Go cache another run wrote into a release job")
				}
			}
		}
	}
	return probs
}

// actionOf returns the action a uses value names, as GitHub runs it: the
// name before the @, split at / and \ with the empty segments dropped,
// the owner and the repository in lower case (GitHub resolves them in any
// case) and the path in the repository cleaned.
func actionOf(uses string) string {
	name, _, _ := strings.Cut(uses, "@")
	segs := strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' })
	if len(segs) < 2 {
		return name
	}
	out := strings.ToLower(segs[0] + "/" + segs[1])
	if rest := path.Clean(strings.Join(segs[2:], "/")); len(segs) > 2 && rest != "." {
		out += "/" + rest
	}
	return out
}

// makeCommands returns every make command of a run script: "make" and
// its arguments up to a shell operator.
var shellOperator = regexp.MustCompile(`&&|\|\||[;|]`)

func makeCommands(run string) [][]string {
	var out [][]string
	for _, line := range strings.Split(run, "\n") {
		line = strings.ReplaceAll(line, "(", " ")
		line = strings.ReplaceAll(line, ")", " ")
		for _, part := range shellOperator.Split(line, -1) {
			f := strings.Fields(part)
			for i := range f {
				f[i] = strings.Trim(f[i], `"'`)
			}
			// A command substitution ("$(make -s x)") leaves "$" before it.
			if i := slices.Index(f, "make"); i >= 0 && (i == 0 || strings.HasSuffix(f[i-1], "$")) {
				out = append(out, f[i:])
			}
		}
	}
	return out
}

// makeTargetsOf returns the targets of one make command (its arguments
// that are neither flags nor variable assignments).
func makeTargetsOf(cmd []string) []string {
	var out []string
	for i := 1; i < len(cmd); i++ {
		a := cmd[i]
		switch {
		case a == "-C" || a == "-f":
			i++
		case strings.HasPrefix(a, "-"), strings.Contains(a, "="), strings.HasPrefix(a, "$"), a == "":
		default:
			out = append(out, a)
		}
	}
	return out
}

// runsMake reports whether a job runs the make command want ("make x").
func runsMake(j *wfJob, want string) bool {
	target := strings.TrimPrefix(want, "make ")
	for _, s := range j.Steps {
		for _, cmd := range makeCommands(s.Run) {
			if slices.Contains(makeTargetsOf(cmd), target) {
				return true
			}
		}
	}
	return false
}

// shellCommands splits a run script into its commands (at line ends and
// shell operators).
func shellCommands(run string) []string {
	var out []string
	for _, line := range strings.Split(run, "\n") {
		for _, part := range shellOperator.Split(line, -1) {
			if part = strings.TrimSpace(strings.Trim(strings.TrimSpace(part), "()")); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// lintRelease checks release.yml: its trigger, the order of its jobs, and
// which jobs may publish or hold a credential.
func lintRelease(fsys fs.FS, p *parsedWorkflow) []string {
	var probs []string
	add := func(format string, a ...any) { probs = append(probs, p.file+": "+fmt.Sprintf(format, a...)) }
	push, ok := p.triggers["push"]
	tagsOnly := ok && len(p.triggers) == 1 && push != nil
	if tagsOnly {
		var on map[string][]string
		if err := push.Decode(&on); err != nil || len(on) != 1 || !slices.Equal(on["tags"], []string{"v*"}) {
			tagsOnly = false
		}
	}
	if !tagsOnly {
		add("release.yml must run on pushes of v* tags and nothing else")
	}
	var ids []string
	for _, j := range p.jobs {
		ids = append(ids, j.id)
	}
	if !slices.Equal(ids, ReleaseJobs()) {
		add("the jobs are %v, want %v, in that order", ids, ReleaseJobs())
	}
	for i, j := range p.jobs {
		if i > 0 && !slices.Contains(j.Needs, p.jobs[i-1].id) {
			add("job %s does not need %s, the job before it", j.id, p.jobs[i-1].id)
		}
		env := environmentName(j.Environment)
		var marker string
		for _, s := range j.Steps {
			if m, ok := publishes(s); ok && marker == "" {
				marker = m
			}
		}
		if marker != "" && env != ReleaseEnvironment {
			add("job %s publishes (%s) but does not run in the environment %s", j.id, marker, ReleaseEnvironment)
		}
		if env != ReleaseEnvironment {
			if !readOnly(j.Permissions) {
				add("job %s grants more than read outside the environment %s", j.id, ReleaseEnvironment)
			}
			for _, at := range secretRefs(p) {
				if len(at) >= 2 && at[0] == "jobs" && at[1] == j.id {
					add("job %s reads a secret outside the environment %s (%s)", j.id, ReleaseEnvironment, location(at))
				}
			}
			continue
		}
		guarded := false
		for _, s := range j.Steps {
			action := actionOf(s.Uses)
			if strings.TrimSpace(s.Run) == PublishGuardStep {
				guarded = true
				break
			}
			if action != "actions/checkout" && action != "actions/setup-go" {
				break
			}
		}
		if !guarded {
			add("job %s does not start with %s (after the checkout and the Go setup)", j.id, PublishGuardStep)
		}
	}
	lintPrivileged(fsys, p, add)
	return probs
}

// publishes reports whether a step publishes, and how: a job holding such
// a step is a publish job.
func publishes(s wfStep) (string, bool) {
	action := actionOf(s.Uses)
	switch action {
	case "docker/build-push-action", "docker/login-action", "pypa/gh-action-pypi-publish", "sigstore/cosign-installer", "actions/create-github-app-token", "nuget/login":
		return action, true
	}
	for _, m := range []string{"npm publish", "gh release", "gh api", "git push", "cosign sign", "twine upload", "docker push", "nuget push", MavenCentralScript, PHPMirrorScript} {
		if strings.Contains(s.Run, m) {
			return m, true
		}
	}
	return "", false
}

// buildCommand matches a command that installs a dependency or runs a
// package's build, test or lifecycle scripts. A job that holds a publish
// credential (the environment release, id-token: write or a secret) runs
// none: dependency install scripts, test suites and build backends would
// run beside the credential. It publishes what the binaries job built.
var buildCommand = regexp.MustCompile(`\b(?:npm (?:ci|run|run-script|test|exec|start|rebuild|install-test|it|cit)|npx|yarn|pnpm|pip3? install|python3? -m (?:pip|build)|hatch|poetry|uv|composer (?:install|update|require|create-project|run-script|exec)|mvnw?|gradlew?|dotnet (?:build|pack|publish|restore|run|test|msbuild|tool|workload|add))\b`)

// npmScripted matches an npm command that runs lifecycle scripts unless it
// is given --ignore-scripts.
var npmScripted = regexp.MustCompile(`\bnpm (?:install|i|add|publish|pack)\b`)

// npmPublishTarball is npm publish of a packed tarball.
var npmPublishTarball = regexp.MustCompile(`\bnpm publish +"?[^\s"]+\.tgz"?(?:\s|$)`)

// privilegedMake are the make targets a job holding a publish credential
// may run: each reads the tree or checks a file, and none installs or
// builds anything.
var privilegedMake = []string{"publish-guard", "previous-pin", "fill-previous"}

// lintPrivileged checks the jobs of release.yml that hold a publish
// credential: every secret reaches only the step that publishes with it
// (no secret in the workflow's env or fields, a job's env or other fields,
// a step's condition or a step that does not publish), no step installs or
// builds, every npm command that could run a script has --ignore-scripts,
// and npm publishes a packed tarball. A script of scripts/ that a step runs
// is held to the same rules, line by line (its comments aside).
func lintPrivileged(fsys fs.FS, p *parsedWorkflow, add func(string, ...any)) {
	// The steps that read a secret, by job; secretJobs the jobs with one.
	secretSteps, secretJobs := map[string]map[int]bool{}, map[string]bool{}
	for _, at := range secretRefs(p) {
		switch {
		case len(at) < 2 || at[0] != "jobs":
			add("%s reads a secret, which every job's steps would read; a secret reaches the step that publishes with it alone", location(at))
		case len(at) == 4 && at[2] == "env":
			add("job %s sets the secret %s in its env, where every step reads it; pass it to the publishing step alone", at[1], at[3])
		case len(at) == 5 && at[2] == "steps" && at[4] == "if":
			n, _ := strconv.Atoi(at[3])
			add("job %s step %d reads a secret in its condition, where GitHub gives no secrets context; a secret reaches the publishing step's env or with alone", at[1], n+1)
		case len(at) >= 4 && at[2] == "steps":
			n, _ := strconv.Atoi(at[3])
			if secretSteps[at[1]] == nil {
				secretSteps[at[1]] = map[int]bool{}
			}
			secretSteps[at[1]][n] = true
		default:
			add("%s reads a secret outside a step; a secret reaches the step that publishes with it alone", location(at))
		}
		if len(at) >= 2 && at[0] == "jobs" {
			secretJobs[at[1]] = true
		}
	}
	for _, j := range p.jobs {
		privileged := environmentName(j.Environment) == ReleaseEnvironment || grants(j.Permissions, "id-token") || secretJobs[j.id]
		for i, s := range j.Steps {
			where := fmt.Sprintf("job %s step %d", j.id, i+1)
			if secretSteps[j.id][i] {
				if _, ok := publishes(s); !ok {
					add("%s reads a secret but does not publish; a secret reaches the publishing step alone", where)
				}
			}
			if !privileged {
				continue
			}
			lintPrivilegedRun(where, s.Run, add)
			for _, cmd := range shellCommands(s.Run) {
				m := repoScript.FindStringSubmatch(cmd)
				if m == nil {
					continue
				}
				data, err := fs.ReadFile(fsys, m[1])
				if err != nil {
					add("%s runs %s, which the tree does not have", where, m[1])
					continue
				}
				var lines []string
				for _, line := range strings.Split(string(data), "\n") {
					if !strings.HasPrefix(strings.TrimSpace(line), "#") {
						lines = append(lines, line)
					}
				}
				lintPrivilegedRun(where+" ("+m[1]+")", strings.Join(lines, "\n"), add)
			}
		}
	}
}

// repoScript matches a command that runs a script of scripts/ (sh, bash or
// the script itself), and gives its path.
var repoScript = regexp.MustCompile(`^(?:(?:ba|da)?sh +)?(?:\./)?(scripts/[A-Za-z0-9_.-]+\.sh)(?:\s|$)`)

// lintPrivilegedRun checks the commands of a run script (or of a script it
// runs) of a job that holds a publish credential: none installs or builds,
// every npm command that could run a script has --ignore-scripts, npm
// publishes a packed tarball, and make runs only privilegedMake.
func lintPrivilegedRun(where, run string, add func(string, ...any)) {
	for _, cmd := range shellCommands(run) {
		if m := buildCommand.FindString(cmd); m != "" {
			add("%s runs %s beside a publish credential (the environment %s, id-token: write or a secret); build in the binaries job and hand the files on", where, m, ReleaseEnvironment)
		}
		if m := npmScripted.FindString(cmd); m != "" && !strings.Contains(cmd, "--ignore-scripts") {
			add("%s runs %s without --ignore-scripts beside a publish credential", where, m)
		}
		if strings.Contains(cmd, "npm publish") && !npmPublishTarball.MatchString(cmd) {
			add("%s runs npm publish from a package directory; publish the tarball the binaries job packed", where)
		}
	}
	for _, cmd := range makeCommands(run) {
		for _, t := range makeTargetsOf(cmd) {
			if !slices.Contains(privilegedMake, t) {
				add("%s runs make %s beside a publish credential; only make %v may run there (they install and build nothing)", where, t, privilegedMake)
			}
		}
	}
}

// The publish scripts of the release's maven and php-mirror jobs, and the
// mirror repository Packagist follows.
const (
	MavenCentralScript  = "scripts/maven-central.sh"
	PHPMirrorScript     = "scripts/php-mirror.sh"
	PHPMirrorRepository = "SignalGate/signalgate-oss-php"
)

// lintReleaseToolchains checks the toolchains release.yml installs: every
// actions/setup-dotnet installs the SDK release of global.json, as in
// ci.yml, and every actions/setup-java the Temurin build of the pom's
// release floor (maven.compiler.release), so the jar Maven Central gets is
// built on the Java its CI floor leg tests.
func lintReleaseToolchains(fsys fs.FS, p *parsedWorkflow) []string {
	var probs []string
	add := func(format string, a ...any) { probs = append(probs, p.file+": "+fmt.Sprintf(format, a...)) }
	sdk, err := dotnetSDK(fsys)
	if err != nil {
		probs = append(probs, err.Error())
	}
	java, err := javaVersions(fsys)
	if err != nil {
		probs = append(probs, err.Error())
	}
	for _, j := range p.jobs {
		for i, s := range j.Steps {
			switch actionOf(s.Uses) {
			case "actions/setup-dotnet":
				if v := s.with("dotnet-version"); sdk != "" && v != sdk {
					add("job %s step %d: actions/setup-dotnet dotnet-version %q, want %s, the SDK release of %s", j.id, i+1, v, sdk, DotnetGlobalJSON)
				}
			case "actions/setup-java":
				if v, d := s.with("java-version"), s.with("distribution"); java != nil && (v != java[0] || d != "temurin") {
					add("job %s step %d: actions/setup-java is %s %q, want temurin %s, the release floor of %s", j.id, i+1, d, v, java[0], JavaPOM)
				}
			}
		}
	}
	return probs
}

// secretsContext matches the secrets context named in any case, as an
// expression names it: secrets.X, secrets['X'], toJSON(secrets).
var secretsContext = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.-])secrets(?:[^A-Za-z0-9_-]|$)`)

// readsSecret reports whether the workflow value v may read a secret: it
// names the secrets context and holds an expression (a condition, an if:
// value, is one whole). It reads more than GitHub does (a string literal
// 'secrets' counts too), never less.
func readsSecret(v string, cond bool) bool {
	return (cond || strings.Contains(v, "${{")) && secretsContext.MatchString(v)
}

// secretRefs returns the path of every value of a workflow that may read a
// secret (readsSecret, a value under an if: key read as a condition).
func secretRefs(p *parsedWorkflow) [][]string {
	var out [][]string
	walk(&p.doc, nil, func(at []string, v string) {
		if readsSecret(v, len(at) > 0 && at[len(at)-1] == "if") {
			out = append(out, at)
		}
	})
	return out
}

// walk calls value with the path and value of every scalar value under n
// (each mapping entry's value and each sequence item), aliases followed.
func walk(n *yaml.Node, at []string, value func(at []string, v string)) {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			walk(c, at, value)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			walk(n.Content[i+1], append(slices.Clone(at), n.Content[i].Value), value)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			walk(c, append(slices.Clone(at), strconv.Itoa(i)), value)
		}
	case yaml.AliasNode:
		if n.Alias != nil {
			walk(n.Alias, at, value)
		}
	case yaml.ScalarNode:
		value(at, n.Value)
	}
}

// location names a path of the workflow as the messages do: "job x step n
// (with.token)", "job x (env.T)", "the workflow (env.T)", or the step, job
// or workflow alone.
func location(at []string) string {
	where, rest := "the workflow", at
	switch {
	case len(at) >= 4 && at[0] == "jobs" && at[2] == "steps":
		n, _ := strconv.Atoi(at[3])
		where, rest = fmt.Sprintf("job %s step %d", at[1], n+1), at[4:]
	case len(at) >= 2 && at[0] == "jobs":
		where, rest = "job "+at[1], at[2:]
	}
	if len(rest) == 0 {
		return where
	}
	return where + " (" + strings.Join(rest, ".") + ")"
}

// grants reports whether a permissions node grants scope write.
func grants(n yaml.Node, scope string) bool {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value == "write-all"
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == scope && n.Content[i+1].Value == "write" {
				return true
			}
		}
	}
	return false
}

// readOnly reports whether a permissions node grants nothing but read.
func readOnly(n yaml.Node) bool {
	switch n.Kind {
	case 0:
		return true
	case yaml.ScalarNode:
		return n.Value == "read-all" || n.Value == "{}"
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if v := n.Content[i+1].Value; v != "read" && v != "none" {
				return false
			}
		}
		return true
	}
	return false
}

// environmentName is a job's environment, a name or {name, url}.
func environmentName(n yaml.Node) string {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "name" {
				return n.Content[i+1].Value
			}
		}
	}
	return ""
}

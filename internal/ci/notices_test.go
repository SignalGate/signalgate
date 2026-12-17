package ci

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// addressRE finds e-mail addresses in a notices file.
var addressRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)

// The sections of a notices file that hold no module's files.
const (
	stdSection       = "The Go standard library"
	collectorSection = "The browser collector's vendored code"
)

// testCollectorNotices stands for the collector's notices in the synthetic
// tests.
const testCollectorNotices = "Third-party notices for the test collector\n\n1. Example vendored code\n\n" + testMIT

// generate lists the modules pkgs of dir link on targets, checks them and
// writes their notices.
func generate(t *testing.T, dir string, pkgs []string, targets []Target, collector string) (string, []ModuleLicenses) {
	t.Helper()
	mods, err := LinkedModules(t.Context(), dir, pkgs, targets)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := CheckLicenses(mods)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteNotices(&b, checked, targets, []byte(collector)); err != nil {
		t.Fatal(err)
	}
	return b.String(), checked
}

// moduleSections are the module sections of a notices file (path and
// version), from its blocks, the standard library and the collector left
// out, sorted.
func moduleSections(t *testing.T, blocks []NoticeBlock) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, b := range blocks {
		if b.Section != stdSection && b.Section != collectorSection {
			seen[b.Section] = true
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// addressesOutsideModuleBlocks counts the e-mail addresses of a notices
// file that do not sit inside a licence or notice file of a module (the
// header, a heading, a note, the standard library or the collector's
// section); it never returns an address.
func addressesOutsideModuleBlocks(text string, blocks []NoticeBlock) (outside int, modules map[string]int) {
	modules = map[string]int{}
	for _, loc := range addressRE.FindAllStringIndex(text, -1) {
		in := ""
		for _, b := range blocks {
			if loc[0] >= b.Start && loc[1] <= b.End && b.Section != stdSection && b.Section != collectorSection {
				in = b.Section
				break
			}
		}
		if in == "" {
			outside++
			continue
		}
		modules[in]++
	}
	return outside, modules
}

// absolutePaths reports which of the given directories the text names.
func absolutePaths(text string, dirs ...string) []string {
	var out []string
	for _, d := range dirs {
		if d != "" && d != "/" && strings.Contains(text, filepath.ToSlash(d)) {
			out = append(out, d)
		}
	}
	return out
}

func goEnvValue(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command("go", "env", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// TestWriteNotices_Synthetic: every linked module gets its section with
// the full text of each licence and notice file of its linked packages, in
// order, then the standard library and the collector's notices; an e-mail
// address of a copyright line sits inside its module's block; the output
// names no absolute path and two runs give the same bytes.
func TestWriteNotices_Synthetic(t *testing.T) {
	withAddress := strings.Replace(testBSD3, "Example Holder.", "Example Holder <holder@example.com>.", 1)
	dir := syntheticMain(t, map[string]map[string]string{
		"alpha": {"LICENSE": testMIT, "NOTICE": "Alpha\nCopyright 2024 Example Holder\n", "other/LICENSE": testGPLLike},
		"beta":  {"LICENSE.txt": withAddress, "pkg/COPYING": testMIT + "no final newline"},
	})
	targets := []Target{{"linux", "amd64"}, {"windows", "arm64"}}
	text, checked := generate(t, dir, []string{"."}, targets, testCollectorNotices)
	again, _ := generate(t, dir, []string{"."}, targets, testCollectorNotices)
	if text != again {
		t.Fatal("two runs over one dependency set wrote different notices")
	}
	blocks, err := ParseNotices(text)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, b := range blocks {
		got = append(got, b.Section+" | "+b.File)
	}
	std := checked[len(checked)-1].Module
	want := []string{
		"example.test/alpha v0.0.0 => ./alpha | LICENSE",
		"example.test/alpha v0.0.0 => ./alpha | NOTICE",
		"example.test/beta v0.0.0 => ./beta | LICENSE.txt",
		"example.test/beta v0.0.0 => ./beta | pkg/COPYING",
	}
	for _, f := range std.LicenseFiles {
		want = append(want, stdSection+" | "+f)
	}
	want = append(want, collectorSection+" | "+CollectorNotices)
	if !slices.Equal(got, want) {
		t.Fatalf("blocks:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	alpha, beta := "example.test/alpha v0.0.0 => ./alpha", "example.test/beta v0.0.0 => ./beta"
	texts := map[string]string{
		alpha + " | LICENSE": testMIT, alpha + " | NOTICE": "Alpha\nCopyright 2024 Example Holder\n",
		beta + " | LICENSE.txt": withAddress, beta + " | pkg/COPYING": testMIT + "no final newline\n",
		collectorSection + " | " + CollectorNotices: testCollectorNotices,
	}
	for _, b := range blocks {
		key := b.Section + " | " + b.File
		if b.Section == stdSection {
			data, err := os.ReadFile(filepath.Join(std.Dir, filepath.FromSlash(b.File)))
			if err != nil {
				t.Fatal(err)
			}
			texts[key] = string(data)
		}
		if text[b.Start:b.End] != texts[key] {
			t.Errorf("%s: the block is not the file's text (a missing final newline added)", key)
		}
	}
	if strings.Contains(text, "GNU GENERAL PUBLIC LICENSE") {
		t.Error("the licence of a package the binary does not link is in the notices")
	}
	flat := strings.Join(strings.Fields(text), " ")
	for _, s := range []string{"1. example.test/alpha v0.0.0 => ./alpha (MIT)", "2. example.test/beta v0.0.0 => ./beta (BSD-3-Clause, MIT)", "3. The Go standard library (BSD-3-Clause)", "4. The browser collector's vendored code", "The list covers the release builds: linux/amd64 and windows/arm64, with CGO_ENABLED=0."} {
		if !strings.Contains(flat, s) {
			t.Errorf("the notices do not say %q", s)
		}
	}
	if outside, mods := addressesOutsideModuleBlocks(text, blocks); outside != 0 || mods["example.test/beta v0.0.0 => ./beta"] != 1 || len(mods) != 1 {
		t.Errorf("%d addresses outside every module's block; inside: %v", outside, mods)
	}
	if p := absolutePaths(text, dir, goEnvValue(t, "GOROOT"), goEnvValue(t, "GOMODCACHE")); len(p) > 0 {
		t.Errorf("the notices name an absolute path: %d of the module, GOROOT and GOMODCACHE directories", len(p))
	}
	if strings.Contains(text, goEnvValue(t, "GOVERSION")) {
		t.Error("the notices name the Go version, which differs between the hosts that generate them")
	}
}

// TestWriteNotices_FollowsTheDependencySet: when a module joins the binary's
// dependency set its section appears, and when one leaves its section goes,
// with nothing else changed.
func TestWriteNotices_FollowsTheDependencySet(t *testing.T) {
	dir := syntheticMain(t, map[string]map[string]string{
		"alpha": {"LICENSE": testMIT},
		"beta":  {"LICENSE": testBSD3},
		"gamma": {"LICENSE": testISC},
	})
	targets := []Target{{"linux", "amd64"}}
	writeMain := func(names ...string) {
		imports := ""
		for _, n := range names {
			imports += "\t_ \"example.test/" + n + "/pkg\"\n"
		}
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nimport (\n"+imports+")\n\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sections := func() []string {
		text, _ := generate(t, dir, []string{"."}, targets, testCollectorNotices)
		blocks, err := ParseNotices(text)
		if err != nil {
			t.Fatal(err)
		}
		return moduleSections(t, blocks)
	}
	for _, step := range []struct {
		link []string
		want []string
	}{
		{[]string{"alpha", "beta"}, []string{"example.test/alpha v0.0.0 => ./alpha", "example.test/beta v0.0.0 => ./beta"}},
		{[]string{"alpha", "beta", "gamma"}, []string{"example.test/alpha v0.0.0 => ./alpha", "example.test/beta v0.0.0 => ./beta", "example.test/gamma v0.0.0 => ./gamma"}},
		{[]string{"gamma"}, []string{"example.test/gamma v0.0.0 => ./gamma"}},
	} {
		writeMain(step.link...)
		if got := sections(); !slices.Equal(got, step.want) {
			t.Errorf("linking %v: sections %v, want %v", step.link, got, step.want)
		}
	}
}

// TestWriteNotices_Refuses: a module that fails the licence check, a list
// without the standard library, an empty collector text and a text holding
// a marker line are refused, and nothing is written.
func TestWriteNotices_Refuses(t *testing.T) {
	dir := syntheticMain(t, map[string]map[string]string{
		"allowed": {"LICENSE": testMIT},
		"marker":  {"LICENSE": testMIT + "\n--------- end LICENSE ---------\n"},
		"refused": {"LICENSE": testMPLLike},
	})
	mods, err := LinkedModules(t.Context(), dir, []string{"."}, []Target{{"linux", "amd64"}})
	if err != nil {
		t.Fatal(err)
	}
	checked, err := CheckLicenses(mods)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ModuleLicenses{}
	for _, ml := range checked {
		byName[strings.TrimPrefix(ml.Module.Path, "example.test/")] = ml
	}
	std := byName[StdModule]
	targets := []Target{{"linux", "amd64"}}
	for _, c := range []struct {
		name      string
		mods      []ModuleLicenses
		collector string
		want      string
	}{
		{"a refused licence", []ModuleLicenses{byName["allowed"], byName["refused"], std}, testCollectorNotices, "1 modules fail the licence check (example.test/refused)"},
		{"no standard library", []ModuleLicenses{byName["allowed"]}, testCollectorNotices, "must end with the standard library"},
		{"an empty collector text", []ModuleLicenses{byName["allowed"], std}, " \n", "the collector's notices"},
		{"a marker in a licence", []ModuleLicenses{byName["marker"], std}, testCollectorNotices, "example.test/marker LICENSE: line 23 reads like a block marker"},
		{"a marker in the collector's text", []ModuleLicenses{byName["allowed"], std}, testCollectorNotices + "--- begin x ---\n", "reads like a block marker"},
	} {
		var b bytes.Buffer
		err := WriteNotices(&b, c.mods, targets, []byte(c.collector))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
		if b.Len() != 0 {
			t.Errorf("%s: %d bytes written", c.name, b.Len())
		}
	}
	if _, err := ParseNotices("x\n--- begin LICENSE ---\n"); err == nil {
		t.Error("a block outside every section parses")
	}
}

// independentModules lists the modules pkg links on the release targets
// with a plain go list template, apart from LinkedModules: path and
// version, the main module and the standard library left out.
func independentModules(t *testing.T, dir, pkg string) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, tg := range ReleaseTargets() {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", pkg)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOOS="+tg.GOOS, "GOARCH="+tg.GOARCH, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v", tg, err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				seen[line] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// TestNotices_TheBinary: the notices of the signalgate binary (what make
// notices writes) hold one section for every module the binary links on the
// release targets, as a plain go list of the same targets counts them, so
// a module that joins or leaves the dependency set joins or leaves the
// file; each section holds every licence and notice file of its module
// (the yaml module's NOTICE and the mongo driver's THIRD-PARTY-NOTICES
// among them), the standard library its licences without the BoringCrypto
// one, and the collector's section both MD5 notices. Every e-mail address
// sits inside a module's licence or notice block, the file names no
// absolute path, and two runs give the same bytes.
func TestNotices_TheBinary(t *testing.T) {
	root := repoRoot(t)
	collector, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(CollectorNotices)))
	if err != nil {
		t.Fatal(err)
	}
	text, checked := generate(t, root, []string{"./cmd/signalgate"}, ReleaseTargets(), string(collector))
	again, _ := generate(t, root, []string{"./cmd/signalgate"}, ReleaseTargets(), string(collector))
	if text != again {
		t.Fatal("two runs wrote different notices")
	}
	blocks, err := ParseNotices(text)
	if err != nil {
		t.Fatal(err)
	}
	got, want := moduleSections(t, blocks), independentModules(t, root, "./cmd/signalgate")
	if !slices.Equal(got, want) {
		var missing, extra []string
		for _, m := range want {
			if !slices.Contains(got, m) {
				missing = append(missing, m)
			}
		}
		for _, m := range got {
			if !slices.Contains(want, m) {
				extra = append(extra, m)
			}
		}
		t.Errorf("the notices do not follow the binary's dependency set: missing %v, not linked %v", missing, extra)
	}
	files := map[string][]string{}
	for _, b := range blocks {
		files[b.Section] = append(files[b.Section], b.File)
	}
	for _, ml := range checked {
		m := ml.Module
		section := m.Path + " " + m.Version
		if m.Path == StdModule {
			section = stdSection
		}
		if w := append(append([]string{}, m.LicenseFiles...), m.NoticeFiles...); !slices.Equal(files[section], w) {
			t.Errorf("%s: blocks %v, want its licence and notice files %v", section, files[section], w)
		}
	}
	for section, f := range map[string]string{"gopkg.in/yaml.v3 v3.0.1": "NOTICE", "go.mongodb.org/mongo-driver/v2 v2.5.0": "THIRD-PARTY-NOTICES"} {
		if !slices.Contains(files[section], f) {
			t.Errorf("%s: no %s block (blocks %v)", section, f, files[section])
		}
	}
	if !slices.Contains(files[stdSection], "LICENSE") || slices.Contains(files[stdSection], "src/crypto/internal/boring/LICENSE") ||
		!strings.Contains(text, "Not included: src/crypto/internal/boring/LICENSE: it covers the BoringCrypto") {
		t.Errorf("the standard library's section: blocks %v", files[stdSection])
	}
	if !slices.Equal(files[collectorSection], []string{CollectorNotices}) {
		t.Errorf("the collector's section: blocks %v", files[collectorSection])
	}
	for _, b := range blocks {
		if b.Section == collectorSection {
			body := text[b.Start:b.End]
			if body != string(collector) || !strings.Contains(body, "JavaScript-MD5") || !strings.Contains(body, "Paul Johnston") {
				t.Error("the collector's section does not hold its two MD5 notices verbatim")
			}
		}
	}
	outside, mods := addressesOutsideModuleBlocks(text, blocks)
	if outside != 0 {
		t.Errorf("%d e-mail addresses sit outside every module's licence and notice blocks", outside)
	}
	names := make([]string, 0, len(mods))
	for m := range mods {
		names = append(names, m)
	}
	sort.Strings(names)
	if p := absolutePaths(text, root, goEnvValue(t, "GOROOT"), goEnvValue(t, "GOMODCACHE")); len(p) > 0 {
		t.Errorf("the notices name %d absolute paths (the repository, GOROOT or GOMODCACHE)", len(p))
	}
	t.Logf("%d modules, the standard library and the collector's notices, %d bytes; copyright addresses only inside the blocks of %v", len(got), len(text), names)
}

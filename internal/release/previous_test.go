package release

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/SignalGate/signalgate/collector/browser"
)

// script is a stand-in collector build: any bytes that name the global.
func script(tag string) []byte {
	return []byte("var " + browser.GlobalName + "=(function(){return {v:\"" + tag + "\"}})();\n")
}

type tarEntry struct {
	name string
	body []byte
	kind byte
}

// tarball builds a gzip-compressed tar of entries, as npm pack writes one.
func tarball(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: e.kind}
		if e.kind == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeSymlink {
			h.Linkname, h.Size = "elsewhere.js", 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// npmPack is the tarball of a published collector release holding body.
func npmPack(t *testing.T, body []byte) []byte {
	return tarball(t,
		tarEntry{name: "package/package.json", body: []byte(`{"name":"@signalgate/oss-browser"}`)},
		tarEntry{name: "package/dist/index.js", body: []byte("export {}\n")},
		tarEntry{name: TarballScript, body: body},
		tarEntry{name: "package/LICENSE", body: []byte("licence\n")},
	)
}

// emptySlot is a slot directory holding only its placeholder.
func emptySlot(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, browser.Placeholder), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func slotNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// TestFillPrevious_WritesTheSlot: with the pin's hash, the tarball's build
// is written as previous/<X.Y.Z>.js, byte for byte, and a binary of the
// next minor carrying it passes Bundle.Check (what `signalgate version
// --require-collector` asks); a second fill of the same build changes
// nothing.
func TestFillPrevious_WritesTheSlot(t *testing.T) {
	body := script("0.1.3")
	pin := PreviousPin{Version: "0.1.3", Integrity: browser.Integrity(body)}
	slot := emptySlot(t)
	for range 2 {
		got, err := FillPrevious(pin, "0.2.0", bytes.NewReader(npmPack(t, body)), slot)
		if err != nil || got != filepath.Join(slot, "0.1.3.js") {
			t.Fatalf("FillPrevious = %q, %v", got, err)
		}
	}
	if names := slotNames(t, slot); !slices.Equal(names, []string{browser.Placeholder, "0.1.3.js"}) {
		t.Fatalf("the slot holds %v", names)
	}
	if data, _ := os.ReadFile(filepath.Join(slot, "0.1.3.js")); !bytes.Equal(data, body) {
		t.Fatal("the slot's build is not the tarball's")
	}
	dist := fstest.MapFS{browser.ScriptFile: {Data: script("0.2.0")}}
	b, err := browser.Load(dist, os.DirFS(slot))
	if err != nil {
		t.Fatalf("browser.Load: %v", err)
	}
	if err := b.Check("0.2.0"); err != nil {
		t.Fatalf("Bundle.Check(0.2.0) on the filled slot: %v", err)
	}
	if err := b.Check("v0.2.1"); err != nil {
		t.Fatalf("Bundle.Check(v0.2.1): %v", err)
	}
	// The same fill for 1.0.0 takes a 0.* build.
	slot = emptySlot(t)
	pin = PreviousPin{Version: "0.9.12", Integrity: browser.Integrity(body)}
	if _, err := FillPrevious(pin, "1.0.0-rc.1", bytes.NewReader(npmPack(t, body)), slot); err != nil {
		t.Fatalf("FillPrevious for 1.0.0-rc.1: %v", err)
	}
}

// TestFillPrevious_FirstMinorWritesNothing: the committed lock parses
// (none for 0.1.x, a pin from the release-prep commit of 0.2.0 on), and a
// 0.1.x release with the pin none reads no tarball and writes nothing.
func TestFillPrevious_FirstMinorWritesNothing(t *testing.T) {
	if _, err := ReadPreviousLock(repoRoot(t)); err != nil {
		t.Fatalf("the committed %s: %v", PreviousLock, err)
	}
	pin, err := ParsePreviousLock([]byte("# a 0.1.x lock\nversion none\nsha384 none\n"))
	if err != nil || !pin.None() {
		t.Fatalf("a none lock: %+v, %v", pin, err)
	}
	for _, v := range []string{"0.0.0", "0.1.0", "0.1.7", "v0.1.0-rc.1"} {
		slot := emptySlot(t)
		if got, err := FillPrevious(pin, v, nil, slot); err != nil || got != "" {
			t.Errorf("FillPrevious(none, %s) = %q, %v", v, got, err)
		}
		if names := slotNames(t, slot); !slices.Equal(names, []string{browser.Placeholder}) {
			t.Errorf("%s: the slot holds %v", v, names)
		}
	}
}

// TestFillPrevious_Refusals: a wrong hash, two copies of the build in the
// tarball, a missing build, a build that is a symlink or names no global,
// a slot already holding another file, a pin that does not fit the
// release, no tarball and a file that is not a gzip tarball are each
// refused with their own message, and nothing is written.
func TestFillPrevious_Refusals(t *testing.T) {
	body := script("0.1.3")
	good := PreviousPin{Version: "0.1.3", Integrity: browser.Integrity(body)}
	other := browser.Integrity([]byte("other"))
	cases := []struct {
		name    string
		pin     PreviousPin
		release string
		tarball []byte
		slot    map[string]string
		want    string
	}{
		{"wrong hash", PreviousPin{Version: "0.1.3", Integrity: other}, "0.2.0", npmPack(t, body), nil, "its sha384 differs from the pin"},
		{"two files", good, "0.2.0", tarball(t, tarEntry{name: TarballScript, body: body}, tarEntry{name: "./" + TarballScript, body: body}), nil, "holds 2 entries named"},
		{"missing file", good, "0.2.0", tarball(t, tarEntry{name: "package/dist/index.js", body: body}), nil, "holds no package/dist/index.iife.js"},
		{"symlink", good, "0.2.0", tarball(t, tarEntry{name: TarballScript, kind: tar.TypeSymlink}), nil, "is not a regular file"},
		{"no global", PreviousPin{Version: "0.1.3", Integrity: browser.Integrity([]byte("x"))}, "0.2.0", npmPack(t, []byte("x")), nil, "does not define the global"},
		{"slot holds another build", good, "0.2.0", npmPack(t, body), map[string]string{"0.1.2.js": string(script("0.1.2"))}, "the slot already holds"},
		{"slot holds a dotfile", good, "0.2.0", npmPack(t, body), map[string]string{".DS_Store": "x"}, "the slot already holds"},
		{"slot holds a changed copy", good, "0.2.0", npmPack(t, body), map[string]string{"0.1.3.js": "changed " + browser.GlobalName}, "the slot already holds"},
		{"none for 0.2", PreviousPin{}, "0.2.0", nil, nil, "must carry a 0.1.* collector build"},
		{"pin for 0.1", good, "0.1.4", npmPack(t, body), nil, "carries no previous-minor build"},
		{"pin of two minors before", PreviousPin{Version: "0.1.3", Integrity: good.Integrity}, "0.3.0", npmPack(t, body), nil, "which is not a 0.2.* release"},
		{"pin of its own minor", PreviousPin{Version: "0.2.1", Integrity: good.Integrity}, "0.2.2", npmPack(t, body), nil, "which is not a 0.1.* release"},
		{"pin of a minor for 1.0", PreviousPin{Version: "1.0.0", Integrity: good.Integrity}, "1.0.1", npmPack(t, body), nil, "which is not a 0.*.* release"},
		{"no tarball", good, "0.2.0", nil, nil, "run npm pack @signalgate/oss-browser@0.1.3"},
		{"not gzip", good, "0.2.0", []byte("plain text"), nil, "not gzip-compressed"},
		{"not a release", good, "dev", npmPack(t, body), nil, "not a release version"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			slot := emptySlot(t)
			for name, content := range c.slot {
				if err := os.WriteFile(filepath.Join(slot, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before := slotNames(t, slot)
			var r *bytes.Reader
			if c.tarball != nil {
				r = bytes.NewReader(c.tarball)
			}
			var got string
			var err error
			if r == nil {
				got, err = FillPrevious(c.pin, c.release, nil, slot)
			} else {
				got, err = FillPrevious(c.pin, c.release, r, slot)
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("FillPrevious = %q, %v; want an error holding %q", got, err, c.want)
			}
			if after := slotNames(t, slot); !slices.Equal(after, before) {
				t.Errorf("a refused fill changed the slot: %v -> %v", before, after)
			}
		})
	}
}

// TestSlotRequirement_AgreesWithBundleCheck: what FillPrevious requires of
// a release equals what browser.Bundle.Check asks of its binary, for an
// empty slot and for a slot of each candidate version.
func TestSlotRequirement_AgreesWithBundleCheck(t *testing.T) {
	releases := []string{"0.0.1", "0.1.0", "0.1.9", "0.2.0", "0.2.0-rc.1", "0.3.4", "1.0.0", "1.0.0-rc.1", "1.2.0", "2.0.0"}
	candidates := []string{"0.0.9", "0.1.0", "0.1.9", "0.2.3", "0.9.0", "1.0.0", "1.1.4", "1.9.0", "2.0.0"}
	dist := fstest.MapFS{browser.ScriptFile: {Data: script("current")}}
	for _, rel := range releases {
		_, required, err := SlotRequirement(rel)
		if err != nil {
			t.Fatal(err)
		}
		b, err := browser.Load(dist, fstest.MapFS{})
		if err != nil {
			t.Fatal(err)
		}
		if ok := b.Check(rel) == nil; ok != !required {
			t.Errorf("%s: an empty slot passes Bundle.Check %v, SlotRequirement requires a build %v", rel, ok, required)
		}
		for _, cand := range candidates {
			b, err := browser.Load(dist, fstest.MapFS{cand + ".js": {Data: script(cand)}})
			if err != nil {
				t.Fatal(err)
			}
			if ok := b.Check(rel) == nil; ok != (required && pinFits(cand, rel)) {
				t.Errorf("%s with %s in the slot: Bundle.Check passes %v, FillPrevious accepts the pin %v", rel, cand, ok, required && pinFits(cand, rel))
			}
		}
	}
}

// TestParsePreviousLock pins the lock's form.
func TestParsePreviousLock(t *testing.T) {
	sum := browser.Integrity([]byte("x"))
	good := map[string]PreviousPin{
		"version none\nsha384 none\n":                                     {},
		"# comment\n\nversion 0.1.3\nsha384 " + sum + "\n":                {Version: "0.1.3", Integrity: sum},
		"sha384 " + sum + "\r\nversion 10.20.30\r\n":                      {Version: "10.20.30", Integrity: sum},
		"  version   0.1.3  \n\tsha384 " + sum + "\n# trailing comment\n": {Version: "0.1.3", Integrity: sum},
	}
	for in, want := range good {
		if got, err := ParsePreviousLock([]byte(in)); err != nil || got != want {
			t.Errorf("ParsePreviousLock(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	bad := []string{
		"",
		"version none\n",
		"version none\nsha384 " + sum + "\n",
		"version 0.1.3\nsha384 none\n",
		"version 0.1.3-rc.1\nsha384 " + sum + "\n",
		"version v0.1.3\nsha384 " + sum + "\n",
		"version 0.1.3\nsha384 sha256-" + strings.Repeat("A", 43) + "=\n",
		"version 0.1.3\nsha384 " + sum + "\nversion 0.1.3\n",
		"version 0.1.3\nsha384 " + sum + "\nextra x\n",
		"version = 0.1.3\nsha384 " + sum + "\n",
	}
	for _, in := range bad {
		if got, err := ParsePreviousLock([]byte(in)); err == nil {
			t.Errorf("ParsePreviousLock(%q) = %+v, want a refusal", in, got)
		}
	}
}

// TestCollectorAsset: the asset is the build's IIFE byte for byte with
// its SRI value in collector-<X.Y.Z>.js.sha384; a dev version and a missing
// build are refused.
func TestCollectorAsset(t *testing.T) {
	dist := t.TempDir()
	body := script("0.1.0")
	for name, data := range map[string][]byte{browser.ScriptFile: body, "index.js": []byte("x"), browser.Placeholder: nil} {
		if err := os.WriteFile(filepath.Join(dist, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "release")
	js, sum, err := CollectorAsset(dist, "v0.1.0", out)
	if err != nil {
		t.Fatal(err)
	}
	if js != filepath.Join(out, "collector-0.1.0.js") || sum != js+".sha384" {
		t.Fatalf("CollectorAsset wrote %s and %s", js, sum)
	}
	if data, _ := os.ReadFile(js); !bytes.Equal(data, body) {
		t.Error("the asset is not the build")
	}
	if data, _ := os.ReadFile(sum); string(data) != browser.Integrity(body)+"\n" {
		t.Errorf("the .sha384 holds %q", data)
	}
	if _, _, err := CollectorAsset(dist, "dev", out); !errors.Is(err, browser.ErrNotReleaseVersion) {
		t.Errorf("version dev: %v", err)
	}
	if _, _, err := CollectorAsset(t.TempDir(), "0.1.0", out); !errors.Is(err, browser.ErrNotBuilt) {
		t.Errorf("no build: %v", err)
	}
}

// TestPublishGuards: the first public release removed the six packages'
// publish guards, so the repository carries none; each mark is still found
// where it would stand, without them the list is empty, and a malformed
// private member is refused.
func TestPublishGuards(t *testing.T) {
	if gs, err := PublishGuards(os.DirFS(repoRoot(t))); err != nil || len(gs) != 0 {
		t.Errorf("PublishGuards(repository) = %v, %v, want none", gs, err)
	}
	guarded := fstest.MapFS{
		"collector/browser/package.json": {Data: []byte(`{"name":"a","private":true}`)},
		"clients/node/package.json":      {Data: []byte(`{"name":"b","private":true}`)},
		"clients/python/pyproject.toml":  {Data: []byte("[project]\nclassifiers = [\n    \"Private :: Do Not Upload\",\n]\n")},
		"clients/java/pom.xml":           {Data: []byte("<project><properties><maven.deploy.skip>true</maven.deploy.skip></properties></project>")},
		"clients/php/composer.json":      {Data: []byte(`{"name":"signalgate/signalgate-oss","extra":{"signalgate-publish":false}}`)},
		DotnetProjectFile:                {Data: []byte("<Project><PropertyGroup><IsPackable>false</IsPackable></PropertyGroup></Project>")},
	}
	gs, err := PublishGuards(guarded)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range gs {
		got = append(got, g.String())
	}
	want := []string{
		`collector/browser/package.json: "private": true`,
		`clients/node/package.json: "private": true`,
		"clients/python/pyproject.toml: classifier Private :: Do Not Upload",
		"clients/java/pom.xml: <maven.deploy.skip>true</maven.deploy.skip>",
		`clients/php/composer.json: "extra": {"signalgate-publish": false}`,
		DotnetProjectFile + ": <IsPackable>false</IsPackable>",
	}
	if !slices.Equal(got, want) {
		t.Errorf("PublishGuards = %q, want %q", got, want)
	}
	clean := fstest.MapFS{
		"collector/browser/package.json": {Data: []byte(`{"name":"a","private":false}`)},
		"clients/node/package.json":      {Data: []byte(`{"name":"b"}`)},
		"clients/python/pyproject.toml":  {Data: []byte("[project]\nclassifiers = [\"Programming Language :: Python :: 3\"]\n")},
		"clients/java/pom.xml":           {Data: []byte("<project><properties><maven.deploy.skip>false</maven.deploy.skip></properties></project>")},
		"clients/php/composer.json":      {Data: []byte(`{"name":"signalgate/signalgate-oss","extra":{"signalgate-publish":true}}`)},
		DotnetProjectFile:                {Data: []byte("<Project><PropertyGroup><IsPackable>true</IsPackable></PropertyGroup></Project>")},
	}
	if gs, err := PublishGuards(clean); err != nil || len(gs) != 0 {
		t.Errorf("PublishGuards(no guard) = %v, %v", gs, err)
	}
	clean["clients/node/package.json"] = &fstest.MapFile{Data: []byte(`{"private":"yes"}`)}
	if _, err := PublishGuards(clean); err == nil || !strings.Contains(err.Error(), "clients/node/package.json") {
		t.Errorf("a non-boolean private: %v", err)
	}
}

// modulePath is the module the repository root's go.mod declares (a nested
// module such as clients/go is passed over).
const modulePath = "github.com/SignalGate/signalgate"

// repoRoot walks up from the working directory (go test runs in the
// package directory) to the go.mod that declares modulePath, so the test
// also works under -trimpath.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(data))
			for sc.Scan() {
				if f := strings.Fields(sc.Text()); len(f) == 2 && f[0] == "module" && strings.Trim(f[1], `"`) == modulePath {
					return dir
				}
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod declaring %s above the working directory", modulePath)
		}
		dir = parent
	}
}

// The Maven, Composer and MSBuild publish guards, on synthetic manifests
// beside the repository's own.

const synthPom = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.example</groupId>
    <artifactId>parent</artifactId>
    <version>9.0.0</version>
  </parent>
  <groupId>ai.signalgate</groupId>
  <artifactId>signalgate-oss</artifactId>
  <!-- the release sets the next line -->
  <version>0.0.0</version>
  <properties>
    <maven.deploy.skip>true</maven.deploy.skip>
    <junit.version>5.10.3</junit.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>${junit.version}</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
  <profiles>
    <profile>
      <id>other</id>
      <properties>
        <maven.deploy.skip>false</maven.deploy.skip>
      </properties>
    </profile>
  </profiles>
</project>
`

const synthComposer = `{
    "name": "signalgate/signalgate-oss",
    "type": "library",
    "license": "Apache-2.0",
    "require": {"php": ">=8.1", "ext-curl": "*", "ext-json": "*"},
    "extra": {"signalgate-publish": false}
}
`

const synthCsproj = `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <PackageId>SignalGate.Oss</PackageId>
    <Version>0.0.0</Version>
    <IsPackable>false</IsPackable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Example.Analyzers" Version="0.0.0" PrivateAssets="all" />
  </ItemGroup>
</Project>
`

// synthFiles are the synthetic manifests, by path.
var synthFiles = map[string]string{
	"synthetic/java/pom.xml":         synthPom,
	"synthetic/php/composer.json":    synthComposer,
	"synthetic/dotnet/Client.csproj": synthCsproj,
}

// synthGuards are the manifests whose publish guards the Java, PHP and
// .NET clients add, at synthetic paths.
var synthGuards = []guardSource{
	{"synthetic/java/pom.xml", mavenGuards},
	{"synthetic/php/composer.json", composerGuards},
	{"synthetic/dotnet/Client.csproj", msbuildGuards},
}

// TestPublishGuards_JavaPHPDotnetMarks: the Maven, Composer and MSBuild
// marks are reported beside the repository's manifests, which carry none
// since the first public release; without them the list is empty; a value
// that is not a boolean, and a conditional mark, are refused naming the
// file.
func TestPublishGuards_JavaPHPDotnetMarks(t *testing.T) {
	srcs := append(slices.Clone(guardSources), synthGuards...)
	fsys := fstest.MapFS{}
	for _, g := range guardSources {
		data, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(g.path)))
		if err != nil {
			t.Fatal(err)
		}
		fsys[g.path] = &fstest.MapFile{Data: data}
	}
	for p, data := range synthFiles {
		fsys[p] = &fstest.MapFile{Data: []byte(data)}
	}
	gs, err := publishGuards(fsys, srcs)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range gs {
		got = append(got, g.String())
	}
	want := []string{
		"synthetic/java/pom.xml: <maven.deploy.skip>true</maven.deploy.skip>",
		`synthetic/php/composer.json: "extra": {"signalgate-publish": false}`,
		"synthetic/dotnet/Client.csproj: <IsPackable>false</IsPackable>",
	}
	if !slices.Equal(got, want) {
		t.Errorf("publishGuards = %q, want %q", got, want)
	}

	clean := fstest.MapFS{
		"collector/browser/package.json": {Data: []byte(`{"name":"a"}`)},
		"clients/node/package.json":      {Data: []byte(`{"name":"b"}`)},
		"clients/python/pyproject.toml":  {Data: []byte("[project]\n")},
		"clients/java/pom.xml":           {Data: []byte("<project><version>0.0.0</version></project>")},
		"clients/php/composer.json":      {Data: []byte(`{"name":"signalgate/signalgate-oss"}`)},
		DotnetProjectFile:                {Data: []byte("<Project><PropertyGroup></PropertyGroup></Project>")},
		"synthetic/java/pom.xml": {Data: []byte(strings.Replace(synthPom,
			"<maven.deploy.skip>true</maven.deploy.skip>", "<maven.deploy.skip>false</maven.deploy.skip>", 1))},
		"synthetic/php/composer.json":    {Data: []byte(`{"name":"signalgate/signalgate-oss","extra":{"signalgate-publish":true,"other":1}}`)},
		"synthetic/dotnet/Client.csproj": {Data: []byte(strings.Replace(synthCsproj, "<IsPackable>false</IsPackable>", "", 1))},
	}
	if gs, err := publishGuards(clean, srcs); err != nil || len(gs) != 0 {
		t.Errorf("publishGuards(no guard) = %v, %v", gs, err)
	}
	for name, bad := range map[string]struct{ path, data string }{
		"maven not a boolean":      {"synthetic/java/pom.xml", "<project><properties><maven.deploy.skip>yes</maven.deploy.skip></properties></project>"},
		"maven not a pom":          {"synthetic/java/pom.xml", "<settings/>"},
		"composer not boolean":     {"synthetic/php/composer.json", `{"extra":{"signalgate-publish":"no"}}`},
		"composer extra list":      {"synthetic/php/composer.json", `{"extra":[]}`},
		"composer not JSON":        {"synthetic/php/composer.json", `{"extra":`},
		"msbuild not a boolean":    {"synthetic/dotnet/Client.csproj", "<Project><PropertyGroup><IsPackable>0</IsPackable></PropertyGroup></Project>"},
		"msbuild conditional":      {"synthetic/dotnet/Client.csproj", "<Project><PropertyGroup Condition=\"x\"><IsPackable>false</IsPackable></PropertyGroup></Project>"},
		"msbuild conditional mark": {"synthetic/dotnet/Client.csproj", "<Project><PropertyGroup><IsPackable Condition=\"x\">false</IsPackable></PropertyGroup></Project>"},
		"msbuild in a when":        {"synthetic/dotnet/Client.csproj", "<Project><Choose><When Condition=\"true\"><PropertyGroup><IsPackable>false</IsPackable></PropertyGroup></When></Choose></Project>"},
		"msbuild in a target":      {"synthetic/dotnet/Client.csproj", "<Project><Target Name=\"x\"><PropertyGroup><IsPackable>false</IsPackable></PropertyGroup></Target></Project>"},
		"composer extra null":      {"synthetic/php/composer.json", `{"extra": null}`},
	} {
		fs2 := fstest.MapFS{}
		for k, v := range clean {
			fs2[k] = v
		}
		fs2[bad.path] = &fstest.MapFile{Data: []byte(bad.data)}
		if _, err := publishGuards(fs2, srcs); err == nil || !strings.Contains(err.Error(), bad.path) {
			t.Errorf("%s: %v, want an error naming %s", name, err, bad.path)
		}
	}
	// A profile's maven.deploy.skip is no guard: a profile can be
	// switched off.
	if marks, err := mavenGuards([]byte("<project><version>0.0.0</version><profiles><profile><properties><maven.deploy.skip>true</maven.deploy.skip></properties></profile></profiles></project>")); err != nil || len(marks) != 0 {
		t.Errorf("a profile's maven.deploy.skip: %q, %v, want no guard", marks, err)
	}
	// MSBuild compares the value case-insensitively; the mark is reported
	// as written.
	for _, v := range []string{"False", "FALSE"} {
		marks, err := msbuildGuards([]byte("<Project><PropertyGroup><IsPackable>" + v + "</IsPackable></PropertyGroup></Project>"))
		if err != nil || !slices.Equal(marks, []string{"<IsPackable>" + v + "</IsPackable>"}) {
			t.Errorf("IsPackable %s: %q, %v", v, marks, err)
		}
	}
}

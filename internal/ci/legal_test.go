package ci

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// legalPackages are the directories published as packages of their own
// (the Go client module, the two npm packages, the Python distribution,
// the Java client's jar, the PHP client's Composer package and the .NET
// client's NuGet package): each carries a copy of the root LICENSE and
// NOTICE, because pkg.go.dev, npm, the Python package metadata, a jar's
// META-INF, a Composer package's root and a NuGet package's root read the
// licence from inside the package.
var legalPackages = []string{"clients/go", "clients/node", "clients/python", "clients/java", "clients/php", "clients/dotnet", "collector/browser"}

func readRepo(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// firstDifference is the offset of the first byte where a and b differ, or
// -1 when they are equal.
func firstDifference(a, b []byte) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) != len(b) {
		return min(len(a), len(b))
	}
	return -1
}

// TestLegalFiles_RootLicense: the root LICENSE is the verbatim Apache
// License 2.0, byte for byte the text the licence check aligns licences
// with, and NOTICE names the project and its copyright on its first two
// lines.
func TestLegalFiles_RootLicense(t *testing.T) {
	if d := firstDifference(readRepo(t, "LICENSE"), []byte(apacheText)); d >= 0 {
		t.Errorf("LICENSE differs from the verbatim Apache License 2.0 (internal/ci/apache-2.0.txt) at byte %d", d)
	}
	notice := strings.SplitN(string(readRepo(t, "NOTICE")), "\n", 3)
	if len(notice) < 3 || notice[0] != "SignalGate Open Source" || notice[1] != "Copyright 2026 SignalGate" {
		t.Errorf("NOTICE does not start with the project name and its copyright line")
	}
}

// TestLegalFiles_PackageCopies: every package directory holds LICENSE and
// NOTICE byte for byte equal to the root's.
func TestLegalFiles_PackageCopies(t *testing.T) {
	for _, name := range []string{"LICENSE", "NOTICE"} {
		root := readRepo(t, name)
		for _, dir := range legalPackages {
			copyPath := dir + "/" + name
			if d := firstDifference(readRepo(t, copyPath), root); d >= 0 {
				t.Errorf("%s differs from the root %s at byte %d: copy the root file", copyPath, name, d)
			}
		}
	}
}

// TestLegalFiles_Packaged: each package ships both files: the npm
// packages list them in package.json "files", the Python project names
// them as its licence files and in its sdist include, the Java client's
// pom.xml copies them into the jar's META-INF, and the PHP client's
// .gitattributes leaves them in the archive Composer installs from while it
// leaves the tests out, and the .NET client's library project packs them
// at the package's root (the Go module root holds them, which
// TestLegalFiles_PackageCopies checks).
func TestLegalFiles_Packaged(t *testing.T) {
	for _, dir := range []string{"clients/node", "collector/browser"} {
		var pkg struct {
			Files []string `json:"files"`
		}
		if err := json.Unmarshal(readRepo(t, dir+"/package.json"), &pkg); err != nil {
			t.Fatalf("%s/package.json: %v", dir, err)
		}
		for _, name := range []string{"LICENSE", "NOTICE"} {
			if !slices.Contains(pkg.Files, name) {
				t.Errorf("%s/package.json: files %v does not list %s", dir, pkg.Files, name)
			}
		}
	}
	pyproject := string(readRepo(t, "clients/python/pyproject.toml"))
	if !regexp.MustCompile(`(?m)^license-files = \["LICENSE", "NOTICE"\]$`).MatchString(pyproject) {
		t.Error(`clients/python/pyproject.toml: license-files is not ["LICENSE", "NOTICE"]`)
	}
	sdist := regexp.MustCompile(`(?ms)^\[tool\.hatch\.build\.targets\.sdist\]\s*\ninclude = \[(.*?)\]`).FindStringSubmatch(pyproject)
	if sdist == nil {
		t.Fatal("clients/python/pyproject.toml has no sdist include list")
	}
	for _, name := range []string{"LICENSE", "NOTICE"} {
		if !bytes.Contains([]byte(sdist[1]), []byte(`"`+name+`"`)) {
			t.Errorf("clients/python/pyproject.toml: the sdist include does not name %s", name)
		}
	}
	pom := string(readRepo(t, "clients/java/pom.xml"))
	res := regexp.MustCompile(`(?s)<resource>\s*<directory>\$\{project\.basedir\}</directory>\s*<targetPath>META-INF</targetPath>\s*<includes>(.*?)</includes>`).FindStringSubmatch(pom)
	if res == nil {
		t.Fatal("clients/java/pom.xml copies no file of the client's directory into META-INF")
	}
	for _, name := range []string{"LICENSE", "NOTICE"} {
		if !strings.Contains(res[1], "<include>"+name+"</include>") {
			t.Errorf("clients/java/pom.xml: the META-INF resource does not include %s", name)
		}
	}
	attrs := string(readRepo(t, "clients/php/.gitattributes"))
	for _, name := range []string{"LICENSE", "NOTICE", "*"} {
		if regexp.MustCompile(`(?m)^/?` + regexp.QuoteMeta(name) + `\s.*\bexport-ignore\b`).MatchString(attrs) {
			t.Errorf("clients/php/.gitattributes leaves %s out of the package's archive", name)
		}
	}
	for _, dir := range []string{"/tests", "/tests-t1"} {
		if !strings.Contains(attrs, "\n"+dir+" export-ignore\n") {
			t.Errorf("clients/php/.gitattributes ships %s in the package's archive", dir)
		}
	}
	csproj := string(readRepo(t, DotnetProject))
	for _, name := range []string{"LICENSE", "NOTICE"} {
		if !regexp.MustCompile(`<None Include="\.\./\.\./` + name + `" Pack="true" PackagePath=""`).MatchString(csproj) {
			t.Errorf("%s does not pack the client's %s at the package's root", DotnetProject, name)
		}
	}
}

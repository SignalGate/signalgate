// Package release holds the release plumbing that the dev-only command
// internal/ci/cmd/sgci runs and the release workflow calls through make:
//
//   - FillPrevious, which fills the collector's previous-minor slot from
//     the published npm package of the build PreviousLock pins;
//   - CollectorAsset, the collector-X.Y.Z.js release asset and its SRI
//     sha384;
//   - PublishGuards, the marks that keep the packages unpublished until the
//     first public release removes them.
//
// scripts/set-version.sh writes the release version into its seventeen
// declarations (make set-version) and checks them against the tag (make
// release-check); this package's tests hold them to one version. Two more
// scripts are steps of the release workflow, which this package's tests run
// with a throwaway signing key, a stand-in for curl and local repositories:
// scripts/maven-central.sh signs, checksums, bundles and uploads the Java
// client's files to Maven Central (the maven job), and
// scripts/php-mirror.sh pushes clients/php to the mirror repository
// Packagist follows (the php-mirror job).
//
// None of it is linked into the signalgate binary.
package release

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/SignalGate/signalgate/collector/browser"
)

// ImageRepository is the image every SignalGate service of compose.yml runs
// unless SG_IMAGE names another; its tag is the release version.
const ImageRepository = "ghcr.io/signalgate/signalgate"

// DotnetProjectFile is the .NET client's library project, which carries its
// publish guard.
const DotnetProjectFile = "clients/dotnet/src/SignalGate.Oss/SignalGate.Oss.csproj"

// CollectorAssetNames returns the file names of the collector release
// asset of a version: the IIFE build as collector-<X.Y.Z>.js and its
// Subresource Integrity value as collector-<X.Y.Z>.js.sha384.
func CollectorAssetNames(version string) (script, sum string, err error) {
	// Checked here first, so the refusal does not echo the value.
	if _, err := parseRelease(version); err != nil {
		return "", "", fmt.Errorf("%w: %v", browser.ErrNotReleaseVersion, err)
	}
	v, err := browser.ReleaseVersion(version)
	if err != nil {
		return "", "", err
	}
	script = "collector-" + v + ".js"
	return script, script + ".sha384", nil
}

// CollectorAsset writes the collector release asset of version into outDir
// from a collector build directory (collector/browser/dist after `make
// collector`): the build's index.iife.js, byte for byte, and a .sha384
// file holding its SRI value (sha384-<base64>, the integrity attribute of a
// script tag, as browser.Integrity computes it) and a newline. The build
// is read with browser.Load, so a missing or malformed one is refused. It
// returns the two paths written.
func CollectorAsset(distDir, version, outDir string) (script, sum string, err error) {
	scriptName, sumName, err := CollectorAssetNames(version)
	if err != nil {
		return "", "", err
	}
	b, err := browser.Load(os.DirFS(distDir), nil)
	if err != nil {
		return "", "", err
	}
	cur, ok := b.Current()
	if !ok {
		return "", "", browser.ErrNotBuilt
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", err
	}
	script = filepath.Join(outDir, scriptName)
	sum = filepath.Join(outDir, sumName)
	if err := replaceFile(script, cur.Body, 0o644); err != nil {
		return "", "", err
	}
	if err := replaceFile(sum, []byte(cur.Integrity+"\n"), 0o644); err != nil {
		return "", "", err
	}
	return script, sum, nil
}

// Guard is one mark that keeps a package from being published, which the
// first public release removes.
type Guard struct {
	// Path is the file that holds it.
	Path string
	// What is the mark as written.
	What string
}

func (g Guard) String() string { return g.Path + ": " + g.What }

// guardSource is a package manifest the publish jobs upload from and the
// reader of the publish guards it holds: each mark as written, or an
// error for a manifest the reader cannot take.
type guardSource struct {
	path string
	read func(data []byte) ([]string, error)
}

// guardSources are the manifests whose guards PublishGuards reports, in a
// fixed order: the npm, PyPI, Maven, Composer and MSBuild marks.
var guardSources = []guardSource{
	{"collector/browser/package.json", npmGuards},
	{"clients/node/package.json", npmGuards},
	{"clients/python/pyproject.toml", pypiGuards},
	{"clients/java/pom.xml", mavenGuards},
	{"clients/php/composer.json", composerGuards},
	{DotnetProjectFile, msbuildGuards},
}

// privateMarker is the form of a classifier PyPI refuses.
var privateMarker = regexp.MustCompile(`(?m)^[ \t]*(?:classifiers[ \t]*=[ \t]*\[[ \t]*)?["'](Private ::[^"']*)["']`)

// PublishGuards returns the publish guards the repository still carries:
// "private": true in either npm package.json (npm refuses to publish such
// a package) and any "Private ::" classifier in the Python client's
// pyproject.toml, as a list item at the start of its line (PyPI refuses
// every upload that carries one; a comment that names the prefix is not
// one), <maven.deploy.skip>true</maven.deploy.skip> in the Java client's
// pom.xml (the deploy plugin uploads nothing), "extra":
// {"signalgate-publish": false} in the PHP client's composer.json (the
// project's own mark: Composer has none), and <IsPackable>false</IsPackable>
// in the .NET client's library project (a plain dotnet pack makes no
// package). Every publish job of the release starts by failing while one
// remains, the maven, nuget and php-mirror jobs too.
func PublishGuards(fsys fs.FS) ([]Guard, error) { return publishGuards(fsys, guardSources) }

// publishGuards is PublishGuards over a list of manifests: every mark of
// every manifest, or every problem, each with its path.
func publishGuards(fsys fs.FS, srcs []guardSource) ([]Guard, error) {
	var out []Guard
	var errs []error
	for _, g := range srcs {
		data, err := fs.ReadFile(fsys, g.path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", g.path, err))
			continue
		}
		marks, err := g.read(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", g.path, err))
			continue
		}
		for _, m := range marks {
			out = append(out, Guard{Path: g.path, What: m})
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// npmGuards reads "private": true of a package.json (npm refuses to
// publish such a package).
func npmGuards(data []byte) ([]string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("not a JSON object: %w", err)
	}
	raw, ok := top["private"]
	if !ok {
		return nil, nil
	}
	var private bool
	if err := json.Unmarshal(raw, &private); err != nil {
		return nil, errors.New(`"private" is not a boolean`)
	}
	if private {
		return []string{`"private": true`}, nil
	}
	return nil, nil
}

// pypiGuards reads every "Private ::" classifier of a pyproject.toml.
func pypiGuards(data []byte) ([]string, error) {
	var out []string
	for _, m := range privateMarker.FindAllStringSubmatch(string(data), -1) {
		out = append(out, "classifier "+m[1])
	}
	return out, nil
}

// mavenGuards reads <maven.deploy.skip>true</maven.deploy.skip> in the
// <properties> of a pom.xml's <project> (the deploy plugin then uploads
// nothing; a profile's properties are not read, since a profile can be
// switched off). false is no guard; any other value is refused.
func mavenGuards(data []byte) ([]string, error) {
	found, err := xmlScan(data, func(stack []string, _ xml.StartElement) (bool, error) {
		if len(stack) == 1 && stack[0] != "project" {
			return false, fmt.Errorf("the root element is <%s>, want <project>", stack[0])
		}
		return len(stack) == 3 && stack[1] == "properties" && stack[2] == "maven.deploy.skip", nil
	})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range found {
		switch f.text {
		case "true":
			out = append(out, "<maven.deploy.skip>true</maven.deploy.skip>")
		case "false":
		default:
			return nil, fmt.Errorf("<maven.deploy.skip> is %q, want true or false", f.text)
		}
	}
	return out, nil
}

// composerGuards reads "extra": {"signalgate-publish": false} of a
// composer.json, the project's own mark that the PHP client is not
// published yet (Composer has no flag of its own). true is no guard; a
// value that is not a boolean, or an "extra" that is not an object, is
// refused.
func composerGuards(data []byte) ([]string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("not a JSON object: %w", err)
	}
	raw, ok := top["extra"]
	if !ok {
		return nil, nil
	}
	var extra map[string]json.RawMessage
	if err := json.Unmarshal(raw, &extra); err != nil || extra == nil {
		return nil, errors.New(`"extra" is not an object`)
	}
	raw, ok = extra["signalgate-publish"]
	if !ok {
		return nil, nil
	}
	var publish bool
	if err := json.Unmarshal(raw, &publish); err != nil {
		return nil, errors.New(`"extra"."signalgate-publish" is not a boolean`)
	}
	if !publish {
		return []string{`"extra": {"signalgate-publish": false}`}, nil
	}
	return nil, nil
}

// msbuildGuards reads <IsPackable>false</IsPackable> in a <PropertyGroup>
// of an MSBuild project's <Project> (dotnet pack then makes no package;
// MSBuild compares names and the value case-insensitively). true is no
// guard; any other value, a conditional IsPackable, and one in a nested
// <PropertyGroup> (a <Choose>'s <When> or <Otherwise>, or a <Target>'s)
// are refused.
func msbuildGuards(data []byte) ([]string, error) {
	conditional := func(el xml.StartElement) bool {
		for _, a := range el.Attr {
			if strings.EqualFold(a.Name.Local, "Condition") {
				return true
			}
		}
		return false
	}
	var groupConditional bool
	found, err := xmlScan(data, func(stack []string, el xml.StartElement) (bool, error) {
		switch {
		case len(stack) == 1 && !strings.EqualFold(stack[0], "Project"):
			return false, fmt.Errorf("the root element is <%s>, want <Project>", stack[0])
		case len(stack) == 2 && strings.EqualFold(stack[1], "PropertyGroup"):
			groupConditional = conditional(el)
		case len(stack) == 3 && strings.EqualFold(stack[1], "PropertyGroup") && strings.EqualFold(stack[2], "IsPackable"):
			if groupConditional || conditional(el) {
				return false, errors.New("<IsPackable> is conditional, want one plain mark")
			}
			return true, nil
		case len(stack) > 3 && strings.EqualFold(stack[len(stack)-1], "IsPackable") && strings.EqualFold(stack[len(stack)-2], "PropertyGroup"):
			return false, errors.New("<IsPackable> is in a nested <PropertyGroup> (of a <Choose> or a <Target>), want one plain mark")
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range found {
		switch {
		case strings.EqualFold(f.text, "false"):
			out = append(out, "<IsPackable>"+f.text+"</IsPackable>")
		case strings.EqualFold(f.text, "true"):
		default:
			return nil, fmt.Errorf("<IsPackable> is %q, want true or false", f.text)
		}
	}
	return out, nil
}

// replaceFile writes data to path through a temporary file in its
// directory, with mode, so a reader sees the old file or the new one.
func replaceFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr == nil {
		werr = os.Chmod(tmp, mode)
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		os.Remove(tmp)
	}
	return werr
}

// xmlText is one element whose text an XML reader took: the byte range of
// its text and the text.
type xmlText struct {
	start, end int
	text       string
}

// xmlScan walks an XML document. at is called for every start element
// with the stack of local names from the root (its own last); it returns
// whether the element's text is wanted, or an error that refuses the
// document. A wanted element must hold plain character data only: no
// child element, comment, processing instruction, entity or CDATA
// section, so that its bytes are its value.
func xmlScan(data []byte, at func(stack []string, el xml.StartElement) (bool, error)) ([]xmlText, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	var stack []string
	var out []xmlText
	target := -1 // the depth of the wanted element we are in, or -1
	var cur xmlText
	roots := 0
	for {
		before := int(dec.InputOffset())
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not well-formed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if target >= 0 {
				return nil, fmt.Errorf("<%s> holds an element <%s>, want plain text", stack[target-1], t.Name.Local)
			}
			if len(stack) == 0 {
				roots++
				if roots > 1 {
					return nil, errors.New("not one XML document: a second root element follows")
				}
			}
			stack = append(stack, t.Name.Local)
			want, err := at(stack, t)
			if err != nil {
				return nil, err
			}
			if want {
				target = len(stack)
				cur = xmlText{start: int(dec.InputOffset()), end: -1}
			}
		case xml.EndElement:
			if target == len(stack) {
				cur.end = before
				raw := string(data[cur.start:cur.end])
				if raw != cur.text {
					return nil, fmt.Errorf("<%s> holds an entity or a CDATA section, want plain text", t.Name.Local)
				}
				out = append(out, cur)
				target = -1
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if target >= 0 {
				cur.text += string(t)
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
			if target >= 0 {
				return nil, fmt.Errorf("<%s> holds a comment or a directive, want plain text", stack[target-1])
			}
		}
	}
	if roots == 0 {
		return nil, errors.New("no XML element")
	}
	return out, nil
}

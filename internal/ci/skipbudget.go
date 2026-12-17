package ci

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The test suites the skip budget knows. The Go suites write `go test
// -json` streams; every other suite writes JUnit XML, the Java client's
// as Maven Surefire's directory of one TEST-*.xml file per test class.
const (
	SuiteGo            = "go"
	SuiteClientsGo     = "clients-go"
	SuiteClientsNode   = "clients-node"
	SuiteClientsPython = "clients-python"
	SuiteClientsJava   = "clients-java"
	SuiteClientsPHP    = "clients-php"
	SuiteClientsDotnet = "clients-dotnet"
	SuiteCollector     = "collector"
	SuiteClientsT1     = "clients-t1"
)

// Suites returns the suite names in a fixed order.
func Suites() []string {
	return []string{SuiteGo, SuiteClientsGo, SuiteClientsNode, SuiteClientsPython, SuiteClientsJava, SuiteClientsPHP,
		SuiteClientsDotnet, SuiteCollector, SuiteClientsT1}
}

// Platforms returns the platforms a baseline lists: this host's darwin
// and the CI runners' linux and windows.
func Platforms() []string {
	return []string{"darwin", "linux", "windows"}
}

// BaselineFormat and BaselineVersion identify a skip baseline file.
const (
	BaselineFormat  = "signalgate-skip-baseline"
	BaselineVersion = 1
)

// Allowed is one test a suite may skip on a platform.
type Allowed struct {
	// Name is the test's name as ReadReport gives it.
	Name string `json:"name"`
	// Count is how many skipped results of that name the run may hold
	// (1 when it is left out).
	Count int `json:"count,omitempty"`
	// Reason says why the test skips there.
	Reason string `json:"reason"`
}

// Baseline is the committed list of allowed skips, per suite and platform.
type Baseline struct {
	Format  string                          `json:"format"`
	Version int                             `json:"version"`
	Suites  map[string]map[string][]Allowed `json:"suites"`
}

// LoadBaseline reads a baseline: its format and version, known suites and
// platforms only, and a name and a reason for every entry.
func LoadBaseline(r io.Reader) (Baseline, error) {
	var b Baseline
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, fmt.Errorf("the skip baseline is not valid: %w", err)
	}
	if b.Format != BaselineFormat || b.Version != BaselineVersion {
		return b, fmt.Errorf("the skip baseline has format %q version %d, want %q version %d", b.Format, b.Version, BaselineFormat, BaselineVersion)
	}
	for suite, platforms := range b.Suites {
		for platform, list := range platforms {
			if !slices.Contains(Suites(), suite) || !slices.Contains(Platforms(), platform) {
				return b, fmt.Errorf("the skip baseline is not valid: unknown suite or platform %s on %s", suite, platform)
			}
			for _, a := range list {
				if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.Reason) == "" || a.Count < 0 {
					return b, fmt.Errorf("the skip baseline is not valid: %s on %s: an entry without a name or a reason, or with a count below 1", suite, platform)
				}
			}
		}
	}
	return b, nil
}

// Result is what one suite's report holds: its test results, its failed
// results (in a Go stream, a failed package's too), and its skipped ones
// counted by name.
type Result struct {
	Tests, Failed int
	Skips         map[string]int
}

// Skipped is the number of skipped results.
func (r Result) Skipped() int {
	n := 0
	for _, c := range r.Skips {
		n += c
	}
	return n
}

// ReadReport reads the report of suite at path. A Go suite's is a `go
// test -json` stream: a test's name is its package's import path, a dot
// and its name with any subtest path. Any other suite's is a JUnit XML
// file, or a directory whose TEST-*.xml files are read (Surefire's): a
// test's name is its classname, "::" and its name, from which a leading
// "classname." is cut (xunit.v3 names a test by its class and method).
func ReadReport(suite, path string) (Result, error) {
	res := Result{Skips: map[string]int{}}
	if !slices.Contains(Suites(), suite) {
		return res, fmt.Errorf("unknown suite %q", suite)
	}
	files := []string{path}
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		files, _ = filepath.Glob(filepath.Join(path, "TEST-*.xml"))
	}
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return res, err
		}
		if suite == SuiteGo || suite == SuiteClientsGo || suite == SuiteClientsT1 {
			err = readGoJSON(f, &res)
		} else {
			err = readJUnit(f, &res)
		}
		f.Close()
		if err != nil {
			return res, fmt.Errorf("%s: %w", filepath.ToSlash(name), err)
		}
	}
	return res, nil
}

func readGoJSON(r io.Reader, res *Result) error {
	dec := json.NewDecoder(r)
	for {
		var ev struct{ Action, Package, Test string }
		if err := dec.Decode(&ev); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if ev.Action == "fail" {
			res.Failed++
		}
		if ev.Test == "" || (ev.Action != "pass" && ev.Action != "fail" && ev.Action != "skip") {
			continue
		}
		res.Tests++
		if ev.Action == "skip" {
			res.Skips[ev.Package+"."+ev.Test]++
		}
	}
}

func readJUnit(r io.Reader, res *Result) error {
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "testcase" {
			continue
		}
		var c struct {
			Classname string     `xml:"classname,attr"`
			Name      string     `xml:"name,attr"`
			Skipped   []struct{} `xml:"skipped"`
			Failure   []struct{} `xml:"failure"`
			Error     []struct{} `xml:"error"`
		}
		if err := dec.DecodeElement(&c, &start); err != nil {
			return err
		}
		res.Tests++
		name := c.Name
		if short, ok := strings.CutPrefix(name, c.Classname+"."); ok && c.Classname != "" && short != "" {
			name = short
		}
		switch {
		case len(c.Failure) > 0 || len(c.Error) > 0:
			res.Failed++
		case len(c.Skipped) > 0:
			res.Skips[c.Classname+"::"+name]++
		}
	}
}

// Check returns what the baseline does not allow in a suite's result on
// platform: no test, a failure, a skipped name it does not list, or one
// skipped more often than its count.
func (b Baseline) Check(suite, platform string, res Result) []string {
	var problems []string
	if res.Tests == 0 {
		problems = append(problems, "the report holds no test")
	}
	if res.Failed > 0 {
		problems = append(problems, "the report records a failure")
	}
	allowed := map[string]int{}
	for _, a := range b.Suites[suite][platform] {
		allowed[a.Name] = max(a.Count, 1)
	}
	for _, name := range slices.Sorted(maps.Keys(res.Skips)) {
		n := res.Skips[name]
		if limit, ok := allowed[name]; !ok {
			problems = append(problems, fmt.Sprintf("new skip: %s skipped %s; the baseline does not list it for %s on %s", name, times(n), suite, platform))
		} else if n > limit {
			problems = append(problems, fmt.Sprintf("more skips: %s skipped %s; the baseline allows %s", name, times(n), times(limit)))
		}
	}
	return problems
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

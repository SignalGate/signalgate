package ci

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// modulePath is the module the repository root's go.mod declares.
const modulePath = "github.com/SignalGate/signalgate"

// repoRoot walks up from the working directory to the go.mod declaring
// modulePath (so the tests also run under -trimpath).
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
				if f := strings.Fields(sc.Text()); len(f) == 2 && f[0] == "module" && f[1] == modulePath {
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

// committedBaseline is testdata/ci/skip-baseline.json.
func committedBaseline(t *testing.T) Baseline {
	t.Helper()
	f, err := os.Open(filepath.Join(repoRoot(t), "testdata", "ci", "skip-baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := LoadBaseline(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A run of the PHP client that skips 4 tests, in PHPUnit 10.5's shape.
const php81Report = `<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="/work/clients/php/phpunit.xml" tests="5" assertions="9" errors="0" failures="0" skipped="4" time="1.2">
    <testsuite name="clients-php" tests="5" assertions="9" errors="0" failures="0" skipped="4" time="1.2">
      <testsuite name="SignalGate\Oss\Tests\LogTest" file="/work/clients/php/tests/LogTest.php" tests="4" assertions="9" errors="0" failures="0" skipped="3" time="0.9">
        <testcase name="testALogIsDelivered" file="/work/clients/php/tests/LogTest.php" line="30" class="SignalGate\Oss\Tests\LogTest" classname="SignalGate.Oss.Tests.LogTest" assertions="9" time="0.9"/>
        <testcase name="testNoAttemptBeginsOnceTheDeadlineHasCome" file="/work/clients/php/tests/LogTest.php" line="348" class="SignalGate\Oss\Tests\LogTest" classname="SignalGate.Oss.Tests.LogTest" assertions="0" time="0.01">
          <skipped/>
        </testcase>
        <testcase name="testAChildThatReturnsBetweenACheckAndItsActLeavesTheParentsEventsAlone" file="/work/clients/php/tests/LogTest.php" line="402" class="SignalGate\Oss\Tests\LogTest" classname="SignalGate.Oss.Tests.LogTest" assertions="0" time="0.01">
          <skipped/>
        </testcase>
        <testcase name="testACloseInsideTheFirstLogsPreparationLeavesNoEventQueued" file="/work/clients/php/tests/LogTest.php" line="455" class="SignalGate\Oss\Tests\LogTest" classname="SignalGate.Oss.Tests.LogTest" assertions="0" time="0.01">
          <skipped/>
        </testcase>
      </testsuite>
      <testsuite name="SignalGate\Oss\Tests\ShutdownTest" file="/work/clients/php/tests/ShutdownTest.php" tests="1" assertions="0" errors="0" failures="0" skipped="1" time="0.01">
        <testcase name="testAFatalErrorInsideTheFirstLogsPreparationLeavesTheEndAlone" file="/work/clients/php/tests/ShutdownTest.php" line="411" class="SignalGate\Oss\Tests\ShutdownTest" classname="SignalGate.Oss.Tests.ShutdownTest" assertions="0" time="0.01">
          <skipped/>
        </testcase>
      </testsuite>
    </testsuite>
  </testsuite>
</testsuites>
`

// A Surefire class file around its cases.
func surefireFile(class, cases string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<testsuite xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" version="3.0" name="` + class + `" time="0.05" tests="2" errors="0" skipped="1" failures="0">
  <properties>
    <property name="java.version" value="17.0.13"/>
  </properties>
` + cases + `</testsuite>
`
}

// dialect is one runner's report: files written into a directory, the
// path the budget reads, and the names of the tests it skips.
type dialect struct {
	suite string
	files map[string]string
	path  string
	skips []string
	// empty is the runner's report of a run in which no test ran.
	empty map[string]string
}

var dialects = []dialect{{
	suite: SuiteClientsT1,
	files: map[string]string{"t1.json": `{"Action":"start","Package":"example.test/app"}
{"Action":"run","Package":"example.test/app","Test":"TestClients_T1"}
{"Action":"run","Package":"example.test/app","Test":"TestClients_T1/php"}
{"Action":"output","Package":"example.test/app","Test":"TestClients_T1/php","Output":"    no php here\n"}
{"Action":"skip","Package":"example.test/app","Test":"TestClients_T1/php","Elapsed":0}
{"Action":"pass","Package":"example.test/app","Test":"TestClients_T1","Elapsed":1.5}
{"Action":"pass","Package":"example.test/app","Elapsed":1.6}
{"Action":"skip","Package":"example.test/notests","Elapsed":0}
`},
	path:  "t1.json",
	skips: []string{"example.test/app.TestClients_T1/php"},
	empty: map[string]string{"t1.json": `{"Action":"start","Package":"example.test/app"}
{"Action":"output","Package":"example.test/app","Output":"testing: warning: no tests to run\n"}
{"Action":"pass","Package":"example.test/app","Elapsed":0.1}
`},
}, {
	suite: SuiteClientsPython,
	files: map[string]string{"py.xml": `<?xml version="1.0" encoding="utf-8"?><testsuites name="pytest tests"><testsuite name="pytest" errors="0" failures="0" skipped="1" tests="2" time="0.2" hostname="h"><testcase classname="tests.test_client" name="test_check_fails_open" time="0.01" /><testcase classname="tests.test_dual_stack" name="test_log_with_its_default_timeout_is_delivered_over_ipv4" time="0.0"><skipped type="pytest.skip" message="localhost does not resolve to ::1">tests/test_dual_stack.py:40: localhost does not resolve to ::1</skipped></testcase></testsuite></testsuites>`},
	path:  "py.xml",
	skips: []string{"tests.test_dual_stack::test_log_with_its_default_timeout_is_delivered_over_ipv4"},
	empty: map[string]string{"py.xml": `<?xml version="1.0" encoding="utf-8"?><testsuites name="pytest tests"><testsuite name="pytest" errors="0" failures="0" skipped="0" tests="0" time="0.0" hostname="h" /></testsuites>`},
}, {
	suite: SuiteClientsJava,
	files: map[string]string{
		"surefire-reports/TEST-ai.signalgate.oss.CheckTest.xml": surefireFile("ai.signalgate.oss.CheckTest", `  <testcase name="failsOpen" classname="ai.signalgate.oss.CheckTest" time="0.002"/>
  <testcase name="needsIpv6" classname="ai.signalgate.oss.CheckTest" time="0.0">
    <skipped type="org.opentest4j.TestAbortedException"><![CDATA[Assumption failed: no ipv6]]></skipped>
  </testcase>
`),
		"surefire-reports/TEST-ai.signalgate.oss.LogTest.xml": surefireFile("ai.signalgate.oss.LogTest", `  <testcase name="delivers" classname="ai.signalgate.oss.LogTest" time="0.002"/>
`),
		"surefire-reports/ai.signalgate.oss.LogTest.txt": "Tests run: 1\n",
	},
	path:  "surefire-reports",
	skips: []string{"ai.signalgate.oss.CheckTest::needsIpv6"},
	empty: map[string]string{"surefire-reports/ai.signalgate.oss.LogTest.txt": "Tests run: 0\n"},
}, {
	suite: SuiteClientsPHP,
	files: map[string]string{"php.xml": php81Report},
	path:  "php.xml",
	skips: []string{
		"SignalGate.Oss.Tests.LogTest::testNoAttemptBeginsOnceTheDeadlineHasCome",
		"SignalGate.Oss.Tests.LogTest::testAChildThatReturnsBetweenACheckAndItsActLeavesTheParentsEventsAlone",
		"SignalGate.Oss.Tests.LogTest::testACloseInsideTheFirstLogsPreparationLeavesNoEventQueued",
		"SignalGate.Oss.Tests.ShutdownTest::testAFatalErrorInsideTheFirstLogsPreparationLeavesTheEndAlone",
	},
	empty: map[string]string{"php.xml": `<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="/work/clients/php/phpunit.xml" tests="0" assertions="0" errors="0" failures="0" skipped="0" time="0"/>
</testsuites>
`},
}, {
	suite: SuiteClientsDotnet,
	files: map[string]string{"dotnet.xml": `<testsuites name="Test results" tests="2" failures="0" errors="0" disabled="0" time="0.1"><testsuite name="/work/SignalGate.Oss.Tests.dll" tests="2" failures="0" errors="0" disabled="0" skipped="1" time="0.1" hostname="localhost"><testcase name="SignalGate.Oss.Tests.CheckTest.FailsOpen" time="0.01" classname="SignalGate.Oss.Tests.CheckTest" /><testcase name="SignalGate.Oss.Tests.CheckTest.NeedsIpv6(port: 1)" time="0.0" classname="SignalGate.Oss.Tests.CheckTest"><skipped>no ipv6</skipped></testcase></testsuite></testsuites>`},
	path:  "dotnet.xml",
	skips: []string{"SignalGate.Oss.Tests.CheckTest::NeedsIpv6(port: 1)"},
	empty: map[string]string{"dotnet.xml": `<testsuites name="Test results" tests="0" failures="0" errors="0" disabled="0" time="0.0"><testsuite name="/work/SignalGate.Oss.Tests.dll" tests="0" failures="0" errors="0" disabled="0" skipped="0" time="0.0" hostname="localhost" /></testsuites>`},
}, {
	suite: SuiteClientsNode,
	files: map[string]string{"node.xml": `<?xml version="1.0" encoding="UTF-8" ?>
<testsuites name="vitest tests" tests="2" failures="0" errors="0" time="0.5">
    <testsuite name="test/client.test.ts" hostname="h" tests="2" failures="0" errors="0" skipped="1" time="0.01">
        <testcase classname="test/client.test.ts" name="check &gt; fails open" time="0.001">
        </testcase>
        <testcase classname="test/client.test.ts" name="check &gt; needs ipv6" time="0">
            <skipped/>
        </testcase>
    </testsuite>
</testsuites>
`},
	path:  "node.xml",
	skips: []string{"test/client.test.ts::check > needs ipv6"},
	empty: map[string]string{"node.xml": `<?xml version="1.0" encoding="UTF-8" ?>
<testsuites name="vitest tests" tests="0" failures="0" errors="0" time="0.1">
</testsuites>
`},
}}

// write writes files into a new directory and returns path in it.
func write(t *testing.T, files map[string]string, path string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "surefire-reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, filepath.FromSlash(path))
}

// TestSkipBudget_EveryDialect: on each runner's report, a skip the
// baseline does not list fails, a listed one passes, and a report in
// which no test ran fails. The baseline is the committed one, with the
// fixtures' skips added on linux where it lists none, and darwin's list
// emptied, so a skip there is unlisted.
func TestSkipBudget_EveryDialect(t *testing.T) {
	b := committedBaseline(t)
	for _, d := range dialects {
		t.Run(d.suite, func(t *testing.T) {
			if len(b.Suites[d.suite]["linux"]) == 0 {
				b.Suites[d.suite]["linux"] = nil
				for _, s := range d.skips {
					b.Suites[d.suite]["linux"] = append(b.Suites[d.suite]["linux"], Allowed{Name: s, Reason: "a test reason"})
				}
			}
			res, err := ReadReport(d.suite, write(t, d.files, d.path))
			if err != nil {
				t.Fatal(err)
			}
			if p := b.Check(d.suite, "linux", res); len(p) != 0 {
				t.Errorf("listed skips on linux: %q", p)
			}
			b.Suites[d.suite]["darwin"] = nil
			p := b.Check(d.suite, "darwin", res)
			if len(p) != len(d.skips) || !strings.HasPrefix(p[0], "new skip: ") {
				t.Errorf("unlisted skips on darwin: %q, want a new skip for each of %q", p, d.skips)
			}
			res.Skips[d.skips[0]]++
			if p := b.Check(d.suite, "linux", res); len(p) != 1 || !strings.HasPrefix(p[0], "more skips: "+d.skips[0]+" skipped 2 times") {
				t.Errorf("a listed skip twice: %q", p)
			}
			empty, err := ReadReport(d.suite, write(t, d.empty, d.path))
			if p := b.Check(d.suite, "linux", empty); err != nil || len(p) != 1 || p[0] != "the report holds no test" {
				t.Errorf("no test ran: %q, %v", p, err)
			}
			if d.path != "surefire-reports" {
				cut := map[string]string{d.path: d.files[d.path][:len(d.files[d.path])-4]}
				if _, err := ReadReport(d.suite, write(t, cut, d.path)); err == nil {
					t.Error("a cut-off report was read")
				}
			}
		})
	}
}

// TestSkipBudget_Failures: a report that records a failed test, or a Go
// package that failed to build, fails.
func TestSkipBudget_Failures(t *testing.T) {
	b := committedBaseline(t)
	for _, c := range []struct{ suite, report string }{
		{SuiteGo, `{"Action":"run","Package":"p","Test":"TestA"}` + "\n" + `{"Action":"fail","Package":"p","Test":"TestA"}`},
		{SuiteGo, `{"Action":"build-fail","ImportPath":"p"}` + "\n" + `{"Action":"fail","Package":"p"}`},
		{SuiteCollector, `<testsuites><testsuite><testcase classname="tests/a.test.ts" name="a"><failure message="boom"/></testcase></testsuite></testsuites>`},
		{SuiteCollector, `<testsuites><testsuite><testcase classname="tests/a.test.ts" name="a"><error/></testcase></testsuite></testsuites>`},
	} {
		res, err := ReadReport(c.suite, write(t, map[string]string{"r": c.report}, "r"))
		if p := b.Check(c.suite, "linux", res); err != nil || len(p) == 0 || p[len(p)-1] != "the report records a failure" {
			t.Errorf("%s: %q, %v", c.report, p, err)
		}
	}
}

// TestLoadBaseline: the committed baseline loads and lists no skip for a
// missing Docker, so a full run needs Docker on every platform; a baseline
// of another format, or with an unknown suite, an entry without a reason or
// an unknown member, does not load.
func TestLoadBaseline(t *testing.T) {
	b := committedBaseline(t)
	for suite, platforms := range b.Suites {
		for platform, entries := range platforms {
			for _, e := range entries {
				if strings.Contains(e.Reason, "Docker") {
					t.Errorf("%s on %s lists %s for a missing Docker: %q", suite, platform, e.Name, e.Reason)
				}
			}
		}
	}
	for _, doc := range []string{
		`{"format":"skips","version":1,"suites":{}}`,
		`{"format":"signalgate-skip-baseline","version":2,"suites":{}}`,
		`{"format":"signalgate-skip-baseline","version":1,"suites":{},"comment":"x"}`,
		`{"format":"signalgate-skip-baseline","version":1,"suites":{"go-short":{"linux":[]}}}`,
		`{"format":"signalgate-skip-baseline","version":1,"suites":{"go":{"freebsd":[]}}}`,
		`{"format":"signalgate-skip-baseline","version":1,"suites":{"go":{"linux":[{"name":"p.TestX","reason":" "}]}}}`,
		`{"format":"signalgate-skip-baseline","version":1,"suites":{"go":{"linux":[{"name":"p.TestX","reason":"why","until":"v2"}]}}}`,
	} {
		if _, err := LoadBaseline(strings.NewReader(doc)); err == nil {
			t.Errorf("loaded %s", doc)
		}
	}
}

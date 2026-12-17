package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/SignalGate/signalgate/collector/browser"
)

func runVersion(version string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Version(args, version, &out, &errOut)
	return code, out.String(), errOut.String()
}

// withBundle makes the collector of this binary the given dist/ and
// previous/ contents for one test.
func withBundle(t *testing.T, dist, previous fstest.MapFS) {
	t.Helper()
	prev := collectorBundle
	collectorBundle = func() (*browser.Bundle, error) { return browser.Load(dist, previous) }
	t.Cleanup(func() { collectorBundle = prev })
}

// collectorScript is a stand-in for the collector's IIFE.
var collectorScript = &fstest.MapFile{Data: []byte(`var SignalGateOSS=(()=>{})();`)}

// TestVersion_Plain prints the version and nothing else, without looking
// at the collector (a binary without one, or with a broken one, still
// answers).
func TestVersion_Plain(t *testing.T) {
	prev := collectorBundle
	collectorBundle = func() (*browser.Bundle, error) {
		t.Error("plain version read the collector")
		return nil, errors.New("not read")
	}
	t.Cleanup(func() { collectorBundle = prev })
	for _, v := range []string{"dev", "v0.1.0"} {
		code, out, errOut := runVersion(v)
		if code != 0 || out != v+"\n" || errOut != "" {
			t.Errorf("version %s: exit %d, stdout %q, stderr %q", v, code, out, errOut)
		}
	}
}

// TestVersion_RequireCollector: with the flag, the version is printed only
// when a collector build is embedded; otherwise exit 1 with the reason and
// how to fix it, and nothing on stdout.
func TestVersion_RequireCollector(t *testing.T) {
	for _, flag := range []string{"--require-collector", "-require-collector"} {
		withBundle(t, fstest.MapFS{"index.iife.js": collectorScript, ".gitkeep": {}}, fstest.MapFS{".gitkeep": {}})
		code, out, errOut := runVersion("v0.1.0", flag)
		if code != 0 || out != "v0.1.0\n" || errOut != "" {
			t.Errorf("%s with a build: exit %d, stdout %q, stderr %q", flag, code, out, errOut)
		}

		withBundle(t, fstest.MapFS{".gitkeep": {}}, fstest.MapFS{".gitkeep": {}})
		code, out, errOut = runVersion("v0.1.0", flag)
		if code != 1 || out != "" || !strings.Contains(errOut, "no collector build is embedded") || !strings.Contains(errOut, "make collector") {
			t.Errorf("%s without a build: exit %d, stdout %q, stderr %q", flag, code, out, errOut)
		}
	}
	// A dev binary needs the build too.
	withBundle(t, fstest.MapFS{}, nil)
	if code, out, _ := runVersion("dev", "--require-collector"); code != 1 || out != "" {
		t.Errorf("dev without a build: exit %d, stdout %q", code, out)
	}
}

// TestVersion_RequireCollectorChecksTheSlot: a malformed previous-minor slot,
// one that does not hold the minor before the binary's, or an empty one on a
// release from 0.2 on, fails the check; a broken build, or a stray file in
// the slot, is reported as such.
func TestVersion_RequireCollectorChecksTheSlot(t *testing.T) {
	dist := fstest.MapFS{"index.iife.js": collectorScript}
	for name, tc := range map[string]struct {
		version  string
		dist     fstest.MapFS
		previous fstest.MapFS
		code     int
		stderr   string
	}{
		"previous minor":       {"v0.2.0", dist, fstest.MapFS{"0.1.4.js": collectorScript}, 0, ""},
		"0.1 has no previous":  {"v0.1.0", dist, fstest.MapFS{"0.0.9.js": collectorScript}, 1, "not a release of the minor before 0.1.0"},
		"two minors back":      {"v0.3.0", dist, fstest.MapFS{"0.1.4.js": collectorScript}, 1, "previous-minor collector slot"},
		"two builds":           {"v0.2.0", dist, fstest.MapFS{"0.1.3.js": collectorScript, "0.1.4.js": collectorScript}, 1, "holds 2 builds"},
		"badly named":          {"v0.2.0", dist, fstest.MapFS{"latest.js": collectorScript}, 1, "is not named <X.Y.Z>.js"},
		"broken current build": {"v0.1.0", fstest.MapFS{"index.iife.js": {Data: []byte("x")}}, nil, 1, "malformed collector build"},
		"0.2 without the slot": {"v0.2.0", dist, fstest.MapFS{".gitkeep": {}}, 1, "a 0.2.0 binary must carry a 0.1.* build"},
		"1.0 without the slot": {"v1.0.0", dist, nil, 1, "a 1.0.0 binary must carry a 0.*.* build"},
		"0.1 without the slot": {"v0.1.3", dist, fstest.MapFS{".gitkeep": {}}, 0, ""},
		"dev without the slot": {"dev", dist, nil, 0, ""},
		"stray file in slot":   {"v0.2.0", dist, fstest.MapFS{"0.1.4.js": collectorScript, ".DS_Store": {Data: []byte{0}}}, 1, "previous/.DS_Store"},
	} {
		t.Run(name, func(t *testing.T) {
			withBundle(t, tc.dist, tc.previous)
			code, out, errOut := runVersion(tc.version, "--require-collector")
			if code != tc.code || !strings.Contains(errOut, tc.stderr) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d and %q", code, out, errOut, tc.code, tc.stderr)
			}
			if (code == 0) != (out == tc.version+"\n") {
				t.Errorf("stdout %q with exit %d", out, code)
			}
		})
	}
}

// TestVersion_UsageErrors: anything but no argument, the flag or a help
// flag is a usage error (2) with the usage on stderr; help prints the usage
// on stdout with 0.
func TestVersion_UsageErrors(t *testing.T) {
	withBundle(t, fstest.MapFS{"index.iife.js": collectorScript}, nil)
	for _, args := range [][]string{
		{"--bogus"}, {"extra"}, {"--require-collector", "extra"}, {"--require-collector", "--require-collector"},
		{"--require-collector=true"}, {"--require-collector=false"}, {"require-collector"},
	} {
		code, out, errOut := runVersion("dev", args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "unexpected arguments") || !strings.Contains(errOut, VersionUsage) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	for _, flag := range []string{"-h", "-help", "--help"} {
		code, out, errOut := runVersion("dev", flag)
		if code != 0 || out != VersionUsage || errOut != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", flag, code, out, errOut)
		}
	}
}

// TestVersion_WriteFailure: a version that cannot be written is exit 1.
func TestVersion_WriteFailure(t *testing.T) {
	var errOut bytes.Buffer
	if code := Version(nil, "dev", failingWriter{}, &errOut); code != 1 || !strings.Contains(errOut.String(), "write") {
		t.Errorf("exit %d, stderr %q", code, errOut.String())
	}
}

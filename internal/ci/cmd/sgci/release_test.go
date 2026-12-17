package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/release"
)

// repoDir is the repository root, four levels above this package.
var repoDir = filepath.Join("..", "..", "..", "..")

// TestFillPreviousAndAsset: a pin of none fills nothing for 0.1.x and
// prints no version; a pinned build is written from its tarball; the
// release asset is the build with its sha384.
func TestFillPreviousAndAsset(t *testing.T) {
	dir := t.TempDir()
	slot := filepath.Join(dir, filepath.FromSlash(release.PreviousSlot))
	if err := os.MkdirAll(slot, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, slot, browser.Placeholder, "")
	writeFile(t, dir, release.PreviousLock, "# 0.1.x\nversion none\nsha384 none\n")
	if code, out, _ := sgci(t, "fill-previous", "--dir", dir, "--print-pin"); code != 0 || out != "" {
		t.Errorf("--print-pin of a none pin: exit %d, %q", code, out)
	}
	if code, out, _ := sgci(t, "fill-previous", "--dir", dir, "--version", "0.1.0"); code != 0 || !strings.Contains(out, "the slot is left empty") {
		t.Errorf("fill-previous 0.1.0: exit %d\n%s", code, out)
	}
	if code, out, _ := sgci(t, "fill-previous", "--dir", dir, "--version", "0.2.0"); code != 1 || !strings.Contains(out, "must carry a 0.1.* collector build") {
		t.Errorf("fill-previous 0.2.0 with no pin: exit %d\n%s", code, out)
	}

	body := []byte("var " + browser.GlobalName + "={};\n")
	lock := "version 0.1.4\nsha384 " + browser.Integrity(body) + "\n"
	writeFile(t, dir, release.PreviousLock, lock)
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: release.TarballScript, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write(body)
	tw.Close()
	gz.Close()
	tarball := writeFile(t, t.TempDir(), "signalgate-oss-browser-0.1.4.tgz", tgz.String())
	if code, out, _ := sgci(t, "fill-previous", "--dir", dir, "--print-pin"); code != 0 || out != "0.1.4\n" {
		t.Errorf("--print-pin: exit %d, %q", code, out)
	}
	code, out, errOut := sgci(t, "fill-previous", "--dir", dir, "--version", "v0.2.0", "--tarball", tarball)
	if code != 0 || !strings.Contains(out, "wrote ") {
		t.Fatalf("fill-previous with the tarball: exit %d\n%s%s", code, out, errOut)
	}
	if data, err := os.ReadFile(filepath.Join(slot, "0.1.4.js")); err != nil || !bytes.Equal(data, body) {
		t.Errorf("the slot build: %v", err)
	}

	dist := t.TempDir()
	writeFile(t, dist, browser.ScriptFile, string(body))
	outDir := filepath.Join(t.TempDir(), "release")
	code, out, errOut = sgci(t, "release-asset", "--dist", dist, "--version", "0.2.0", "--out", outDir)
	if code != 0 || !strings.Contains(out, "collector-0.2.0.js and ") {
		t.Fatalf("release-asset: exit %d\n%s%s", code, out, errOut)
	}
	if data, _ := os.ReadFile(filepath.Join(outDir, "collector-0.2.0.js.sha384")); string(data) != browser.Integrity(body)+"\n" {
		t.Errorf("the .sha384 holds %q", data)
	}
}

// TestPublishGuard: the first public release removed the guards, so the
// repository passes; a tree that carries them fails naming each.
func TestPublishGuard(t *testing.T) {
	if code, out, _ := sgci(t, "publish-guard", "--dir", repoDir); code != 0 || !strings.Contains(out, "no package carries a publish guard") {
		t.Errorf("publish-guard on the repository: exit %d\n%s", code, out)
	}
	dir := t.TempDir()
	for p, content := range map[string]string{
		"collector/browser/package.json":                          `{"name":"a","private":true}`,
		"clients/node/package.json":                               `{"name":"b","private":true}`,
		"clients/python/pyproject.toml":                           "[project]\nclassifiers = [\"Private :: Do Not Upload\"]\n",
		"clients/java/pom.xml":                                    "<project><properties><maven.deploy.skip>true</maven.deploy.skip></properties></project>",
		"clients/php/composer.json":                               `{"name":"signalgate/signalgate-oss","extra":{"signalgate-publish":false}}`,
		"clients/dotnet/src/SignalGate.Oss/SignalGate.Oss.csproj": "<Project><PropertyGroup><IsPackable>false</IsPackable></PropertyGroup></Project>",
	} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, p, content)
	}
	if code, out, _ := sgci(t, "publish-guard", "--dir", dir); code != 1 || strings.Count(out, "guard ") != 6 || !strings.Contains(out, "6 publish guards remain") {
		t.Errorf("publish-guard with the six guards: exit %d\n%s", code, out)
	}
}

// TestReleaseCommands_EchoNoTypedValue: a value typed into a release
// subcommand's flag or as an argument is never printed back, whatever the
// exit code.
func TestReleaseCommands_EchoNoTypedValue(t *testing.T) {
	secret := newProbe(t, credential.APIKey)
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"fill-previous", "--dir", repoDir}, 2},
		{[]string{"fill-previous", "--dir", repoDir, "--version", secret}, 1},
		{[]string{"release-asset"}, 2},
		{[]string{"release-asset", "--version", secret}, 1},
		{[]string{"publish-guard", "--" + secret}, 2},
	}
	for _, c := range cases {
		code, rawOut, rawErr := sgciRaw(t, c.args...)
		if code != c.code {
			t.Errorf("sgci %s (%d args): exit %d, want %d (%s%s)", c.args[0], len(c.args), code, c.code, redact(rawOut), redact(rawErr))
		}
		if strings.Contains(rawOut+rawErr, secret) || strings.Contains(rawOut+rawErr, secret[4:20]) {
			t.Errorf("sgci %s with %d args echoes a typed value", c.args[0], len(c.args))
		}
	}
}

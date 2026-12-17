package release

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The release workflow's publish scripts, run as its jobs run them (sh, the
// step's environment), against a throwaway signing key, a stand-in for curl
// and local repositories: nothing leaves the host.

// runScript runs scripts/<name> of the repository with sh in dir, with env
// added to a clean environment (PATH, HOME, LC_ALL=C and no git
// configuration of the host's), and returns its exit code and output.
func runScript(t *testing.T, dir, name string, env []string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(repoRoot(t), "scripts", name)}, args...)...)
	cmd.Dir = dir
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "LC_ALL=C",
		"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
	}, env...)
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		cmd.Env = append(cmd.Env, "TMPDIR="+tmp)
	}
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), string(out)
	} else if err != nil {
		t.Fatal(err)
	}
	return 0, string(out)
}

// gpgKey is a throwaway signing key in a GnuPG home of its own: a primary
// key that signs, with a signing subkey, which gpg would pick by default.
type gpgKey struct {
	home, fpr, armored, passphrase string
}

// newGPGKey makes a throwaway key, or skips the test where gpg, zip or unzip
// is not installed.
func newGPGKey(t *testing.T) gpgKey {
	t.Helper()
	for _, tool := range []string{"gpg", "gpgconf", "zip", "unzip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s, which is not installed (the maven job's runner has it)", tool)
		}
	}
	// A short path: gpg-agent's socket path must fit a sockaddr_un.
	home, err := os.MkdirTemp("", "sggpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--kill", "all")
		cmd.Env = append(os.Environ(), "GNUPGHOME="+home)
		_ = cmd.Run()
		os.RemoveAll(home)
	})
	k := gpgKey{home: home, passphrase: "throwaway " + rand.Text()}
	k.gpg(t, nil, "--pinentry-mode", "loopback", "--passphrase", k.passphrase, "--quick-gen-key", "Throwaway <throwaway@example.com>", "ed25519", "sign", "1d")
	m := regexp.MustCompile(`(?m)^fpr:+([0-9A-F]{40}):`).FindStringSubmatch(k.gpg(t, nil, "--with-colons", "--list-secret-keys"))
	if m == nil {
		t.Fatal("gpg made no key")
	}
	k.fpr = m[1]
	k.gpg(t, nil, "--pinentry-mode", "loopback", "--passphrase", k.passphrase, "--quick-add-key", k.fpr, "ed25519", "sign", "1d")
	k.armored = k.gpg(t, nil, "--pinentry-mode", "loopback", "--passphrase", k.passphrase, "--armor", "--export-secret-keys", k.fpr)
	return k
}

func (k gpgKey) gpg(t *testing.T, stdin []byte, args ...string) string {
	t.Helper()
	cmd := exec.Command("gpg", append([]string{"--batch", "--yes"}, args...)...)
	cmd.Env = append(os.Environ(), "GNUPGHOME="+k.home, "LC_ALL=C")
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gpg %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return string(out)
}

// env is the environment of the maven job's step, with this key.
func (k gpgKey) env(keyID string) []string {
	return []string{"MAVEN_GPG_PRIVATE_KEY=" + k.armored, "MAVEN_GPG_PASSPHRASE=" + k.passphrase, "MAVEN_GPG_KEY_ID=" + keyID}
}

// mavenFiles writes the four files make release-packages-java would write
// for version into a new directory: three jars of random bytes and the
// Java client's pom at that version.
func mavenFiles(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	pom, err := os.ReadFile(filepath.Join(repoRoot(t), "clients", "java", "pom.xml"))
	if err != nil {
		t.Fatal(err)
	}
	pom = regexp.MustCompile(`(?m)^  <version>[^<]*</version> <!-- set by make set-version -->$`).
		ReplaceAll(pom, []byte("  <version>"+version+"</version> <!-- set by make set-version -->"))
	base := "signalgate-oss-" + version
	files := map[string][]byte{base + ".pom": pom}
	for _, f := range []string{".jar", "-sources.jar", "-javadoc.jar"} {
		files[base+f] = []byte(rand.Text() + rand.Text())
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestMavenCentral_DryRun runs scripts/maven-central.sh --dry-run with a
// throwaway key: every file is signed by the primary key (never its
// signing subkey) and the signature verifies, the checksums are the
// files' MD5 and SHA-1, and the bundle holds exactly the four files with
// their .asc, .md5 and .sha1 in the Maven repository layout. Each refusal
// fails with its own message.
func TestMavenCentral_DryRun(t *testing.T) {
	t.Parallel()
	k := newGPGKey(t)
	const version = "0.2.0-rc.1"
	dir, out := mavenFiles(t, version), filepath.Join(t.TempDir(), "out")
	code, output := runScript(t, t.TempDir(), "maven-central.sh", k.env(k.fpr[24:]), "--dry-run", version, dir, out)
	if code != 0 {
		t.Fatalf("the dry run: exit %d\n%s", code, output)
	}
	layout := "ai/signalgate/signalgate-oss/" + version + "/"
	var want []string
	base := "signalgate-oss-" + version
	for _, f := range []string{base + ".jar", base + "-sources.jar", base + "-javadoc.jar", base + ".pom"} {
		want = append(want, layout+f, layout+f+".asc", layout+f+".md5", layout+f+".sha1")
		data, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		staged := filepath.Join(out, filepath.FromSlash(layout+f))
		if got, err := os.ReadFile(staged); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s is not staged as built: %v", f, err)
		}
		m, s := md5.Sum(data), sha1.Sum(data)
		for ext, sum := range map[string]string{".md5": hex.EncodeToString(m[:]), ".sha1": hex.EncodeToString(s[:])} {
			if got, err := os.ReadFile(staged + ext); err != nil || string(got) != sum {
				t.Errorf("%s%s is %q, want %s alone", f, ext, got, sum)
			}
		}
		status := k.gpg(t, nil, "--status-fd", "1", "--verify", staged+".asc", staged)
		if !strings.Contains(status, "[GNUPG:] VALIDSIG "+k.fpr+" ") {
			t.Errorf("the signature of %s does not verify as the primary key %s:\n%s", f, k.fpr, status)
		}
		if asc, _ := os.ReadFile(staged + ".asc"); !bytes.HasPrefix(asc, []byte("-----BEGIN PGP SIGNATURE-----")) {
			t.Errorf("%s.asc is not an ASCII-armored signature", f)
		}
	}
	list, err := exec.Command("unzip", "-Z1", filepath.Join(out, "central-bundle.zip")).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(list))
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the bundle holds %q, want %q", got, want)
	}
	if !strings.Contains(output, "nothing uploaded") || !strings.Contains(output, "publishingType=AUTOMATIC&name=ai.signalgate%3Asignalgate-oss%3A"+version) {
		t.Errorf("the dry run does not name the upload it leaves out:\n%s", output)
	}

	refusals := []struct {
		name  string
		setup func(dir string) (env []string, args []string)
		want  string
	}{
		{"a missing file", func(dir string) ([]string, []string) {
			os.Remove(filepath.Join(dir, base+"-javadoc.jar"))
			return k.env(k.fpr), []string{version, dir}
		}, "has no " + base + "-javadoc.jar"},
		{"an extra file", func(dir string) ([]string, []string) {
			os.WriteFile(filepath.Join(dir, base+"-tests.jar"), []byte("x"), 0o644)
			return k.env(k.fpr), []string{version, dir}
		}, "holds 5 entries"},
		{"another version's files", func(dir string) ([]string, []string) {
			return k.env(k.fpr), []string{"0.2.0", dir}
		}, "has no signalgate-oss-0.2.0.jar"},
		{"a pom of another version", func(dir string) ([]string, []string) {
			pom := filepath.Join(dir, base+".pom")
			data, _ := os.ReadFile(pom)
			os.WriteFile(pom, bytes.Replace(data, []byte("<version>"+version+"</version>"), []byte("<version>9.9.9</version>"), 1), 0o644)
			return k.env(k.fpr), []string{version, dir}
		}, "is not the pom of ai.signalgate:signalgate-oss:" + version},
		{"a key id of another key", func(dir string) ([]string, []string) {
			return k.env("0123456789ABCDEF"), []string{version, dir}
		}, "names no secret key"},
		{"a short key id", func(dir string) ([]string, []string) {
			return k.env(k.fpr[32:]), []string{version, dir}
		}, "not a long key id"},
		{"a wrong passphrase", func(dir string) ([]string, []string) {
			return append(k.env(k.fpr), "MAVEN_GPG_PASSPHRASE=wrong"), []string{version, dir}
		}, "could not sign"},
		{"no key", func(dir string) ([]string, []string) {
			return []string{"MAVEN_GPG_PASSPHRASE=x", "MAVEN_GPG_KEY_ID=" + k.fpr}, []string{version, dir}
		}, "MAVEN_GPG_PRIVATE_KEY is not set"},
		{"a version with a v", func(dir string) ([]string, []string) {
			return k.env(k.fpr), []string{"v" + version, dir}
		}, "no leading v"},
	}
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env, args := c.setup(mavenFiles(t, version))
			out := filepath.Join(t.TempDir(), "out")
			code, output := runScript(t, t.TempDir(), "maven-central.sh", env, append(append([]string{"--dry-run"}, args...), out)...)
			if code == 0 || !strings.Contains(output, c.want) {
				t.Errorf("exit %d, want a failure holding %q:\n%s", code, c.want, output)
			}
		})
	}
}

// fakeCurl stands in for curl in the maven job's script. It records each
// call's arguments and, for a --header @FILE, that file's content, and
// answers as Maven Central would: repo1.maven.org's jar .sha1 with
// $SG_REPO1_CODE (and the body $SG_REPO1_BODY), the upload with
// $SG_UPLOAD (a deployment id) and each status request with the next
// line of $SG_STATES (the last one again once they run out).
const fakeCurl = `#!/bin/sh
output="" header="" url=""
while [ $# -gt 0 ]; do
  printf 'arg %s\n' "$1" >> "$SG_CALLS"
  case $1 in
    --output) output=$2; printf 'arg %s\n' "$2" >> "$SG_CALLS"; shift ;;
    --header) header=${2#@}; printf 'arg %s\n' "$2" >> "$SG_CALLS"; shift ;;
    --write-out|--form|--request) printf 'arg %s\n' "$2" >> "$SG_CALLS"; shift ;;
    https://*) url=$1 ;;
  esac
  shift
done
[ -z "$header" ] || printf 'header %s\n' "$(cat "$header")" >> "$SG_CALLS"
printf 'end\n' >> "$SG_CALLS"
case $url in
  https://repo1.maven.org/*) [ -z "$output" ] || printf '%s' "$SG_REPO1_BODY" > "$output"; printf '%s' "$SG_REPO1_CODE" ;;
  */api/v1/publisher/upload\?*) printf '%s' "$SG_UPLOAD" ;;
  */api/v1/publisher/status\?id=*)
    state=$(head -n 1 "$SG_STATES")
    [ "$(wc -l < "$SG_STATES")" -le 1 ] || { tail -n +2 "$SG_STATES" > "$SG_STATES.next"; mv "$SG_STATES.next" "$SG_STATES"; }
    printf '{\n  "deploymentId": "%s",\n  "deploymentState": "%s",\n  "purls": []\n}\n' "$SG_UPLOAD" "$state" ;;
  *) echo "fake curl: unexpected URL $url" >&2; exit 2 ;;
esac
`

// curlCall is one call of the fake curl: its arguments and the header file
// it read.
type curlCall struct {
	args   []string
	header string
}

// TestMavenCentral_Upload runs scripts/maven-central.sh with a stand-in
// for curl: it uploads the bundle with the Bearer token of the Portal user
// token, read from a file (never an argument), as publishingType AUTOMATIC
// with the component's name, then polls the status until PUBLISHED; it
// fails on FAILED, when the wait runs out and when repo1.maven.org does not
// answer 200 or 404; and a release already on Maven Central with the same
// jar uploads nothing, with another jar it fails.
func TestMavenCentral_Upload(t *testing.T) {
	t.Parallel()
	k := newGPGKey(t)
	const version, user, password = "1.4.0", "tokenuser", "token-password-0123456789"
	token := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	dir := mavenFiles(t, version)
	jar, err := os.ReadFile(filepath.Join(dir, "signalgate-oss-"+version+".jar"))
	if err != nil {
		t.Fatal(err)
	}
	jarSHA1 := sha1.Sum(jar)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(fakeCurl), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, repo1Code, repo1Body string
		states                     []string
		wait                       string
		ok                         bool
		want                       string
		uploads                    int
	}{
		{"published", "404", "", []string{"PENDING", "VALIDATING", "VALIDATED", "PUBLISHING", "PUBLISHED"}, "30", true, "is published on Maven Central", 1},
		{"refused", "404", "", []string{"VALIDATING", "FAILED"}, "30", false, "Central refused deployment", 1},
		{"never published in time", "404", "", []string{"PUBLISHING"}, "2", false, "is PUBLISHING after 2 s", 1},
		{"already published", "200", hex.EncodeToString(jarSHA1[:]) + "\n", nil, "30", true, "nothing to upload", 0},
		{"published with another jar", "200", strings.Repeat("0", 40), nil, "30", false, "with another jar", 0},
		{"repo1 answering 503", "503", "", nil, "30", false, "answers 503", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			calls, states := filepath.Join(tmp, "calls"), filepath.Join(tmp, "states")
			if err := os.WriteFile(states, []byte(strings.Join(c.states, "\n")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			env := append(k.env(k.fpr),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"MAVEN_CENTRAL_USERNAME="+user, "MAVEN_CENTRAL_PASSWORD="+password,
				"MAVEN_CENTRAL_WAIT="+c.wait, "MAVEN_CENTRAL_POLL=1",
				"SG_CALLS="+calls, "SG_STATES="+states, "SG_UPLOAD=0b6b5b3e-7c1e-4a62-9d55-2f7d6c9e1a10",
				"SG_REPO1_CODE="+c.repo1Code, "SG_REPO1_BODY="+c.repo1Body)
			out := filepath.Join(tmp, "out")
			code, output := runScript(t, tmp, "maven-central.sh", env, version, dir, out)
			if (code == 0) != c.ok || !strings.Contains(output, c.want) {
				t.Fatalf("exit %d, want ok %v and output holding %q:\n%s", code, c.ok, c.want, output)
			}
			data, err := os.ReadFile(calls)
			if err != nil {
				t.Fatal(err)
			}
			var got []curlCall
			cur := curlCall{}
			for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
				switch kind, value, _ := strings.Cut(line, " "); kind {
				case "arg":
					cur.args = append(cur.args, value)
				case "header":
					cur.header = value
				case "end":
					got = append(got, cur)
					cur = curlCall{}
				}
			}
			uploads := 0
			for i, call := range got {
				joined := strings.Join(call.args, " ")
				for _, secret := range []string{user, password, token} {
					if strings.Contains(joined, secret) {
						t.Errorf("curl call %d has a secret among its arguments", i+1)
					}
				}
				url := call.args[len(call.args)-1]
				switch {
				case i == 0:
					if want := "https://repo1.maven.org/maven2/ai/signalgate/signalgate-oss/" + version + "/signalgate-oss-" + version + ".jar.sha1"; url != want || call.header != "" {
						t.Errorf("the first call is %q with a header %v, want a plain GET of %s", joined, call.header != "", want)
					}
				case strings.Contains(url, "/upload?"):
					uploads++
					if url != "https://central.sonatype.com/api/v1/publisher/upload?publishingType=AUTOMATIC&name=ai.signalgate%3Asignalgate-oss%3A"+version ||
						!slices.Contains(call.args, "bundle=@"+filepath.Join(out, "central-bundle.zip")+";type=application/octet-stream") ||
						call.header != "Authorization: Bearer "+token {
						t.Errorf("the upload is %q with the header %q", joined, call.header)
					}
				case strings.HasPrefix(url, "https://central.sonatype.com/api/v1/publisher/status?id=0b6b5b3e-7c1e-4a62-9d55-2f7d6c9e1a10"):
					if call.header != "Authorization: Bearer "+token || !slices.Contains(call.args, "POST") {
						t.Errorf("a status request is %q with the header %q", joined, call.header)
					}
				default:
					t.Errorf("an unexpected curl call: %q", joined)
				}
			}
			if uploads != c.uploads {
				t.Errorf("%d uploads, want %d", uploads, c.uploads)
			}
		})
	}
}

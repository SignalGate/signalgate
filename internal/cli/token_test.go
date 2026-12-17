package cli

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

func runToken(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Token(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// withRandom replaces the random source of token new for one test.
func withRandom(t *testing.T, r io.Reader) {
	t.Helper()
	prev := tokenRandom
	tokenRandom = r
	t.Cleanup(func() { tokenRandom = prev })
}

// TestTokenNew prints one fresh value of the asked kind with a newline and
// nothing else; the value passes credential.Check and differs per call.
// Both the -flag and --flag spellings work.
func TestTokenNew(t *testing.T) {
	for _, tc := range []struct {
		flag string
		kind credential.Kind
	}{
		{"--admin", credential.AdminToken},
		{"-admin", credential.AdminToken},
		{"--api-key", credential.APIKey},
		{"-api-key", credential.APIKey},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			seen := map[string]bool{}
			for i := 0; i < 20; i++ {
				code, out, errOut := runToken("new", tc.flag)
				if code != 0 || errOut != "" {
					t.Fatalf("exit %d, stderr %q", code, errOut)
				}
				value, ok := strings.CutSuffix(out, "\n")
				if !ok || strings.Contains(value, "\n") {
					t.Fatalf("stdout %q is not one line", out)
				}
				if err := credential.Check(tc.kind, value); err != nil {
					t.Fatalf("printed value fails Check(%s): %v", tc.kind, err)
				}
				if seen[value] {
					t.Fatal("token new printed the same value twice")
				}
				seen[value] = true
			}
		})
	}
}

// TestTokenNew_UsesTheRandomSource: the value is made of the random
// source's bytes (credential.NewFrom), so the source is the only input.
func TestTokenNew_UsesTheRandomSource(t *testing.T) {
	random := bytes.Repeat([]byte{1, 2, 3, 4}, 8)
	want, err := credential.NewFrom(credential.APIKey, bytes.NewReader(random))
	if err != nil {
		t.Fatal(err)
	}
	withRandom(t, bytes.NewReader(random))
	if code, out, _ := runToken("new", "--api-key"); code != 0 || out != want+"\n" {
		t.Errorf("exit %d, stdout %q; want the value of the source's bytes", code, out)
	}
}

func TestTokenNew_RandomFailure(t *testing.T) {
	for name, r := range map[string]io.Reader{
		"failing source":  iotest.ErrReader(errors.New("entropy gone")),
		"short source":    bytes.NewReader([]byte{1, 2, 3}),
		"constant source": bytes.NewReader(make([]byte, 32)),
	} {
		t.Run(name, func(t *testing.T) {
			withRandom(t, r)
			code, out, errOut := runToken("new", "--admin")
			if code != 1 || out != "" || !strings.HasPrefix(errOut, "signalgate token new: ") {
				t.Errorf("exit %d, stdout %q, stderr %q; want 1, nothing printed and an error", code, out, errOut)
			}
		})
	}
}

func TestToken_UsageErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no subcommand":      {nil, "usage: signalgate token new"},
		"unknown subcommand": {[]string{"rotate"}, `unknown subcommand "rotate"`},
		"no kind":            {[]string{"new"}, "choose --admin or --api-key"},
		"both kinds":         {[]string{"new", "--admin", "--api-key"}, "exclude each other"},
		"unknown flag":       {[]string{"new", "--sgc1"}, "flag provided but not defined"},
		"extra argument":     {[]string{"new", "--admin", "extra"}, "unexpected arguments"},
		"flag value":         {[]string{"new", "--admin=maybe"}, "invalid boolean value"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runToken(tc.args...)
			if code != 2 || out != "" || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "usage: signalgate token") {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2, nothing on stdout and %q with the usage", code, out, errOut, tc.want)
			}
		})
	}
}

func TestToken_Help(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"new", "--help"}, {"new", "-h"}} {
		code, out, errOut := runToken(args...)
		if code != 0 || !strings.HasPrefix(out, "usage: signalgate token new --admin | --api-key") || errOut != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

// failingWriter refuses every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestTokenNew_WriteFailure(t *testing.T) {
	var errOut bytes.Buffer
	if code := Token([]string{"new", "--api-key"}, failingWriter{}, &errOut); code != 1 || !strings.Contains(errOut.String(), "write") {
		t.Errorf("exit %d, stderr %q; want 1 and a write error", code, errOut.String())
	}
}

// TestTokenNew_Out: --out FILE writes the value and a newline to a new
// file of mode 0400 (on Windows, an access list for the user, SYSTEM and
// Administrators), prints nothing on stdout and one line on stderr that
// names the file and not the value.
func TestTokenNew_Out(t *testing.T) {
	dir := t.TempDir()
	for flag, kind := range map[string]credential.Kind{"--admin": credential.AdminToken, "--api-key": credential.APIKey} {
		t.Run(flag, func(t *testing.T) {
			path := filepath.Join(dir, strings.TrimPrefix(flag, "--"))
			code, out, errOut := runToken("new", flag, "--out", path)
			if code != 0 || out != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 0 and nothing on stdout", code, out, errOut)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			value, ok := strings.CutSuffix(string(data), "\n")
			if !ok || strings.ContainsAny(value, "\r\n") {
				t.Fatalf("the file holds %d bytes, not one line", len(data))
			}
			if err := credential.Check(kind, value); err != nil {
				t.Errorf("the file's value fails Check(%s): %v", kind, err)
			}
			if lines := strings.Split(strings.TrimSuffix(errOut, "\n"), "\n"); len(lines) != 1 || !strings.Contains(errOut, path) || strings.Contains(errOut, value) {
				t.Errorf("stderr %q; want one line naming the file, without the value", errOut)
			}
			if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o400) {
				t.Errorf("the file: %v %v; want mode 0400", info, err)
			}
		})
	}
}

// TestTokenNew_OutRefusals: --out never replaces a file and never creates
// a directory; each refusal exits 1 with nothing on stdout and leaves
// nothing behind. A path that may be a secret prints as <redacted>.
func TestTokenNew_OutRefusals(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "admin_token")
	if err := os.WriteFile(existing, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runToken("new", "--admin", "--out", existing)
	if code != 1 || out != "" || !strings.Contains(errOut, existing+" exists: token new never replaces a file") {
		t.Errorf("an existing file: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if data, _ := os.ReadFile(existing); string(data) != "kept\n" {
		t.Errorf("the existing file now holds %q", data)
	}

	missing := filepath.Join(dir, "missing", "admin_token")
	code, out, errOut = runToken("new", "--admin", "--out", missing)
	if code != 1 || out != "" || !strings.Contains(errOut, "the directory "+filepath.Dir(missing)+" does not exist: create it first") {
		t.Errorf("a missing directory: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("token new created the directory: %v", err)
	}

	key, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, key)
	for i := 0; i < 2; i++ { // written, then refused as existing
		code, out, errOut = runToken("new", "--api-key", "--out", probe)
		if strings.Contains(out+errOut, key[4:]) || !strings.Contains(errOut, "<redacted>") {
			t.Errorf("run %d: exit %d, stdout %q, stderr %q; want the path as <redacted>", i+1, code, out, errOut)
		}
	}

	if code, out, errOut = runToken("new", "--admin", "--out"); code != 2 || out != "" || !strings.Contains(errOut, "flag needs an argument") {
		t.Errorf("--out without a file: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("the directory holds %d entries; want the existing file and the probe alone", len(entries))
	}
}

// TestTokenNew_OutEmpty: an empty --out (a shell variable that is not set,
// as in --out "$SIGNALGATE_ADMIN_TOKEN_FILE") is a usage error, exit 2, and
// never prints the credential on stdout.
func TestTokenNew_OutEmpty(t *testing.T) {
	for _, args := range [][]string{{"new", "--admin", "--out", ""}, {"new", "--api-key", "--out="}} {
		code, out, errOut := runToken(args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "signalgate token new: --out is empty: give the path of the file to write") {
			t.Errorf("%q: exit %d, %d bytes on stdout, stderr %q; want 2, nothing on stdout and the empty --out named", args, code, len(out), errOut)
		}
		for _, word := range strings.Fields(errOut) {
			if credential.Check(credential.AdminToken, word) == nil || credential.Check(credential.APIKey, word) == nil {
				t.Errorf("%q: stderr holds a credential", args)
			}
		}
	}
}

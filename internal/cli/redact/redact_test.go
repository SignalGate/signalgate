package redact

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// probes are values that must never be echoed: a URL with user info, a
// password that kept its ":" but lost its "@host", and a runtime-generated
// API key and admin token.
func probes(t *testing.T) []string {
	t.Helper()
	key, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	return []string{"http://alice:s3cret@127.0.0.1:1", "http://alice:s3cret:8080", key, token, "s3cret@host", "x" + key[4:] + "sgk_"}
}

// TestSensitive: "@", "://", sga_ and sgk_ make a value sensitive; plain
// ids, names and words do not.
func TestSensitive(t *testing.T) {
	for _, s := range probes(t) {
		if !Sensitive(s) {
			t.Errorf("Sensitive(%d bytes) = false", len(s))
		}
	}
	for _, s := range []string{"", "acme", "demo-0000beef", "flows", "0123456789abcdef", "now", "a b", "host:8080", "sga", "sgk-", "SGK_x"} {
		if Sensitive(s) {
			t.Errorf("Sensitive(%q) = true", s)
		}
	}
}

// TestQuote: a sensitive value is Redacted, any other is quoted.
func TestQuote(t *testing.T) {
	for _, s := range probes(t) {
		if got := Quote(s); got != Redacted {
			t.Errorf("Quote(probe) = %q", got)
		}
	}
	if got := Quote(`a "b"`); got != `"a \"b\""` {
		t.Errorf("Quote = %s", got)
	}
	p := probes(t)
	if got, want := Quotes([]string{"now", p[0], "x", p[2]}), `["now" <redacted> "x" <redacted>]`; got != want {
		t.Errorf("Quotes = %s, want %s", got, want)
	}
	if got := Quotes(nil); got != "[]" {
		t.Errorf("Quotes(nil) = %s", got)
	}
}

// TestSprintf: a string or []string argument prints through the redactor
// under every verb; an error argument through Error (so an error's own
// text without a path is kept), other arguments are untouched, and a plain
// value prints as fmt prints it.
func TestSprintf(t *testing.T) {
	p := probes(t)
	for _, s := range p {
		for _, format := range []string{"%q", "%s", "%v", "%10s", "%x", "got %q and %d"} {
			got := Sprintf(format, s, 7)
			if strings.Contains(got, s) || strings.Contains(got, "s3cret") || !strings.Contains(got, Redacted) {
				t.Errorf("Sprintf(%q, probe) = %q", format, got)
			}
		}
	}
	for _, c := range []struct {
		format string
		args   []any
		want   string
	}{
		{"unexpected arguments %q", []any{[]string{"now", p[0]}}, `unexpected arguments ["now" <redacted>]`},
		{"unexpected arguments %q", []any{[]string{"now", "later"}}, fmt.Sprintf("unexpected arguments %q", []string{"now", "later"})},
		{"%q is not a tenant id (%s)", []any{"a b", "^x$"}, `"a b" is not a tenant id (^x$)`},
		{"%s: %v (%d)", []any{"plain", errors.New("an error's text " + p[0]), 3}, "plain: an error's text " + p[0] + " (3)"},
		{"%-6s|", []any{"ab"}, "ab    |"},
	} {
		if got := Sprintf(c.format, c.args...); got != c.want {
			t.Errorf("Sprintf(%q) = %q, want %q", c.format, got, c.want)
		}
	}
}

// TestFlagError: every error the flag package returns is rewritten without
// the value of the command line; the flag's name, and a reason that does
// not quote the value, are kept.
func TestFlagError(t *testing.T) {
	p := probes(t)
	newSet := func() *flag.FlagSet {
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Duration("timeout", time.Second, "")
		fs.Int("ts", 0, "")
		fs.Bool("assert", false, "")
		fs.String("url", "", "")
		return fs
	}
	for _, s := range p {
		for _, c := range []struct {
			args []string
			want string
		}{
			{[]string{"--timeout", s}, "invalid value for flag -timeout: parse error"},
			{[]string{"--timeout=" + s}, "invalid value for flag -timeout: parse error"},
			{[]string{"--ts", s}, "invalid value for flag -ts: parse error"},
			{[]string{"--assert=" + s}, "invalid boolean value for -assert: parse error"},
			{[]string{"-" + s}, "flag provided but not defined: <redacted>"},
			{[]string{"--nope=" + s}, "flag provided but not defined: -nope"},
			{[]string{"---" + s}, "bad flag syntax: <redacted>"},
		} {
			err := FlagError(newSet().Parse(c.args))
			if err == nil || err.Error() != c.want {
				t.Errorf("%s: %v, want %q", c.args[0][:min(len(c.args[0]), 9)], err, c.want)
				continue
			}
			if strings.Contains(err.Error(), s) || strings.Contains(err.Error(), "s3cret") {
				t.Errorf("the error holds the probe: %q", err)
			}
		}
	}
	for args, want := range map[string]string{
		"--nope":    "flag provided but not defined: -nope",
		"--url":     "flag needs an argument: -url",
		"-=x":       "bad flag syntax: -=x",
		"--ts=1e99": "invalid value for flag -ts: parse error",
	} {
		if err := FlagError(newSet().Parse([]string{args})); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", args, err, want)
		}
	}
	if err := FlagError(newSet().Parse([]string{"--help"})); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("--help: %v, want flag.ErrHelp", err)
	}
	if FlagError(nil) != nil {
		t.Error("FlagError(nil) != nil")
	}
	// A reason that quotes the value is dropped with it.
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Func("kid", "", func(v string) error { return fmt.Errorf("%q is no kid", v) })
	if err := FlagError(fs.Parse([]string{"--kid", "abc"})); err == nil || err.Error() != "invalid value for flag -kid" {
		t.Errorf("a reason that quotes the value: %v", err)
	}
	if err := FlagError(errors.New("something else " + p[0])); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("an unknown form: %v", err)
	}
	if err := FlagError(errors.New("something else")); err == nil || err.Error() != "something else" {
		t.Errorf("an unknown plain form: %v", err)
	}
}

// TestPlainAndCredential: Plain keeps a plain value unquoted and redacts a
// sensitive one; Credential sees only the sga_ and sgk_ prefixes.
func TestPlainAndCredential(t *testing.T) {
	p := probes(t)
	for _, s := range p {
		if got := Plain(s); got != Redacted {
			t.Errorf("Plain(probe) = %q", got)
		}
	}
	if got := Plain(`/run/secrets/a "b"`); got != `/run/secrets/a "b"` {
		t.Errorf("Plain = %q", got)
	}
	for s, want := range map[string]bool{p[2]: true, p[3]: true, p[5]: true, p[0]: false, "http://h/x": false, "sgk-": false, "SGA_x": false} {
		if Credential(s) != want {
			t.Errorf("Credential(%d bytes) = %t, want %t", len(s), !want, want)
		}
	}
}

// TestError: a file error names the path it could not use; a sensitive
// path (as it is, or as the end of a longer one) is redacted wherever the
// text holds it, through wrapping and errors.Join, for *fs.PathError and
// *os.LinkError, and the chain stays visible to errors.Is and errors.As.
// An error with nothing to redact is returned as it is.
func TestError(t *testing.T) {
	dir := t.TempDir()
	for _, s := range probes(t) {
		for _, path := range []string{s, dir + "/missing/" + s} {
			_, readErr := os.ReadFile(path)
			_, statErr := os.Lstat(path)
			linkErr := os.Rename(path, dir+"/x")
			for name, err := range map[string]error{
				"open":    readErr,
				"wrapped": fmt.Errorf("--file: %w", readErr),
				"quoted":  fmt.Errorf("read %q: %w", path, statErr),
				"joined":  errors.Join(errors.New("first"), fmt.Errorf("second: %w", readErr)),
				"rename":  linkErr,
			} {
				got := Error(err)
				if strings.Contains(got.Error(), s) || strings.Contains(got.Error(), "s3cret") || !strings.Contains(got.Error(), Redacted) {
					t.Errorf("%s: %q", name, strings.ReplaceAll(got.Error(), s, "<probe>"))
				}
				if !errors.Is(got, fs.ErrNotExist) {
					t.Errorf("%s: errors.Is(ErrNotExist) is false", name)
				}
				if name == "open" {
					var pe *fs.PathError
					if !errors.As(got, &pe) || !strings.HasSuffix(got.Error(), ": no such file or directory") {
						t.Errorf("%s: the reason or the chain is lost: %q", name, strings.ReplaceAll(got.Error(), s, "<probe>"))
					}
				}
			}
		}
	}
	// Sprintf, which the usage helpers use, passes an error argument
	// through Error.
	for _, s := range probes(t) {
		_, readErr := os.ReadFile(s)
		if got := Sprintf("--file: %v", readErr); strings.Contains(got, s) || strings.Contains(got, "s3cret") || !strings.Contains(got, Redacted) {
			t.Errorf("Sprintf = %q", strings.ReplaceAll(got, s, "<probe>"))
		}
	}
	_, plainErr := os.ReadFile(dir + "/missing")
	if got := Error(plainErr); got != plainErr {
		t.Errorf("a plain path is changed: %v", got)
	}
	other := errors.New("an error's text http://alice:s3cret@h")
	if got := Error(other); got != other {
		t.Errorf("an error without a path is changed: %v", got)
	}
	if Error(nil) != nil || Quoted(nil) != nil {
		t.Error("nil is not kept")
	}
}

// TestQuoted: the quoted strings of an error whose content is sensitive
// print as Redacted (also when the value is part of a longer string, or
// holds a quote the quoting escaped); other quoted strings and unbalanced
// quotes are kept, and the paths are redacted as Error does.
func TestQuoted(t *testing.T) {
	for _, s := range probes(t) {
		for _, err := range []error{
			fmt.Errorf("recipe name %q: use lower-case letters, digits and dashes", s),
			fmt.Errorf("expand: flow name %q must match ^[a-z]$ (pass a shorter prefix)", s+"-light"),
			fmt.Errorf("member %q appears twice", `x"`+s),
			fmt.Errorf("a %q and %q", "plain", s),
		} {
			got := Quoted(err).Error()
			if strings.Contains(got, s) || strings.Contains(got, "s3cret") || !strings.Contains(got, Redacted) {
				t.Errorf("%q", strings.ReplaceAll(got, s, "<probe>"))
			}
		}
		_, readErr := os.ReadFile(s)
		if got := Quoted(readErr).Error(); strings.Contains(got, s) || strings.Contains(got, "s3cret") {
			t.Errorf("a path: %q", strings.ReplaceAll(got, s, "<probe>"))
		}
	}
	for _, text := range []string{`recipe "light" is not found`, `a "b`, `"`, `x "y" and "z\q"`} {
		err := errors.New(text)
		if got := Quoted(err); got != err {
			t.Errorf("%q is changed: %q", text, got)
		}
	}
	if got := Quoted(fmt.Errorf("a %q and %q", "plain", "http://h")).Error(); got != `a "plain" and <redacted>` {
		t.Errorf("Quoted = %q", got)
	}
}

// TestReplace: a sensitive typed value is replaced as it is, quoted and
// cleaned; a plain one is left.
func TestReplace(t *testing.T) {
	p := probes(t)
	dir := "keys/./" + p[2] + "/"
	for _, c := range []struct{ in, want string }{
		{"no key file x in " + dir, "no key file x in <redacted>"},
		{"added key k (keys/" + p[2] + "/k.pem)", "added key k (<redacted>/k.pem)"},
		{`open "` + dir + `"`, "open <redacted>"},
		{"nothing here", "nothing here"},
	} {
		if got := Replace(c.in, "plain", dir); got != c.want {
			t.Errorf("Replace = %q, want %q", strings.ReplaceAll(got, p[2], "<key>"), c.want)
		}
	}
	if got := Replace("a plain dir", "plain"); got != "a plain dir" {
		t.Errorf("a plain value is replaced: %q", got)
	}
}

// TestWriter: each write is printed with the sensitive typed values
// replaced and reports its own length; with no sensitive value the writer
// is the one given.
func TestWriter(t *testing.T) {
	p := probes(t)
	var b strings.Builder
	if w := Writer(&b, "plain", ""); w != io.Writer(&b) {
		t.Error("a writer without a sensitive value is wrapped")
	}
	w := Writer(&b, p[0])
	n, err := fmt.Fprintf(w, "dir %s and %q\n", p[0], p[0])
	if err != nil || n != len(fmt.Sprintf("dir %s and %q\n", p[0], p[0])) {
		t.Errorf("Fprintf = (%d, %v)", n, err)
	}
	if got := b.String(); got != "dir <redacted> and <redacted>\n" {
		t.Errorf("written %q", got)
	}
}

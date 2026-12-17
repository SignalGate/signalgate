// Package redact keeps secrets out of what the commands print about their
// own command line. A usage error or a refusal that echoes a value the user
// typed (an unexpected argument, an unknown command, a tenant id, a flow
// name, a kid, a flag's value) prints it through this package, so a URL
// with user info or a credential typed in the wrong place never reaches
// stderr, where docker logs, CI logs and container health logs keep it.
//
// A value is sensitive when it holds an "@" (user info, or the tail of a
// password whose "/" ended the host early), "://" (a URL: its user info or
// path may hold a password) or an sga_ or sgk_ prefix (an admin token or an
// API key). A sensitive value prints as Redacted; any other value is
// quoted as %q quotes it. Flag-parse errors are rewritten without the
// value of the flag that failed.
//
// A value can also reach a message inside an error: a file error names the
// path it could not open ("open <path>: no such file or directory"), and an
// error of another package may quote what it refused (a recipe name, a flow
// name built from a prefix). Error rewrites the paths of such an error and
// Quoted its quoted strings too; Args, which the usage helpers use, passes
// every error argument through Error.
package redact

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Redacted is what a sensitive value prints as.
const Redacted = "<redacted>"

// Sensitive reports whether s may be or hold a secret: it holds an "@",
// "://", "sga_" or "sgk_".
func Sensitive(s string) bool {
	return strings.Contains(s, "@") || strings.Contains(s, "://") ||
		strings.Contains(s, "sga_") || strings.Contains(s, "sgk_")
}

// Credential reports whether s holds an sga_ or sgk_ prefix: an admin
// token or an API key, typed where a URL or a path was expected. A URL
// printer that must keep "://" uses it instead of Sensitive.
func Credential(s string) bool {
	return strings.Contains(s, "sga_") || strings.Contains(s, "sgk_")
}

// Plain returns s as it is, or Redacted when s is sensitive: for a value a
// message prints without quotes (a path in "--api-key-file (<path>)").
func Plain(s string) string {
	if Sensitive(s) {
		return Redacted
	}
	return s
}

// Quote returns s quoted (strconv.Quote), or Redacted when s is
// sensitive.
func Quote(s string) string {
	if Sensitive(s) {
		return Redacted
	}
	return strconv.Quote(s)
}

// Quotes returns ss as %q prints a []string (["a" "b"]), with every
// element through Quote.
func Quotes(ss []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, s := range ss {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(Quote(s))
	}
	b.WriteByte(']')
	return b.String()
}

// Args returns a copy of args, the arguments of a message format, with
// every string and []string replaced by a value that prints through the
// redactor: a sensitive string prints as Redacted under any verb, any other
// as the verb prints it (%q quoted, %s as it is). The helpers that build
// usage errors pass their arguments through it, so every value a usage
// message echoes is redacted whatever verb the format gives it. Other
// error argument prints through Error, so a file error does not name a
// sensitive path. Other arguments (numbers) are kept.
func Args(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case string:
			out[i] = value(v)
		case []string:
			out[i] = values(v)
		case error:
			out[i] = Error(v)
		default:
			out[i] = a
		}
	}
	return out
}

// Error returns err with the sensitive paths of its text redacted: the
// Path of every *fs.PathError and the Old and New of every *os.LinkError
// in its chain that is sensitive print as Redacted, wherever the text
// holds them (as they are, quoted, or cleaned by filepath.Clean). A key or
// a URL typed where a file name was expected ("--api-key-file sgk_…")
// otherwise comes back in "open <path>: no such file or directory". The
// result wraps err, so errors.Is and errors.As still see the chain; nil,
// and an error with nothing to redact, are returned as they are.
func Error(err error) error {
	if err == nil {
		return nil
	}
	return redactIn(err, paths(err), false)
}

// Quoted is Error that also redacts the quoted strings of err's text: each
// string as %q writes it whose content is sensitive prints as Redacted. It
// is for the error of another package that quotes the values it refused,
// which are the user's (a recipe name, a flow name built from the user's
// prefix, a fingerprint member's name); a fixed text that quotes a
// sensitive literal (`holds an "@"`) must not pass through it.
func Quoted(err error) error {
	if err == nil {
		return nil
	}
	return redactIn(err, paths(err), true)
}

// paths collects the sensitive paths of the *fs.PathError and *os.LinkError
// values in err's chain (both forms of Unwrap are followed).
func paths(err error) []string {
	var out []string
	var walk func(error)
	walk = func(e error) {
		for e != nil {
			switch v := e.(type) {
			case *fs.PathError:
				out = append(out, v.Path)
			case *os.LinkError:
				out = append(out, v.Old, v.New)
			}
			if m, ok := e.(interface{ Unwrap() []error }); ok {
				for _, inner := range m.Unwrap() {
					walk(inner)
				}
				return
			}
			e = errors.Unwrap(e)
		}
	}
	walk(err)
	return out
}

// redactIn returns err with every sensitive value of typed (as it is,
// quoted and cleaned) replaced by Redacted in its text, and, when quoted
// is true, every quoted string with a sensitive content.
func redactIn(err error, typed []string, quoted bool) error {
	msg := err.Error()
	text := Replace(msg, typed...)
	if quoted {
		text = quotedStrings(text)
	}
	if text == msg {
		return err
	}
	return &redactedError{msg: text, err: err}
}

// Replace returns s with every sensitive value of typed replaced by
// Redacted: the value as it is, as %q quotes it, and as filepath.Clean
// writes it (a path joined to a directory the user typed holds the cleaned
// form). Values that are not sensitive are left in s.
func Replace(s string, typed ...string) string {
	seen := map[string]bool{}
	var olds []string
	for _, v := range typed {
		if !Sensitive(v) {
			continue
		}
		for _, form := range []string{strconv.Quote(v), v, filepath.Clean(v)} {
			if form != "" && form != "." && !seen[form] {
				seen[form] = true
				olds = append(olds, form)
			}
		}
	}
	if len(olds) == 0 {
		return s
	}
	// The longest first, so that a quoted form wins over the bare value
	// and the value over its cleaned prefix.
	sort.SliceStable(olds, func(i, j int) bool { return len(olds[i]) > len(olds[j]) })
	pairs := make([]string, 0, 2*len(olds))
	for _, o := range olds {
		pairs = append(pairs, o, Redacted)
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

// quotedStrings returns s with every Go-quoted string whose content is
// sensitive replaced by Redacted.
func quotedStrings(s string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '"')
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		s = s[i:]
		q, err := strconv.QuotedPrefix(s)
		if err != nil {
			b.WriteByte('"')
			s = s[1:]
			continue
		}
		if content, uerr := strconv.Unquote(q); uerr == nil && Sensitive(content) {
			b.WriteString(Redacted)
		} else {
			b.WriteString(q)
		}
		s = s[len(q):]
	}
}

// redactedError is an error whose text is redacted; it wraps the original.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

// Writer returns w with every sensitive value of typed replaced by Redacted
// (as Replace does) in each Write: for a command whose messages print a
// value the user typed as part of a longer text (the keyring directory in
// the paths of `keys`). A value is caught only within one Write, which is
// how fmt.Fprintf writes. When no value of typed is sensitive, w is
// returned as it is.
func Writer(w io.Writer, typed ...string) io.Writer {
	for _, v := range typed {
		if Sensitive(v) {
			return &writer{w: w, typed: typed}
		}
	}
	return w
}

type writer struct {
	w     io.Writer
	typed []string
}

// Write writes p with the values replaced and reports len(p) on success.
func (w *writer) Write(p []byte) (int, error) {
	if _, err := io.WriteString(w.w, Replace(string(p), w.typed...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Sprintf is fmt.Sprintf with its arguments through Args.
func Sprintf(format string, args ...any) string {
	return fmt.Sprintf(format, Args(args)...)
}

// value is a string argument that prints through the redactor.
type value string

// Format prints v as the verb asks, or Redacted when it is sensitive.
func (v value) Format(f fmt.State, verb rune) {
	if Sensitive(string(v)) {
		_, _ = io.WriteString(f, Redacted)
		return
	}
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), string(v))
}

// values is a []string argument that prints as fmt prints a []string,
// each element through value.
type values []string

// Format prints "[e1 e2 …]" with each element as value prints it.
func (v values) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, "[")
	for i, s := range v {
		if i > 0 {
			_, _ = io.WriteString(f, " ")
		}
		value(s).Format(f, verb)
	}
	_, _ = io.WriteString(f, "]")
}

// FlagError rewrites an error of (*flag.FlagSet).Parse so that it holds no
// value of the command line: "invalid value "<v>" for flag -timeout: parse
// error" becomes "invalid value for flag -timeout: parse error" (the reason
// is dropped too when it quotes the value), and the name of an unknown flag
// or the argument of a bad flag syntax prints through Quote. flag.ErrHelp
// and nil are returned as they are; a message of another form is kept only
// when it is not sensitive.
func FlagError(err error) error {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return err
	}
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
		return errors.New("flag provided but not defined: " + plain(name))
	}
	if arg, ok := strings.CutPrefix(msg, "bad flag syntax: "); ok {
		return errors.New("bad flag syntax: " + plain(arg))
	}
	if strings.HasPrefix(msg, "flag needs an argument: ") {
		// The name is one the flag set defines.
		return err
	}
	for _, form := range []struct{ prefix, middle, out string }{
		{"invalid value ", " for flag -", "invalid value for flag -"},
		{"invalid boolean value ", " for -", "invalid boolean value for -"},
	} {
		rest, ok := strings.CutPrefix(msg, form.prefix)
		if !ok {
			continue
		}
		quoted, qerr := strconv.QuotedPrefix(rest)
		if qerr != nil {
			break
		}
		typed, _ := strconv.Unquote(quoted)
		rest, ok = strings.CutPrefix(rest[len(quoted):], form.middle)
		if !ok {
			break
		}
		name, reason, _ := strings.Cut(rest, ": ")
		out := form.out + name
		if reason != "" && !Sensitive(reason) && (typed == "" || !strings.Contains(reason, typed)) {
			out += ": " + reason
		}
		return errors.New(out)
	}
	if Sensitive(msg) {
		return errors.New("the command line's flags are malformed (the text is not printed, since it may hold a secret)")
	}
	return err
}

// plain is s unquoted, or Redacted when it is sensitive (a flag name).
func plain(s string) string { return Plain(s) }

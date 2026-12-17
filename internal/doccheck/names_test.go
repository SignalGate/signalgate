package doccheck

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

// phonyTargets returns the targets of the Makefile's .PHONY line.
func phonyTargets(t testing.TB) map[string]bool {
	t.Helper()
	src := strings.ReplaceAll(read(t, "Makefile"), "\\\n", " ")
	out := map[string]bool{}
	for _, l := range strings.Split(src, "\n") {
		if strings.HasPrefix(l, ".PHONY:") {
			for _, f := range strings.Fields(strings.TrimPrefix(l, ".PHONY:")) {
				out[f] = true
			}
		}
	}
	if len(out) < 20 {
		t.Fatalf("the Makefile's .PHONY line names only %d targets", len(out))
	}
	return out
}

var makeCall = regexp.MustCompile("(?:^|[\\s;(|&`])make (?:-[a-zA-Z]+ )*([a-z][a-z0-9-]*)([<\\w-]?)")

// TestDocs_MakeTargetsExist: every `make <target>` in the code of the
// README, the guides, docs/ARCHITECTURE.md, the policy files and the
// package READMEs is a target of the Makefile's .PHONY line.
func TestDocs_MakeTargetsExist(t *testing.T) {
	targets := phonyTargets(t)
	named := 0
	for _, f := range proseDocs(t) {
		for _, c := range codeTexts(read(t, f)) {
			for _, m := range makeCall.FindAllStringSubmatch(c, -1) {
				if m[2] == "<" {
					continue // a pattern such as make test-report-<suite>
				}
				named++
				if !targets[m[1]] {
					t.Errorf("%s names make %s, which is not a target of the Makefile", f, m[1])
				}
			}
		}
	}
	if named < 20 {
		t.Fatalf("only %d make calls found in the docs", named)
	}
}

// binDir holds the binary signalgateBinary built; TestMain removes it.
var binDir string

// TestMain runs the tests and removes the binary the --help tests built.
func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		_ = os.RemoveAll(binDir)
	}
	os.Exit(code)
}

// signalgateBinary builds cmd/signalgate once for the tests that read its
// --help output.
var signalgateBinary = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "doccheck-")
	if err != nil {
		return "", err
	}
	binDir = dir
	bin := filepath.Join(dir, "signalgate")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/signalgate")
	root, err := findRoot()
	if err != nil {
		return "", err
	}
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build: %v\n%s", err, out)
	}
	return bin, nil
})

func findRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found")
		}
		dir = parent
	}
}

var helpCache sync.Map

// help returns `signalgate <cmd> --help`, stdout and stderr together.
func help(t testing.TB, cmd string) string {
	t.Helper()
	if v, ok := helpCache.Load(cmd); ok {
		return v.(string)
	}
	bin, err := signalgateBinary()
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(bin, cmd, "--help")
	c.Env = []string{"PATH=" + os.Getenv("PATH")}
	out, _ := c.CombinedOutput()
	helpCache.Store(cmd, string(out))
	return string(out)
}

// composeCommands maps each compose service that runs the binary to the
// command its entrypoint starts: cli -> admin, doctor -> doctor, ...
func composeCommands(t testing.TB) map[string][]string {
	t.Helper()
	var c struct {
		Services map[string]struct {
			Entrypoint []string `yaml:"entrypoint"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "compose.yml")), &c); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for name, s := range c.Services {
		if len(s.Entrypoint) > 0 && s.Entrypoint[0] == "/usr/local/bin/signalgate" {
			out[name] = s.Entrypoint[1:]
		}
	}
	return out
}

// docCommand is one signalgate command line a document names.
type docCommand struct {
	file  string
	words []string // the command and its sub-words: admin flows apply
	flags []string // the long flags on the line
	text  string
}

var (
	directCall  = regexp.MustCompile(`(?:^|[\s;(|&$` + "`" + `])(?:\./)?(?:bin/)?signalgate ([a-z][a-z-]*(?: [^|;&#]*)?)`)
	composeCall = regexp.MustCompile(`compose(?: -f \S+)* run((?: --?[a-zA-Z-]+(?: /\S+)?)*) ([a-z][a-z-]*)((?: [^|;&#]*)?)`)
	longFlag    = regexp.MustCompile(`(?:^|\s)(--[a-z][a-z-]*)`)
	commandWord = regexp.MustCompile(`^[a-z][a-z-]*$`)
)

// docCommands returns the signalgate command lines in the code of the
// documents: `signalgate X …` (or `bin/signalgate X …`, a checkout's build)
// and `docker compose run … <service> …` for
// the services whose entrypoint is the binary.
func docCommands(t testing.TB, files []string) []docCommand {
	t.Helper()
	services := composeCommands(t)
	var out []docCommand
	add := func(file string, prefix []string, rest, text string) {
		c := docCommand{file: file, words: append([]string(nil), prefix...), text: text}
		for _, w := range strings.Fields(rest) {
			if !commandWord.MatchString(w) {
				break
			}
			c.words = append(c.words, w)
		}
		for _, m := range longFlag.FindAllStringSubmatch(rest, -1) {
			c.flags = append(c.flags, m[1])
		}
		out = append(out, c)
	}
	for _, f := range files {
		for _, code := range codeTexts(read(t, f)) {
			for _, m := range composeCall.FindAllStringSubmatch(code, -1) {
				prefix, ok := services[m[2]]
				if strings.Contains(m[1], "--entrypoint /usr/local/bin/signalgate") {
					prefix, ok = nil, true
				}
				if !ok {
					continue // a datastore service
				}
				add(f, prefix, m[3], code)
			}
			if strings.Contains(code, "compose") && strings.Contains(code, " run") {
				continue
			}
			for _, m := range directCall.FindAllStringSubmatch(code, -1) {
				add(f, nil, m[1], code)
			}
		}
	}
	return out
}

var adminCommandLine = regexp.MustCompile(`^  ([a-z][a-z-]*(?: [a-z][a-z-]*)*)(?: |$)`)

// adminCommandsOf returns the literal words of every command line in the
// Commands block of an admin help text: flows apply, rules allow,
// explain, ...
func adminCommandsOf(help string) [][]string {
	var out [][]string
	in := false
	for _, l := range strings.Split(help, "\n") {
		if strings.HasPrefix(l, "Commands:") {
			in = true
			continue
		}
		if in && l == "" {
			break
		}
		if m := adminCommandLine.FindStringSubmatch(l); in && m != nil {
			out = append(out, strings.Fields(m[1]))
		}
	}
	return out
}

// adminCommands returns the literal words of every command line in
// `signalgate admin --help`.
func adminCommands(t testing.TB) [][]string {
	t.Helper()
	out := adminCommandsOf(help(t, "admin"))
	if len(out) < 20 {
		t.Fatalf("admin --help lists only %d commands", len(out))
	}
	return out
}

// adminListed reports whether a documented admin command names a command
// line of the admin help. words are the command's words after admin: they
// stop at its first flag, or at an argument that is not a command word.
// admin holds the help's lines as adminCommandsOf returns them. A line
// matches when its words start words, so a documented command may go on
// with its arguments. One case is stricter: when the longest line that
// matches is one word that longer lines extend (protect: its
// protect --method line has that one word, beside protect status, protect
// live, …) and words go on with a command word, those two words must start
// one of the longer lines. Otherwise protect pause, or a misspelt
// protect pasue, would pass on the protect --method line alone.
func adminListed(admin [][]string, words []string) bool {
	var longest []string
	for _, a := range admin {
		if len(a) <= len(words) && slices.Equal(a, words[:len(a)]) && len(a) > len(longest) {
			longest = a
		}
	}
	if longest == nil {
		return false
	}
	if len(longest) != 1 || len(words) < 2 {
		return true
	}
	extended := false
	for _, a := range admin {
		if len(a) > 1 && a[0] == longest[0] {
			extended = true
			if slices.Equal(a[:2], words[:2]) {
				return true
			}
		}
	}
	return !extended
}

// TestDocs_CommandsExist: every signalgate command the documents name is a
// subcommand of the binary, an admin command is one `signalgate admin
// --help` lists, another command's sub-word is in its --help, and every
// long flag a line gives that command is in its --help.
func TestDocs_CommandsExist(t *testing.T) {
	cmds := docCommands(t, proseDocs(t))
	if len(cmds) < 50 {
		t.Fatalf("only %d command lines found", len(cmds))
	}
	top := dispatched(t)
	admin := adminCommands(t)
	seen := map[string]bool{}
	for _, c := range cmds {
		if len(c.words) == 0 {
			continue
		}
		key := c.file + "\x00" + strings.Join(c.words, " ") + "\x00" + strings.Join(c.flags, " ")
		if seen[key] {
			continue
		}
		seen[key] = true
		name := c.words[0]
		if !slices.Contains(top, name) {
			t.Errorf("%s names signalgate %s, which is not a subcommand (%q)", c.file, name, c.text)
			continue
		}
		h := help(t, name)
		sub := c.words[1:]
		switch {
		case name == "admin" && len(sub) > 0:
			if !adminListed(admin, sub) {
				t.Errorf("%s names signalgate admin %s, which signalgate admin --help does not list (%q)", c.file, strings.Join(sub, " "), c.text)
			}
		case len(sub) > 0 && name != "admin":
			if !regexp.MustCompile(`\b` + regexp.QuoteMeta(sub[0]) + `\b`).MatchString(h) {
				t.Errorf("%s names signalgate %s %s, which signalgate %s --help does not give (%q)", c.file, name, sub[0], name, c.text)
			}
		}
		for _, fl := range c.flags {
			if fl == "--help" {
				continue
			}
			if !regexp.MustCompile(regexp.QuoteMeta(fl) + `\b`).MatchString(h) {
				t.Errorf("%s gives signalgate %s the flag %s, which signalgate %s --help does not show (%q)", c.file, strings.Join(c.words, " "), fl, name, c.text)
			}
		}
	}
	t.Logf("%d distinct command lines checked", len(seen))
}

// TestDocs_AdminCommandListed: a documented admin command passes only when
// its command words name a line of `signalgate admin --help`. protect
// pause otp-send fails against the help without its protect pause line,
// although the protect --method line starts with protect, and passes with
// it; a misspelt subcommand fails; a command no longer line extends may go
// on with a word of its own.
func TestDocs_AdminCommandListed(t *testing.T) {
	full := help(t, "admin")
	var kept []string
	for _, l := range strings.Split(full, "\n") {
		if !strings.HasPrefix(l, "  protect pause ") {
			kept = append(kept, l)
		}
	}
	without := strings.Join(kept, "\n")
	if without == full {
		t.Fatal("signalgate admin --help has no protect pause line")
	}
	cases := []struct {
		name, help, words string
		want              bool
	}{
		{"protect pause, without its line", without, "protect pause otp-send", false},
		{"protect pause, with its line", full, "protect pause otp-send", true},
		{"a misspelt subcommand", full, "protect pasue otp-send", false},
		{"a step after protect, with no subcommand", full, "protect otp-send", false},
		{"protect before a flag (protect --method …)", full, "protect", true},
		{"protect status with its step", full, "protect status otp-send", true},
		{"a two-word line", full, "flows list", true},
		{"a command no longer line extends, with a word after it", full, "explain chk-1", true},
		{"an unknown command", full, "flow list", false},
	}
	for _, c := range cases {
		if got := adminListed(adminCommandsOf(c.help), strings.Fields(c.words)); got != c.want {
			t.Errorf("%s: admin %s listed = %v, want %v", c.name, c.words, got, c.want)
		}
	}
}

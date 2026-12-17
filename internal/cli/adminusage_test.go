package cli

import (
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// usageAliases are the subcommands whose leaf is their command's own run,
// so AdminUsage lists the command alone: keys list is keys.
var usageAliases = []string{"keys list"}

var usageWord = regexp.MustCompile(`^[a-z][a-z-]*$`)

// usageLines returns the leading words of each line of the Commands block
// of a usage text: the words before the line's first flag, placeholder or
// description (a description follows two spaces or more). A line indented
// by more than two spaces goes on the line above; the block ends at its
// first blank line.
func usageLines(usage string) ([][]string, []string) {
	_, after, ok := strings.Cut(usage, "\nCommands:\n")
	if !ok {
		return nil, []string{"the usage has no Commands block"}
	}
	block, _, _ := strings.Cut(after, "\n\n")
	var lines [][]string
	var problems []string
	for _, l := range strings.Split(block, "\n") {
		if strings.HasPrefix(l, "   ") {
			continue
		}
		head, _, _ := strings.Cut(strings.TrimPrefix(l, "  "), "  ")
		var words []string
		for _, w := range strings.Fields(head) {
			if !usageWord.MatchString(w) {
				break
			}
			words = append(words, w)
		}
		if !strings.HasPrefix(l, "  ") || len(words) == 0 {
			problems = append(problems, "the Commands line "+strconv.Quote(l)+" does not start with two spaces and a command")
			continue
		}
		lines = append(lines, words)
	}
	return lines, problems
}

// usageProblems compares a usage text's Commands block with the
// dispatcher: each command that runs on its own has a line of its own (its
// one word, then flags, arguments or a description), each subcommand a
// line that starts with its two words, and each line's leading words are a
// command that runs on its own or a subcommand of one. An alias
// (usageAliases) is the exception: its leaf must be its command's run, and
// it has no line.
func usageProblems(usage string, commands map[string]adminCommand) []string {
	lines, problems := usageLines(usage)
	listed := map[string]bool{}
	for _, w := range lines {
		listed[strings.Join(w, " ")] = true
	}
	for name, cmd := range commands {
		if cmd.run != nil && !listed[name] {
			problems = append(problems, "admin "+name+" runs, but the usage has no line for it")
		}
		for sub, leaf := range cmd.sub {
			key := name + " " + sub
			switch {
			case slices.Contains(usageAliases, key) && (cmd.run == nil || reflect.ValueOf(leaf).Pointer() != reflect.ValueOf(cmd.run).Pointer()):
				problems = append(problems, "admin "+key+" is listed as an alias, but its leaf is not admin "+name+"'s own run")
			case slices.Contains(usageAliases, key) && listed[key]:
				problems = append(problems, "the usage has a line for admin "+key+", an alias of admin "+name)
			case !slices.Contains(usageAliases, key) && !listed[key]:
				problems = append(problems, "admin "+key+" runs, but the usage has no line for it")
			}
		}
	}
	for _, key := range usageAliases {
		name, sub, _ := strings.Cut(key, " ")
		if commands[name].sub[sub] == nil {
			problems = append(problems, "the alias admin "+key+" is not a subcommand")
		}
	}
	for _, w := range lines {
		cmd, ok := commands[w[0]]
		line := strings.Join(w, " ")
		switch {
		case !ok:
			problems = append(problems, "the usage lists admin "+line+", but admin has no command "+w[0])
		case len(w) == 1 && cmd.run == nil:
			problems = append(problems, "the usage lists admin "+line+" alone, which runs only with a subcommand")
		case len(w) == 2 && cmd.sub[w[1]] == nil:
			problems = append(problems, "the usage lists admin "+line+", but "+w[1]+" is not a subcommand of "+w[0])
		case len(w) > 2:
			problems = append(problems, "the usage lists admin "+line+": more words than a command and a subcommand")
		}
	}
	slices.Sort(problems)
	return problems
}

// TestAdminUsage_MatchesTheDispatcher: AdminUsage lists every command and
// subcommand signalgate admin dispatches, and nothing else.
func TestAdminUsage_MatchesTheDispatcher(t *testing.T) {
	for _, p := range usageProblems(AdminUsage, adminCommands) {
		t.Error(p)
	}
	lines, _ := usageLines(AdminUsage)
	if len(lines) < 30 {
		t.Fatalf("AdminUsage's Commands block has only %d lines", len(lines))
	}
}

// TestAdminUsage_ProblemsFound: the comparison finds a subcommand without
// its line, a misspelt line, a command without its line, an alias with a
// line, a command listed alone that needs a subcommand, and a blank line
// that ends the block early.
func TestAdminUsage_ProblemsFound(t *testing.T) {
	edit := func(old, new string) string {
		t.Helper()
		if !strings.Contains(AdminUsage, old) {
			t.Fatalf("AdminUsage lacks %q", old)
		}
		return strings.Replace(AdminUsage, old, new, 1)
	}
	cases := []struct {
		name, usage string
		want        []string
	}{
		{"a subcommand without its line", edit("  protect pause <step> ", "  protect <step> "),
			[]string{"admin protect pause runs, but the usage has no line for it"}},
		{"a misspelt subcommand", edit("  protect pause <step> ", "  protect pasue <step> "), []string{
			"admin protect pause runs, but the usage has no line for it",
			"the usage lists admin protect pasue, but pasue is not a subcommand of protect",
		}},
		{"a command without its line", edit("  collector-config\n", ""),
			[]string{"admin collector-config runs, but the usage has no line for it"}},
		{"an alias with a line", edit("  keys ", "  keys list\n  keys "),
			[]string{"the usage has a line for admin keys list, an alias of admin keys"}},
		{"a command that needs a subcommand, alone", edit("  flows list\n", "  flows list\n  flows\n"),
			[]string{"the usage lists admin flows alone, which runs only with a subcommand"}},
		{"a blank line in the block", edit("  rules rm <id>\n", "\n  rules rm <id>\n"), nil},
	}
	for _, c := range cases {
		got := usageProblems(c.usage, adminCommands)
		if c.want == nil {
			// The lines after the blank one are outside the block, so
			// their commands have no line.
			if !slices.Contains(got, "admin rules rm runs, but the usage has no line for it") || !slices.Contains(got, "admin status runs, but the usage has no line for it") {
				t.Errorf("%s: problems %q", c.name, got)
			}
			continue
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: problems %q, want %q", c.name, got, c.want)
		}
	}
}

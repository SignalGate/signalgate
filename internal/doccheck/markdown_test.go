package doccheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
)

// repoRoot is the directory of go.mod above this package.
func repoRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the package")
		}
		dir = parent
	}
}

// read returns the file at rel, a slash path below the repository root.
func read(t testing.TB, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// heading is one ATX heading of a Markdown file.
type heading struct {
	level int
	text  string // the heading text as written, without the leading #s
	line  int    // 1-based
}

var atxHeading = regexp.MustCompile(`^(#{1,6})[ \t]+(.*?)[ \t#]*$`)

// fence reports whether a line opens or closes a fenced code block, and
// with which marker.
func fence(line string) (string, bool) {
	trimmed := strings.TrimLeft(line, " ")
	if len(line)-len(trimmed) > 3 {
		return "", false
	}
	for _, m := range []string{"```", "~~~"} {
		if strings.HasPrefix(trimmed, m) {
			return m, true
		}
	}
	return "", false
}

// mdLine is one line of a Markdown file with whether it sits inside a fenced
// code block (the fence lines themselves count as inside).
type mdLine struct {
	text   string
	no     int
	inCode bool
	lang   string // the info string of the block it is in
}

// lines splits a Markdown file into lines, marking fenced code.
func lines(src string) []mdLine {
	var out []mdLine
	open, lang := "", ""
	for i, l := range strings.Split(src, "\n") {
		if m, ok := fence(l); ok {
			if open == "" {
				open = m
				lang = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l), "`~"))
				out = append(out, mdLine{l, i + 1, true, lang})
				continue
			}
			if m == open && strings.Trim(strings.TrimSpace(l), m[:1]) == "" {
				out = append(out, mdLine{l, i + 1, true, lang})
				open, lang = "", ""
				continue
			}
		}
		out = append(out, mdLine{l, i + 1, open != "", lang})
	}
	return out
}

// headings returns the ATX headings outside code blocks.
func headings(src string) []heading {
	var out []heading
	for _, l := range lines(src) {
		if l.inCode {
			continue
		}
		if m := atxHeading.FindStringSubmatch(l.text); m != nil {
			out = append(out, heading{len(m[1]), m[2], l.no})
		}
	}
	return out
}

// inlineMarkup is the Markdown that rendering removes from a heading's text
// before GitHub builds its anchor: links keep their text, and code spans,
// emphasis and images lose their markers.
var inlineLink = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)

// slug is the anchor GitHub gives a heading: the rendered text in lower
// case, with every character that is not a letter, a digit, a mark, a
// space, a hyphen or an underscore removed and each space made a hyphen.
func slug(text string) string {
	text = inlineLink.ReplaceAllString(text, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(text) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.M, r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// anchors returns every heading anchor of a Markdown file, with GitHub's
// -1, -2 suffixes for repeated slugs.
func anchors(src string) map[string]bool {
	out := map[string]bool{}
	seen := map[string]int{}
	for _, h := range headings(src) {
		s := slug(h.text)
		if n := seen[s]; n > 0 {
			out[s+"-"+itoa(n)] = true
		} else {
			out[s] = true
		}
		seen[s]++
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	return string(d)
}

var sectionNumber = regexp.MustCompile(`^([0-9]+[a-z]?(?:\.[0-9]+)?)\.?[ \t]`)

// section returns the body of the numbered section of docs/ARCHITECTURE.md
// ("3.21", "4", "7a.3", "10.7"): the lines after its heading up to the next
// heading of the same or a higher level, subsections included.
func section(t testing.TB, src, number string) string {
	t.Helper()
	ls := strings.Split(src, "\n")
	hs := headings(src)
	for i, h := range hs {
		m := sectionNumber.FindStringSubmatch(h.text)
		if m == nil || m[1] != number {
			continue
		}
		end := len(ls)
		for _, next := range hs[i+1:] {
			if next.level <= h.level {
				end = next.line - 1
				break
			}
		}
		return strings.Join(ls[h.line:end], "\n")
	}
	t.Fatalf("docs/ARCHITECTURE.md has no section %s", number)
	return ""
}

// tableRows returns the cells of every Markdown table row in text, the
// header rows included and the delimiter rows left out. An escaped pipe
// (\|) stays inside its cell, as a plain |.
func tableRows(text string) [][]string {
	var out [][]string
	for _, l := range lines(text) {
		s := strings.TrimSpace(l.text)
		if l.inCode || !strings.HasPrefix(s, "|") {
			continue
		}
		s = strings.TrimSuffix(strings.TrimPrefix(s, "|"), "|")
		var cells []string
		var cur strings.Builder
		for i := 0; i < len(s); i++ {
			switch {
			case s[i] == '\\' && i+1 < len(s) && s[i+1] == '|':
				cur.WriteByte('|')
				i++
			case s[i] == '|':
				cells = append(cells, strings.TrimSpace(cur.String()))
				cur.Reset()
			default:
				cur.WriteByte(s[i])
			}
		}
		cells = append(cells, strings.TrimSpace(cur.String()))
		delim := true
		for _, c := range cells {
			if strings.Trim(c, ":-") != "" || c == "" {
				delim = false
				break
			}
		}
		if delim {
			continue
		}
		out = append(out, cells)
	}
	return out
}

var codeSpan = regexp.MustCompile("(`+)([^`]|[^`].*?[^`])(`+)")

// codeTexts returns the code of a Markdown file: every line of its fenced
// blocks (not the fence lines) and every inline code span outside them.
func codeTexts(src string) []string {
	var out []string
	for _, l := range lines(src) {
		if l.inCode {
			if _, ok := fence(l.text); !ok {
				out = append(out, l.text)
			}
			continue
		}
		for _, m := range codeSpan.FindAllStringSubmatch(l.text, -1) {
			if m[1] == m[3] {
				out = append(out, strings.TrimSpace(m[2]))
			}
		}
	}
	return out
}

// markdownFiles returns the repository's Markdown files as slash paths
// below the root, sorted: README.md, docs/, the root policy files, the
// package READMEs, the examples and the GitHub templates. Installed
// dependencies and build output are left out.
func markdownFiles(t testing.TB) []string {
	t.Helper()
	root := repoRoot(t)
	skip := map[string]bool{".git": true, "node_modules": true, "dist": true, ".venv": true, "__pycache__": true, "bin": true, ".pytest_cache": true, ".mypy_cache": true, ".ruff_cache": true, "vendor": true, "target": true, "obj": true}
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".md") {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// proseDocs are the documents whose commands, targets and links the name
// tests check: the README, the guides and the architecture document, the
// root policy files and the package READMEs.
func proseDocs(t testing.TB) []string {
	t.Helper()
	var out []string
	for _, f := range markdownFiles(t) {
		if strings.HasPrefix(f, ".github/") {
			continue
		}
		out = append(out, f)
	}
	return out
}

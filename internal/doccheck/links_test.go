package doccheck

import (
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var mdLink = regexp.MustCompile(`!?\[(?:[^\]\[]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)`)
var refDef = regexp.MustCompile(`^\s{0,3}\[[^\]]+\]:\s+<?(\S+?)>?(?:\s+"[^"]*")?\s*$`)

// pinned is the start of a link to this repository's file at a release tag,
// as a client README writes one so that it works on a package registry.
var pinned = regexp.MustCompile(`^https://github\.com/SignalGate/signalgate/blob/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?/`)

// links returns the link targets of a Markdown file outside code: inline
// links and images, and reference definitions.
func links(src string) []string {
	var out []string
	for _, l := range lines(src) {
		if l.inCode {
			continue
		}
		text := codeSpan.ReplaceAllString(l.text, "")
		for _, m := range mdLink.FindAllStringSubmatch(text, -1) {
			out = append(out, m[1])
		}
		if m := refDef.FindStringSubmatch(text); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// TestDocs_LinksResolve: every relative link of every Markdown file of the
// repository (the README, docs/, the policy files, the package READMEs,
// the examples and the GitHub templates) names a file or directory that
// exists, and every anchor names a heading of its Markdown target. A link
// pinned to a release tag is checked as the path behind the tag, from the
// root.
func TestDocs_LinksResolve(t *testing.T) {
	root := repoRoot(t)
	files := markdownFiles(t)
	checked := 0
	anchorCache := map[string]map[string]bool{}
	anchorsOf := func(rel string) map[string]bool {
		if a, ok := anchorCache[rel]; ok {
			return a
		}
		a := anchors(read(t, rel))
		anchorCache[rel] = a
		return a
	}
	for _, f := range files {
		for _, target := range links(read(t, f)) {
			dir := path.Dir(f)
			if p := pinned.FindString(target); p != "" {
				target, dir = strings.TrimPrefix(target, p), "." // the path behind the tag
			}
			u, err := url.Parse(target)
			if err != nil {
				t.Errorf("%s: a link that does not parse: %s", f, target)
				continue
			}
			if u.Scheme != "" || strings.HasPrefix(target, "//") {
				continue // an absolute URL
			}
			checked++
			dest := f
			if u.Path != "" {
				if strings.HasPrefix(u.Path, "/") {
					t.Errorf("%s: %s is an absolute path, which GitHub and a checkout resolve differently", f, target)
					continue
				}
				dest = path.Clean(path.Join(dir, u.Path))
				if strings.HasPrefix(dest, "../") {
					t.Errorf("%s: %s leaves the repository", f, target)
					continue
				}
				if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(dest))); err != nil {
					t.Errorf("%s: the link %s names %s, which does not exist", f, target, dest)
					continue
				}
			}
			if u.Fragment == "" {
				continue
			}
			if !strings.HasSuffix(dest, ".md") {
				t.Errorf("%s: the link %s has an anchor into %s, which is not a Markdown file", f, target, dest)
				continue
			}
			if !anchorsOf(dest)[u.Fragment] {
				t.Errorf("%s: the link %s names the anchor #%s, which is not a heading of %s", f, target, u.Fragment, dest)
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d relative links checked", checked)
	}
	t.Logf("%d relative links in %d files", checked, len(files))
}

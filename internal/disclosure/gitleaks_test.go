package disclosure

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// gitleaksConfig is what the test reads of .gitleaks.toml: the project
// rule's pattern, the global allowlist patterns, the test-key path of the
// targetRules allowlist, and the patterns of the default rules' extensions
// (the [[rules]] tables after the project rule) with the private-key one's
// paths apart.
type gitleaksConfig struct {
	rule         *regexp.Regexp
	allow        []*regexp.Regexp
	keyPaths     []*regexp.Regexp
	ruleAllow    []*regexp.Regexp
	ruleKeyPaths []*regexp.Regexp
	useDefault   bool
}

func loadGitleaks(t *testing.T) gitleaksConfig {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".gitleaks.toml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	lit := regexp.MustCompile(`'''(.*?)'''`)
	section := func(header string) string {
		i := strings.Index(text, "\n"+header+"\n")
		if i < 0 {
			t.Fatalf(".gitleaks.toml has no %s", header)
		}
		rest := text[i+len(header)+2:]
		if j := strings.Index(rest, "\n["); j >= 0 {
			rest = rest[:j]
		}
		return rest
	}
	var c gitleaksConfig
	c.useDefault = regexp.MustCompile(`(?m)^useDefault = true$`).MatchString(section("[extend]"))
	rule := section("[[rules]]")
	if !strings.Contains(rule, `id = "signalgate-credential"`) {
		t.Fatal("the project rule is not signalgate-credential")
	}
	m := regexp.MustCompile(`(?m)^regex = '''(.*)'''$`).FindStringSubmatch(rule)
	if m == nil {
		t.Fatal("the project rule has no regex")
	}
	c.rule = regexp.MustCompile(m[1]) // gitleaks compiles with Go's regexp too
	i := strings.Index(text, "\n[[allowlists]]\n")
	if i < 0 {
		t.Fatal(".gitleaks.toml has no [[allowlists]] table")
	}
	first, second, ok := strings.Cut(text[i+len("\n[[allowlists]]\n"):], "\n[[allowlists]]\n")
	if !ok {
		t.Fatal("want two [[allowlists]] tables")
	}
	if !strings.Contains(first, `regexTarget = "match"`) || strings.Contains(first, "targetRules") {
		t.Fatal("the first allowlist must be global and match the whole match")
	}
	for _, m := range lit.FindAllStringSubmatch(first, -1) {
		c.allow = append(c.allow, regexp.MustCompile(m[1]))
	}
	if !strings.Contains(second, `targetRules = ["private-key"]`) {
		t.Fatal("the second allowlist must be limited to the private-key rule")
	}
	for _, m := range lit.FindAllStringSubmatch(second, -1) {
		c.keyPaths = append(c.keyPaths, regexp.MustCompile(m[1]))
	}
	extensions := strings.Split(text[:i], "\n[[rules]]\n")
	if len(extensions) < 2 {
		t.Fatal(".gitleaks.toml has no [[rules]] table")
	}
	idLine := regexp.MustCompile(`(?m)^id = "([^"]+)"$`)
	for _, block := range extensions[2:] {
		id := idLine.FindStringSubmatch(block)
		if id == nil {
			t.Fatal("a [[rules]] table after the project rule names no id")
		}
		for _, m := range lit.FindAllStringSubmatch(block, -1) {
			rx := regexp.MustCompile(m[1])
			if id[1] == "private-key" {
				c.ruleKeyPaths = append(c.ruleKeyPaths, rx)
			} else {
				c.ruleAllow = append(c.ruleAllow, rx)
			}
		}
	}
	return c
}

// exactlyTheTestKey reports whether paths is one pattern that passes the
// test key's path and no other.
func exactlyTheTestKey(paths []*regexp.Regexp) bool {
	return len(paths) == 1 && paths[0].MatchString(TestKeyPath) && !paths[0].MatchString("testdata/keys/other.pem") && !paths[0].MatchString("x/"+TestKeyPath)
}

func (c gitleaksConfig) allowed(match string) bool {
	for _, rx := range c.allow {
		if rx.MatchString(match) {
			return true
		}
	}
	return false
}

// TestGitleaksConfig: the CI gitleaks configuration extends the default
// rules; its credential rule finds a generated value of both kinds (inside
// a longer run too) and no allowlist entry passes one; the examples and
// the checksum-less placeholder are allowed; only the test-only key file
// passes the private-key rule; and over the files of this checkout the
// rule reports nothing its allowlist does not pass (gitleaks itself is not
// run here).
func TestGitleaksConfig(t *testing.T) {
	c := loadGitleaks(t)
	if !c.useDefault {
		t.Error("the configuration does not extend gitleaks' default rules")
	}
	for _, k := range credential.Kinds() {
		v := newCredential(t, k)
		for _, text := range []string{v, "x" + v + "A", "_" + v} {
			m := c.rule.FindString(text)
			if m != v {
				t.Errorf("%s: the rule finds %d characters, want the value", k, len(m))
			}
			if c.allowed(m) {
				t.Errorf("%s: an allowlist entry passes a generated value", k)
			}
		}
		for _, rx := range c.ruleAllow {
			if rx.MatchString(v) || rx.MatchString("key="+v+";") {
				t.Errorf("%s: the default rules' allowlist entry %s passes a generated value", k, rx)
			}
		}
		if ex := credential.Example(k); c.rule.FindString(ex) != ex || !c.allowed(ex) {
			t.Errorf("the %s example is not matched and allowed", k)
		}
	}
	if !c.allowed("sgk_" + strings.Repeat("A", 48)) {
		t.Error("the checksum-less placeholder is not allowed")
	}
	if !exactlyTheTestKey(c.keyPaths) {
		t.Errorf("the key path allowlist is not exactly %s", TestKeyPath)
	}
	if !exactlyTheTestKey(c.ruleKeyPaths) {
		t.Errorf("the private-key rule's own allowlist is not exactly %s", TestKeyPath)
	}
	if len(c.ruleAllow) == 0 {
		t.Error("the default rules' extensions hold no allowlist pattern")
	}

	root := repoRoot(t)
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "node_modules", "bin", ".venv", "__pycache__", "dist", "previous":
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 4<<20 {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			return err
		}
		files++
		for _, m := range c.rule.FindAllString(string(data), -1) {
			if !c.allowed(m) {
				rel, _ := filepath.Rel(root, p)
				t.Errorf("%s: gitleaks' credential rule would report a %d-character match", filepath.ToSlash(rel), len(m))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the credential rule checked over %d text files", files)
}

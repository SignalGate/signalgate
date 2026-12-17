package doccheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The seam of internal/config: the one function every read of the
// environment goes through.
const configSeam = "readEnv"

// settingName is a string literal of internal/config that names a setting.
var settingName = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)

// secretReaders are the helpers of internal/config that read a variable
// and its _FILE form, the name + "_FILE" they build at run time.
var secretReaders = []string{"secret", "secretFrom", "suppliedSecret"}

// configVariables returns the variables internal/config reads: every
// upper-case string literal of its non-test source, and the _FILE form of
// each name it gives a secret reader as a literal or a constant.
func configVariables(t testing.TB, dir string) []string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	set, consts := map[string]bool{}, map[string]string{}
	var secrets []ast.Expr // the first argument of each call of a secret reader
	for _, path := range slices.DeleteFunc(files, func(p string) bool { return strings.HasSuffix(p, "_test.go") }) {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if s, _ := strconv.Unquote(n.Value); n.Kind == token.STRING && settingName.MatchString(s) {
					set[s] = true
				}
			case *ast.ValueSpec:
				for i, v := range n.Values {
					if lit, ok := v.(*ast.BasicLit); ok {
						consts[n.Names[i].Name], _ = strconv.Unquote(lit.Value)
					}
				}
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok && slices.Contains(secretReaders, id.Name) {
					secrets = append(secrets, n.Args[0])
				}
			}
			return true
		})
	}
	for _, e := range secrets {
		var name string
		switch e := e.(type) {
		case *ast.BasicLit:
			name, _ = strconv.Unquote(e.Value)
		case *ast.Ident:
			name = consts[e.Name] // "" for a parameter: its callers name the variable
		}
		if name != "" {
			set[name+"_FILE"] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

var envName = regexp.MustCompile("`([A-Z][A-Z0-9_]*)`")

// sectionVariables returns the variables a table names in its first
// column, with the row each one is on.
func sectionVariables(text string) map[string]string {
	out := map[string]string{}
	for _, row := range tableRows(text) {
		for _, m := range envName.FindAllStringSubmatch(row[0], -1) {
			out[m[1]] = row[0]
		}
	}
	return out
}

// TestArchitecture_ConfigurationReference: section 8.2 lists exactly the
// variables internal/config reads, each once: a new read without a row, or
// a row for a variable nothing reads, fails.
func TestArchitecture_ConfigurationReference(t *testing.T) {
	vars := configVariables(t, filepath.Join(repoRoot(t), "internal", "config"))
	doc := section(t, archDoc(t), "8.2")
	rows := map[string]int{}
	for _, row := range tableRows(doc) {
		for _, m := range envName.FindAllStringSubmatch(row[0], -1) {
			rows[m[1]]++
		}
	}
	for _, v := range vars {
		if rows[v] == 0 {
			t.Errorf("internal/config reads %s, but section 8.2 of docs/ARCHITECTURE.md has no row for it", v)
		}
	}
	for v, n := range rows {
		if n > 1 {
			t.Errorf("section 8.2 lists %s %d times", v, n)
		}
		if !slices.Contains(vars, v) {
			t.Errorf("section 8.2 has a row for %s, which internal/config does not read", v)
		}
	}
	t.Logf("%d variables read, %d rows", len(vars), len(rows))
}

var composeVar = regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]*)`)
var envExampleVar = regexp.MustCompile(`(?m)^#[ \t]*([A-Z_][A-Z0-9_]*)=`)

// TestArchitecture_ComposeSettings: the variables compose.yml reads from
// .env are the commented lines of .env.example and the rows of section 8.4,
// the same set in all three.
func TestArchitecture_ComposeSettings(t *testing.T) {
	compose := map[string]bool{}
	for _, m := range composeVar.FindAllStringSubmatch(read(t, "compose.yml"), -1) {
		compose[m[1]] = true
	}
	example := map[string]bool{}
	for _, m := range envExampleVar.FindAllStringSubmatch(read(t, ".env.example"), -1) {
		example[m[1]] = true
	}
	doc := sectionVariables(section(t, archDoc(t), "8.4"))
	for v := range compose {
		if !example[v] {
			t.Errorf("compose.yml reads ${%s}, but .env.example has no commented %s= line", v, v)
		}
		if _, ok := doc[v]; !ok {
			t.Errorf("compose.yml reads ${%s}, but section 8.4 of docs/ARCHITECTURE.md has no row for it", v)
		}
	}
	for v := range example {
		if !compose[v] {
			t.Errorf(".env.example lists %s, which compose.yml does not read", v)
		}
	}
	for v := range doc {
		if !compose[v] {
			t.Errorf("section 8.4 has a row for %s, which compose.yml does not read", v)
		}
	}
}

// environmentReads are the calls that read the process environment.
var environmentReads = map[string][]string{
	"os":      {"Getenv", "LookupEnv", "Environ", "ExpandEnv"},
	"syscall": {"Getenv", "Environ"},
}

// TestEnvironment_ReadOnlyByConfig: outside tests, no Go file of the module
// reads the environment except internal/config, and internal/config only
// through its seam. The examples are programs of their own (examples/go is
// a separate module) and the Go client is a module of its own.
func TestEnvironment_ReadOnlyByConfig(t *testing.T) {
	root := repoRoot(t)
	skip := map[string]bool{".git": true, "node_modules": true, "testdata": true, "dist": true, ".venv": true, "bin": true}
	var configReads []string
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			if rel != "." {
				if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
					return filepath.SkipDir // a module of its own
				}
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		files++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		aliases := map[string]string{}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if _, ok := environmentReads[p]; !ok {
				continue
			}
			name := p
			if imp.Name != nil {
				name = imp.Name.Name
			}
			aliases[name] = p
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			x, ok := sel.X.(*ast.Ident)
			if !ok || aliases[x.Name] == "" || !slices.Contains(environmentReads[aliases[x.Name]], sel.Sel.Name) {
				return true
			}
			where := fmt.Sprintf("%s:%d", rel, fset.Position(sel.Pos()).Line)
			if strings.HasPrefix(rel, "internal/config/") && !strings.Contains(strings.TrimPrefix(rel, "internal/config/"), "/") {
				configReads = append(configReads, where+" "+aliases[x.Name]+"."+sel.Sel.Name)
				return true
			}
			t.Errorf("%s reads the environment (%s.%s): only internal/config may, so section 8 lists every variable", where, aliases[x.Name], sel.Sel.Name)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(configReads) != 1 || !strings.HasSuffix(configReads[0], " os.Getenv") {
		t.Errorf("internal/config must read the environment in one place, its seam %s = os.Getenv; it does at %q", configSeam, configReads)
	}
	if files < 100 {
		t.Fatalf("only %d Go files walked", files)
	}
}

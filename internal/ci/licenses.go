package ci

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Target is one platform the release builds the binary for.
type Target struct{ GOOS, GOARCH string }

// ReleaseTargets are the platforms the release builds (CGO_ENABLED=0):
// the binaries for linux, darwin and windows and the linux image, each on
// amd64 and arm64. A package that only one platform links still counts.
func ReleaseTargets() []Target {
	var out []Target
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for _, goarch := range []string{"amd64", "arm64"} {
			out = append(out, Target{goos, goarch})
		}
	}
	return out
}

// StdModule is the Path of the Go standard library's entry in a module
// list.
const StdModule = "std"

// Module is one module the binary links, with the licence and notice files
// that apply to its linked packages.
type Module struct {
	// Path and Version identify the module (Path StdModule for the
	// standard library, whose Version is the Go version).
	Path, Version string
	// Dir is the module's root directory (GOROOT for the standard
	// library).
	Dir string
	// Packages are the linked packages of the module, sorted.
	Packages []string
	// LicenseFiles are the licence files of the module root and of every
	// directory between it and a linked package, relative to Dir and
	// slash-separated, sorted.
	LicenseFiles []string
	// NoticeFiles are the notice files found the same way (NOTICE,
	// THIRD-PARTY-NOTICES and the like).
	NoticeFiles []string
	// Excluded maps the licence files found the same way that cover no
	// code the release builds link (StdExcluded) to the reason.
	Excluded map[string]string
}

// StdExcluded are the standard library's licence files that cover no code
// a CGO_ENABLED=0 build links, with the reason. The check reports them and
// does not read them.
func StdExcluded() map[string]string {
	return map[string]string{
		"src/crypto/internal/boring/LICENSE": "it covers the BoringCrypto objects (the .syso files beside it), which only a cgo build with GOEXPERIMENT=boringcrypto links; the release builds use CGO_ENABLED=0 and no experiment, so the package links its stubs",
	}
}

// listedPackage is the part of `go list -json` output the walk reads.
type listedPackage struct {
	ImportPath string
	Dir        string
	Standard   bool
	Module     *listedModule
}

type listedModule struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *listedModule
}

// LinkedModules lists every module that pkgs (for example ./cmd/signalgate,
// relative to dir) link on any of targets, with CGO_ENABLED=0, through
// `go list -deps -json` and the module cache. The main module is left out;
// the standard library is one entry. Modules come sorted by path, the
// standard library last.
func LinkedModules(ctx context.Context, dir string, pkgs []string, targets []Target) ([]Module, error) {
	if len(pkgs) == 0 || len(targets) == 0 {
		return nil, errors.New("no package or no target to list")
	}
	type acc struct {
		m    Module
		dirs map[string]bool
		pkgs map[string]bool
	}
	mods := map[string]*acc{}
	goroot, goversion, err := goEnv(ctx, dir)
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		listed, err := goListDeps(ctx, dir, pkgs, t)
		if err != nil {
			return nil, err
		}
		for _, p := range listed {
			var key string
			var m Module
			switch {
			case p.Standard:
				key, m = StdModule, Module{Path: StdModule, Version: goversion, Dir: goroot}
			case p.Module == nil:
				return nil, fmt.Errorf("package %s (%s) is in no module", p.ImportPath, t)
			case p.Module.Main:
				continue
			default:
				mod := *p.Module
				m = Module{Path: mod.Path, Version: mod.Version, Dir: mod.Dir}
				if r := mod.Replace; r != nil {
					// The replacement's files are what the binary links.
					m.Dir = r.Dir
					m.Version = strings.TrimSpace(mod.Version + " => " + r.Path + " " + r.Version)
				}
				if m.Dir == "" {
					return nil, fmt.Errorf("module %s %s is not in the module cache: run go mod download", m.Path, m.Version)
				}
				key = m.Path + "@" + m.Version
			}
			a := mods[key]
			if a == nil {
				a = &acc{m: m, dirs: map[string]bool{}, pkgs: map[string]bool{}}
				mods[key] = a
			}
			a.pkgs[p.ImportPath] = true
			a.dirs[p.Dir] = true
		}
	}
	out := make([]Module, 0, len(mods))
	for _, a := range mods {
		m := a.m
		for p := range a.pkgs {
			m.Packages = append(m.Packages, p)
		}
		sort.Strings(m.Packages)
		licenses, notices := map[string]bool{}, map[string]bool{}
		for d := range a.dirs {
			if err := collectLegalFiles(m.Dir, d, licenses, notices); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Path, err)
			}
		}
		if m.Path == StdModule {
			for f, why := range StdExcluded() {
				if licenses[f] {
					delete(licenses, f)
					if m.Excluded == nil {
						m.Excluded = map[string]string{}
					}
					m.Excluded[f] = why
				}
			}
		}
		m.LicenseFiles, m.NoticeFiles = sortedKeys(licenses), sortedKeys(notices)
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Path == StdModule) != (out[j].Path == StdModule) {
			return out[j].Path == StdModule
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func goEnv(ctx context.Context, dir string) (goroot, goversion string, err error) {
	cmd := exec.CommandContext(ctx, "go", "env", "GOROOT", "GOVERSION")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", "", fmt.Errorf("go env: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	f := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(f) != 2 || f[0] == "" || f[1] == "" {
		return "", "", errors.New("go env: no GOROOT or GOVERSION")
	}
	return strings.TrimSpace(f[0]), strings.TrimSpace(f[1]), nil
}

func goListDeps(ctx context.Context, dir string, pkgs []string, t Target) ([]listedPackage, error) {
	args := append([]string{"list", "-deps", "-json=ImportPath,Dir,Standard,Module", "--"}, pkgs...)
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "GOOS="+t.GOOS, "GOARCH="+t.GOARCH, "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list for %s/%s: %v: %s", t.GOOS, t.GOARCH, err, strings.TrimSpace(stderr.String()))
	}
	var listed []listedPackage
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p listedPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("go list for %s/%s: %w", t.GOOS, t.GOARCH, err)
		}
		listed = append(listed, p)
	}
	if len(listed) == 0 {
		return nil, fmt.Errorf("go list for %s/%s listed no package", t.GOOS, t.GOARCH)
	}
	return listed, nil
}

// String names a target as GOOS/GOARCH.
func (t Target) String() string { return t.GOOS + "/" + t.GOARCH }

// IsLicenseFile reports whether a file name is a licence file: LICENSE,
// LICENCE, COPYING or UNLICENSE, any case, with any suffix
// (LICENSE.txt, LICENSE-2.0.txt, LICENSE.md, COPYING.LESSER).
func IsLicenseFile(name string) bool {
	n := strings.ToLower(name)
	switch filepath.Ext(n) {
	case ".go", ".s", ".c", ".h", ".py", ".js", ".ts", ".json", ".yaml", ".yml":
		return false // source or data, such as a license.go of a licence library
	}
	for _, p := range []string{"license", "licence", "copying", "unlicense"} {
		if n == p || strings.HasPrefix(n, p+".") || strings.HasPrefix(n, p+"-") || strings.HasPrefix(n, p+"_") {
			return true
		}
	}
	return false
}

// IsNoticeFile reports whether a file name is a notice file: NOTICE or a
// third-party notices file, any case and separator, with any suffix.
func IsNoticeFile(name string) bool {
	n := strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToLower(name))
	n = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(n, ".txt"), ".md"), ".rst")
	return n == "notice" || n == "notices" || n == "thirdpartynotices" || n == "thirdpartynotice"
}

// collectLegalFiles adds the licence and notice files of pkgDir and of
// every directory above it up to and including root.
func collectLegalFiles(root, pkgDir string, licenses, notices map[string]bool) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	d, err := filepath.Abs(pkgDir)
	if err != nil {
		return err
	}
	if rel, err := filepath.Rel(root, d); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("package directory %s is outside the module directory", pkgDir)
	}
	for {
		entries, err := os.ReadDir(d)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.Type().IsRegular() {
				continue
			}
			rel, err := filepath.Rel(root, filepath.Join(d, e.Name()))
			if err != nil {
				return err
			}
			switch {
			case IsLicenseFile(e.Name()):
				licenses[filepath.ToSlash(rel)] = true
			case IsNoticeFile(e.Name()):
				notices[filepath.ToSlash(rel)] = true
			}
		}
		if d == root {
			return nil
		}
		parent := filepath.Dir(d)
		if parent == d {
			return nil
		}
		d = parent
	}
}

// ModuleLicenses is one module judged by the licence check.
type ModuleLicenses struct {
	Module Module
	// Files maps each licence file to what it holds.
	Files map[string]Licensing
	// Problems lists why the module fails ("" entries never appear).
	Problems []string
}

// IDs are the allowed licences the module's files hold, in file order,
// each once.
func (ml ModuleLicenses) IDs() []string {
	var out []string
	for _, f := range ml.Module.LicenseFiles {
		out = append(out, ml.Files[f].IDs...)
	}
	return dedupe(out)
}

// CheckLicenses reads every licence file of every module: a module passes
// when it has at least one licence file and each file holds only allowed
// licences (ClassifyLicense and Licensing.Problem).
func CheckLicenses(mods []Module) ([]ModuleLicenses, error) {
	out := make([]ModuleLicenses, 0, len(mods))
	for _, m := range mods {
		ml := ModuleLicenses{Module: m, Files: map[string]Licensing{}}
		if len(m.LicenseFiles) == 0 {
			ml.Problems = append(ml.Problems, "no licence file (LICENSE, LICENCE or COPYING) in the module root or a linked package's directory")
		}
		for _, f := range m.LicenseFiles {
			data, err := os.ReadFile(filepath.Join(m.Dir, filepath.FromSlash(f)))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", m.Path, err)
			}
			l := ClassifyLicense(string(data))
			ml.Files[f] = l
			if p := l.Problem(); p != "" {
				ml.Problems = append(ml.Problems, f+" "+p)
			}
		}
		out = append(out, ml)
	}
	return out, nil
}

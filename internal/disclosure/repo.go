package disclosure

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Tree values of Source: the index (what the next commit holds), or no
// tree at all. Any other value is a revision whose tree is scanned.
const (
	TreeIndex = "index"
	TreeNone  = "none"
)

// Source says what a repository scan covers.
type Source struct {
	// Repo is the repository's working directory.
	Repo string
	// Tree is TreeIndex (the default when empty), TreeNone or a revision.
	Tree string
	// Base, when set, adds every commit of Base..HEAD: its message, its
	// author and committer, its other headers, and the files it adds or
	// changes (names and contents).
	Base string
	// Messages are commit message files to scan, such as the file git
	// passes to a commit-msg hook.
	Messages []string
	// GitIdents adds the author and committer identities the next commit
	// will carry (git var GIT_AUTHOR_IDENT and GIT_COMMITTER_IDENT).
	GitIdents bool
}

// Result is what a scan covered and found.
type Result struct {
	Files, Commits, Messages, Identities int
	Hits                                 []Hit
}

// entry is one tracked file: its mode, blob id and path.
type entry struct {
	mode, id, path string
}

// Scan runs the scanner over src.
func (s *Scanner) Scan(ctx context.Context, src Source) (Result, error) {
	var res Result
	tree := src.Tree
	if tree == "" {
		tree = TreeIndex
	}
	if strings.HasPrefix(tree, "-") || strings.HasPrefix(src.Base, "-") {
		return res, errors.New("a revision must not start with -")
	}
	cat, err := newCatFile(ctx, src.Repo)
	if err != nil {
		return res, err
	}
	defer cat.close()

	if tree != TreeNone {
		var entries []entry
		if tree == TreeIndex {
			entries, err = indexEntries(ctx, src.Repo)
		} else {
			entries, err = treeEntries(ctx, src.Repo, tree)
		}
		if err != nil {
			return res, err
		}
		hits, err := s.entries(cat, entries, "")
		if err != nil {
			return res, err
		}
		res.Files += len(entries)
		res.Hits = append(res.Hits, hits...)
	}
	if src.Base != "" {
		if _, err := run(ctx, src.Repo, "rev-parse", "--verify", "--quiet", "--end-of-options", src.Base+"^{commit}"); err != nil {
			return res, fmt.Errorf("the base revision does not name a commit: %w", err)
		}
		out, err := run(ctx, src.Repo, "rev-list", "--reverse", src.Base+"..HEAD", "--")
		if err != nil {
			return res, err
		}
		seen := map[string]bool{}
		for _, c := range strings.Fields(string(out)) {
			hits, files, err := s.commit(ctx, cat, src.Repo, c, seen)
			if err != nil {
				return res, err
			}
			res.Commits++
			res.Files += files
			res.Hits = append(res.Hits, hits...)
		}
	}
	for _, m := range src.Messages {
		data, err := os.ReadFile(m)
		if err != nil {
			return res, fmt.Errorf("read the commit message: %w", err)
		}
		res.Messages++
		res.Hits = append(res.Hits, s.Text("commit message", data)...)
	}
	if src.GitIdents {
		for _, v := range []struct{ name, where string }{{"GIT_AUTHOR_IDENT", "author identity"}, {"GIT_COMMITTER_IDENT", "committer identity"}} {
			out, err := run(ctx, src.Repo, "var", v.name)
			if err != nil {
				return res, err
			}
			res.Identities++
			res.Hits = append(res.Hits, s.Identity(v.where, strings.TrimRight(string(out), "\n"))...)
		}
	}
	return res, nil
}

// entries scans the names of entries and the contents of their regular
// files and symlinks (a symlink's content is its target); a gitlink has a
// name only. suffix is added to every place a hit names.
func (s *Scanner) entries(cat *catFile, entries []entry, suffix string) ([]Hit, error) {
	var hits []Hit
	for _, e := range entries {
		var found []Hit
		switch e.mode {
		case "160000":
			found = s.Name(e.path)
		default:
			data, err := cat.blob(e.id)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s.DisplayPath(e.path), err)
			}
			found = s.Content(e.path, data)
		}
		for i := range found {
			found[i].Where += suffix
		}
		hits = append(hits, found...)
	}
	return hits, nil
}

// commit scans one commit: its headers and message, and the entries it
// adds or changes against each parent (each path and blob once per scan).
func (s *Scanner) commit(ctx context.Context, cat *catFile, repo, id string, seen map[string]bool) ([]Hit, int, error) {
	raw, err := cat.object(id, "commit")
	if err != nil {
		return nil, 0, err
	}
	short := id
	if len(short) > 12 {
		short = short[:12]
	}
	where := "commit " + short
	var hits []Hit
	head, msg, _ := bytes.Cut(raw, []byte("\n\n"))
	var key string
	var value []byte
	flush := func() {
		switch key {
		case "", "tree", "parent":
		case "author", "committer":
			hits = append(hits, s.Identity(where+" "+key, string(value))...)
		default:
			for _, h := range s.Text(where+" header "+key, value) {
				h.Line, h.Col = 0, 0
				hits = append(hits, h)
			}
		}
	}
	for _, line := range bytes.Split(head, []byte("\n")) {
		if len(line) > 0 && line[0] == ' ' {
			value = append(append(value, '\n'), line[1:]...)
			continue
		}
		flush()
		k, v, _ := bytes.Cut(line, []byte(" "))
		key, value = string(k), append([]byte(nil), v...)
	}
	flush()
	hits = append(hits, s.Text(where+" message", msg)...)

	out, err := run(ctx, repo, "diff-tree", "-r", "-z", "--root", "-m", "--no-renames", "--no-commit-id", id)
	if err != nil {
		return nil, 0, err
	}
	var entries []entry
	fields := bytes.Split(out, []byte{0})
	for i := 0; i+1 < len(fields); i += 2 {
		meta := strings.Fields(strings.TrimPrefix(string(fields[i]), ":"))
		if len(meta) != 5 {
			return nil, 0, fmt.Errorf("git diff-tree: unexpected record for %s", where)
		}
		status, mode, blob, path := meta[4], meta[1], meta[3], string(fields[i+1])
		if status == "D" || mode == "000000" {
			continue
		}
		if k := path + "\x00" + blob; !seen[k] {
			seen[k] = true
			entries = append(entries, entry{mode, blob, path})
		}
	}
	found, err := s.entries(cat, entries, " ("+where+")")
	if err != nil {
		return nil, 0, err
	}
	return append(hits, found...), len(entries), nil
}

// indexEntries are the index's entries (every stage of a conflict).
func indexEntries(ctx context.Context, repo string) ([]entry, error) {
	out, err := run(ctx, repo, "ls-files", "--stage", "-z")
	if err != nil {
		return nil, err
	}
	var es []entry
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		meta, path, ok := bytes.Cut(rec, []byte("\t"))
		f := strings.Fields(string(meta))
		if !ok || len(f) != 3 {
			return nil, errors.New("git ls-files: unexpected record")
		}
		es = append(es, entry{f[0], f[1], string(path)})
	}
	return es, nil
}

// treeEntries are the entries of rev's tree.
func treeEntries(ctx context.Context, repo, rev string) ([]entry, error) {
	out, err := run(ctx, repo, "ls-tree", "-r", "-z", "--full-tree", "--end-of-options", rev)
	if err != nil {
		return nil, err
	}
	var es []entry
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		meta, path, ok := bytes.Cut(rec, []byte("\t"))
		f := strings.Fields(string(meta))
		if !ok || len(f) != 3 {
			return nil, errors.New("git ls-tree: unexpected record")
		}
		es = append(es, entry{f[0], f[2], string(path)})
	}
	return es, nil
}

// run runs git in repo and returns its standard output.
func run(ctx context.Context, repo string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repo
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("git %s: %s", args[0], msg)
		}
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

// catFile reads objects through one `git cat-file --batch` process.
type catFile struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func newCatFile(ctx context.Context, repo string) (*catFile, error) {
	cmd := exec.CommandContext(ctx, "git", "cat-file", "--batch")
	cmd.Dir = repo
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	return &catFile{cmd: cmd, in: in, out: bufio.NewReaderSize(out, 1<<16)}, nil
}

func (c *catFile) close() {
	_ = c.in.Close()
	_ = c.cmd.Wait()
}

// blob reads a blob (a symlink's target is a blob too).
func (c *catFile) blob(id string) ([]byte, error) {
	return c.object(id, "blob")
}

// object reads one object of the given type.
func (c *catFile) object(id, want string) ([]byte, error) {
	if _, err := io.WriteString(c.in, id+"\n"); err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	header, err := c.out.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	f := strings.Fields(header)
	if len(f) != 3 {
		return nil, fmt.Errorf("git cat-file: object %s: %s", id, strings.TrimSpace(header))
	}
	size, err := strconv.Atoi(f[2])
	if err != nil || size < 0 {
		return nil, fmt.Errorf("git cat-file: object %s: bad size", id)
	}
	data := make([]byte, size+1)
	if _, err := io.ReadFull(c.out, data); err != nil {
		return nil, fmt.Errorf("git cat-file: object %s: %w", id, err)
	}
	if f[1] != want {
		return nil, fmt.Errorf("git cat-file: object %s is a %s, want a %s", id, f[1], want)
	}
	return data[:size], nil
}

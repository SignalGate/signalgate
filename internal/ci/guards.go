package ci

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// RootGuard checks the repository at dir: it must be a full clone (not
// shallow), the history of HEAD must have exactly one root commit, and
// when root is not empty that commit must be root (a full object name).
// It returns the root commit. Every refusal says what to do.
func RootGuard(ctx context.Context, dir, root string) (string, error) {
	if root != "" && !isObjectName(root) {
		return "", errors.New("the expected root must be a full commit id (40 or 64 lower-case hex characters)")
	}
	out, err := git(ctx, dir, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(out)) != "false" {
		return "", errors.New("the clone is shallow, so its root cannot be checked: fetch the whole history (actions/checkout with fetch-depth: 0)")
	}
	out, err = git(ctx, dir, "rev-list", "--max-parents=0", "HEAD")
	if err != nil {
		return "", err
	}
	roots := strings.Fields(string(out))
	switch len(roots) {
	case 0:
		return "", errors.New("HEAD has no root commit")
	case 1:
	default:
		return "", fmt.Errorf("HEAD's history has %d root commits, want exactly one: %s (an unrelated history was merged in)", len(roots), strings.Join(roots, ", "))
	}
	if root != "" && roots[0] != root {
		return "", fmt.Errorf("the root commit is %s, want %s: this history does not descend from the published one", roots[0], root)
	}
	return roots[0], nil
}

// SignoffKey is the trailer the DCO check reads.
const SignoffKey = "Signed-off-by"

// Commit is one commit the DCO check read: its id, its author as
// "Name <email>" and the values of its Signed-off-by trailers.
type Commit struct {
	ID       string
	Author   string
	Signoffs []string
}

// SignedOff reports whether one of the commit's Signed-off-by trailers is
// exactly its author.
func (c Commit) SignedOff() bool {
	for _, s := range c.Signoffs {
		if s == c.Author {
			return true
		}
	}
	return false
}

// RangeCommits reads every commit of base..HEAD in dir, oldest first,
// with its author and Signed-off-by trailers (as git interpret-trailers
// reads them: only the message's trailer block counts).
func RangeCommits(ctx context.Context, dir, base string) ([]Commit, error) {
	if base == "" {
		return nil, errors.New("no base revision")
	}
	if strings.HasPrefix(base, "-") {
		return nil, errors.New("the base revision must not start with -")
	}
	if _, err := git(ctx, dir, "rev-parse", "--verify", "--quiet", "--end-of-options", base+"^{commit}"); err != nil {
		return nil, fmt.Errorf("the base revision does not name a commit: %w", err)
	}
	const sep, unit = "\x1e", "\x1f"
	out, err := git(ctx, dir, "log", "--reverse", "--no-mailmap",
		"--format=%H"+unit+"%an <%ae>"+unit+"%(trailers:key="+SignoffKey+",valueonly,unfold,separator=%x1d)"+sep,
		base+"..HEAD", "--")
	if err != nil {
		return nil, err
	}
	var commits []Commit
	for _, rec := range strings.Split(string(out), sep) {
		rec = strings.TrimLeft(rec, "\n")
		if rec == "" {
			continue
		}
		f := strings.Split(rec, unit)
		if len(f) != 3 {
			return nil, fmt.Errorf("git log: unexpected record %q", strings.SplitN(rec, unit, 2)[0])
		}
		c := Commit{ID: f[0], Author: f[1]}
		for _, s := range strings.Split(strings.TrimRight(f[2], "\n"), "\x1d") {
			if s = strings.TrimSpace(s); s != "" {
				c.Signoffs = append(c.Signoffs, s)
			}
		}
		commits = append(commits, c)
	}
	return commits, nil
}

// DCOProblem is one commit without a matching sign-off.
type DCOProblem struct {
	Commit Commit
}

func (p DCOProblem) String() string {
	if len(p.Commit.Signoffs) == 0 {
		return fmt.Sprintf("%s has no %s trailer (commit with git commit -s)", short(p.Commit.ID), SignoffKey)
	}
	return fmt.Sprintf("%s: no %s trailer equals its author (%d trailers name someone else; sign off as the author with git commit -s)", short(p.Commit.ID), SignoffKey, len(p.Commit.Signoffs))
}

// DCO checks every commit of base..HEAD in dir: each must carry a
// Signed-off-by trailer equal to its author. It returns the commits read
// and the ones that fail.
func DCO(ctx context.Context, dir, base string) ([]Commit, []DCOProblem, error) {
	commits, err := RangeCommits(ctx, dir, base)
	if err != nil {
		return nil, nil, err
	}
	var problems []DCOProblem
	for _, c := range commits {
		if !c.SignedOff() {
			problems = append(problems, DCOProblem{Commit: c})
		}
	}
	return commits, problems, nil
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

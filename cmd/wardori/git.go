package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/forge"
	"github.com/Nguyenybin2015/wardori/internal/gitsafe"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

type repoInfo struct{ name, repoURL, branch, commit string }

// gitCommand runs git in a directory whose content may come from strangers. A
// clone can contain the files of a bare repository, and git would take that
// one's config, with commands in it, for whoever works there.
func gitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir, "-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false"}, args...)...)
	if err := gitsafe.Check(dir); err != nil {
		cmd.Err = err // git is not started
	}
	return cmd
}

func git(ctx context.Context, dir string, args ...string) string {
	out, err := gitCommand(ctx, dir, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitInfo(ctx context.Context, dir string) repoInfo {
	info := repoInfo{commit: git(ctx, dir, "rev-parse", "HEAD")}
	info.branch = git(ctx, dir, "symbolic-ref", "--short", "-q", "HEAD")
	// CI checks out a detached HEAD, so ask the CI system.
	for _, k := range []string{"GITHUB_HEAD_REF", "GITHUB_REF_NAME", "CI_COMMIT_REF_NAME"} {
		if info.branch == "" {
			info.branch = os.Getenv(k)
		}
	}
	// The rebuilt URL drops any credentials embedded in the remote.
	if r, err := forge.ParseRemote(git(ctx, dir, "remote", "get-url", "origin")); err == nil {
		info.name = r.Owner + "/" + r.Name
		info.repoURL = "https://" + r.Host + "/" + info.name
		if sub := git(ctx, dir, "rev-parse", "--show-prefix"); sub != "" {
			info.name += "/" + strings.TrimSuffix(sub, "/")
		}
	}
	return info
}

// policyAt writes the policy file of a commit to a temporary directory. No file
// in that commit means the default policy.
func policyAt(ctx context.Context, dir, ref string) (string, func(), error) {
	commit := ""
	if !strings.HasPrefix(ref, "-") {
		commit = git(ctx, dir, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	}
	if commit == "" {
		return "", nil, fmt.Errorf("--policy-ref: %q is not a commit in this repository (a shallow clone may need git fetch)", ref)
	}
	tmp, err := os.MkdirTemp("", "wardori-policy-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(tmp) }
	for _, name := range []string{policy.FileName, ".wardori.yaml"} { // the second only gives an error
		object := commit + ":" + git(ctx, dir, "rev-parse", "--show-prefix") + name
		if git(ctx, dir, "cat-file", "-t", object) != "blob" {
			continue
		}
		data, err := gitCommand(ctx, dir, "cat-file", "blob", object).Output()
		if err == nil {
			err = os.WriteFile(filepath.Join(tmp, name), data, 0o600)
		}
		if err != nil {
			cleanup()
			return "", nil, fmt.Errorf("--policy-ref: read %s: %w", name, err)
		}
	}
	return tmp, cleanup, nil
}

func gitOutput(ctx context.Context, dir string, args ...string) ([]byte, error) {
	return gitOutputEnv(ctx, dir, nil, args...)
}

func gitOutputEnv(ctx context.Context, dir string, env []string, args ...string) ([]byte, error) {
	cmd := gitCommand(ctx, dir, append([]string{"-c", "core.quotepath=false"}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

// defaultVerifyBase returns the commit to verify against when none was given:
// where HEAD left the default branch. Comparing with HEAD would let a commit
// hide a change, or a relaxed policy, from the check. The remote branch comes
// first because commits can also be made on the local one. It returns "HEAD"
// if nothing was committed since, and a note if there is no such branch or the
// branch is only local and checked out, so that commits cannot be told apart.
func defaultVerifyBase(ctx context.Context, dir string) (base, note string, err error) {
	branch := git(ctx, dir, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
	for _, ref := range []string{"refs/remotes/origin/main", "refs/remotes/origin/master", "refs/heads/main", "refs/heads/master"} {
		if branch != "" && git(ctx, dir, "rev-parse", "--verify", "--quiet", branch+"^{commit}") != "" {
			break
		}
		branch = ref
	}
	const unchecked = "commits are not checked, only uncommitted changes; use --base to name a commit to compare with"
	if git(ctx, dir, "rev-parse", "--verify", "--quiet", branch+"^{commit}") == "" {
		return "HEAD", "no default branch found: " + unchecked, nil
	}
	if git(ctx, dir, "symbolic-ref", "--quiet", "HEAD") == branch {
		return "HEAD", strings.TrimPrefix(branch, "refs/heads/") + " has no remote branch: " + unchecked, nil
	}
	fork := git(ctx, dir, "merge-base", "HEAD", branch)
	if fork == "" {
		return "", "", fmt.Errorf("HEAD and %s have no common commit; fetch more history or use --base", branch)
	}
	if fork == git(ctx, dir, "rev-parse", "HEAD") {
		return "HEAD", "", nil
	}
	return fork, "", nil
}

// gitChanges is what differs from Base, a commit or "INDEX" before the first one.
type gitChanges struct {
	Files []string // slash-separated, relative to the directory
	Gone  []string // removed, or renamed to one of Files
	Base  string
	Note  string // what the comparison cannot see
}

// gitChangedFiles lists the files below dir that changed compared to baseRef,
// or to defaultVerifyBase if that is empty: those staged for commit, or with
// staged unset, those in the working tree including untracked ones.
// Fails closed if dir is not a git repository or baseRef cannot be resolved.
func gitChangedFiles(ctx context.Context, dir, baseRef string, staged bool) (c gitChanges, err error) {
	if strings.HasPrefix(baseRef, "-") {
		return c, fmt.Errorf("invalid --base ref %q", baseRef)
	}
	if _, err := gitOutput(ctx, dir, "rev-parse", "--show-toplevel"); err != nil {
		return c, fmt.Errorf("not a git repository: %w", err)
	}

	seen := map[string]bool{}
	list := func(to *[]string, args ...string) error {
		raw, err := gitOutput(ctx, dir, args...)
		if err != nil {
			return err
		}
		for part := range strings.SplitSeq(string(raw), "\x00") {
			p := strings.TrimPrefix(filepath.ToSlash(part), "./")
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			*to = append(*to, p)
		}
		return nil
	}

	diff := []string{"diff", "--name-only", "-z", "--relative"}
	c.Base = baseRef
	if baseRef == "" {
		if git(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD") == "" {
			c.Base = "INDEX"
		} else if c.Base, c.Note, err = defaultVerifyBase(ctx, dir); err != nil {
			return c, err
		}
	}
	if staged || c.Base == "INDEX" {
		diff = append(diff, "--cached")
	}
	if c.Base != "INDEX" {
		commit := git(ctx, dir, "rev-parse", "--verify", "--quiet", "--end-of-options", c.Base+"^{commit}")
		if commit == "" {
			return c, fmt.Errorf("--base %q is not a valid commit in this repository", c.Base)
		}
		diff = append(diff, commit)
	}
	if err := list(&c.Files, append(diff, "--diff-filter=ACMRT", "--")...); err != nil {
		return c, err
	}
	if !staged {
		if err := list(&c.Files, "ls-files", "--others", "--exclude-standard", "-z"); err != nil {
			return c, err
		}
	}
	// Last, because a file that only left the index counts as removed for git.
	err = list(&c.Gone, append(diff, "--diff-filter=D", "--no-renames", "--")...)
	return c, err
}

// exportCommit writes the files of a commit, or those staged for commit if it is
// empty, to a temporary directory and returns the one that corresponds to dir.
func exportCommit(ctx context.Context, dir, commit string) (string, func(), error) {
	top, err := gitOutput(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", nil, err
	}
	prefix, err := gitOutput(ctx, dir, "rev-parse", "--show-prefix")
	if err != nil {
		return "", nil, err
	}
	tmp, err := os.MkdirTemp("", "wardori-export-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(tmp) }
	fail := func(err error) (string, func(), error) {
		cleanup()
		return "", nil, fmt.Errorf("export files from git: %w", err)
	}
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil { // scanners report real paths
		return fail(err)
	}
	root := filepath.FromSlash(strings.TrimRight(string(top), "\r\n"))
	files := filepath.Join(tmp, "files")
	var env []string
	if commit != "" {
		env = []string{"GIT_INDEX_FILE=" + filepath.Join(tmp, "index")} // leave the real one alone
		if _, err := gitOutputEnv(ctx, root, env, "read-tree", commit+"^{tree}"); err != nil {
			return fail(err)
		}
	}
	if _, err := gitOutputEnv(ctx, root, env, "checkout-index", "--all", "--ignore-skip-worktree-bits", "--prefix="+filepath.ToSlash(files)+"/"); err != nil {
		return fail(err)
	}
	out := filepath.Join(files, filepath.FromSlash(strings.TrimRight(string(prefix), "\r\n")))
	if err := os.MkdirAll(out, 0o700); err != nil { // nothing staged below dir
		return fail(err)
	}
	return out, cleanup, nil
}

// gitHooksDir returns the active git hooks directory for dir (supporting worktrees
// and core.hooksPath). Fails closed if dir is not inside a git repository.
func gitHooksDir(ctx context.Context, dir string) (string, error) {
	out, err := gitOutput(ctx, dir, "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", fmt.Errorf("not a git repository: %w", err)
	}
	p := filepath.FromSlash(strings.TrimSpace(string(out)))
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return filepath.Clean(p), nil
}

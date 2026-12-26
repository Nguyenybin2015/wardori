package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/forge"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

type repoInfo struct{ name, repoURL, branch, commit string }

func git(ctx context.Context, dir string, args ...string) string {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.Output()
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
		data, err := exec.CommandContext(ctx, "git", "-C", dir, "cat-file", "blob", object).Output()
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
	full := append([]string{"-C", dir, "-c", "core.quotepath=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

// gitChangedFiles returns slash-separated paths relative to dir that changed
// compared to baseRef (or HEAD when baseRef is empty), plus untracked files.
// Fails closed if dir is not a git repository or baseRef cannot be resolved.
func gitChangedFiles(ctx context.Context, dir, baseRef string) (files []string, resolvedBase string, err error) {
	if strings.HasPrefix(baseRef, "-") {
		return nil, "", fmt.Errorf("invalid --base ref %q", baseRef)
	}
	if _, err := gitOutput(ctx, dir, "rev-parse", "--show-toplevel"); err != nil {
		return nil, "", fmt.Errorf("not a git repository: %w", err)
	}

	seen := map[string]bool{}
	addNullSeparated := func(raw []byte) {
		for _, part := range strings.Split(string(raw), "\x00") {
			p := filepath.ToSlash(strings.TrimSpace(part))
			p = strings.TrimPrefix(p, "./")
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			files = append(files, p)
		}
	}

	if baseRef != "" {
		commitOut, err := gitOutput(ctx, dir, "rev-parse", "--verify", "--quiet", "--end-of-options", baseRef+"^{commit}")
		if err != nil || strings.TrimSpace(string(commitOut)) == "" {
			return nil, "", fmt.Errorf("--base %q is not a valid commit in this repository", baseRef)
		}
		resolvedBase = baseRef
		diffOut, err := gitOutput(ctx, dir, "diff", "--name-only", "-z", "--diff-filter=ACMR", "--relative", strings.TrimSpace(string(commitOut)), "--")
		if err != nil {
			return nil, "", err
		}
		addNullSeparated(diffOut)
	} else {
		headOut, headErr := gitOutput(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD")
		if headErr == nil && strings.TrimSpace(string(headOut)) != "" {
			resolvedBase = "HEAD"
			diffOut, err := gitOutput(ctx, dir, "diff", "--name-only", "-z", "--diff-filter=ACMR", "--relative", "HEAD", "--")
			if err != nil {
				return nil, "", err
			}
			addNullSeparated(diffOut)
		} else {
			resolvedBase = "INDEX"
			cachedOut, err := gitOutput(ctx, dir, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR", "--relative", "--")
			if err != nil {
				return nil, "", err
			}
			addNullSeparated(cachedOut)
		}
	}

	untrackedOut, err := gitOutput(ctx, dir, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, "", err
	}
	addNullSeparated(untrackedOut)
	return files, resolvedBase, nil
}

// gitHooksDir returns the active git hooks directory for dir (supporting worktrees
// and core.hooksPath). Fails closed if dir is not inside a git repository.
func gitHooksDir(ctx context.Context, dir string) (string, error) {
	out, err := gitOutput(ctx, dir, "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", fmt.Errorf("not a git repository: %w", err)
	}
	p := strings.TrimSpace(string(out))
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return filepath.Clean(p), nil
}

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

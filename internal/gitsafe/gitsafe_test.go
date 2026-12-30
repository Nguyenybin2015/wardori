package gitsafe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheck(t *testing.T) {
	top := t.TempDir()
	for _, d := range []string{"repo/.git", "repo/src", "repo/fixtures/bare/objects", "repo/fixtures/bare/refs", "repo/fixtures/bare/src",
		"repo/fixtures/linked", "repo/half/objects", "repo/both/.git", "repo/both/objects", "repo/both/refs", "worktree/src", "plain"} {
		if err := os.MkdirAll(filepath.Join(top, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"repo/.git/HEAD", "repo/fixtures/bare/HEAD", "repo/fixtures/linked/HEAD", "repo/fixtures/linked/commondir",
		"repo/half/HEAD", "repo/both/HEAD", "worktree/.git"} {
		if err := os.WriteFile(filepath.Join(top, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for dir, ok := range map[string]bool{
		"repo": true, "repo/src": true, "repo/half": true, "worktree/src": true, "plain": true,
		"repo/fixtures/bare": false, "repo/fixtures/bare/src": false, "repo/fixtures/linked": false,
		"repo/both": false, // an empty .git is no repository, so git goes on looking
	} {
		if err := Check(filepath.Join(top, dir)); (err == nil) != ok {
			t.Errorf("%s: %v", dir, err)
		}
	}
}

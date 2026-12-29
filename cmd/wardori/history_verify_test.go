package main

import (
	"path/filepath"
	"testing"
)

// verify checks a change, also in a copy of the staged files without a history.
func TestVerifyLeavesHistoryOut(t *testing.T) {
	dir := deletedKeys(t, "app.py")
	putPolicy(t, dir, "scanners: [gitleaks-history]\n")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "policy")
	writeFile(t, filepath.Join(dir, "app.py"), "x = 2\n")
	runGit(t, dir, "add", ".")
	for _, staged := range []bool{false, true} {
		if n := violations(t, dir, verifyFlags{staged: staged}); n != 0 {
			t.Errorf("staged=%v: violations = %d, want 0", staged, n)
		}
	}
}

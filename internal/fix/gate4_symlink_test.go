//go:build !windows

package fix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func symlinkFixture(t *testing.T) (string, Plan) {
	t.Helper()
	dir, plan := writeGateFixture(t)
	write(t, dir, map[string]string{"app.py": "print()\n", "other.py": "print()\n"})
	for link, target := range map[string]string{"rel.py": "app.py", "abs.py": filepath.Join(dir, "app.py")} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	return dir, plan
}

func TestGate4Symlink_UnchangedLinksVerify(t *testing.T) {
	dir, plan := symlinkFixture(t)
	res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
		BuildCommand: "true", TestCommand: passingTests, Rescan: passingRescan(nil, nil),
	})
	if err != nil || res.Status != GateVerified {
		t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
	}
}

func TestGate4Symlink_ChangedLinksAreUnverified(t *testing.T) {
	for name, tc := range map[string]struct{ build, want string }{
		"added":                     {"ln -s app.py new.py", "new.py"},
		"added directory link":      {"ln -s . loop", "loop"},
		"retargeted":                {"ln -sfn other.py rel.py", "rel.py"},
		"absolute link retargeted":  {`ln -sfn "$PWD/other.py" abs.py`, "abs.py"},
		"removed":                   {"rm rel.py", "rel.py"},
		"replaced by its content":   {"rm rel.py && cp app.py rel.py", "rel.py"},
		"file replaced by its twin": {"rm other.py && ln -s app.py other.py", "other.py"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, plan := symlinkFixture(t)
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
				BuildCommand: tc.build, TestCommand: passingTests, Rescan: passingRescan(nil, nil),
			})
			if err == nil || res.Status != GateUnverified || res.FailurePhase != "rescan" || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
			}
			if got := read(t, dir, "requirements.txt"); got != "django==3.2\n" {
				t.Errorf("dir was mutated: %q", got)
			}
		})
	}
}

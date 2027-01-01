//go:build unix

package fix

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func chmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func perm(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

// The copy has the permission bits of the source, whatever the umask is.
func TestGate4Mode_CopyPreservesPermissions(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "copy")
	modes := map[string]fs.FileMode{"ro": 0o444, "private": 0o600, "shared": 0o666, "run": 0o755}
	for name, mode := range modes {
		write(t, src, map[string]string{name: "x"})
		chmod(t, filepath.Join(src, name), mode)
	}
	if err := copyProject(context.Background(), src, dst, t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	for name, mode := range modes {
		if got := perm(t, filepath.Join(dst, name)); got != mode {
			t.Errorf("%s: mode %o, want %o", name, got, mode)
		}
	}
}

// A mode change is a change of the project, like an edit.
func TestGate4Mode_ChangedPermissionsAreUnverified(t *testing.T) {
	for name, tc := range map[string]struct{ build, test string }{
		"build adds an execute bit":          {"chmod +x app.py", passingTests},
		"test removes a read bit":            {"true", "chmod o-r app.py; " + passingTests},
		"build changes the mode of the lock": {"chmod +x requirements.txt", passingTests},
	} {
		t.Run(name, func(t *testing.T) {
			dir, plan := writeGateFixture(t)
			write(t, dir, map[string]string{"app.py": "print()\n"})
			chmod(t, filepath.Join(dir, "app.py"), 0o644)
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
				BuildCommand: tc.build, TestCommand: tc.test, Rescan: passingRescan(nil, nil),
			})
			if err == nil || res.Status != GateUnverified || res.FailurePhase != "rescan" {
				t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
			}
			if got := read(t, dir, "requirements.txt"); got != "django==3.2\n" {
				t.Errorf("dir was mutated: %q", got)
			}
		})
	}
}

// Read-only files stay read-only and do not stop the gate.
func TestGate4Mode_ReadOnlyPlannedFileIsVerified(t *testing.T) {
	dir, plan := writeGateFixture(t)
	file := filepath.Join(dir, "requirements.txt")
	chmod(t, file, 0o444)
	res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
		BuildCommand: "true", TestCommand: passingTests, Rescan: passingRescan(nil, nil),
	})
	if err != nil || res.Status != GateVerified {
		t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
	}
	if got := perm(t, file); got != 0o444 {
		t.Errorf("mode %o, want 444", got)
	}
}

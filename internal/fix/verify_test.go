package fix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func listAllFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	return files
}

// fakePython puts a python3 on PATH whose virtual environments have a pip that
// only records its arguments, in the file it returns.
func fakePython(t *testing.T) (log string) {
	t.Helper()
	bin := t.TempDir()
	log = filepath.Join(bin, "pip.log")
	script := "#!/bin/sh\nmkdir -p \"$3/bin\"\nprintf '#!/bin/sh\\necho \"$@\" >> " + log + "\\n' > \"$3/bin/python\"\nchmod +x \"$3/bin/python\"\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func TestApplyVerifiedPassKeepsChanges(t *testing.T) {
	fakePython(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"requirements.txt":         "a==1.0\nb==2.0\n",
		"app/requirements-dev.txt": "c==1.0\n",
	})
	reqPath := filepath.Join(dir, "requirements.txt")
	if err := os.Chmod(reqPath, 0o640); err != nil {
		t.Fatal(err)
	}

	plan := Plan{Upgrades: []Upgrade{
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements.txt"},
		{Ecosystem: "pypi", Name: "c", From: "1.0", To: "1.2", File: "app/requirements-dev.txt"},
	}}

	changed, err := ApplyVerified(context.Background(), dir, plan, `grep -q "a==1.1" requirements.txt && grep -q "c==1.2" app/requirements-dev.txt`)
	if err != nil {
		t.Fatalf("ApplyVerified failed: %v", err)
	}
	if !slices.Equal(changed, []string{"app/requirements-dev.txt", "requirements.txt"}) {
		t.Errorf("changed = %v", changed)
	}
	if got := read(t, dir, "requirements.txt"); got != "a==1.1\nb==2.0\n" {
		t.Errorf("requirements.txt = %q", got)
	}
	if got := read(t, dir, "app/requirements-dev.txt"); got != "c==1.2\n" {
		t.Errorf("app/requirements-dev.txt = %q", got)
	}
	if info, err := os.Lstat(reqPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, err = %v; want 0640", info.Mode().Perm(), err)
	}
	if got := listAllFiles(t, dir); !slices.Equal(got, []string{"app/requirements-dev.txt", "requirements.txt"}) {
		t.Errorf("unexpected leftover files: %v", got)
	}
}

func TestApplyVerifiedFailLeavesProjectAlone(t *testing.T) {
	fakePython(t)
	dir := t.TempDir()
	origReq := "a==1.0\nb==2.0\n"
	origDev := "c==1.0\n"
	write(t, dir, map[string]string{
		"requirements.txt":         origReq,
		"app/requirements-dev.txt": origDev,
	})
	reqPath := filepath.Join(dir, "requirements.txt")
	if err := os.Chmod(reqPath, 0o640); err != nil {
		t.Fatal(err)
	}

	plan := Plan{Upgrades: []Upgrade{
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements.txt"},
		{Ecosystem: "pypi", Name: "c", From: "1.0", To: "1.2", File: "app/requirements-dev.txt"},
	}}

	changed, err := ApplyVerified(context.Background(), dir, plan, `echo "test suite failed on a==1.1" >&2; exit 1`)
	if err == nil {
		t.Fatal("expected verification error, got nil")
	}
	if len(changed) != 0 {
		t.Errorf("expected no changed files after rollback, got %v", changed)
	}

	var ve *VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *VerifyError, got %T: %v", err, err)
	}
	if len(ve.Upgrades) != 2 {
		t.Errorf("VerifyError.Upgrades = %+v, want 2 upgrades", ve.Upgrades)
	}
	for _, want := range []string{"a 1.0 -> 1.1", "c 1.0 -> 1.2", "test suite failed on a==1.1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}

	// Verify 100% rollback: exact contents, exact permissions, zero junk files.
	if got := read(t, dir, "requirements.txt"); got != origReq {
		t.Errorf("requirements.txt not rolled back: %q", got)
	}
	if got := read(t, dir, "app/requirements-dev.txt"); got != origDev {
		t.Errorf("app/requirements-dev.txt not rolled back: %q", got)
	}
	if info, err := os.Lstat(reqPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, err = %v; want 0640", info.Mode().Perm(), err)
	}
	if got := listAllFiles(t, dir); !slices.Equal(got, []string{"app/requirements-dev.txt", "requirements.txt"}) {
		t.Errorf("junk files left after rollback: %v", got)
	}
}

func TestApplyVerifiedFailRemovesNewlyCreatedFiles(t *testing.T) {
	bin := t.TempDir()
	// Fake `go` CLI that edits go.mod, creates a brand-new go.sum, and succeeds
	// on `go list -m -json` so applyGo succeeds before verify_cmd runs.
	fakeGo := `#!/bin/sh
case "$1" in
  get)
    printf 'module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.8\n' > go.mod
    printf 'golang.org/x/text v0.3.8 h1:fakehash=\n' > go.sum
    exit 0
    ;;
  list)
    if [ "$2" = "-m" ]; then
      printf '{"Path":"golang.org/x/text","Version":"v0.3.8"}\n'
    fi
    exit 0
    ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	dir := t.TempDir()
	origMod := "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n"
	write(t, dir, map[string]string{"go.mod": origMod})

	plan := Plan{Upgrades: []Upgrade{
		{Ecosystem: "go", Name: "golang.org/x/text", From: "v0.3.0", To: "v0.3.8", File: "go.mod"},
	}}

	changed, err := ApplyVerified(context.Background(), dir, plan, `echo "compile error in pkg" >&2; exit 2`)
	if err == nil || len(changed) != 0 {
		t.Fatalf("changed=%v, err=%v; want rollback error", changed, err)
	}
	var ve *VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *VerifyError, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "golang.org/x/text v0.3.0 -> v0.3.8") {
		t.Errorf("error should name failing package: %v", err)
	}
	if got := read(t, dir, "go.mod"); got != origMod {
		t.Errorf("go.mod not restored: %q", got)
	}
	if exists(dir, "go.sum") {
		t.Error("newly created go.sum was not removed on rollback")
	}
	if got := listAllFiles(t, dir); !slices.Equal(got, []string{"go.mod"}) {
		t.Errorf("junk files left after rollback: %v", got)
	}
}

func TestApplyVerifiedDoesNotLeakSecrets(t *testing.T) {
	fakePython(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{"requirements.txt": "a==1.0\n"})

	secrets := map[string]string{
		"GITHUB_TOKEN":          "ghp_supersecret123",
		"WARDORI_TOKEN":         "wdr_supersecret456",
		"AWS_SECRET_ACCESS_KEY": "aws_supersecret789",
		"NPM_TOKEN":             "npm_supersecret000",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}

	plan := Plan{Upgrades: []Upgrade{
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements.txt"},
	}}

	// Print all environment variables and fail so output is captured.
	_, err := ApplyVerified(context.Background(), dir, plan, `env >&2; exit 1`)
	if err == nil {
		t.Fatal("expected error")
	}
	for k, v := range secrets {
		if strings.Contains(err.Error(), v) {
			t.Errorf("verify_cmd leaked secret %s=%s in output", k, v)
		}
	}
	// Allowed env (PATH) must still be present.
	if !strings.Contains(err.Error(), "PATH=") {
		t.Errorf("expected allowed env PATH to be present in verify_cmd env, got: %v", err)
	}
	// File must be unchanged.
	if got := read(t, dir, "requirements.txt"); got != "a==1.0\n" {
		t.Errorf("requirements.txt not rolled back: %q", got)
	}
}

func TestApplyVerifiedSymlinkAndTraversalSafety(t *testing.T) {
	fakePython(t)
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "victim.txt")
	write(t, outside, map[string]string{"victim.txt": "untouched\n"})

	dir := t.TempDir()
	write(t, dir, map[string]string{"requirements.txt": "a==1.0\n"})

	// Case 1: Empty or multi-line verify_cmd rejected before touching anything.
	plan := Plan{Upgrades: []Upgrade{
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements.txt"},
	}}
	for _, badCmd := range []string{"", "   ", "true\necho hi"} {
		if _, err := ApplyVerified(context.Background(), dir, plan, badCmd); err == nil {
			t.Errorf("expected error for bad verify_cmd %q", badCmd)
		}
	}
	if got := read(t, dir, "requirements.txt"); got != "a==1.0\n" {
		t.Errorf("file modified despite invalid verify_cmd: %q", got)
	}

	// Case 2: verify_cmd works on a copy, so swapping a file for a symlink there
	// changes neither the project nor the target of the link.
	cmd := "rm requirements.txt && ln -s " + outsideFile + " requirements.txt && exit 1"
	if _, err := ApplyVerified(context.Background(), dir, plan, cmd); err == nil {
		t.Fatal("expected error")
	}
	if got := read(t, outside, "victim.txt"); got != "untouched\n" {
		t.Errorf("wrote through symlink to outside file: %q", got)
	}
	info, err := os.Lstat(filepath.Join(dir, "requirements.txt"))
	if err != nil || !info.Mode().IsRegular() {
		t.Errorf("requirements.txt should still be a regular file, got mode=%v err=%v", info.Mode(), err)
	}
	if got := read(t, dir, "requirements.txt"); got != "a==1.0\n" {
		t.Errorf("requirements.txt not restored: %q", got)
	}

	// Case 3: Path traversal in Upgrade.File is rejected and never leaves dir.
	rel, _ := filepath.Rel(dir, outsideFile)
	badPlan := Plan{Upgrades: []Upgrade{
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: filepath.ToSlash(rel)},
	}}
	if changed, err := ApplyVerified(context.Background(), dir, badPlan, "true"); err == nil || len(changed) != 0 {
		t.Errorf("expected error for traversal path, got changed=%v err=%v", changed, err)
	}
	if got := read(t, outside, "victim.txt"); got != "untouched\n" {
		t.Errorf("outside file modified: %q", got)
	}
}

func TestRollbackRefusesToRemoveUnsnapshottedFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"important.txt": "keep me\n"})

	rolledBack, err := rollbackFiles(dir, []string{"important.txt"}, map[string]fileSnapshot{})
	if err == nil {
		t.Fatal("expected rollback error when snapshot is missing")
	}
	if !strings.Contains(err.Error(), "without a pre-apply snapshot") {
		t.Errorf("unexpected error: %v", err)
	}
	if len(rolledBack) != 0 {
		t.Errorf("rolledBack = %v, want empty", rolledBack)
	}
	if got := read(t, dir, "important.txt"); got != "keep me\n" {
		t.Errorf("existing file was deleted or modified: %q", got)
	}
}

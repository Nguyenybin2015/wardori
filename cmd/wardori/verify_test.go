package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/report"
)

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-q", "-b", "main")
	writeFile(t, filepath.Join(dir, "README.md"), "# demo\n")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "initial")
	return dir
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "user.name=tester", "-c", "user.email=tester@example.com", "-c", "commit.gpgsign=false"}, args...)
	if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGitChangedFiles(t *testing.T) {
	dir := initTestGitRepo(t)

	// Clean working tree against HEAD => empty.
	files, base, err := gitChangedFiles(t.Context(), dir, "")
	if err != nil || base != "HEAD" || len(files) != 0 {
		t.Fatalf("clean repo: files=%v base=%q err=%v", files, base, err)
	}

	// Modified tracked file + new untracked file.
	writeFile(t, filepath.Join(dir, "README.md"), "# updated\n")
	writeFile(t, filepath.Join(dir, "src", "app.go"), "package src\n")
	files, base, err = gitChangedFiles(t.Context(), dir, "")
	if err != nil || base != "HEAD" {
		t.Fatalf("dirty repo: base=%q err=%v", base, err)
	}
	slices.Sort(files)
	want := []string{"README.md", "src/app.go"}
	if !slices.Equal(files, want) {
		t.Errorf("changed = %v, want %v", files, want)
	}

	// Commit and compare against main~1 using --base.
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "add app")
	files, base, err = gitChangedFiles(t.Context(), dir, "HEAD~1")
	if err != nil || base != "HEAD~1" {
		t.Fatalf("base diff: base=%q err=%v", base, err)
	}
	slices.Sort(files)
	if !slices.Equal(files, want) {
		t.Errorf("base diff changed = %v, want %v", files, want)
	}

	// Flag-like --base ref must fail closed.
	if _, _, err := gitChangedFiles(t.Context(), dir, "--exec=evil"); err == nil {
		t.Error("flag-like --base was accepted")
	}

	// Non-git directory must fail closed.
	if _, _, err := gitChangedFiles(t.Context(), t.TempDir(), ""); err == nil {
		t.Error("non-git directory was accepted")
	}
}

func TestInferVerifyKinds(t *testing.T) {
	// Docs only -> secret only (fast).
	k := inferVerifyKinds([]string{"README.md"}, nil)
	if !k[model.KindSecret] || k[model.KindCode] || k[model.KindSCA] || k[model.KindIaC] {
		t.Errorf("docs-only kinds = %v", k)
	}

	// Go source -> secret + code.
	k = inferVerifyKinds([]string{"cmd/main.go"}, nil)
	if !k[model.KindSecret] || !k[model.KindCode] || k[model.KindSCA] {
		t.Errorf("go-only kinds = %v", k)
	}

	// Lockfile -> secret + sca + license.
	k = inferVerifyKinds([]string{"package-lock.json"}, nil)
	if !k[model.KindSecret] || !k[model.KindSCA] || !k[model.KindLicense] {
		t.Errorf("lockfile kinds = %v", k)
	}

	// Dockerfile -> secret + iac.
	k = inferVerifyKinds([]string{"Dockerfile"}, nil)
	if !k[model.KindSecret] || !k[model.KindIaC] {
		t.Errorf("dockerfile kinds = %v", k)
	}

	// Explicit --only overrides inference.
	explicit := map[model.Kind]bool{model.KindCode: true}
	k = inferVerifyKinds([]string{"package-lock.json"}, explicit)
	if len(k) != 1 || !k[model.KindCode] {
		t.Errorf("explicit override failed: %v", k)
	}
}

func TestFilterFindingsByFiles(t *testing.T) {
	findings := []model.Finding{
		{RuleID: "code-hit", Location: model.Location{File: "src/app.go", StartLine: 10}},
		{RuleID: "code-miss", Location: model.Location{File: "src/other.go", StartLine: 5}},
		{RuleID: "sca-sibling", Package: &model.Package{Name: "lodash", File: "web/package-lock.json"}},
		{RuleID: "sca-other-dir", Package: &model.Package{Name: "axios", File: "api/package-lock.json"}},
	}
	got := filterFindingsByFiles(findings, []string{"src/app.go", "web/package.json"})
	if len(got) != 2 {
		t.Fatalf("got %d findings (%+v), want 2", len(got), got)
	}
	if got[0].RuleID != "code-hit" || got[1].RuleID != "sca-sibling" {
		t.Errorf("unexpected matched findings: %+v", got)
	}
}

func TestVerifyCleanAndFailClosedMissingLockfile(t *testing.T) {
	// 1. Clean repo with no changes -> exit 0, agent status="clean".
	cleanDir := initTestGitRepo(t)
	var out bytes.Buffer
	c := rootCmd()
	c.SetOut(&out)
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"verify", cleanDir})
	if err := c.Execute(); err != nil {
		t.Fatalf("clean verify failed: %v\noutput: %s", err, out.String())
	}
	var ar report.AgentReport
	if err := json.Unmarshal(out.Bytes(), &ar); err != nil {
		t.Fatalf("unmarshal clean agent report: %v\n%s", err, out.String())
	}
	if ar.Status != "clean" || ar.Incomplete || len(ar.Findings) != 0 {
		t.Errorf("unexpected clean report: %+v", ar)
	}

	// 2. Repo with unlocked package.json (missing lockfile) -> MUST fail closed (error => exit 2).
	unlockedDir := initTestGitRepo(t)
	writeFile(t, filepath.Join(unlockedDir, "package.json"), `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}`)
	runGit(t, unlockedDir, "add", ".")
	runGit(t, unlockedDir, "commit", "-q", "-m", "add unlocked manifest")

	var out2 bytes.Buffer
	c2 := rootCmd()
	c2.SetOut(&out2)
	c2.SetErr(&bytes.Buffer{})
	c2.SetArgs([]string{"verify", unlockedDir})
	err := c2.Execute()
	if err == nil {
		t.Fatalf("verify reported clean despite missing lockfile! output:\n%s", out2.String())
	}
	if !strings.Contains(err.Error(), "incomplete") || !strings.Contains(err.Error(), "lockfile") {
		t.Errorf("unexpected error for missing lockfile: %v", err)
	}

	// 3. Same unlocked repo with a modified code file -> MUST still fail closed (exit 2)
	// and emit incomplete=true, status="incomplete" in agent output.
	writeFile(t, filepath.Join(unlockedDir, "app.go"), "package main\nfunc main() {}\n")
	var out3 bytes.Buffer
	c3 := rootCmd()
	c3.SetOut(&out3)
	c3.SetErr(&bytes.Buffer{})
	c3.SetArgs([]string{"verify", unlockedDir})
	err3 := c3.Execute()
	if err3 == nil {
		t.Fatalf("verify reported clean despite missing lockfile when code file changed! output:\n%s", out3.String())
	}
	if !strings.Contains(err3.Error(), "incomplete") || !strings.Contains(err3.Error(), "lockfile") {
		t.Errorf("unexpected error for missing lockfile with modified code file: %v", err3)
	}
	var ar3 report.AgentReport
	if uErr := json.Unmarshal(out3.Bytes(), &ar3); uErr != nil {
		t.Fatalf("unmarshal agent report with missing lockfile: %v\n%s", uErr, out3.String())
	}
	if !ar3.Incomplete || ar3.Status != "incomplete" {
		t.Errorf("expected incomplete=true and status=\"incomplete\", got %+v", ar3)
	}
	foundLockfileGap := false
	for _, g := range ar3.Gaps {
		if strings.Contains(g, "lockfile") {
			foundLockfileGap = true
			break
		}
	}
	if !foundLockfileGap {
		t.Errorf("expected gap mentioning lockfile, got %+v", ar3.Gaps)
	}
}

func TestVerifyLocksPolicyToBaseRef(t *testing.T) {
	dir := initTestGitRepo(t)
	// Commit a clean repo with no .wardori.yml (default fail_on: high).
	// Now simulate an agent writing an uncommitted .wardori.yml with fail_on: none.
	writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nfail_on: none\n")

	// When executeVerify runs with default flags, it MUST read policy from HEAD
	// (default fail_on: high), NOT the uncommitted working-tree file.
	out, err := executeVerify(t.Context(), dir, verifyFlags{jobs: 1})
	if err != nil {
		t.Fatalf("executeVerify failed: %v", err)
	}
	if out.BaseRef != "HEAD" {
		t.Fatalf("BaseRef = %q, want HEAD", out.BaseRef)
	}
	// If policy was read from working tree (fail_on: none), the violation count
	// would be 0 even for a critical finding. Verify using policyAt directly.
	tmp, cleanup, err := policyAt(t.Context(), dir, out.BaseRef)
	if err != nil {
		t.Fatalf("policyAt(HEAD) failed: %v", err)
	}
	defer cleanup()
	cfg, err := scanConfig(dir, "directory", tmp)
	if err != nil {
		t.Fatalf("scanConfig failed: %v", err)
	}
	if cfg.Policy.FailOn != model.High {
		t.Errorf("locked policy FailOn = %q, want %q", cfg.Policy.FailOn, model.High)
	}

	// Explicit --policy-dir still reads the working tree file when intended.
	localCfg, err := scanConfig(dir, "directory", dir)
	if err != nil {
		t.Fatalf("scanConfig(local) failed: %v", err)
	}
	if localCfg.Policy.FailOn != "none" {
		t.Errorf("explicit local policy FailOn = %q, want none", localCfg.Policy.FailOn)
	}
}

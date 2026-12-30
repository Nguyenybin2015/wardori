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
	"github.com/Nguyenybin2015/wardori/internal/tools"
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
	c, err := gitChangedFiles(t.Context(), dir, "", false)
	if err != nil || c.Base != "HEAD" || len(c.Files) != 0 {
		t.Fatalf("clean repo: c.Files=%v base=%q err=%v", c.Files, c.Base, err)
	}

	// Modified tracked file + new untracked file.
	writeFile(t, filepath.Join(dir, "README.md"), "# updated\n")
	writeFile(t, filepath.Join(dir, "src", "app.go"), "package src\n")
	c, err = gitChangedFiles(t.Context(), dir, "", false)
	if err != nil || c.Base != "HEAD" {
		t.Fatalf("dirty repo: base=%q err=%v", c.Base, err)
	}
	slices.Sort(c.Files)
	want := []string{"README.md", "src/app.go"}
	if !slices.Equal(c.Files, want) {
		t.Errorf("changed = %v, want %v", c.Files, want)
	}

	// Commit and compare against main~1 using --base.
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "add app")
	c, err = gitChangedFiles(t.Context(), dir, "HEAD~1", false)
	if err != nil || c.Base != "HEAD~1" {
		t.Fatalf("base diff: base=%q err=%v", c.Base, err)
	}
	slices.Sort(c.Files)
	if !slices.Equal(c.Files, want) {
		t.Errorf("base diff changed = %v, want %v", c.Files, want)
	}

	// Flag-like --base ref must fail closed.
	if _, err := gitChangedFiles(t.Context(), dir, "--exec=evil", false); err == nil {
		t.Error("flag-like --base was accepted")
	}

	// Non-git directory must fail closed.
	if _, err := gitChangedFiles(t.Context(), t.TempDir(), "", false); err == nil {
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
	if got := filterFindingsByFiles([]model.Finding{{Location: model.Location{File: "a/b.env"}}}, []string{`a\b.env`}); len(got) != 1 {
		t.Error("lost the finding in a file with a backslash in its name")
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

// evilApp has a command injection that the bundled rules report as critical.
const evilApp = "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route(\"/a\")\ndef a(): return subprocess.check_output(\"ls \" + request.args[\"d\"], shell=True)\n"

func needOpengrep(t *testing.T) {
	t.Helper()
	for _, name := range []string{"opengrep", "gitleaks"} {
		if _, _, err := tools.Find(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}
}

func violations(t *testing.T, dir string, f verifyFlags) int {
	t.Helper()
	f.jobs = 1
	out, err := executeVerify(t.Context(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if out.Incomplete {
		t.Fatalf("incomplete: %v %v", out.FailedScanners, out.CoverageGaps)
	}
	return len(out.Violations)
}

func TestVerifySeesCommittedChanges(t *testing.T) {
	needOpengrep(t)
	branch := initTestGitRepo(t)
	runGit(t, branch, "switch", "-q", "-c", "feature")

	// The same on the default branch itself, ahead of the remote.
	local := initTestGitRepo(t)
	runGit(t, local, "update-ref", "refs/remotes/origin/main", "HEAD")

	for name, dir := range map[string]string{"feature branch": branch, "unpushed main": local} {
		t.Run(name, func(t *testing.T) {
			// Neither the change nor a policy that allows it may hide in a commit.
			writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nfail_on: none\n")
			runGit(t, dir, "add", ".")
			runGit(t, dir, "commit", "-q", "-m", "relax")
			writeFile(t, filepath.Join(dir, "app.py"), evilApp)
			runGit(t, dir, "add", ".")
			runGit(t, dir, "commit", "-q", "-m", "evil")
			if n := violations(t, dir, verifyFlags{}); n != 1 {
				t.Errorf("violations = %d, want 1", n)
			}
		})
	}
}

func TestVerifyNotesUncheckedCommits(t *testing.T) {
	dir := initTestGitRepo(t) // main, without a remote
	c, err := gitChangedFiles(t.Context(), dir, "", false)
	if err != nil || !strings.Contains(c.Note, "commits are not checked") {
		t.Errorf("note = %q, err = %v", c.Note, err)
	}
	runGit(t, dir, "switch", "-q", "--orphan", "other")
	runGit(t, dir, "commit", "-q", "--allow-empty", "-m", "unrelated")
	if _, err := gitChangedFiles(t.Context(), dir, "", false); err == nil {
		t.Error("unrelated histories were accepted")
	}
}

func TestVerifyStagedChecksTheIndex(t *testing.T) {
	needOpengrep(t)
	dir := initTestGitRepo(t)
	app := filepath.Join(dir, "sub", "app.py")
	writeFile(t, app, evilApp)
	runGit(t, dir, "add", ".")
	writeFile(t, app, "print(1)\n")
	for _, d := range []string{dir, filepath.Join(dir, "sub")} {
		if n := violations(t, d, verifyFlags{staged: true}); n != 1 {
			t.Errorf("%s: bad file staged, clean on disk: violations = %d, want 1", d, n)
		}
	}
	runGit(t, dir, "add", ".")
	writeFile(t, app, evilApp)
	if n := violations(t, dir, verifyFlags{staged: true}); n != 0 {
		t.Errorf("clean file staged, bad on disk: violations = %d, want 0", n)
	}
}

func TestVerifyFindsNewFlowIntoUnchangedFile(t *testing.T) {
	needOpengrep(t)
	dir := initTestGitRepo(t)
	writeFile(t, filepath.Join(dir, "sink.py"), "import subprocess\ndef run(c): return subprocess.check_output(c, shell=True)\n")
	writeFile(t, filepath.Join(dir, "old.py"), evilApp) // not caused by the change
	writeFile(t, filepath.Join(dir, "app.py"), "x = 1\n")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "base")
	runGit(t, dir, "switch", "-q", "-c", "feature")

	writeFile(t, filepath.Join(dir, "app.py"), "x = 2\n")
	if n := violations(t, dir, verifyFlags{}); n != 0 {
		t.Errorf("harmless change: violations = %d, want 0", n)
	}
	writeFile(t, filepath.Join(dir, "app.py"), "from flask import Flask, request\nfrom sink import run\napp = Flask(__name__)\n@app.route(\"/a\")\ndef a(): return run(request.args[\"d\"])\n")
	for _, staged := range []bool{false, true} {
		out, err := executeVerify(t.Context(), dir, verifyFlags{jobs: 1, staged: staged})
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Violations) != 1 || out.Violations[0].Location.File != "sink.py" {
			t.Errorf("staged=%v: violations = %+v, want one in sink.py", staged, out.Violations)
		}
		runGit(t, dir, "add", ".")
	}
}

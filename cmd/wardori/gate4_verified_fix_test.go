package main

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/fix"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

func TestGate4_PolicyBuildAndTestCmd(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nbuild_cmd: 'go build ./...'\ntest_cmd: 'go test -v ./...'\n")
	pol, err := policy.Load(dir)
	if err != nil {
		t.Fatalf("policy.Load failed: %v", err)
	}
	if pol.BuildCmd != "go build ./..." || pol.TestCmd != "go test -v ./..." {
		t.Errorf("got build=%q test=%q", pol.BuildCmd, pol.TestCmd)
	}

	writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nbuild_cmd: \"line1\\nline2\"\n")
	if _, err := policy.Load(dir); err == nil {
		t.Errorf("multiline build_cmd must be rejected")
	}
}

func TestGate4_CLIFixPRStrictTrustedPolicy(t *testing.T) {
	dir, bare, prs := fixRepo(t)
	// Replace base commit's .wardori.yml with only verify_cmd (missing build_cmd/test_cmd)
	writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nverify_cmd: 'true'\n")
	runGit(t, dir, "add", ".wardori.yml")
	runGit(t, dir, "commit", "-qm", "verify_cmd only")
	runGit(t, dir, "push", "-q", "origin", "main")

	// Tamper uncommitted .wardori.yml with passing build_cmd/test_cmd — must be IGNORED (trusted base commit only).
	writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nbuild_cmd: 'true'\ntest_cmd: 'echo {\"discovered\":1,\"passed\":1,\"failed\":0}'\n")

	prevRescan := prRescanFunc
	prRescanFunc = func(_ context.Context, targetDir, _ string) (*model.Report, error) {
		return &model.Report{
			SchemaVersion: 1,
			TargetType:    "directory",
			Scanners: []model.ScannerRun{
				{Name: "osv-scanner", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
				{Name: "trivy", Kinds: []model.Kind{model.KindSCA, model.KindIaC, model.KindLicense}, Status: "ok"},
				{Name: "opengrep", Kinds: []model.Kind{model.KindCode}, Status: "ok"},
				{Name: "gitleaks", Kinds: []model.Kind{model.KindSecret}, Status: "ok"},
				{Name: "coverage", Kinds: []model.Kind{}, Status: "ok"},
			},
		}, nil
	}
	t.Cleanup(func() { prRescanFunc = prevRescan })

	code, _, _, err := runCLI(t, "fix", "--pr", "--base", "main", "--from", djangoReport(t, "3.2.13"), dir)
	if code == 0 || err == nil {
		t.Fatalf("expected failure when base commit lacks build_cmd/test_cmd (even with verify_cmd & uncommitted tamper), got code=%d err=%v", code, err)
	}
	if len(*prs) != 0 {
		t.Errorf("PR must not be created on UNVERIFIED: %+v", *prs)
	}
	if refs := runGitOut(t, bare, "for-each-ref", "--format=%(refname)"); refs != "refs/heads/main" {
		t.Errorf("remote branch pushed on UNVERIFIED: %s", refs)
	}
}

func runGitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "safe.bareRepository=all", "-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestGate4_PRBodyDoesNotClaimUnscanned(t *testing.T) {
	plan := fix.Plan{Upgrades: []fix.Upgrade{{Ecosystem: "pypi", Name: "django", From: "3.2", To: "3.2.13", File: "requirements.txt", Fixes: []string{"CVE-1"}}}}
	body := prBody(plan)
	if strings.Contains(strings.ToLower(body), "not scanned") {
		t.Errorf("prBody still claims new version is not scanned:\n%s", body)
	}
}

package receipt_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/quick"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
	"github.com/Nguyenybin2015/wardori/internal/receipt"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

func cleanReport() *model.Report {
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	return &model.Report{
		SchemaVersion: 1,
		ToolVersion:   "0.6.0",
		Project:       "acme/demo",
		Target:        "demo",
		TargetType:    scanner.TargetDirectory,
		Branch:        "main",
		Commit:        "0123456789abcdef0123456789abcdef01234567",
		SourceRepo:    "https://github.com/acme/demo",
		StartedAt:     at,
		FinishedAt:    at.Add(5 * time.Second),
		Scanners: []model.ScannerRun{
			{Name: "trivy", Version: "0.77.0", Kinds: []model.Kind{model.KindSCA, model.KindLicense}, Status: "ok", Duration: 1000},
			{Name: "osv-scanner", Version: "2.8.1", Kinds: []model.Kind{model.KindSCA}, Status: "ok", Duration: 800},
			{Name: "opengrep", Version: "2.2.0", Kinds: []model.Kind{model.KindCode}, Status: "ok", Duration: 1200},
			{Name: "gitleaks", Version: "8.30.0", Kinds: []model.Kind{model.KindSecret}, Status: "ok", Duration: 500},
			{Name: "trivy-config", Version: "0.77.0", Kinds: []model.Kind{model.KindIaC}, Status: "ok", Duration: 400},
			{Name: "coverage", Kinds: []model.Kind{}, Status: "ok"},
		},
		Packages: []model.Package{},
		Findings: []model.Finding{},
	}
}

func allKinds() map[model.Kind]bool {
	return map[model.Kind]bool{
		model.KindSCA:     true,
		model.KindCode:    true,
		model.KindIaC:     true,
		model.KindSecret:  true,
		model.KindLicense: true,
	}
}

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sampleInputs() receipt.Inputs {
	return receipt.Inputs{
		Commit:         "0123456789abcdef0123456789abcdef01234567",
		DiffHash:       shaHex("diff-empty"),
		Lockfiles:      map[string]string{"go.sum": shaHex("go.sum-content")},
		LockfileDigest: shaHex("go.sum\x00" + shaHex("go.sum-content") + "\n"),
		Policy:         shaHex("version: 1\nfail_on: high\n"),
		PolicyPresent:  true,
		Scanners: map[string]string{
			"trivy@0.77.0":      shaHex("trivy"),
			"osv-scanner@2.8.1": shaHex("osv"),
			"opengrep@2.2.0":    shaHex("opengrep"),
			"gitleaks@8.30.0":   shaHex("gitleaks"),
		},
		RulesDigest: shaHex("embedded-rules"),
	}
}

func initGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		full := append([]string{"-C", dir, "-c", "user.name=tester", "-c", "user.email=tester@example.com", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte("example.com/mod v1.0.0 h1:abc=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-q", "-m", "initial")
	return dir
}

// Test 1: Clean complete scan -> PASS, ExitCode 0, Reasons non-nil empty slice.
func TestDecide_CleanComplete_Pass(t *testing.T) {
	r := cleanReport()
	cov := scanner.Coverage{Walked: true, Files: 5}
	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})
	if d.Verdict != receipt.Pass {
		t.Fatalf("Verdict = %q, want %q (reasons: %+v)", d.Verdict, receipt.Pass, d.Reasons)
	}
	if d.Verdict.ExitCode() != 0 {
		t.Errorf("ExitCode() = %d, want 0", d.Verdict.ExitCode())
	}
	if !d.Complete {
		t.Error("Complete = false, want true")
	}
	if d.Reasons == nil || len(d.Reasons) != 0 {
		t.Errorf("Reasons = %#v, want non-nil empty slice", d.Reasons)
	}
}

// Test 2: Violations beat incomplete -> FAIL_FINDINGS (1), Complete=false, reasons preserved.
func TestDecide_ViolationsBeatIncomplete(t *testing.T) {
	r := cleanReport()
	r.Scanners[0].Status = "error"
	r.Scanners[0].Error = "db timeout"
	cov := scanner.Coverage{Walked: true, Files: 3, Unlocked: []string{"package.json"}}

	d := receipt.Decide(r, cov, 2, receipt.DecideOptions{Requested: allKinds()})
	if d.Verdict != receipt.FailFindings {
		t.Fatalf("Verdict = %q, want %q", d.Verdict, receipt.FailFindings)
	}
	if d.Verdict.ExitCode() != 1 {
		t.Errorf("ExitCode() = %d, want 1", d.Verdict.ExitCode())
	}
	if d.Complete {
		t.Error("Complete = true, want false when coverage gaps exist alongside violations")
	}
	if d.Violations != 2 {
		t.Errorf("Violations = %d, want 2", d.Violations)
	}
	if len(d.Reasons) == 0 {
		t.Error("expected non-empty reasons when incomplete alongside violations")
	}
}

// Test 3: Scanner error with 0 findings -> UNKNOWN_INCOMPLETE (2).
func TestDecide_ScannerError_Unknown(t *testing.T) {
	r := cleanReport()
	r.Scanners[1].Status = "error"
	r.Scanners[1].Error = "osv-scanner crashed\x1b[31m secret=hunter2"
	cov := scanner.Coverage{Walked: true, Files: 5}

	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})
	if d.Verdict != receipt.UnknownIncomplete || d.Verdict.ExitCode() != 2 || d.Complete {
		t.Fatalf("got %+v, want UNKNOWN_INCOMPLETE (2), complete=false", d)
	}
	foundCode := false
	for _, reason := range d.Reasons {
		if reason.Code == receipt.ReasonScannerError {
			foundCode = true
		}
		if strings.Contains(reason.Detail, "hunter2") || strings.Contains(reason.Detail, "\x1b") {
			t.Errorf("raw/unsanitized scanner output leaked in reason detail: %q", reason.Detail)
		}
	}
	if !foundCode {
		t.Errorf("expected reason %q, got %+v", receipt.ReasonScannerError, d.Reasons)
	}
}

// Test 4: Skipped scanner whose kind is requested -> UNKNOWN_INCOMPLETE (2).
func TestDecide_SkippedRequestedKind_Unknown(t *testing.T) {
	r := cleanReport()
	r.Scanners[0].Status = "skipped"
	r.Scanners[0].Error = "not installed"
	cov := scanner.Coverage{Walked: true, Files: 5}

	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: map[model.Kind]bool{model.KindSCA: true}})
	if d.Verdict != receipt.UnknownIncomplete || d.Verdict.ExitCode() != 2 || d.Complete {
		t.Fatalf("got %+v, want UNKNOWN_INCOMPLETE (2)", d)
	}
	hasSkipped := false
	for _, reason := range d.Reasons {
		if reason.Code == receipt.ReasonScannerSkipped {
			hasSkipped = true
		}
	}
	if !hasSkipped {
		t.Errorf("expected %q reason, got %+v", receipt.ReasonScannerSkipped, d.Reasons)
	}
}

// Test 5: Coverage Unreadable or Unlocked -> UNKNOWN_INCOMPLETE (2).
func TestDecide_Unreadable_Unlocked_Unknown(t *testing.T) {
	t.Run("unreadable", func(t *testing.T) {
		r := cleanReport()
		cov := scanner.Coverage{Walked: true, Files: 2, Unreadable: []string{"secret/dir"}}
		d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})
		if d.Verdict != receipt.UnknownIncomplete || d.Verdict.ExitCode() != 2 || d.Complete {
			t.Fatalf("got %+v, want UNKNOWN_INCOMPLETE", d)
		}
		has := false
		for _, rs := range d.Reasons {
			if rs.Code == receipt.ReasonUnreadable {
				has = true
			}
		}
		if !has {
			t.Errorf("missing %s in %+v", receipt.ReasonUnreadable, d.Reasons)
		}
	})
	t.Run("unlocked", func(t *testing.T) {
		r := cleanReport()
		cov := scanner.Coverage{Walked: true, Files: 2, Unlocked: []string{"package.json"}}
		d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})
		if d.Verdict != receipt.UnknownIncomplete || d.Verdict.ExitCode() != 2 || d.Complete {
			t.Fatalf("got %+v, want UNKNOWN_INCOMPLETE", d)
		}
		has := false
		for _, rs := range d.Reasons {
			if rs.Code == receipt.ReasonUnlocked {
				has = true
			}
		}
		if !has {
			t.Errorf("missing %s in %+v", receipt.ReasonUnlocked, d.Reasons)
		}
	})
}

// Test 6: NoneRan or EmptyTarget -> UNKNOWN_INCOMPLETE (2).
func TestDecide_NoneRan_EmptyTarget_Unknown(t *testing.T) {
	t.Run("none ran", func(t *testing.T) {
		r := &model.Report{SchemaVersion: 1, Scanners: []model.ScannerRun{}}
		d := receipt.Decide(r, scanner.Coverage{Walked: true, Files: 2}, 0, receipt.DecideOptions{})
		if d.Verdict != receipt.UnknownIncomplete || d.Complete {
			t.Fatalf("got %+v, want UNKNOWN_INCOMPLETE", d)
		}
		has := false
		for _, rs := range d.Reasons {
			if rs.Code == receipt.ReasonNoneRan {
				has = true
			}
		}
		if !has {
			t.Errorf("missing %s in %+v", receipt.ReasonNoneRan, d.Reasons)
		}
	})
	t.Run("empty target", func(t *testing.T) {
		r := cleanReport()
		d := receipt.Decide(r, scanner.Coverage{Walked: true, Files: 0}, 0, receipt.DecideOptions{Requested: allKinds()})
		if d.Verdict != receipt.UnknownIncomplete || d.Complete {
			t.Fatalf("got %+v, want UNKNOWN_INCOMPLETE", d)
		}
		has := false
		for _, rs := range d.Reasons {
			if rs.Code == receipt.ReasonEmptyTarget {
				has = true
			}
		}
		if !has {
			t.Errorf("missing %s in %+v", receipt.ReasonEmptyTarget, d.Reasons)
		}
	})
}

// Test 7: Enrichment helper failures (intel, reach, key-check) do NOT degrade PASS.
func TestDecide_EnrichmentFailureDoesNotDegradePass(t *testing.T) {
	r := cleanReport()
	r.Scanners = append(r.Scanners,
		model.ScannerRun{Name: "intel", Kinds: []model.Kind{}, Status: "error", Error: "epss offline"},
		model.ScannerRun{Name: "reach", Kinds: []model.Kind{}, Status: "error", Error: "govulncheck failed"},
		model.ScannerRun{Name: "key-check", Kinds: []model.Kind{}, Status: "error", Error: "rate limited"},
	)
	d := receipt.Decide(r, scanner.Coverage{Walked: true, Files: 5}, 0, receipt.DecideOptions{Requested: allKinds()})
	if d.Verdict != receipt.Pass || !d.Complete {
		t.Fatalf("enrichment errors degraded PASS: %+v", d)
	}
}

// Test 8: --allow-partial never yields PASS under receipt semantics.
func TestDecide_PartialFlagNeverPasses(t *testing.T) {
	r := cleanReport()
	d := receipt.Decide(r, scanner.Coverage{Walked: true, Files: 5}, 0, receipt.DecideOptions{
		Requested: allKinds(),
		Partial:   true,
	})
	if d.Verdict != receipt.UnknownIncomplete || d.Verdict.ExitCode() != 2 || d.Complete {
		t.Fatalf("--allow-partial yielded %+v, want UNKNOWN_INCOMPLETE (2)", d)
	}
}

// Test 9: Coverage.Excluded alone is PASS, but recorded in predicate.
func TestDecide_ExcludedOnly_PassButRecorded(t *testing.T) {
	r := cleanReport()
	cov := scanner.Coverage{Walked: true, Files: 5, Excluded: 7}
	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})
	if d.Verdict != receipt.Pass || !d.Complete {
		t.Fatalf("Excluded alone degraded PASS: %+v", d)
	}
	stmt, err := receipt.Build(sampleInputs(), r, d, cov)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if stmt.Predicate.Coverage.ExcludedCount != 7 {
		t.Errorf("Predicate.Coverage.ExcludedCount = %d, want 7", stmt.Predicate.Coverage.ExcludedCount)
	}
}

// Test 10: Property test — any mutation setting a failure flag can NEVER give PASS.
func TestDecide_NoFalseCleanProperty(t *testing.T) {
	prop := func(mask uint16) bool {
		if mask == 0 {
			return true
		}
		r := cleanReport()
		cov := scanner.Coverage{Walked: true, Files: 5}
		opt := receipt.DecideOptions{Requested: allKinds()}
		violations := 0

		// Use lowest 11 bits as independent failure flags.
		m := mask & ((1 << 11) - 1)
		if m == 0 {
			m = 1
		}
		if m&(1<<0) != 0 {
			r.Scanners[0].Status = "error"
		}
		if m&(1<<1) != 0 {
			r.Scanners[1].Status = "skipped"
		}
		if m&(1<<2) != 0 {
			r.Scanners[2].Error = "partial parse failure"
		}
		if m&(1<<3) != 0 {
			r.Scanners = nil
		}
		if m&(1<<4) != 0 {
			cov.Unreadable = []string{"locked.txt"}
		}
		if m&(1<<5) != 0 {
			cov.Unlocked = []string{"package.json"}
		}
		if m&(1<<6) != 0 {
			cov.Files = 0
		}
		if m&(1<<7) != 0 {
			opt.Partial = true
		}
		if m&(1<<8) != 0 {
			opt.PolicyInvalid = true
		}
		if m&(1<<9) != 0 {
			opt.RequireCommit = true
			r.Commit = ""
		}
		if m&(1<<10) != 0 {
			violations = 1
		}
		d := receipt.Decide(r, cov, violations, opt)
		return d.Verdict != receipt.Pass
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 500}); err != nil {
		t.Fatalf("false-clean property violated: %v", err)
	}
}

// Test 11: in-toto Statement v1 shape, predicateType, 4 pinned digests (64-hex), non-empty subject.
func TestStatement_InTotoV1Shape(t *testing.T) {
	r := cleanReport()
	cov := scanner.Coverage{Walked: true, Files: 5}
	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})
	stmt, err := receipt.Build(sampleInputs(), r, d, cov)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if stmt.Type != "https://in-toto.io/Statement/v1" {
		t.Errorf("_type = %q, want https://in-toto.io/Statement/v1", stmt.Type)
	}
	if stmt.PredicateType != "https://wardori.dev/coverage-receipt/v1" {
		t.Errorf("predicateType = %q, want https://wardori.dev/coverage-receipt/v1", stmt.PredicateType)
	}
	if len(stmt.Subject) < 2 {
		t.Fatalf("subject len = %d, want >= 2", len(stmt.Subject))
	}
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	hexCommit := regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	if !hexCommit.MatchString(stmt.Predicate.Pinned.Commit.Digest["gitCommit"]) {
		t.Errorf("invalid gitCommit: %q", stmt.Predicate.Pinned.Commit.Digest["gitCommit"])
	}
	for name, digest := range map[string]string{
		"commit.sha256":       stmt.Predicate.Pinned.Commit.Digest["sha256"],
		"lockfile.sha256":     stmt.Predicate.Pinned.Lockfile.Digest["sha256"],
		"wardoriYml.sha256":   stmt.Predicate.Pinned.Policy.Digest["sha256"],
		"scannerRules.sha256": stmt.Predicate.Pinned.Engine.Digest["sha256"],
	} {
		if !hex64.MatchString(digest) {
			t.Errorf("%s = %q, want 64-char lowercase hex", name, digest)
		}
	}

	raw, err := stmt.MarshalCanonical()
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Error("canonical JSON must end with trailing newline")
	}
	// Verify empty arrays are [] never null.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	pred := doc["predicate"].(map[string]any)
	for _, field := range []string{"reasons", "scanners", "kinds"} {
		if _, ok := pred[field].([]any); !ok {
			t.Errorf("predicate.%s is not a JSON array: %#v", field, pred[field])
		}
	}
	covObj := pred["coverage"].(map[string]any)
	for _, field := range []string{"unreadable", "unlocked"} {
		if _, ok := covObj[field].([]any); !ok {
			t.Errorf("predicate.coverage.%s is not a JSON array: %#v", field, covObj[field])
		}
	}
}

// Test 12: Canonical marshaling is deterministic across two Build() calls.
func TestStatement_CanonicalDeterministic(t *testing.T) {
	r := cleanReport()
	cov := scanner.Coverage{Walked: true, Files: 5, Excluded: 2}
	in := sampleInputs()
	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})

	s1, err := receipt.Build(in, r, d, cov)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := receipt.Build(in, r, d, cov)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := s1.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	b2, err := s2.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Errorf("non-deterministic canonical JSON:\n1: %s\n2: %s", b1, b2)
	}
}

// Test 13: Empty digest in any of the 4 pinned fields is rejected by Build.
func TestBuild_EmptyDigestRejected(t *testing.T) {
	r := cleanReport()
	cov := scanner.Coverage{Walked: true, Files: 5}
	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})

	cases := []struct {
		name   string
		mutate func(*receipt.Inputs)
	}{
		{"missing commit", func(in *receipt.Inputs) { in.Commit = "" }},
		{"missing diffHash", func(in *receipt.Inputs) { in.DiffHash = "" }},
		{"missing lockfiles", func(in *receipt.Inputs) { in.Lockfiles = nil; in.LockfileDigest = "" }},
		{"missing policy", func(in *receipt.Inputs) { in.Policy = "" }},
		{"missing rulesDigest", func(in *receipt.Inputs) { in.RulesDigest = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := sampleInputs()
			tc.mutate(&in)
			if _, err := receipt.Build(in, r, d, cov); err == nil {
				t.Errorf("Build accepted %s, want error", tc.name)
			}
		})
	}
}

// Test 14: Policy digest hashes --policy-ref content, NOT working-tree .wardori.yml.
func TestPolicyDigest_UsesPolicyRef(t *testing.T) {
	dir := initGitRepo(t)
	run := func(args ...string) {
		t.Helper()
		full := append([]string{"-C", dir, "-c", "user.name=tester", "-c", "user.email=tester@example.com", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	strictContent := "version: 1\nfail_on: low\n"
	relaxedContent := "version: 1\nfail_on: none\n"

	if err := os.WriteFile(filepath.Join(dir, policy.FileName), []byte(strictContent), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", policy.FileName)
	run("commit", "-q", "-m", "add strict policy")
	run("tag", "base-policy")

	// Relax policy in working tree.
	if err := os.WriteFile(filepath.Join(dir, policy.FileName), []byte(relaxedContent), 0o644); err != nil {
		t.Fatal(err)
	}

	inRef, err := receipt.Compute(t.Context(), dir, nil, receipt.ComputeOptions{PolicyRef: "base-policy"})
	if err != nil {
		t.Fatalf("Compute with PolicyRef: %v", err)
	}
	inWork, err := receipt.Compute(t.Context(), dir, nil, receipt.ComputeOptions{})
	if err != nil {
		t.Fatalf("Compute without PolicyRef: %v", err)
	}
	if inRef.Policy != shaHex(strictContent) {
		t.Errorf("PolicyRef digest = %s, want %s", inRef.Policy, shaHex(strictContent))
	}
	if inWork.Policy != shaHex(relaxedContent) {
		t.Errorf("worktree digest = %s, want %s", inWork.Policy, shaHex(relaxedContent))
	}
	if inRef.Policy == inWork.Policy {
		t.Error("expected PolicyRef digest to differ from modified working tree policy")
	}
}

// Test 15: DiffHash changes when a working-tree file is added or modified.
func TestDiffHash_ChangesWithWorktree(t *testing.T) {
	dir := initGitRepo(t)
	in1, err := receipt.Compute(t.Context(), dir, nil, receipt.ComputeOptions{})
	if err != nil {
		t.Fatalf("Compute clean: %v", err)
	}
	// Touch a new untracked file.
	if err := os.WriteFile(filepath.Join(dir, "extra.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	in2, err := receipt.Compute(t.Context(), dir, nil, receipt.ComputeOptions{})
	if err != nil {
		t.Fatalf("Compute untracked: %v", err)
	}
	if in1.DiffHash == in2.DiffHash {
		t.Errorf("DiffHash unchanged after adding untracked file: %s", in1.DiffHash)
	}
	// Modify tracked file.
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n// changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	in3, err := receipt.Compute(t.Context(), dir, nil, receipt.ComputeOptions{})
	if err != nil {
		t.Fatalf("Compute modified: %v", err)
	}
	if in2.DiffHash == in3.DiffHash || in1.DiffHash == in3.DiffHash {
		t.Errorf("DiffHash unchanged after modifying tracked file: %s", in3.DiffHash)
	}
}

func TestDecide_DirectoryWithoutCommit_UnknownIncomplete(t *testing.T) {
	r := cleanReport()
	r.Commit = ""
	cov := scanner.Coverage{Walked: true, Files: 5}

	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})
	if d.Verdict != receipt.UnknownIncomplete || d.Verdict.ExitCode() != 2 || d.Complete {
		t.Fatalf("directory report without commit yielded %+v, want UNKNOWN_INCOMPLETE (2)", d)
	}
	hasNoCommit := false
	for _, rs := range d.Reasons {
		if rs.Code == receipt.ReasonNoCommit {
			hasNoCommit = true
		}
	}
	if !hasNoCommit {
		t.Errorf("expected %s reason, got %+v", receipt.ReasonNoCommit, d.Reasons)
	}
}

func TestBuild_DeterministicTimestampWhenReportMissingTimes(t *testing.T) {
	r := cleanReport()
	r.StartedAt = time.Time{}
	r.FinishedAt = time.Time{}
	cov := scanner.Coverage{Walked: true, Files: 5}
	in := sampleInputs()
	d := receipt.Decide(r, cov, 0, receipt.DecideOptions{Requested: allKinds()})

	fixed := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	s1, err := receipt.Build(in, r, d, cov, fixed)
	if err != nil {
		t.Fatalf("Build with explicit now: %v", err)
	}
	if s1.Predicate.Timestamp != "2026-02-03T04:05:06Z" {
		t.Errorf("Timestamp = %q, want %q", s1.Predicate.Timestamp, "2026-02-03T04:05:06Z")
	}
	s2, err := receipt.Build(in, r, d, cov, fixed)
	if err != nil {
		t.Fatalf("second Build with explicit now: %v", err)
	}
	b1, err := s1.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	b2, err := s2.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Errorf("canonical JSON differs with same explicit now:\n1: %s\n2: %s", b1, b2)
	}

	// Without explicit now and without report timestamps, Build must not call time.Now().
	sZero, err := receipt.Build(in, r, d, cov)
	if err != nil {
		t.Fatalf("Build without now: %v", err)
	}
	if sZero.Predicate.Timestamp != "" {
		t.Errorf("Timestamp without report times or explicit now = %q, want empty string (no wall clock)", sZero.Predicate.Timestamp)
	}
}

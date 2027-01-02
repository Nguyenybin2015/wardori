package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/receipt"
)

func setupReceiptFakeScanners(t *testing.T, trivyJSON, osvScript string) {
	t.Helper()
	if trivyJSON == "" {
		trivyJSON = `{"Results":[]}`
	}
	if osvScript == "" {
		osvScript = `[ "$1" = --version ] && echo 2.8.1 && exit 0
for a in "$@"; do case "$a" in --output-file=*) printf '{"results":[]}' > "${a#*=}";; esac; done`
	}
	mr1FakeTools(t, map[string]string{
		"trivy": `[ "$1" = --version ] && echo 0.77.0 && exit 0
for a in "$@"; do case "$a" in --output=*) printf '%s' '` + trivyJSON + `' > "${a#*=}";; esac; done`,
		"osv-scanner": osvScript,
		"gitleaks": `[ "$1" = version ] && echo 8.30.0 && exit 0
for a in "$@"; do case "$a" in --report-path=*) printf '[]' > "${a#*=}";; esac; done`,
	})
}

// Test 16: End-to-end exit codes 0 / 1 / 2 via rootCmd() with fake scanners and --receipt.
func TestScan_ExitCodes_EndToEnd(t *testing.T) {
	t.Run("exit 0 clean complete", func(t *testing.T) {
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "go.sum"), "example.com/a v1.0.0 h1:aaa=\n")
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "add go.sum")

		setupReceiptFakeScanners(t, "", "")
		receiptPath := filepath.Join(t.TempDir(), "clean.intoto.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath})
		if err := c.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("expected exit 0 (nil error), got %v", err)
		}
		raw, err := os.ReadFile(receiptPath)
		if err != nil {
			t.Fatalf("read receipt: %v", err)
		}
		stmt, err := receipt.ParseStatement(raw)
		if err != nil {
			t.Fatalf("ParseStatement: %v", err)
		}
		if stmt.Predicate.Verdict != receipt.Pass || !stmt.Predicate.Complete || stmt.Predicate.ExitCode != 0 {
			t.Errorf("unexpected predicate: %+v", stmt.Predicate)
		}
	})

	t.Run("exit 1 policy violation beats incomplete but marks complete=false", func(t *testing.T) {
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "package.json"), `{"name":"demo","dependencies":{"foo":"^1.0.0"}}`)
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "add unlocked manifest")

		trivyVuln := `{"Results":[{"Target":"go.sum","Class":"lang-pkgs","Type":"gomod","Packages":[{"ID":"foo@1.0.0","Name":"foo","Version":"1.0.0","Relationship":"direct","Identifier":{"PURL":"pkg:golang/foo@1.0.0","UID":"u1"}}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-9999","PkgName":"foo","InstalledVersion":"1.0.0","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:golang/foo@1.0.0","UID":"u1"}}]}]}`
		setupReceiptFakeScanners(t, trivyVuln, "")
		receiptPath := filepath.Join(t.TempDir(), "fail.intoto.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errViolations) {
			t.Fatalf("expected errViolations (exit 1), got %v", err)
		}
		raw, rerr := os.ReadFile(receiptPath)
		if rerr != nil {
			t.Fatalf("read receipt: %v", rerr)
		}
		stmt, perr := receipt.ParseStatement(raw)
		if perr != nil {
			t.Fatalf("ParseStatement: %v", perr)
		}
		if stmt.Predicate.Verdict != receipt.FailFindings || stmt.Predicate.Complete || stmt.Predicate.ExitCode != 1 {
			t.Errorf("expected FAIL_FINDINGS with complete=false, got %+v", stmt.Predicate)
		}
	})

	t.Run("exit 2 unlocked manifest without findings (no false-clean)", func(t *testing.T) {
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "package.json"), `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}`)
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "add unlocked manifest")

		setupReceiptFakeScanners(t, "", "")
		receiptPath := filepath.Join(t.TempDir(), "unlocked.intoto.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errIncomplete) {
			t.Fatalf("expected errIncomplete (exit 2), got %v", err)
		}
	})

	t.Run("exit 2 WARDORI_FAIL_CLOSED=1 without --receipt", func(t *testing.T) {
		t.Setenv("WARDORI_FAIL_CLOSED", "1")
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "package.json"), `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}`)
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "add unlocked manifest")

		setupReceiptFakeScanners(t, "", "")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline"})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errIncomplete) {
			t.Fatalf("WARDORI_FAIL_CLOSED=1 expected errIncomplete (exit 2), got %v", err)
		}
	})
}

// Test 17: Receipt file is written even when scan fails with exit 2 (scanner error).
func TestScan_ReceiptWrittenOnFailure(t *testing.T) {
	dir := initTestGitRepo(t)
	failingOSV := `[ "$1" = --version ] && echo 2.8.1 && exit 0
echo "scanner exploded" >&2; exit 3`
	setupReceiptFakeScanners(t, "", failingOSV)

	receiptPath := filepath.Join(t.TempDir(), "failed.intoto.json")
	sarifPath := filepath.Join(t.TempDir(), "out.sarif")
	c := rootCmd()
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath, "-o", "sarif=" + sarifPath})
	err := c.ExecuteContext(t.Context())
	if !errors.Is(err, errIncomplete) {
		t.Fatalf("expected errIncomplete (exit 2), got %v", err)
	}
	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("receipt file was not written on failure: %v", err)
	}
	stmt, err := receipt.ParseStatement(raw)
	if err != nil {
		t.Fatalf("ParseStatement: %v", err)
	}
	if stmt.Predicate.Verdict != receipt.UnknownIncomplete || stmt.Predicate.Complete || stmt.Predicate.ExitCode != 2 {
		t.Errorf("unexpected receipt on failure: %+v", stmt.Predicate)
	}
	sarifRaw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read sarif: %v", err)
	}
	if !strings.Contains(string(sarifRaw), `"executionSuccessful": false`) {
		t.Errorf("SARIF executionSuccessful should be false on failure:\n%s", sarifRaw)
	}
}

// Test 21: wardori receipt verify matches clean, detects tampered lockfile (exit 1), rejects corrupt JSON (exit 2).
func TestReceiptVerify_DetectsTamper(t *testing.T) {
	dir := initTestGitRepo(t)
	writeFile(t, filepath.Join(dir, "go.sum"), "example.com/a v1.0.0 h1:aaa=\n")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "add go.sum")

	setupReceiptFakeScanners(t, "", "")
	receiptPath := filepath.Join(dir, "receipt.intoto.json")
	c := rootCmd()
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath})
	if err := c.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	// 1. Verify immediately -> exit 0 (even when receiptPath is inside dir!).
	v1 := rootCmd()
	v1.SetOut(&bytes.Buffer{})
	v1.SetErr(&bytes.Buffer{})
	v1.SetArgs([]string{"receipt", "verify", receiptPath, "--dir", dir})
	if err := v1.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("verify on clean repo failed: %v", err)
	}

	// 2. Edit lockfile -> exit 1 (mismatch).
	writeFile(t, filepath.Join(dir, "go.sum"), "example.com/a v1.0.1 h1:tampered=\n")
	v2 := rootCmd()
	v2.SetOut(&bytes.Buffer{})
	v2.SetErr(&bytes.Buffer{})
	v2.SetArgs([]string{"receipt", "verify", receiptPath, "--dir", dir})
	err := v2.ExecuteContext(t.Context())
	if !errors.Is(err, errReceiptMismatch) {
		t.Fatalf("tampered lockfile: got err=%v, want errReceiptMismatch (exit 1)", err)
	}

	// 3. Corrupt JSON -> exit 2 (not errViolations / not errReceiptMismatch).
	badPath := filepath.Join(t.TempDir(), "corrupt.json")
	writeFile(t, badPath, "{not valid json")
	v3 := rootCmd()
	v3.SetOut(&bytes.Buffer{})
	v3.SetErr(&bytes.Buffer{})
	v3.SetArgs([]string{"receipt", "verify", badPath, "--dir", dir})
	err = v3.ExecuteContext(t.Context())
	if err == nil || errors.Is(err, errViolations) || errors.Is(err, errReceiptMismatch) {
		t.Fatalf("corrupt JSON: got err=%v, want exit 2 error", err)
	}
}

// Test 22: MCP wardori_scan returns receipt.complete=false and incomplete=true on coverage gap.
func TestMCPScan_ReceiptCompleteFalseOnGap(t *testing.T) {
	dir := initTestGitRepo(t)
	writeFile(t, filepath.Join(dir, "package.json"), `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}`)
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "add unlocked manifest")

	setupReceiptFakeScanners(t, "", "")

	resps := runMCPSequence(t, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}},
		{"jsonrpc": "2.0", "method": "notifications/initialized"},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name": "wardori_scan",
			"arguments": map[string]any{
				"directory": dir,
				"only":      []string{"sca"},
				"offline":   true,
			},
		}},
	})
	if len(resps) != 2 {
		t.Fatalf("got %d responses, want 2", len(resps))
	}
	if resps[1].Result.IsError || len(resps[1].Result.Content) == 0 {
		t.Fatalf("wardori_scan error: %+v", resps[1])
	}
	var out struct {
		Incomplete bool `json:"incomplete"`
		Receipt    *struct {
			Verdict  string `json:"verdict"`
			Complete bool   `json:"complete"`
			Reasons  []struct {
				Code   string `json:"code"`
				Detail string `json:"detail"`
			} `json:"reasons"`
		} `json:"receipt"`
	}
	if err := json.Unmarshal([]byte(resps[1].Result.Content[0].Text), &out); err != nil {
		t.Fatalf("unmarshal MCP scan output: %v\n%s", err, resps[1].Result.Content[0].Text)
	}
	if !out.Incomplete {
		t.Errorf("MCP scan Incomplete = false, want true on unlocked manifest")
	}
	if out.Receipt == nil {
		t.Fatalf("MCP scan missing receipt field: %s", resps[1].Result.Content[0].Text)
	}
	if out.Receipt.Complete || out.Receipt.Verdict != string(receipt.UnknownIncomplete) || len(out.Receipt.Reasons) == 0 {
		t.Errorf("unexpected MCP receipt on coverage gap: %+v", out.Receipt)
	}
}

func TestScan_ReceiptPolicyRefAndNonGitFailClosed(t *testing.T) {
	t.Run("policy-ref recorded and verified across working-tree edit", func(t *testing.T) {
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "go.sum"), "example.com/a v1.0.0 h1:aaa=\n")
		writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nfail_on: low\n")
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "strict policy")
		runGit(t, dir, "tag", "pinned-policy")

		setupReceiptFakeScanners(t, "", "")
		receiptPath := filepath.Join(t.TempDir(), "policy-ref.intoto.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--policy-ref", "pinned-policy", "--receipt", receiptPath})
		if err := c.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("scan with --policy-ref failed: %v", err)
		}

		v := rootCmd()
		v.SetOut(&bytes.Buffer{})
		v.SetErr(&bytes.Buffer{})
		v.SetArgs([]string{"receipt", "verify", receiptPath, "--dir", dir})
		if err := v.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("verify with recorded policy-ref failed: %v", err)
		}
	})

	t.Run("non-git dir refuses to write receipt with empty commit digest", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "main.go"), "package main\n")
		setupReceiptFakeScanners(t, "", "")
		receiptPath := filepath.Join(t.TempDir(), "nogit.intoto.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errIncomplete) {
			t.Fatalf("non-git dir with --receipt: got err=%v, want errIncomplete (exit 2)", err)
		}
		if _, statErr := os.Stat(receiptPath); !os.IsNotExist(statErr) {
			t.Errorf("receipt file should not exist when commit digest could not be computed")
		}
	})

	t.Run("WARDORI_FAIL_CLOSED=1 without --receipt fails closed with NO_COMMIT on non-git dir", func(t *testing.T) {
		t.Setenv("WARDORI_FAIL_CLOSED", "1")
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "main.go"), "package main\n")
		setupReceiptFakeScanners(t, "", "")

		jsonPath := filepath.Join(t.TempDir(), "report.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "-o", "json=" + jsonPath})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errIncomplete) {
			t.Fatalf("WARDORI_FAIL_CLOSED=1 on non-git dir: got err=%v, want errIncomplete (exit 2)", err)
		}
		if !strings.Contains(err.Error(), receipt.ReasonNoCommit) {
			t.Errorf("expected NO_COMMIT in error, got %v", err)
		}
		raw, rerr := os.ReadFile(jsonPath)
		if rerr != nil {
			t.Fatalf("read json report: %v", rerr)
		}
		if !strings.Contains(string(raw), `"UNKNOWN_INCOMPLETE"`) || !strings.Contains(string(raw), `"NO_COMMIT"`) {
			t.Errorf("expected UNKNOWN_INCOMPLETE and NO_COMMIT in report:\n%s", raw)
		}
	})
}

func TestScan_FailClosed_NoFailCannotOverrideExitCode(t *testing.T) {
	trivyVuln := `{"Results":[{"Target":"go.sum","Class":"lang-pkgs","Type":"gomod","Packages":[{"ID":"foo@1.0.0","Name":"foo","Version":"1.0.0","Relationship":"direct","Identifier":{"PURL":"pkg:golang/foo@1.0.0","UID":"u1"}}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-9999","PkgName":"foo","InstalledVersion":"1.0.0","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:golang/foo@1.0.0","UID":"u1"}}]}]}`

	t.Run("--receipt with --no-fail still exits 1 on FAIL_FINDINGS", func(t *testing.T) {
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "go.sum"), "example.com/a v1.0.0 h1:aaa=\n")
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "add go.sum")

		setupReceiptFakeScanners(t, trivyVuln, "")
		receiptPath := filepath.Join(t.TempDir(), "nofail.intoto.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--no-fail", "--receipt", receiptPath})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errViolations) {
			t.Fatalf("--receipt --no-fail on FAIL_FINDINGS: got err=%v, want errViolations (exit 1)", err)
		}
	})

	t.Run("WARDORI_FAIL_CLOSED=1 with --no-fail still exits 1 on FAIL_FINDINGS", func(t *testing.T) {
		t.Setenv("WARDORI_FAIL_CLOSED", "1")
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "go.sum"), "example.com/a v1.0.0 h1:aaa=\n")
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "add go.sum")

		setupReceiptFakeScanners(t, trivyVuln, "")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--no-fail"})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errViolations) {
			t.Fatalf("WARDORI_FAIL_CLOSED=1 --no-fail on FAIL_FINDINGS: got err=%v, want errViolations (exit 1)", err)
		}
	})
}

func TestScan_InvalidPolicyYAML_WritesReceiptAndExits2(t *testing.T) {
	dir := initTestGitRepo(t)
	writeFile(t, filepath.Join(dir, "go.sum"), "example.com/a v1.0.0 h1:aaa=\n")
	writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nfail_on: [broken\n")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "add broken policy")

	setupReceiptFakeScanners(t, "", "")
	receiptPath := filepath.Join(t.TempDir(), "policy-invalid.intoto.json")
	c := rootCmd()
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath})
	err := c.ExecuteContext(t.Context())
	if !errors.Is(err, errIncomplete) {
		t.Fatalf("invalid .wardori.yml with --receipt: got err=%v, want errIncomplete (exit 2)", err)
	}

	raw, rerr := os.ReadFile(receiptPath)
	if rerr != nil {
		t.Fatalf("receipt was not written on invalid policy YAML: %v", rerr)
	}
	stmt, perr := receipt.ParseStatement(raw)
	if perr != nil {
		t.Fatalf("ParseStatement: %v", perr)
	}
	if stmt.Predicate.Verdict != receipt.UnknownIncomplete || stmt.Predicate.ExitCode != 2 || stmt.Predicate.Complete {
		t.Errorf("unexpected predicate on invalid policy: %+v", stmt.Predicate)
	}
	hasPolicyInvalid := false
	for _, rs := range stmt.Predicate.Reasons {
		if rs.Code == receipt.ReasonPolicyInvalid {
			hasPolicyInvalid = true
		}
	}
	if !hasPolicyInvalid {
		t.Errorf("expected %s reason in receipt, got %+v", receipt.ReasonPolicyInvalid, stmt.Predicate.Reasons)
	}

	// Receipt verify must pass against the directory.
	v := rootCmd()
	v.SetOut(&bytes.Buffer{})
	v.SetErr(&bytes.Buffer{})
	v.SetArgs([]string{"receipt", "verify", receiptPath, "--dir", dir})
	if verr := v.ExecuteContext(t.Context()); verr != nil {
		t.Fatalf("receipt verify failed on POLICY_INVALID receipt: %v", verr)
	}
}

func TestScan_GoModAndPomUnlockedFailClosed(t *testing.T) {
	t.Run("go.mod with require and missing go.sum returns UNLOCKED exit 2", func(t *testing.T) {
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/app\n\ngo 1.24\n\nrequire github.com/pkg/errors v0.9.1\n")
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "add go.mod without go.sum")

		setupReceiptFakeScanners(t, "", "")
		receiptPath := filepath.Join(t.TempDir(), "gomod-unlocked.intoto.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errIncomplete) {
			t.Fatalf("go.mod without go.sum: got err=%v, want errIncomplete (exit 2)", err)
		}
		raw, rerr := os.ReadFile(receiptPath)
		if rerr != nil {
			t.Fatalf("read receipt: %v", rerr)
		}
		stmt, perr := receipt.ParseStatement(raw)
		if perr != nil {
			t.Fatalf("ParseStatement: %v", perr)
		}
		if stmt.Predicate.Verdict != receipt.UnknownIncomplete || stmt.Predicate.Coverage.UnlockedCount != 1 {
			t.Errorf("unexpected predicate: %+v", stmt.Predicate)
		}
	})

	t.Run("pom.xml with dependency and no lockfile returns UNLOCKED exit 2", func(t *testing.T) {
		dir := initTestGitRepo(t)
		writeFile(t, filepath.Join(dir, "pom.xml"), "<project><dependencies><dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0.0</version></dependency></dependencies></project>\n")
		runGit(t, dir, "add", ".")
		runGit(t, dir, "commit", "-q", "-m", "add pom.xml without lock")

		setupReceiptFakeScanners(t, "", "")
		receiptPath := filepath.Join(t.TempDir(), "pom-unlocked.intoto.json")
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--receipt", receiptPath})
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, errIncomplete) {
			t.Fatalf("pom.xml without lockfile: got err=%v, want errIncomplete (exit 2)", err)
		}
		raw, rerr := os.ReadFile(receiptPath)
		if rerr != nil {
			t.Fatalf("read receipt: %v", rerr)
		}
		stmt, perr := receipt.ParseStatement(raw)
		if perr != nil {
			t.Fatalf("ParseStatement: %v", perr)
		}
		if stmt.Predicate.Verdict != receipt.UnknownIncomplete || stmt.Predicate.Coverage.UnlockedCount != 1 {
			t.Errorf("unexpected predicate: %+v", stmt.Predicate)
		}
	})
}

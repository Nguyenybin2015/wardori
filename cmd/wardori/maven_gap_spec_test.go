package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/report"
)

// Spec: docs/specs/java-scan-and-missed-rules.md, V16 to V20.

const (
	gapEmptyTrivy = `printf '{"Results":[]}' > "$out"`
	gapMaven429   = `echo 'FATAL Error remote Maven repositories returned 429 Too Many Requests for: https://repo.maven.apache.org/x' >&2
exit 1`
	gapOpengrepOK      = `printf '{"results":[],"errors":[],"paths":{"scanned":[]}}' > "$out"`
	gapOpengrepPartial = `printf '{"results":[],"errors":[{"code":3,"level":"warn","message":"Syntax error","path":"%s/app.py"}],"paths":{"scanned":["%s/app.py"]}}' "$last" "$last" > "$out"`
)

// gapFakeTools installs fakes of every default scanner, none of which finds
// anything. firstScan is the shell code of the first dependency scan of trivy;
// later ones succeed with an empty report. It returns the file that lists the
// arguments of each dependency scan, one line per scan.
func gapFakeTools(t *testing.T, firstScan, opengrep string) string {
	t.Helper()
	log := filepath.Join(t.TempDir(), "scans")
	args := `out=
last=
for a in "$@"; do
  last=$a
  case "$a" in
    --version|version) echo 1.0.0; exit 0;;
    --download-db-only) exit 0;;
    --output=*|--output-file=*|--report-path=*) out="${a#*=}";;
  esac
done
`
	mr1FakeTools(t, map[string]string{
		"trivy": args + `if [ "$1" = filesystem ]; then
  first=yes
  [ -f '` + log + `' ] && first=no
  echo "$*" >> '` + log + `'
  if [ "$first" = yes ]; then
` + firstScan + `
  exit 0
  fi
fi
` + gapEmptyTrivy,
		"osv-scanner": args + `printf '{"results":[]}' > "$out"`,
		"gitleaks":    args + `printf '[]' > "$out"`,
		"opengrep":    args + opengrep,
	})
	return log
}

// changedPomRepo is a git repo whose pom.xml differs from the last commit.
func changedPomRepo(t *testing.T) string {
	t.Helper()
	dir := initTestGitRepo(t)
	writeFile(t, filepath.Join(dir, "pom.xml"), "<project/>\n")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "add pom")
	writeFile(t, filepath.Join(dir, "pom.xml"), "<project><version>2</version></project>\n")
	return dir
}

// runCLI returns the exit code that main gives the error of the command.
func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	c := rootCmd()
	c.SetOut(&out)
	c.SetErr(&errOut)
	c.SetArgs(args)
	err = c.ExecuteContext(t.Context())
	switch {
	case err == nil:
	case errors.Is(err, errViolations):
		code = exitViolations
	default:
		code = exitError
	}
	return code, out.String(), errOut.String(), err
}

func wantDependencyScans(t *testing.T, log string, want int) {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("trivy did not scan dependencies: %v", err)
	}
	if n := strings.Count(string(data), "\n"); n != want {
		t.Fatalf("trivy scanned dependencies %d times, want %d:\n%s", n, want, data)
	}
}

func mentionsMaven(s string) bool { return strings.Contains(s, "Maven") }

func agentReport(t *testing.T, stdout string) report.AgentReport {
	t.Helper()
	var ar report.AgentReport
	if err := json.Unmarshal([]byte(stdout), &ar); err != nil {
		t.Fatalf("agent report: %v\n%s", err, stdout)
	}
	return ar
}

type gapVerifyResult struct {
	Status       string   `json:"status"`
	Incomplete   *bool    `json:"incomplete"`
	CoverageGaps []string `json:"coverageGaps"`
}

func mcpVerify(t *testing.T, dir string) gapVerifyResult {
	t.Helper()
	resps := runMCPSequence(t, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "wardori_verify", "arguments": map[string]any{"directory": dir}}},
	})
	if len(resps) != 1 || resps[0].Error != nil || resps[0].Result.IsError || len(resps[0].Result.Content) == 0 {
		t.Fatalf("wardori_verify failed: %+v", resps)
	}
	var r gapVerifyResult
	if err := json.Unmarshal([]byte(resps[0].Result.Content[0].Text), &r); err != nil {
		t.Fatal(err)
	}
	if r.Incomplete == nil {
		t.Fatalf("no incomplete field in %s", resps[0].Result.Content[0].Text)
	}
	return r
}

func TestV16VerifyFailsClosedOnMavenGap(t *testing.T) {
	log := gapFakeTools(t, gapMaven429, gapOpengrepOK)
	code, stdout, _, err := runCLI(t, "verify", changedPomRepo(t))
	wantDependencyScans(t, log, 2)
	if code != 2 {
		t.Errorf("exit code %d (err %v), want 2", code, err)
	}
	if ar := agentReport(t, stdout); ar.Status != "incomplete" {
		t.Errorf("report status %q, want incomplete", ar.Status)
	}
	if !mentionsMaven(stdout) {
		t.Errorf("report does not name Maven:\n%s", stdout)
	}
}

func TestV17MCPVerifyReportsMavenGap(t *testing.T) {
	log := gapFakeTools(t, gapMaven429, gapOpengrepOK)
	r := mcpVerify(t, changedPomRepo(t))
	wantDependencyScans(t, log, 2)
	if r.Status != "incomplete" {
		t.Errorf("status %q, want incomplete", r.Status)
	}
	if !*r.Incomplete {
		t.Error("incomplete = false, want true")
	}
	if !slices.ContainsFunc(r.CoverageGaps, mentionsMaven) {
		t.Errorf("coverageGaps %q, want an entry that names Maven", r.CoverageGaps)
	}
}

func TestV18VerifyCleanWhenMavenWorks(t *testing.T) {
	t.Run("CLI", func(t *testing.T) {
		log := gapFakeTools(t, gapEmptyTrivy, gapOpengrepOK)
		code, stdout, _, err := runCLI(t, "verify", changedPomRepo(t))
		wantDependencyScans(t, log, 1)
		if code != 0 {
			t.Errorf("exit code %d (err %v), want 0", code, err)
		}
		if ar := agentReport(t, stdout); ar.Status != "clean" || ar.Incomplete {
			t.Errorf("report status %q, incomplete %v; want clean, false", ar.Status, ar.Incomplete)
		}
	})
	t.Run("MCP", func(t *testing.T) {
		log := gapFakeTools(t, gapEmptyTrivy, gapOpengrepOK)
		r := mcpVerify(t, changedPomRepo(t))
		wantDependencyScans(t, log, 1)
		if r.Status != "clean" || *r.Incomplete {
			t.Errorf("status %q, incomplete %v; want clean, false", r.Status, *r.Incomplete)
		}
	})
}

func TestV19VerifyAllowsPartlyParsedCode(t *testing.T) {
	log := gapFakeTools(t, gapEmptyTrivy, gapOpengrepPartial)
	dir := changedPomRepo(t)
	writeFile(t, filepath.Join(dir, "app.py"), "print(1)\n")
	code, stdout, _, err := runCLI(t, "verify", dir)
	wantDependencyScans(t, log, 1)
	if code != 0 {
		t.Errorf("exit code %d (err %v), want 0", code, err)
	}
	ar := agentReport(t, stdout)
	if ar.Incomplete {
		t.Error("incomplete = true, want false")
	}
	// Without this the fake did not produce the case under test.
	if !slices.ContainsFunc(ar.Gaps, func(g string) bool {
		return strings.Contains(g, "opengrep") && strings.Contains(g, "app.py")
	}) {
		t.Errorf("gaps %q, want the partly analysed app.py", ar.Gaps)
	}
}

func TestV20ScanWarnsAndStrictFailsOnMavenGap(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"default", nil, 0},
		{"strict", []string{"--strict"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := gapFakeTools(t, gapMaven429, gapOpengrepOK)
			code, stdout, stderr, err := runCLI(t, append([]string{"scan", changedPomRepo(t)}, tc.args...)...)
			wantDependencyScans(t, log, 2)
			if code != tc.want {
				t.Errorf("exit code %d (err %v), want %d", code, err, tc.want)
			}
			if tc.want != 0 {
				if err != nil && !mentionsMaven(err.Error()) {
					t.Errorf("exit 2 for another reason: %v", err)
				}
				return
			}
			if !slices.ContainsFunc(strings.Split(stdout+stderr, "\n"), func(l string) bool {
				return strings.Contains(l, "WARNING") && mentionsMaven(l)
			}) {
				t.Errorf("no WARNING that names Maven:\n%s%s", stdout, stderr)
			}
		})
	}
}

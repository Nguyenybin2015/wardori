package report

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestAgentFormatSchemaAndTokenSavings(t *testing.T) {
	r := sample()
	agentOut := render(t, "agent", r, Options{})
	jsonOut := render(t, "json", r, Options{})

	var got AgentReport
	if err := json.Unmarshal([]byte(agentOut), &got); err != nil {
		t.Fatalf("unmarshal agent report: %v\n%s", err, agentOut)
	}
	if got.Status != "findings" || got.Incomplete {
		t.Errorf("status=%q incomplete=%v, want findings/false", got.Status, got.Incomplete)
	}
	// Ignored finding must be omitted from active agent findings.
	if len(got.Findings) != 3 {
		t.Fatalf("len(findings) = %d, want 3", len(got.Findings))
	}

	// Highest score first: Log4j (1000), lodash (607), js-sql-injection (540).
	first := got.Findings[0]
	if first.RuleID != "CVE-2021-44228" || first.Score != 1000 || first.File != "pom.xml" || first.Reachability != "unknown" {
		t.Errorf("unexpected first finding: %+v", first)
	}
	if !strings.Contains(first.Why, "CISA KEV") || !strings.Contains(first.Why, "EPSS 99%") {
		t.Errorf("why missing risk context: %q", first.Why)
	}
	if !strings.Contains(first.ExactFix, "2.17.1") {
		t.Errorf("exactFix missing upgrade target: %q", first.ExactFix)
	}

	third := got.Findings[2]
	if third.RuleID != "js-sql-injection" || third.File != "src/db/[id].js" || third.Line != 42 || third.ExactFix != "Use parameters." {
		t.Errorf("unexpected code finding: %+v", third)
	}

	// Verify 60-70%+ byte/token reduction compared to full JSON report.
	ratio := float64(len(agentOut)) / float64(len(jsonOut))
	if ratio > 0.40 {
		t.Errorf("agent format not compact enough: agent=%d bytes, json=%d bytes (ratio=%.2f, want <=0.40)", len(agentOut), len(jsonOut), ratio)
	}
}

func TestAgentFormatExactFixCommands(t *testing.T) {
	cases := []struct {
		name string
		f    model.Finding
		want string
	}{
		{
			name: "go",
			f:    model.Finding{Kind: model.KindSCA, RuleID: "CVE-1", Package: &model.Package{Ecosystem: "go", Name: "golang.org/x/net", Version: "v0.20.0", FixedVersion: "0.23.0", File: "go.mod"}},
			want: "go get golang.org/x/net@v0.23.0 && go mod tidy",
		},
		{
			name: "npm",
			f:    model.Finding{Kind: model.KindSCA, RuleID: "CVE-2", Package: &model.Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.15", FixedVersion: "4.17.21", File: "package-lock.json"}},
			want: "npm install lodash@4.17.21",
		},
		{
			name: "pnpm",
			f:    model.Finding{Kind: model.KindSCA, RuleID: "CVE-3", Package: &model.Package{Ecosystem: "npm", Name: "axios", Version: "1.5.0", FixedVersion: "1.6.8", File: "pnpm-lock.yaml"}},
			want: "pnpm up axios@1.6.8",
		},
		{
			name: "yarn",
			f:    model.Finding{Kind: model.KindSCA, RuleID: "CVE-4", Package: &model.Package{Ecosystem: "npm", Name: "axios", Version: "1.5.0", FixedVersion: "1.6.8", File: "yarn.lock"}},
			want: "yarn up axios@1.6.8",
		},
		{
			name: "uv",
			f:    model.Finding{Kind: model.KindSCA, RuleID: "CVE-5", Package: &model.Package{Ecosystem: "pypi", Name: "django", Version: "3.2", FixedVersion: "3.2.13, 4.0.4", File: "uv.lock"}},
			want: `uv add "django>=3.2.13"`,
		},
		{
			name: "poetry",
			f:    model.Finding{Kind: model.KindSCA, RuleID: "CVE-6", Package: &model.Package{Ecosystem: "pypi", Name: "django", Version: "3.2", FixedVersion: "3.2.13", File: "poetry.lock"}},
			want: `poetry add "django>=3.2.13"`,
		},
		{
			name: "secret",
			f:    model.Finding{Kind: model.KindSecret, RuleID: "aws-access-key", Title: "AWS key"},
			want: "Revoke and rotate",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			af := ToAgentFinding(tc.f)
			if !strings.Contains(af.ExactFix, tc.want) {
				t.Errorf("exactFix = %q, want substring %q", af.ExactFix, tc.want)
			}
		})
	}
}

func TestAgentFormatFailClosedAndSanitization(t *testing.T) {
	// Failed scanner => incomplete=true, status="incomplete".
	out := render(t, "agent", failed(), Options{})
	var got AgentReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Incomplete || got.Status != "incomplete" || len(got.Errors) == 0 {
		t.Errorf("failed scanner not fail-closed: %+v", got)
	}

	// Empty report with no scanners => incomplete=true (never clean).
	emptyOut := render(t, "agent", &model.Report{}, Options{})
	var emptyGot AgentReport
	if err := json.Unmarshal([]byte(emptyOut), &emptyGot); err != nil {
		t.Fatal(err)
	}
	if !emptyGot.Incomplete || emptyGot.Status != "incomplete" {
		t.Errorf("zero-scanner report looked clean: %+v", emptyGot)
	}

	// Hostile input must not contain control characters or bidi overrides.
	hostileOut := render(t, "agent", hostile(), Options{})
	control := regexp.MustCompile("[\x00-\x09\x0b-\x1f\x7f\u0080-\u009f\u202a-\u202e]")
	if m := control.FindString(hostileOut); m != "" {
		t.Errorf("agent format leaked control char %q", m)
	}
}

func TestAgentFormatCoverageGapIncompleteWithFindings(t *testing.T) {
	r := sample()
	r.Scanners = append(r.Scanners, model.ScannerRun{
		Name:   "coverage",
		Status: "ok",
		Error:  "dependencies not checked, versions are not pinned by a lockfile: package.json",
	})

	out := render(t, "agent", r, Options{})
	var got AgentReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal agent report: %v\n%s", err, out)
	}
	if !got.Incomplete || got.Status != "incomplete" {
		t.Errorf("expected incomplete=true and status=\"incomplete\" with coverage gap, got incomplete=%v status=%q", got.Incomplete, got.Status)
	}
	if len(got.Gaps) == 0 {
		t.Errorf("expected coverage gap to be reported in gaps: %+v", got)
	}
	if len(got.Findings) == 0 {
		t.Errorf("expected active findings to remain included: %+v", got)
	}
}

func TestAgentAdviceLength(t *testing.T) {
	f := model.Finding{RuleID: "wdr-py-ssrf", Remediation: "First do this. Then do that."}
	if got := agentExactFix(&f); got != "First do this. Then do that." {
		t.Errorf("own rule: %q", got)
	}
	f.RuleID = "other-rule"
	if got := agentExactFix(&f); got != "First do this." {
		t.Errorf("other rule: %q", got)
	}
}

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func sample() *model.Report {
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	return &model.Report{
		SchemaVersion: 1, ToolVersion: "0.1.0", Project: "shop", Target: "shop", TargetType: "directory",
		Branch: "main", Commit: "0123456789abcdef0123", StartedAt: at, FinishedAt: at.Add(12300 * time.Millisecond),
		SourceRepo: "https://user:hunter2@github.com/acme/shop",
		Scanners: []model.ScannerRun{
			{Name: "osv-scanner", Version: "2.8.1", Kinds: []model.Kind{model.KindSCA}, Status: "ok", Duration: 4100},
			{Name: "gitleaks", Version: "8.30.0", Kinds: []model.Kind{model.KindSecret}, Status: "ok", Duration: 900},
			{Name: "opengrep", Version: "1.10.0", Kinds: []model.Kind{model.KindCode}, Status: "ok", Duration: 7100},
		},
		Packages: make([]model.Package, 312),
		Findings: []model.Finding{
			{Fingerprint: "f3", Kind: model.KindCode, RuleID: "js-sql-injection", Title: "SQL query built from user input", Severity: model.High, Score: 540, CWE: []string{"CWE-89"},
				Location: model.Location{File: "src/db/[id].js", StartLine: 42, EndLine: 44, Snippet: "db.query(\n  'SELECT ' + id\n)"}, Description: "Input reaches a query.", Remediation: "Use parameters."},
			{Fingerprint: "f1", Kind: model.KindSCA, RuleID: "CVE-2021-44228", Aliases: []string{"GHSA-jfh8-c2jp-5v3q"}, Title: "Remote code execution in Log4j", Severity: model.Critical, CVSS: 10, EPSS: 0.99, KEV: true, Score: 1000,
				Package:    &model.Package{Name: "log4j-core", Version: "2.14.0", FixedVersion: "2.17.1", Path: []string{"app@1", "web@2", "log4j-core@2.14.0"}, File: "pom.xml"},
				References: []string{"javascript:alert(1)", "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}, Reachability: model.ReachUnknown},
			{Fingerprint: "f2", Kind: model.KindSCA, RuleID: "CVE-2020-8203", Title: "Prototype pollution in lodash", Severity: model.High, CVSS: 5.1, EPSS: 0.052, Score: 607,
				Package: &model.Package{Name: "lodash", Version: "4.17.15", Direct: true, Dev: true, File: "web/package-lock.json"}, Reachability: model.ReachNotImported},
			{Fingerprint: "f4", Kind: model.KindSecret, RuleID: "aws-access-key", Title: "AWS access key", Severity: model.Critical, Score: 680, Location: model.Location{File: "test/key.txt", StartLine: 1}, Ignored: true, IgnoreReason: "documented example key"},
		},
	}
}

func render(t *testing.T, format string, r *model.Report, opt Options) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, format, r, opt); err != nil {
		t.Fatal(err)
	}
	// WARDORI_SAMPLES=dir keeps the output for a look or for schema validation.
	if dir := os.Getenv("WARDORI_SAMPLES"); dir != "" {
		files, _ := os.ReadDir(dir)
		name := fmt.Sprintf("%s-%d.%s", t.Name(), len(files), format)
		if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

func failed() *model.Report {
	r := sample()
	r.Scanners = append(r.Scanners, model.ScannerRun{Name: "trivy", Kinds: []model.Kind{model.KindIaC}, Status: "error", Error: "database download timed out"})
	return r
}

const evil = "\x1b[2J\x1b]8;;http://evil\x07x\u202e<script>alert(1)</script>\n| `a` | [l](javascript:x) @admin #1 <!-- www.evil.com https://evil.com \x00\x9b31m\xff"

func hostile() *model.Report {
	r := failed()
	r.Project, r.Target, r.Branch, r.Commit, r.ToolVersion, r.SourceRepo = evil, evil, evil, evil, evil, evil
	for i := range r.Scanners {
		r.Scanners[i].Name, r.Scanners[i].Version, r.Scanners[i].Error = evil, evil, evil
	}
	bad := model.Finding{Fingerprint: evil, Kind: model.Kind(evil), RuleID: evil, Title: evil, Description: evil, Remediation: evil,
		Severity: model.Severity(evil), Aliases: []string{evil}, CWE: []string{evil}, Sources: []string{evil},
		References: []string{evil, "data:text/html,x", "https://ok.example/\"><script>|`x`"}, IgnoreReason: evil,
		Package:  &model.Package{Name: evil, Version: evil, FixedVersion: evil, File: evil, Path: []string{evil, evil}, Licenses: []string{evil}},
		Location: model.Location{File: "../../" + evil, Snippet: evil, Resource: evil}}
	ignored := bad
	ignored.Ignored = true
	noPackage := bad
	noPackage.Package = nil
	r.Findings = append(r.Findings, bad, ignored, noPackage)
	return r
}

func TestUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, "pdf", sample(), Options{}); err == nil {
		t.Error("no error")
	}
}

func TestTable(t *testing.T) {
	out := render(t, "table", sample(), Options{})
	for _, want := range []string{"DEPENDENCIES", "log4j-core 2.14.0 -> 2.17.1", "KNOWN EXPLOITED", "EPSS 99%", "via app@1 > web@2",
		"no import found", "3 findings:", "1 critical", "1 known exploited", "1 ignored", "src/db/[id].js:42"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("colours although disabled")
	}
	if strings.Contains(out, "INCOMPLETE") {
		t.Error("complete scan reported as incomplete")
	}
	if !strings.Contains(render(t, "table", sample(), Options{Color: true}), "\x1b[1;97;41mCRITICAL\x1b[0m") {
		t.Error("no colours")
	}
	if out := render(t, "table", sample(), Options{Limit: 1}); strings.Contains(out, "lodash") || !strings.Contains(out, "1 more") {
		t.Errorf("limit not applied:\n%s", out)
	}
	if out := render(t, "table", sample(), Options{Verbose: true}); !strings.Contains(out, "documented example key") || !strings.Contains(out, "https://nvd.nist.gov") {
		t.Errorf("verbose lacks details:\n%s", out)
	}
}

func TestIncompleteScanIsLoud(t *testing.T) {
	for _, format := range []string{"table", "markdown", "html"} {
		r := failed()
		if out := render(t, format, r, Options{}); !strings.Contains(strings.ToLower(out), "incomplete") || !strings.Contains(out, "database download timed out") {
			t.Errorf("%s hides a failed scanner", format)
		}
		r.Findings, r.Scanners = nil, nil
		out := strings.ToLower(render(t, format, r, Options{}))
		if !strings.Contains(out, "incomplete") || strings.Contains(out, "no open findings") {
			t.Errorf("%s: a scan without scanners looks clean:\n%s", format, out)
		}
	}
}

func TestJSON(t *testing.T) {
	var got model.Report
	if err := json.Unmarshal([]byte(render(t, "json", sample(), Options{Limit: 1})), &got); err != nil || len(got.Findings) != 4 {
		t.Errorf("%d findings, %v", len(got.Findings), err)
	}
	if out := render(t, "json", &model.Report{}, Options{}); !strings.Contains(out, `"findings": []`) {
		t.Error("null instead of an empty array")
	}
}

type sarifLog struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Rules []struct {
					ID         string
					Properties map[string]any
				}
			}
		}
		Results []struct {
			RuleID              string
			RuleIndex           int
			Level               string
			PartialFingerprints map[string]string
			Suppressions        []struct{ Kind, Justification string }
			Locations           []struct {
				PhysicalLocation struct {
					ArtifactLocation struct{ URI string }
					Region           struct{ StartLine int }
				}
			}
		}
		Invocations []struct{ ExecutionSuccessful bool }
	}
}

func TestSARIF(t *testing.T) {
	out := render(t, "sarif", failed(), Options{})
	if strings.Contains(out, "hunter2") {
		t.Error("repository credentials leaked")
	}
	var log sarifLog
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if run.Invocations[0].ExecutionSuccessful {
		t.Error("a failed scanner must make the invocation unsuccessful")
	}
	want := map[string][3]string{ // level, security-severity, uri
		"CVE-2021-44228":   {"error", "10.0", "pom.xml"},
		"CVE-2020-8203":    {"error", "8.0", "web/package-lock.json"}, // CVSS 5.1 contradicts "high"
		"js-sql-injection": {"error", "8.0", "src/db/%5Bid%5D.js"},
		"aws-access-key":   {"error", "9.5", "test/key.txt"},
	}
	for _, res := range run.Results {
		w, loc := want[res.RuleID], res.Locations[0].PhysicalLocation
		rule := run.Tool.Driver.Rules[res.RuleIndex]
		if rule.ID != res.RuleID || res.Level != w[0] || rule.Properties["security-severity"] != w[1] || loc.ArtifactLocation.URI != w[2] || loc.Region.StartLine < 1 {
			t.Errorf("unexpected result %+v, rule %+v", res, rule)
		}
		if res.PartialFingerprints["primaryLocationLineHash"] == "" {
			t.Errorf("%s has no fingerprint", res.RuleID)
		}
		if suppressed := len(res.Suppressions) > 0; suppressed != (res.RuleID == "aws-access-key") {
			t.Errorf("%s: suppressed = %v", res.RuleID, suppressed)
		}
	}
	if len(run.Results) != 4 {
		t.Errorf("%d results", len(run.Results))
	}
	render(t, "sarif", hostile(), Options{})
	render(t, "sarif", &model.Report{}, Options{})
}

func TestHostileInput(t *testing.T) {
	r := hostile()
	control := regexp.MustCompile("[\x00-\x09\x0b-\x1f\x7f\u0080-\u009f\u202a-\u202e]")
	for _, opt := range []Options{{}, {Verbose: true}} {
		if m := control.FindString(render(t, "table", r, opt)); m != "" {
			t.Errorf("table contains control character %q", m)
		}
	}

	page := render(t, "html", r, Options{})
	if strings.Count(page, "<script") != 1 {
		t.Error("script injected into HTML")
	}
	for _, m := range regexp.MustCompile(`(?:href|src)="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		if !strings.HasPrefix(m[1], "https://") {
			t.Errorf("unsafe link %q", m[1])
		}
	}

	md := render(t, "markdown", r, Options{})
	for _, bad := range []string{"<script", "@admin", "](", "#1 ", "`", "www.evil", "javascript:", "https://evil"} {
		if strings.Contains(md, bad) {
			t.Errorf("markdown contains %q", bad)
		}
	}
	for _, row := range regexp.MustCompile(`(?m)^\|.*$`).FindAllString(md, -1) {
		if n := strings.Count(row, "|"); n != 6 {
			t.Errorf("row has %d separators: %s", n, row)
		}
	}
}

func TestMarkdownStaysBelowCommentLimit(t *testing.T) {
	long := strings.Repeat("|", 5000)
	r := &model.Report{}
	for range 100 {
		r.Scanners = append(r.Scanners, model.ScannerRun{Name: long, Version: long, Status: "error", Error: long}, model.ScannerRun{Name: long, Status: "ok"})
	}
	for range 1000 {
		r.Findings = append(r.Findings, model.Finding{RuleID: long, Title: long, Severity: model.High,
			References: []string{"https://x.example/" + strings.Repeat("|", 90)},
			Package:    &model.Package{Name: long, Version: long, FixedVersion: long, Path: []string{long, long}, File: long}})
	}
	out := render(t, "markdown", r, Options{Limit: 1000})
	if len(out) >= 60000 {
		t.Errorf("%d bytes", len(out))
	}
	if !strings.Contains(out, "more with a lower score not shown") {
		t.Error("omitted findings are not mentioned")
	}
}

func TestSafeURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.example/x?y=1#z": "https://a.example/x?y=1#z",
		"javascript:alert(1)":       "",
		"//a.example":               "",
		"https:///x":                "",
		"https://u:p@a.example/":    "https://a.example/",
		"https://a.example/?q=\"<>": "https://a.example/?q=%22%3C%3E",
	} {
		if got := safeURL(in); got != want {
			t.Errorf("safeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGapsAreVisibleEverywhere(t *testing.T) {
	r := &model.Report{SchemaVersion: 1, Project: "p", TargetType: "directory", Notes: []string{"3 files excluded by policy"},
		Scanners: []model.ScannerRun{{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "ok"}, {Name: "coverage", Status: "ok", Error: "no lockfile"}}}
	for _, format := range Formats {
		var b strings.Builder
		if err := Write(&b, format, r, Options{}); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"no lockfile", "3 files excluded by policy"} {
			if !strings.Contains(b.String(), want) {
				t.Errorf("%s does not say %q", format, want)
			}
		}
		if strings.Contains(b.String(), "No open findings.") {
			t.Errorf("%s looks clean", format)
		}
	}
}

func TestKnownFindings(t *testing.T) {
	r := &model.Report{Scanners: []model.ScannerRun{{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "ok"}}}
	for _, format := range []string{"table", "markdown"} {
		var b strings.Builder
		if err := Write(&b, format, r, Options{Known: 46}); err != nil {
			t.Fatal(err)
		}
		if s := strings.ToLower(b.String()); !strings.Contains(s, "no new findings") || !strings.Contains(s, "46") || strings.Contains(s, "no open") {
			t.Errorf("%s: %s", format, s)
		}
	}
}

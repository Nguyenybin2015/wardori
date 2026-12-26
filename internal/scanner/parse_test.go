package scanner

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func testJob(targetType string) *job {
	return &job{dir: "/tmp/none", opts: Options{Target: "/scan/target", TargetType: targetType}}
}

func load(t *testing.T, name string, v any) {
	t.Helper()
	if err := decode(filepath.Join("testdata", name), v); err != nil {
		t.Fatal(err)
	}
}

func find(t *testing.T, fs []model.Finding, id string) model.Finding {
	t.Helper()
	for _, f := range fs {
		if f.RuleID == id {
			return f
		}
	}
	t.Fatalf("no finding %s", id)
	return model.Finding{}
}

func TestParseTrivyFS(t *testing.T) {
	var r trivyReport
	load(t, "trivy-fs.json", &r)
	j := testJob(TargetDirectory)
	j.parseTrivyVulns(&r, model.KindSCA)

	want := map[string]model.Package{
		"qs": {Name: "qs", Version: "6.7.0", Ecosystem: "npm", Licenses: []string{"BSD-3-Clause"},
			Path: []string{"express@4.17.1", "qs@6.7.0"}, File: "web/package-lock.json"},
		"minimist": {Name: "minimist", Version: "1.2.0", Ecosystem: "npm", Direct: true, Dev: true, Licenses: []string{"MIT"},
			Path: []string{"minimist@1.2.0"}, File: "web/package-lock.json"},
		"golang.org/x/text": {Name: "golang.org/x/text", Version: "v0.3.5", Ecosystem: "go", Direct: true,
			Path: []string{"golang.org/x/text@v0.3.5"}, File: "gosvc/go.mod"},
		"Django": {Name: "Django", Version: "2.2.0", Ecosystem: "pypi", File: "py/requirements.txt"},
	}
	for _, p := range j.packages {
		if p.Name == "example.com/gosvc" {
			t.Error("the project itself is listed as a dependency")
		}
		if w, ok := want[p.Name]; ok {
			if !reflect.DeepEqual(p, w) {
				t.Errorf("package\n got %+v\nwant %+v", p, w)
			}
			delete(want, p.Name)
		}
	}
	if len(want) > 0 {
		t.Errorf("missing packages: %v", want)
	}

	f := find(t, j.findings, "CVE-2020-28483")
	if f.Kind != model.KindSCA || f.Severity != model.High || f.CVSS != 7.1 || f.Package.FixedVersion != "v1.7.7" ||
		!reflect.DeepEqual(f.Aliases, []string{"GHSA-h395-qcrw-5vmq"}) || f.Location.File != "gosvc/go.mod" {
		t.Errorf("gin finding: %+v %+v", f, f.Package)
	}
	// "1.11.23, 2.1.11, 2.2.4": only the last one is an upgrade from 2.2.0.
	if f := find(t, j.findings, "CVE-2019-14234"); f.Package.FixedVersion != "2.2.4" || f.Location.StartLine != 1 {
		t.Errorf("django fix %q line %d", f.Package.FixedVersion, f.Location.StartLine)
	}
}

func TestParseImages(t *testing.T) {
	var tr trivyReport
	load(t, "trivy-image.json", &tr)
	a := testJob(TargetImage)
	a.parseTrivyVulns(&tr, model.KindContainer)
	var gr grypeReport
	load(t, "grype.json", &gr)
	b := testJob(TargetImage)
	b.parseGrype(&gr)

	x, y := find(t, a.findings, "CVE-2026-140044"), find(t, b.findings, "CVE-2026-140044")
	for _, f := range []model.Finding{x, y} {
		if f.Kind != model.KindContainer || f.Package.Ecosystem != "apk" || f.Package.FixedVersion != "1.37.0-r32" ||
			f.Location.File != "" || f.Location.Resource != "alpine 3.24.3" {
			t.Errorf("finding %+v %+v", f, f.Package)
		}
	}
	if y.CVSS != 8.7 || y.Description == "" || !reflect.DeepEqual(y.CWE, []string{"CWE-552"}) {
		t.Errorf("grype details: %+v", y)
	}
}

func TestParseOSV(t *testing.T) {
	var r osvReport
	load(t, "osv.json", &r)
	j := testJob(TargetDirectory)
	j.parseOSV(&r)

	f := find(t, j.findings, "CVE-2020-28500")
	if f.Severity != model.Medium || f.CVSS != 5.3 || f.Title == "" || f.Package.FixedVersion != "4.17.21" ||
		f.Location.File != "web/package-lock.json" || f.Package.Dev {
		t.Errorf("lodash: %+v %+v", f, f.Package)
	}
	if f := find(t, j.findings, "CVE-2020-7598"); !f.Package.Dev {
		t.Error("minimist is a dev dependency")
	}
	if f := find(t, j.findings, "CVE-2021-38561"); f.Package.Version != "v0.3.5" || f.Package.FixedVersion != "v0.3.7" {
		t.Errorf("x/text: %+v", f.Package)
	}
}

func TestOSVMalwareIsCritical(t *testing.T) {
	f := model.Finding{Package: &model.Package{Ecosystem: "npm", Name: "evil"}, Severity: model.Unknown}
	(&osvVuln{ID: "MAL-2024-1"}).addTo(&f, "1.0.0")
	if f.Severity != model.Critical {
		t.Errorf("severity %s", f.Severity)
	}
}

func TestParseTrivyConfig(t *testing.T) {
	var r trivyReport
	load(t, "trivy-config.json", &r)
	j := testJob(TargetDirectory)
	j.parseTrivyConfig(&r)
	f := find(t, j.findings, "AWS-0086")
	if f.Kind != model.KindIaC || f.Severity != model.High || f.Location.File != "infra/main.tf" || f.Location.Resource != "aws_s3_bucket.data" ||
		f.Location.StartLine != 1 || f.Location.EndLine != 3 || !strings.Contains(f.Location.Snippet, `bucket = "my-data"`) || f.Remediation == "" {
		t.Errorf("%+v", f)
	}
}

func TestParseCheckov(t *testing.T) {
	b, err := os.ReadFile("testdata/checkov.json")
	if err != nil {
		t.Fatal(err)
	}
	j := testJob(TargetDirectory)
	if err := j.parseCheckov(b); err != nil {
		t.Fatal(err)
	}
	f := find(t, j.findings, "CKV_AWS_23")
	if f.Location.File != "infra/main.tf" || f.Location.StartLine != 5 || f.Location.Resource != "aws_security_group.open" || f.Severity != model.Medium {
		t.Errorf("%+v", f)
	}
	// What checkov prints for a directory without infrastructure code.
	j = testJob(TargetDirectory)
	if err := j.parseCheckov([]byte(`{"passed": 0, "failed": 0, "parsing_errors": 0}`)); err != nil || len(j.findings) != 0 {
		t.Errorf("empty result: %v %v", err, j.findings)
	}
	if err := j.parseCheckov(nil); err == nil {
		t.Error("no output must be an error")
	}
}

func TestParseOpengrep(t *testing.T) {
	var r opengrepReport
	load(t, "opengrep.json", &r)
	j := testJob(TargetDirectory)
	j.parseOpengrep(&r, nil)
	if len(j.findings) != 3 {
		t.Fatalf("%d findings", len(j.findings))
	}
	f := j.findings[0]
	if f.Title != "Shell injection" || f.Severity != model.High || !reflect.DeepEqual(f.CWE, []string{"CWE-78"}) || f.Remediation != "Pass a list." ||
		f.Location.File != "app.py" || f.Location.StartLine != 4 || !strings.Contains(f.Location.Snippet, "shell=True") {
		t.Errorf("%+v", f)
	}
	if err := j.opengrepErrors(&r, output{}); err != nil || j.note != "1 file(s) not fully analysed: c.py" {
		t.Errorf("partial parse: err %v note %q", err, j.note)
	}
	r.Errors = append(r.Errors, opengrepError{Code: 2, Level: "error", RuleID: "a", Message: "Rule parse error in rule a"})
	if err := j.opengrepErrors(&r, output{code: 2}); err == nil {
		t.Error("a broken rule must fail the run")
	}
}

func TestCodeSeverity(t *testing.T) {
	for _, c := range []struct {
		level, rated, confidence string
		want                     model.Severity
	}{
		{"ERROR", "critical", "HIGH", model.Critical},
		{"ERROR", "", "HIGH", model.High},
		{"ERROR", "", "LOW", model.Medium},
		{"WARNING", "", "", model.Medium},
		{"INFO", "", "", model.Low},
	} {
		if got := codeSeverity(c.level, c.rated, c.confidence); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestParseGitleaks(t *testing.T) {
	var leaks []gitleak
	load(t, "gitleaks.json", &leaks)
	// Encoded text and an unredacted match must not get through.
	leaks = append(leaks,
		gitleak{RuleID: "decoded", File: "/scan/target/a", Match: `k = "c2VjcmV0" REDACTED`, Tags: []string{"decoded:base64"}},
		gitleak{RuleID: "raw", File: "/scan/target/a", Match: "hunter2"})
	j := testJob(TargetDirectory)
	j.parseGitleaks(leaks)
	for _, id := range []string{"decoded", "raw"} {
		if s := find(t, j.findings, id).Location.Snippet; s != "REDACTED" {
			t.Errorf("%s: snippet %q", id, s)
		}
	}
	f := find(t, j.findings, "github-pat")
	if f.Kind != model.KindSecret || f.Severity != model.High || f.Location.File != "settings.py" || f.Location.StartLine != 3 {
		t.Errorf("%+v", f)
	}
}

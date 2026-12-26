package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

func sca(source, id, name, version string, aliases ...string) model.Finding {
	return model.Finding{Kind: model.KindSCA, RuleID: id, Aliases: aliases, Sources: []string{source},
		Package:  &model.Package{Name: name, Version: version, Ecosystem: "pypi", File: "requirements.txt"},
		Location: model.Location{File: "requirements.txt"}}
}

func TestMergeAcrossScanners(t *testing.T) {
	a := sca("osv-scanner", "PYSEC-1", "py-yaml", "5.1", "GHSA-1")
	a.Severity, a.CVSS, a.Title, a.Package.FixedVersion, a.Package.Dev = model.Critical, 9.8, "osv title", "5.10", true
	b := sca("trivy", "CVE-1", "Py_YAML", "5.1", "GHSA-1")
	b.Severity, b.CVSS, b.Title, b.Package.FixedVersion, b.Package.Path = model.High, 7, "trivy title", "5.4", []string{"x@1"}
	b.References = []string{"r1"}
	c := sca("grype", "CVE-2", "PyYAML", "5.1")
	before := *a.Package

	out := Merge([]model.Finding{a, c, b})
	if len(out) != 2 {
		t.Fatalf("%d findings: %+v", len(out), out)
	}
	m := out[0]
	if m.RuleID != "CVE-1" || m.Severity != model.Critical || m.CVSS != 9.8 || m.Title != "trivy title" || m.Package.FixedVersion != "5.10" ||
		!m.Package.Dev || len(m.Package.Path) != 1 || !reflect.DeepEqual(m.Sources, []string{"trivy", "osv-scanner"}) {
		t.Errorf("%+v %+v", m, m.Package)
	}
	slices.Sort(m.Aliases)
	if !reflect.DeepEqual(m.Aliases, []string{"GHSA-1", "PYSEC-1"}) {
		t.Errorf("aliases %v", m.Aliases)
	}
	if !reflect.DeepEqual(*a.Package, before) {
		t.Error("input was modified")
	}
}

func TestMergeTransitiveAliases(t *testing.T) {
	out := Merge([]model.Finding{sca("a", "X-1", "p", "1", "X-2"), sca("b", "X-4", "p", "1", "X-3"), sca("c", "X-2", "p", "1", "X-3")})
	if len(out) != 1 || len(out[0].Sources) != 3 {
		t.Errorf("%+v", out)
	}
}

// OSV may list as aliases what Trivy reports as two flaws with two fixes.
func TestMergeKeepsSeparateCVEs(t *testing.T) {
	a, b := sca("trivy", "CVE-1", "p", "0.1.7"), sca("trivy", "CVE-2", "p", "0.1.7")
	a.Package.FixedVersion, b.Package.FixedVersion = "0.1.10", "0.1.13"
	both := sca("osv-scanner", "CVE-1", "p", "0.1.7", "CVE-2", "GHSA-1")
	for _, in := range [][]model.Finding{{a, b, both}, {both, b, a}, {b, both, a}} {
		out := Merge(in)
		if len(out) != 2 {
			t.Fatalf("%+v", out)
		}
		ignore := &policy.Policy{Ignore: []policy.IgnoreRule{{ID: "CVE-1", Reason: "r"}}}
		seen := map[string]bool{}
		for _, f := range ignore.Apply(out, nil, time.Now()) {
			seen[f.RuleID] = true
			if f.Ignored != (f.RuleID == "CVE-1") {
				t.Errorf("%s ignored = %v, aliases %v", f.RuleID, f.Ignored, f.Aliases)
			}
		}
		if !seen["CVE-1"] || !seen["CVE-2"] {
			t.Errorf("expected both CVE-1 and CVE-2, got %+v", seen)
		}
	}
}

func TestSecretFingerprint(t *testing.T) {
	leak := func(tag string) string {
		return Merge([]model.Finding{{Kind: model.KindSecret, RuleID: "r", SecretTag: tag, Location: model.Location{File: "a", Snippet: "k=REDACTED"}}})[0].Fingerprint
	}
	first, again, other := leak("aaaa"), leak("aaaa"), leak("bbbb")
	if first != again || first == other {
		t.Error("a new secret in the same place needs a new fingerprint")
	}
}

func TestMergeKeepsDifferentPackages(t *testing.T) {
	otherFile := sca("trivy", "CVE-1", "p", "1")
	otherFile.Package.File = "b/requirements.txt"
	image := sca("trivy", "CVE-1", "p", "1")
	image.Kind = model.KindContainer
	in := []model.Finding{sca("trivy", "CVE-1", "p", "1"), sca("trivy", "CVE-1", "p", "2"), sca("trivy", "CVE-1", "q", "1"), otherFile, image}
	out := Merge(in)
	seen := map[string]bool{}
	for _, f := range out {
		seen[f.Fingerprint] = true
	}
	if len(out) != len(in) || len(seen) != len(in) {
		t.Errorf("%d findings, %d fingerprints", len(out), len(seen))
	}
}

func fingerprints(fs ...model.Finding) []string {
	var out []string
	for _, f := range Merge(fs) {
		out = append(out, f.Fingerprint)
	}
	slices.Sort(out)
	return out
}

func TestFingerprintStability(t *testing.T) {
	code := func(line int, snippet string) model.Finding {
		return model.Finding{Kind: model.KindCode, RuleID: "r", Location: model.Location{File: "a.py", StartLine: line, Snippet: snippet}}
	}
	iac := func(line int, res string) model.Finding {
		return model.Finding{Kind: model.KindIaC, RuleID: "r", Location: model.Location{File: "a.tf", StartLine: line, Resource: res, Snippet: "x"}}
	}
	for _, c := range []struct {
		name string
		a, b []string
		same bool
	}{
		{"package version", fingerprints(sca("t", "CVE-1", "p", "1.0")), fingerprints(sca("t", "CVE-1", "p", "1.1")), true},
		{"package spelling", fingerprints(sca("t", "CVE-1", "A_b", "1.0")), fingerprints(sca("t", "CVE-1", "a-B", "1.0")), true},
		{"code line and indent", fingerprints(code(3, "  f( x)")), fingerprints(code(30, "\tf( x)")), true},
		{"code text", fingerprints(code(3, "f(x)")), fingerprints(code(3, "f(y)")), false},
		{"repeated code, any order", fingerprints(code(3, "f"), code(9, "f")), fingerprints(code(19, "f"), code(13, "f")), true},
		{"iac line", fingerprints(iac(1, "s3.a")), fingerprints(iac(8, "s3.a")), true},
		{"iac resource", fingerprints(iac(1, "s3.a")), fingerprints(iac(1, "s3.b")), false},
	} {
		if got := reflect.DeepEqual(c.a, c.b); got != c.same {
			t.Errorf("%s: same = %v", c.name, got)
		}
	}
	if fp := fingerprints(code(1, "f"), code(1, "f"), code(2, "f")); len(slices.Compact(fp)) != 3 {
		t.Errorf("collision: %v", fp)
	}
	// The first of several keeps its fingerprint when more appear below it.
	if one, two := fingerprints(code(3, "f")), fingerprints(code(3, "f"), code(9, "f")); !slices.Contains(two, one[0]) {
		t.Error("adding a second occurrence renamed the first")
	}
}

// web/test/score.test.ts checks the dashboard's explanation against the same cases.
func TestScore(t *testing.T) {
	data, err := os.ReadFile("testdata/scores.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Finding model.Finding
		Score   int
	}
	if err := json.Unmarshal(data, &cases); err != nil || len(cases) == 0 {
		t.Fatal(len(cases), err)
	}
	for _, c := range cases {
		if got := score(&c.Finding); got != c.Score {
			t.Errorf("%+v: %d, want %d", c.Finding, got, c.Score)
		}
	}
}

func TestHideSecretLines(t *testing.T) {
	at := func(k model.Kind, from, to int) model.Finding {
		return model.Finding{Kind: k, Location: model.Location{File: "a", StartLine: from, EndLine: to, Snippet: "s"}}
	}
	fs := []model.Finding{at(model.KindSecret, 5, 5), at(model.KindCode, 4, 6), at(model.KindCode, 6, 7)}
	hideSecretLines(fs)
	if fs[0].Location.Snippet == "" || fs[1].Location.Snippet != "" || fs[2].Location.Snippet == "" {
		t.Errorf("%+v", fs)
	}
}

func TestDiff(t *testing.T) {
	f := func(fp string, k model.Kind, ignored bool) model.Finding {
		return model.Finding{Fingerprint: fp, Kind: k, Ignored: ignored}
	}
	base := &model.Report{Findings: []model.Finding{f("kept", "sca", false), f("gone", "sca", false), f("unscanned", "secret", false), f("unignored", "sca", true)}}
	head := &model.Report{
		Scanners: []model.ScannerRun{{Kinds: []model.Kind{"sca"}, Status: "ok"}, {Kinds: []model.Kind{"secret"}, Status: "error"}},
		Findings: []model.Finding{f("kept", "sca", false), f("new", "sca", false), f("new-ignored", "sca", true), f("unignored", "sca", false)},
	}
	names := func(fs []model.Finding) (out []string) {
		for _, f := range fs {
			out = append(out, f.Fingerprint)
		}
		return out
	}
	added, fixed := Diff(base, head)
	if got := names(added); !reflect.DeepEqual(got, []string{"new", "unignored"}) {
		t.Errorf("added %v", got)
	}
	if got := names(fixed); !reflect.DeepEqual(got, []string{"gone"}) {
		t.Errorf("fixed %v", got)
	}
}

func TestScanOffline(t *testing.T) {
	if _, _, err := tools.Find("gitleaks"); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	secret := "ghp_" + "R7kQ2mXz9LpVb4NcT8wYh3JdFs6GaE1uKo5i"
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte("T = \""+secret+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Options: scanner.Options{Target: dir, TargetType: "directory", Offline: true, Kinds: map[model.Kind]bool{model.KindSecret: true}}, DeepReach: true}
	r, err := Scan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	if len(r.Findings) != 1 || r.Findings[0].Score != 540 || !r.Complete(model.KindSecret) || r.Complete(model.KindSCA) ||
		r.Target != filepath.Base(dir) || strings.Contains(string(b), secret) || !strings.Contains(string(b), `"packages":[]`) {
		t.Errorf("%s", b)
	}
	status := map[string]string{}
	for _, s := range r.Scanners {
		status[s.Name] = s.Status
	}
	if status["intel"] != "skipped" || status["reach"] != "ok" || status["reach-deep"] != "skipped" {
		t.Errorf("%v", status)
	}

	os.Remove(filepath.Join(dir, "a.py"))
	if r, err = Scan(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(r); !strings.Contains(string(b), `"findings":[]`) {
		t.Errorf("%s", b)
	}
}

// The website explains the score with this finding.
func TestWebsiteScore(t *testing.T) {
	f := model.Finding{CVSS: 6.9, KEV: true, EPSS: 0.99999, Reachability: model.ReachCalled, Package: &model.Package{FixedVersion: "v0.17.0"}}
	page, err := os.ReadFile("../../site/src/sections/rank.html")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf(">%d</span>", score(&f)); !strings.Contains(string(page), want) {
		t.Errorf("rank.html does not show %s", want)
	}
}

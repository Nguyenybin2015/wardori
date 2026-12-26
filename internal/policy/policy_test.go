package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func load(t *testing.T, content string) (*Policy, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(dir)
}

func TestLoad(t *testing.T) {
	p, err := load(t, `
version: 1
fail_on: critical
fail_on_fixable_only: true
fail_on_reachable_only: true
verify_cmd: "go test ./..."
ignore:
  - id: CVE-2024-1234
    path: "services/**"
    package: lodash
    reason: not used
    expires: 2026-12-31
licenses:
  deny: [AGPL-3.0]
  allow: [MIT]
exclude: ["third_party/**"]
scanners: [checkov]
`)
	if err != nil {
		t.Fatal(err)
	}
	if p.FailOn != model.Critical || !p.FailOnFixableOnly || !p.FailOnReachableOnly || p.VerifyCmd != "go test ./..." || p.Ignore[0].Expires != "2026-12-31" ||
		p.Licenses.Deny[0] != "AGPL-3.0" || p.Exclude[0] != "third_party/**" || p.Scanners[0] != "checkov" {
		t.Errorf("unexpected policy %+v", p)
	}
	for _, empty := range []string{"", "# nothing\n"} {
		if p, err := load(t, empty); err != nil || p.FailOn != model.High || p.FailOnReachableOnly || p.VerifyCmd != "" {
			t.Errorf("empty file: %+v, %v", p, err)
		}
	}
	if p, err := Load(t.TempDir()); err != nil || p.FailOn != model.High || p.FailOnReachableOnly {
		t.Errorf("missing file: %+v, %v", p, err)
	}
}

func TestLoadErrors(t *testing.T) {
	for name, tt := range map[string]struct{ yaml, want string }{
		"unknown key":      {"failon: high", "failon"},
		"unknown nested":   {"ignore: [{id: a, reason: b, until: c}]", "until"},
		"version":          {"version: 2", "version 2"},
		"severity":         {"fail_on: hihg", "hihg"},
		"no reason":        {"ignore: [{id: a}]", "reason is required"},
		"no matcher":       {"ignore: [{reason: a}]", "at least one of"},
		"bad date":         {"ignore: [{id: a, reason: b, expires: 31/12/2026}]", "YYYY-MM-DD"},
		"escaping glob":    {"exclude: ['../x']", ".."},
		"flag-like glob":   {"exclude: ['--config=x']", "must not start"},
		"scanner":          {"scanners: [trviy]", "trviy"},
		"multiline verify": {"verify_cmd: |\n  go test ./...\n  echo hi", "verify_cmd"},
		"second document":  {"version: 1\n---\nversion: 1", "one YAML document"},
	} {
		if _, err := load(t, tt.yaml); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got error %v, want %q", name, err, tt.want)
		}
	}
	dir := t.TempDir()
	if err := os.Symlink("/etc/hostname", filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("symlinked policy accepted")
	}
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, ".wardori.yaml"), nil, 0o600)
	if _, err := Load(dir); err == nil {
		t.Error("misnamed policy silently ignored")
	}
}

func TestMatchGlob(t *testing.T) {
	for _, tt := range []struct {
		pattern, path string
		want          bool
	}{
		{"**/*.js", "a.js", true},
		{"**/*.js", "a/b/c.js", true},
		{"*.js", "a/b.js", false},
		{"src/**", "src/a/b", true},
		{"src/**", "srcs/a", false},
		{"src/", "src/a", true},
		{"src", "src/a", false},
		{"a/**/b", "a/b", true},
		{"a/**/b", "a/x/y/b", true},
		{"a/**/b", "a/xb", false},
		{"**/test/**", "x/test/y", true},
		{"**/test/**", "x/latest/y", false},
		{"app/[id]/page.tsx", "app/[id]/page.tsx", true},
		{"a?c", "abc", true},
		{"a?c", "a/c", false},
		{"a.c", "abc", false},
		{"./a/*", "a/b", true},
		{"**", "any/thing", true},
		{"", "a", false},
		{"**", "", false},
	} {
		if got := MatchGlob(tt.pattern, tt.path); got != tt.want {
			t.Errorf("MatchGlob(%q, %q) = %v", tt.pattern, tt.path, got)
		}
	}
}

func TestIgnore(t *testing.T) {
	f := model.Finding{Fingerprint: "abc", RuleID: "CVE-1", Aliases: []string{"GHSA-x"}, Severity: model.High,
		Kind: model.KindSCA, Package: &model.Package{Name: "@babel/core", Version: "7.0.0", File: "web/package-lock.json"}}
	now := time.Date(2026, 6, 15, 23, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name string
		rule IgnoreRule
		want bool
	}{
		{"rule id", IgnoreRule{ID: "cve-1"}, true},
		{"alias", IgnoreRule{ID: "GHSA-X"}, true},
		{"fingerprint", IgnoreRule{ID: "abc"}, true},
		{"partial id", IgnoreRule{ID: "CVE"}, false},
		{"manifest path", IgnoreRule{Path: "web/**"}, true},
		{"package", IgnoreRule{Package: "@babel/core"}, true},
		{"package wildcard", IgnoreRule{Package: "@babel/*"}, true},
		{"package version", IgnoreRule{Package: "@babel/core@7.0.0"}, true},
		{"other version", IgnoreRule{Package: "@babel/core@7.0.1"}, false},
		{"all matchers must hold", IgnoreRule{ID: "CVE-1", Path: "api/**"}, false},
		{"last day", IgnoreRule{ID: "CVE-1", Expires: "2026-06-15"}, true},
		{"expired", IgnoreRule{ID: "CVE-1", Expires: "2026-06-14"}, false},
		{"bad date set in code", IgnoreRule{ID: "CVE-1", Expires: "soon"}, false},
		{"empty rule set in code", IgnoreRule{}, false},
	} {
		tt.rule.Reason = "because"
		p := Default()
		p.Ignore = []IgnoreRule{tt.rule}
		in := []model.Finding{f}
		out := p.Apply(in, nil, now)
		if len(out) != 1 || out[0].Ignored != tt.want {
			t.Errorf("%s: ignored = %v", tt.name, out[0].Ignored)
		}
		if tt.want && (out[0].IgnoreReason != "because" || len(p.Violations(out)) != 0) {
			t.Errorf("%s: reason %q or still a violation", tt.name, out[0].IgnoreReason)
		}
		if in[0].Ignored {
			t.Errorf("%s: input was modified", tt.name)
		}
	}
}

func TestViolations(t *testing.T) {
	fs := []model.Finding{
		{RuleID: "sca-nofix", Kind: model.KindSCA, Severity: model.Critical, Package: &model.Package{}},
		{RuleID: "sca-fix", Kind: model.KindSCA, Severity: model.High, Package: &model.Package{FixedVersion: "2"}},
		{RuleID: "secret", Kind: model.KindSecret, Severity: model.High},
		{RuleID: "medium", Kind: model.KindCode, Severity: model.Medium},
		{RuleID: "unknown", Kind: model.KindCode, Severity: model.Unknown},
	}
	for _, tt := range []struct {
		p    Policy
		want string
	}{
		{Policy{}, "sca-nofix sca-fix secret"},
		{Policy{FailOn: model.High, FailOnFixableOnly: true}, "sca-fix secret"},
		{Policy{FailOn: model.Medium}, "sca-nofix sca-fix secret medium"},
		{Policy{FailOn: model.Unknown}, "sca-nofix sca-fix secret medium unknown"},
		{Policy{FailOn: FailNever}, ""},
	} {
		var got []string
		for _, f := range tt.p.Violations(fs) {
			got = append(got, f.RuleID)
		}
		if s := strings.Join(got, " "); s != tt.want {
			t.Errorf("%+v: got %q, want %q", tt.p, s, tt.want)
		}
	}
}

func TestViolationsReachableOnly(t *testing.T) {
	fs := []model.Finding{
		{RuleID: "sca-called", Kind: model.KindSCA, Severity: model.High, Reachability: model.ReachCalled, Package: &model.Package{FixedVersion: "2.0"}},
		{RuleID: "sca-imported", Kind: model.KindSCA, Severity: model.Critical, Reachability: model.ReachImported, Package: &model.Package{FixedVersion: "2.0"}},
		{RuleID: "sca-not-called", Kind: model.KindSCA, Severity: model.Critical, Reachability: model.ReachNotCalled, Package: &model.Package{FixedVersion: "2.0"}},
		{RuleID: "sca-not-imported", Kind: model.KindSCA, Severity: model.High, Reachability: model.ReachNotImported, Package: &model.Package{FixedVersion: "2.0"}},
		{RuleID: "sca-unknown", Kind: model.KindSCA, Severity: model.High, Reachability: model.ReachUnknown, Package: &model.Package{FixedVersion: "2.0"}},
		{RuleID: "sca-empty-reach", Kind: model.KindSCA, Severity: model.High, Package: &model.Package{FixedVersion: "2.0"}},
		{RuleID: "kev-medium", Kind: model.KindSCA, Severity: model.Medium, KEV: true, Reachability: model.ReachCalled, Package: &model.Package{FixedVersion: "2.0"}},
		{RuleID: "kev-medium-ignored", Kind: model.KindSCA, Severity: model.Medium, KEV: true, Ignored: true, Reachability: model.ReachCalled, Package: &model.Package{FixedVersion: "2.0"}},
		{RuleID: "secret-high", Kind: model.KindSecret, Severity: model.High},
		{RuleID: "sast-high", Kind: model.KindCode, Severity: model.High},
		{RuleID: "iac-critical", Kind: model.KindIaC, Severity: model.Critical},
		{RuleID: "sast-medium", Kind: model.KindCode, Severity: model.Medium},
		{RuleID: "iac-low", Kind: model.KindIaC, Severity: model.Low},
	}
	// Default (false): all High/Critical findings plus non-ignored KEV findings fail.
	def := Default()
	var defGot []string
	for _, f := range def.Violations(fs) {
		defGot = append(defGot, f.RuleID)
	}
	wantDef := "sca-called sca-imported sca-not-called sca-not-imported sca-unknown sca-empty-reach kev-medium secret-high sast-high iac-critical"
	if got := strings.Join(defGot, " "); got != wantDef {
		t.Errorf("default policy: got %q, want %q", got, wantDef)
	}

	// Enabled (true): skips only proven not_called/not_imported SCA findings;
	// unknown reachability fails closed, and KEV fails regardless of severity.
	reachPol := Policy{FailOn: model.High, FailOnReachableOnly: true}
	var reachGot []string
	for _, f := range reachPol.Violations(fs) {
		reachGot = append(reachGot, f.RuleID)
	}
	wantReach := "sca-called sca-imported sca-unknown sca-empty-reach kev-medium secret-high sast-high iac-critical"
	if got := strings.Join(reachGot, " "); got != wantReach {
		t.Errorf("fail_on_reachable_only: got %q, want %q", got, wantReach)
	}

	// fail_on: none still disables all failures.
	nonePol := Policy{FailOn: FailNever, FailOnReachableOnly: true}
	if got := nonePol.Violations(fs); len(got) != 0 {
		t.Errorf("fail_on: none returned %d violations, want 0", len(got))
	}
}

func TestLicenseEval(t *testing.T) {
	deny := Licenses{Deny: []string{"gpl-3.0", "AGPL-*"}}
	allow := Licenses{Allow: []string{"MIT", "Apache-2.0", "BSD-*", "GPL-2.0-only WITH Classpath-exception-2.0"}}
	for _, tt := range []struct {
		l    Licenses
		expr string
		want verdict
	}{
		{deny, "MIT", licenseOK},
		{deny, "GPL-3.0-only", licenseBad},
		{deny, "GPL-3.0-or-later", licenseBad},
		{deny, "GPL-3.0+", licenseBad},
		{deny, "LGPL-3.0", licenseOK},
		{deny, "agpl-3.0-only", licenseBad},
		{deny, "MIT OR GPL-3.0", licenseOK},
		{deny, "MIT and GPL-3.0", licenseBad},
		{deny, "MIT OR GPL-3.0 AND BSD-3-Clause", licenseOK},
		{deny, "(MIT OR GPL-3.0) AND AGPL-3.0", licenseBad},
		{deny, "GPL-3.0 WITH GCC-exception-3.1", licenseBad},
		{deny, "NOASSERTION", licenseUnknown},
		{deny, "", licenseUnknown},
		{deny, "MIT OR", licenseUnknown},
		{deny, "((MIT)", licenseUnknown},
		{deny, "SEE LICENSE IN x", licenseUnknown},
		{deny, "GPL-3.0 OR NOASSERTION", licenseUnknown},
		{allow, "mit", licenseOK},
		{allow, "MIT/Apache-2.0", licenseOK},
		{allow, "ISC", licenseBad},
		{allow, "ISC OR BSD-2-Clause", licenseOK},
		{allow, "GPL-2.0-only WITH Classpath-exception-2.0", licenseOK},
		{allow, "GPL-2.0-only", licenseBad},
		{allow, "UNKNOWN", licenseUnknown},
	} {
		if got := tt.l.eval(tt.expr); got != tt.want {
			t.Errorf("%+v eval(%q) = %v, want %v", tt.l, tt.expr, got, tt.want)
		}
	}
}

func TestLicenseFindings(t *testing.T) {
	p := Default()
	p.Licenses.Deny = []string{"GPL-3.0"}
	pkg := model.Package{Name: "x", Version: "1", Ecosystem: "npm", File: "package-lock.json", Licenses: []string{"GPL-3.0"}}
	newer := pkg
	newer.Version = "2"
	pkgs := []model.Package{pkg, newer, {Name: "ok", Licenses: []string{"MIT"}}, {Name: "none"}}
	out := p.Apply(nil, pkgs, time.Now())
	if len(out) != 1 {
		t.Fatalf("got %d findings", len(out))
	}
	f := out[0]
	if f.Kind != model.KindLicense || f.Fingerprint == "" || f.Score == 0 || f.Package.Version != "1" || len(p.Violations(out)) != 1 {
		t.Errorf("unexpected finding %+v", f)
	}
	if again := p.Apply(out, pkgs[1:], time.Now()); len(again) != 1 {
		t.Errorf("fingerprint is not stable: %d findings", len(again))
	}
	p.Ignore = []IgnoreRule{{Package: "x", Reason: "bought"}}
	if out := p.Apply(nil, pkgs, time.Now()); !out[0].Ignored {
		t.Error("licence finding cannot be ignored")
	}
}

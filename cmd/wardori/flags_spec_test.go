package main

// Tests of docs/specs/feature-flags-existing.md: what serverScan does with
// ScanRequest.Skip. The scanners are shell scripts with fixed results.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/intel"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/server"
)

// plainSecret has no known form, so only Gitleaks' result can hide it.
const plainSecret = "hunter2-plain-9431"

const failingGitleaks = `[ "$1" = version ] && echo 8.30.1 && exit 0
echo "boom" >&2; exit 3`

// flagsFixture makes a directory in which the fake scanners find one or more
// issues of every kind. gitleaks replaces the script of that scanner.
func flagsFixture(t *testing.T, gitleaks string) string {
	t.Helper()
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"status":"OK","data":[],"vulnerabilities":[{"cveID":"CVE-2020-0001"}]}`))
	}))
	epss, kev := intel.EPSSURL, intel.KEVURLs
	intel.EPSSURL, intel.KEVURLs = feeds.URL, []string{feeds.URL}
	t.Cleanup(func() { intel.EPSSURL, intel.KEVURLs = epss, kev; feeds.Close() })
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	line := `subprocess.call("deploy --with ` + plainSecret + ` " + c, shell=True)`
	results := t.TempDir()
	put := func(dir, name string, content any) {
		t.Helper()
		b, ok := content.(string)
		if !ok {
			raw, err := json.Marshal(content)
			if err != nil {
				t.Fatal(err)
			}
			b = string(raw)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(dir, "app.py", "import subprocess\n"+line+"\neval(c)\n")
	put(dir, "package-lock.json", `{"name":"app","lockfileVersion":3,"packages":{"node_modules/foo":{"version":"1.0.0"}}}`)
	put(dir, "main.tf", "resource \"a\" \"b\" {}\n")
	put(dir, ".wardori.yml", "version: 1\nlicenses:\n  deny: [GPL-3.0-only]\n")

	type obj = map[string]any
	type list = []any
	code := func(rule string, n int, text string) obj {
		return obj{"check_id": rule, "path": filepath.Join(dir, "app.py"), "start": obj{"line": n, "col": 1}, "end": obj{"line": n, "col": 9},
			"extra": obj{"message": "Dangerous call.", "severity": "ERROR", "lines": text, "metadata": obj{"title": "Dangerous call", "cwe": list{"CWE-78"}}}}
	}
	put(results, "opengrep", obj{"results": list{code("shell", 2, line), code("eval", 3, "eval(c)")}, "errors": list{},
		"paths": obj{"scanned": list{filepath.Join(dir, "app.py")}}})
	put(results, "gitleaks", list{obj{"RuleID": "generic-api-key", "Description": "A key", "Match": plainSecret, "Secret": plainSecret,
		"File": filepath.Join(dir, "app.py"), "StartLine": 2, "EndLine": 2, "Tags": list{}}})
	id := obj{"PURL": "pkg:npm/foo@1.0.0", "UID": "u1"}
	put(results, "trivy", obj{"Results": list{obj{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
		"Packages":        list{obj{"ID": "foo@1.0.0", "Name": "foo", "Version": "1.0.0", "Relationship": "direct", "Identifier": id, "Licenses": list{"GPL-3.0-only"}}},
		"Vulnerabilities": list{obj{"VulnerabilityID": "CVE-2026-0001", "PkgName": "foo", "InstalledVersion": "1.0.0", "Severity": "HIGH", "PkgIdentifier": id}}}}})
	put(results, "trivy-config", obj{"Results": list{obj{"Target": "main.tf", "Class": "config", "Type": "terraform",
		"Misconfigurations": list{obj{"ID": "AVD-1", "Title": "Open bucket", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": obj{"Resource": "a.b", "StartLine": 1, "EndLine": 1}}}}}})
	put(results, "osv-scanner", obj{"results": list{obj{"source": obj{"path": filepath.Join(dir, "package-lock.json")},
		"packages": list{obj{"package": obj{"name": "foo", "version": "1.0.0", "ecosystem": "npm"},
			"groups":          list{obj{"ids": list{"GHSA-aaaa-bbbb-cccc"}, "aliases": list{"CVE-2026-0001"}, "max_severity": "7.5"}},
			"vulnerabilities": list{obj{"id": "GHSA-aaaa-bbbb-cccc"}}}}}}})

	script := func(version, option, result string) string {
		return `[ "$1" = ` + version + ` ] && echo 1.0.0 && exit 0
for a in "$@"; do case "$a" in ` + option + `=*) cat "` + filepath.Join(results, result) + `" > "${a#*=}";; esac; done`
	}
	if gitleaks == "" {
		gitleaks = script("version", "--report-path", "gitleaks")
	}
	mr1FakeTools(t, map[string]string{
		"opengrep":    script("--version", "--output", "opengrep"),
		"osv-scanner": script("--version", "--output-file", "osv-scanner"),
		"gitleaks":    gitleaks,
		"trivy": `if [ "$1" = config ]; then
` + script("--version", "--output", "trivy-config") + `
else
` + script("--version", "--output", "trivy") + `
fi`,
	})
	return dir
}

func scanSkipping(t *testing.T, dir string, skip ...model.Kind) *model.Report {
	t.Helper()
	r, err := serverScan(t.Context(), dir, server.ScanRequest{Project: "app", Branch: "main", Skip: skip})
	if err != nil {
		t.Fatalf("serverScan with Skip %v: %v", skip, err)
	}
	return r
}

func findingsOf(r *model.Report, k model.Kind) (out []model.Finding) {
	for _, f := range r.Findings {
		if f.Kind == k {
			out = append(out, f)
		}
	}
	return out
}

func runsOf(r *model.Report, k model.Kind) (names []string) {
	for _, s := range r.Scanners {
		if slices.Contains(s.Kinds, k) {
			names = append(names, s.Name)
		}
	}
	return names
}

var directoryKinds = []model.Kind{model.KindSCA, model.KindCode, model.KindSecret, model.KindIaC, model.KindLicense}

// wantKinds checks that the kinds in skip are absent and that all others were scanned.
func wantKinds(t *testing.T, r *model.Report, skip ...model.Kind) {
	t.Helper()
	for _, k := range directoryKinds {
		found, runs := len(findingsOf(r, k)), runsOf(r, k)
		if slices.Contains(skip, k) {
			if found != 0 || len(runs) != 0 {
				t.Errorf("Skip %v: %d %s findings, covered by %v; want none", skip, found, k, runs)
			}
		} else if found == 0 || !r.Complete(k) {
			t.Errorf("Skip %v: %d %s findings, complete: %t; want some and true", skip, found, k, r.Complete(k))
		}
	}
}

func TestG12SkippedSecretsAreStillHidden(t *testing.T) {
	dir := flagsFixture(t, "")
	full, skipped := scanSkipping(t, dir), scanSkipping(t, dir, model.KindSecret)
	wantKinds(t, full)
	wantKinds(t, skipped, model.KindSecret)

	want, got := findingsOf(full, model.KindCode), findingsOf(skipped, model.KindCode)
	if len(want) != 2 {
		t.Fatalf("%d code findings, want 2", len(want))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("code findings differ:\n got %+v\nwant %+v", got, want)
	}
	if b, _ := json.Marshal(skipped); strings.Contains(string(b), plainSecret) {
		t.Error("the report contains the secret")
	}
}

func TestG12FailedGitleaksIsReported(t *testing.T) {
	dir := flagsFixture(t, failingGitleaks)
	r := scanSkipping(t, dir, model.KindSecret)
	i := slices.IndexFunc(r.Scanners, func(s model.ScannerRun) bool { return s.Name == "gitleaks" })
	if i < 0 {
		t.Fatalf("no gitleaks run in %+v", r.Scanners)
	}
	if s := r.Scanners[i]; s.Status != "error" || s.Error == "" || !slices.Contains(s.Kinds, model.KindSecret) {
		t.Errorf("gitleaks run %+v, want its error with kind secret", s)
	}
	if n := len(findingsOf(r, model.KindSecret)); n != 0 {
		t.Errorf("%d secret findings, want none", n)
	}
	// The failed run alone does not show that Skip was used.
	if n := len(findingsOf(scanSkipping(t, flagsFixture(t, ""), model.KindSecret), model.KindSecret)); n != 0 {
		t.Errorf("%d secret findings when Gitleaks works, want none", n)
	}
}

func TestG12bSkippedKindsAreInTheReport(t *testing.T) {
	dir := flagsFixture(t, "")
	full := scanSkipping(t, dir)
	for _, skip := range [][]model.Kind{
		{model.KindSCA}, {model.KindCode}, {model.KindSecret}, {model.KindIaC}, {model.KindLicense},
		{model.KindSecret, model.KindLicense}, {model.KindSCA, model.KindLicense},
		{model.KindSCA, model.KindCode, model.KindIaC, model.KindLicense},
	} {
		r := scanSkipping(t, dir, skip...)
		wantKinds(t, r, skip...)
		var got, want []model.ScannerRun
		for _, k := range directoryKinds {
			for _, s := range r.Scanners {
				if s.Name == string(k) {
					got = append(got, s)
				}
			}
			if slices.Contains(skip, k) {
				want = append(want, model.ScannerRun{Name: string(k), Kinds: []model.Kind{}, Status: "skipped", Error: "turned off by a feature flag"})
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Skip %v: runs %+v, want %+v", skip, got, want)
		}
		if !slices.Equal(r.Notes, full.Notes) {
			t.Errorf("Skip %v: notes %q, want %q", skip, r.Notes, full.Notes)
		}
		// These make the server call a scan partial.
		for _, s := range r.Scanners {
			if s.Status == "error" || s.Status == "ok" && s.Error != "" || s.Status == "skipped" && len(s.Kinds) > 0 {
				t.Errorf("Skip %v: run %+v makes the scan partial", skip, s)
			}
		}
	}
}

func TestG13LicencesAndDependenciesAreSeparate(t *testing.T) {
	dir := flagsFixture(t, "")
	for _, k := range []model.Kind{model.KindLicense, model.KindSCA} {
		r := scanSkipping(t, dir, k)
		wantKinds(t, r, k)
		if len(r.Packages) != 1 || r.Packages[0].Name != "foo" {
			t.Errorf("Skip %s: packages %+v, want foo", k, r.Packages)
		}
	}
}

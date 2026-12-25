package engine

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

func mr1FakeTools(t *testing.T, scripts map[string]string) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("WARDORI_HOME", bin)
	t.Setenv("PATH", bin+":/usr/bin:/bin")
}

func TestV4UntrustedSkipsDeepReach(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":  "module example.com/app\nrequire example.com/lib v1.0.0\n",
		"main.go": "package main\nimport _ \"example.com/lib\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	trivyJSON := `{"Results":[{"Target":"go.mod","Class":"lang-pkgs","Type":"gomod","Packages":[{"ID":"example.com/lib@v1.0.0","Name":"example.com/lib","Version":"v1.0.0","Relationship":"direct","Identifier":{"PURL":"pkg:golang/example.com/lib@v1.0.0","UID":"u1"}}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"example.com/lib","InstalledVersion":"v1.0.0","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:golang/example.com/lib@v1.0.0","UID":"u1"}}]}]}`
	trivyScript := `[ "$1" = --version ] && echo 0.77.0 && exit 0
for a in "$@"; do case "$a" in --output=*) printf '%s' '` + trivyJSON + `' > "${a#*=}";; esac; done`
	osvScript := `[ "$1" = --version ] && echo 2.0.0 && exit 0
for a in "$@"; do case "$a" in --output-file=*) printf '{"results":[]}' > "${a#*=}";; esac; done`

	for _, tc := range []struct {
		name      string
		untrusted bool
		wantRun   bool
	}{
		{"untrusted skips govulncheck", true, false},
		{"trusted runs govulncheck", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "ran")
			mr1FakeTools(t, map[string]string{
				"trivy":       trivyScript,
				"osv-scanner": osvScript,
				"govulncheck": "touch " + marker + "\nexit 0",
			})
			cfg := Config{
				Options: scanner.Options{
					Target:     dir,
					TargetType: scanner.TargetDirectory,
					Untrusted:  tc.untrusted,
					Kinds:      map[model.Kind]bool{model.KindSCA: true},
				},
				DeepReach: true,
			}
			if _, err := Scan(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			_, err := os.Stat(marker)
			ran := err == nil
			if ran != tc.wantRun {
				t.Errorf("govulncheck ran = %v, want %v", ran, tc.wantRun)
			}
		})
	}
}

func TestV5MergeKeepsSeparateCVEsAndNonCVE(t *testing.T) {
	t.Run("CVE orders", func(t *testing.T) {
		orders := []struct {
			name string
			in   func() []model.Finding
		}{
			{"a,b,both", func() []model.Finding {
				a, b := sca("trivy", "CVE-1", "p", "0.1.7"), sca("trivy", "CVE-2", "p", "0.1.7")
				a.Package.FixedVersion, b.Package.FixedVersion = "0.1.10", "0.1.13"
				both := sca("osv-scanner", "CVE-1", "p", "0.1.7", "CVE-2", "GHSA-1")
				return []model.Finding{a, b, both}
			}},
			{"both,b,a", func() []model.Finding {
				a, b := sca("trivy", "CVE-1", "p", "0.1.7"), sca("trivy", "CVE-2", "p", "0.1.7")
				a.Package.FixedVersion, b.Package.FixedVersion = "0.1.10", "0.1.13"
				both := sca("osv-scanner", "CVE-1", "p", "0.1.7", "CVE-2", "GHSA-1")
				return []model.Finding{both, b, a}
			}},
			{"b,both,a", func() []model.Finding {
				a, b := sca("trivy", "CVE-1", "p", "0.1.7"), sca("trivy", "CVE-2", "p", "0.1.7")
				a.Package.FixedVersion, b.Package.FixedVersion = "0.1.10", "0.1.13"
				both := sca("osv-scanner", "CVE-1", "p", "0.1.7", "CVE-2", "GHSA-1")
				return []model.Finding{b, both, a}
			}},
		}
		for _, ord := range orders {
			t.Run(ord.name, func(t *testing.T) {
				out := Merge(ord.in())
				if len(out) != 2 {
					t.Fatalf("got %d findings: %+v", len(out), out)
				}
				var ids []string
				fixes := map[string]string{}
				for _, f := range out {
					ids = append(ids, f.RuleID)
					fixes[f.RuleID] = f.Package.FixedVersion
				}
				slices.Sort(ids)
				if !reflect.DeepEqual(ids, []string{"CVE-1", "CVE-2"}) {
					t.Fatalf("rule IDs = %v, want [CVE-1 CVE-2]", ids)
				}
				if fixes["CVE-1"] != "0.1.10" || fixes["CVE-2"] != "0.1.13" {
					t.Errorf("fixes = %v, want CVE-1:0.1.10 CVE-2:0.1.13", fixes)
				}
				ignore := &policy.Policy{Ignore: []policy.IgnoreRule{{ID: "CVE-1", Reason: "r"}}}
				applied := ignore.Apply(out, nil, time.Now())
				ignoredCount, openCount := 0, 0
				for _, f := range applied {
					if f.Ignored {
						ignoredCount++
						if f.RuleID != "CVE-1" {
							t.Errorf("unexpected ignored finding: %s", f.RuleID)
						}
					} else {
						openCount++
						if f.RuleID != "CVE-2" {
							t.Errorf("unexpected open finding: %s", f.RuleID)
						}
					}
				}
				if ignoredCount != 1 || openCount != 1 {
					t.Errorf("ignored=%d open=%d, want 1 and 1", ignoredCount, openCount)
				}
			})
		}
	})

	for _, pair := range []struct {
		name, id1, id2 string
	}{
		{"GHSA", "GHSA-1111-1111-1111", "GHSA-2222-2222-2222"},
		{"GO", "GO-2024-0001", "GO-2024-0002"},
	} {
		t.Run(pair.name, func(t *testing.T) {
			makeInputs := func() (model.Finding, model.Finding, model.Finding) {
				g1 := sca("osv-scanner", pair.id1, "p", "1.0.0")
				g2 := sca("osv-scanner", pair.id2, "p", "1.0.0")
				bridge := sca("trivy", pair.id1, "p", "1.0.0", pair.id2)
				return g1, g2, bridge
			}
			for _, mk := range []func() []model.Finding{
				func() []model.Finding { a, b, c := makeInputs(); return []model.Finding{a, b, c} },
				func() []model.Finding { a, b, c := makeInputs(); return []model.Finding{c, b, a} },
				func() []model.Finding { a, b, c := makeInputs(); return []model.Finding{b, c, a} },
			} {
				out := Merge(mk())
				if len(out) != 2 {
					t.Fatalf("got %d findings, want 2: %+v", len(out), out)
				}
				var ids []string
				for _, f := range out {
					ids = append(ids, f.RuleID)
				}
				slices.Sort(ids)
				want := []string{pair.id1, pair.id2}
				slices.Sort(want)
				if !reflect.DeepEqual(ids, want) {
					t.Fatalf("rule IDs = %v, want %v", ids, want)
				}
				ignore := &policy.Policy{Ignore: []policy.IgnoreRule{{ID: pair.id1, Reason: "r"}}}
				for _, f := range ignore.Apply(out, nil, time.Now()) {
					if f.Ignored != (f.RuleID == pair.id1) {
						t.Errorf("%s ignored=%v, want %v", f.RuleID, f.Ignored, f.RuleID == pair.id1)
					}
				}
			}
		})
	}
}

func TestV7HideSecretLinesBeforeFingerprint(t *testing.T) {
	dir := t.TempDir()
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(realDir, "a.py")
	gitleaksJSON := `[{"RuleID":"generic-api-key","Description":"secret","StartLine":3,"EndLine":3,"Match":"tok = REDACTED","Secret":"s","File":"` + file + `","Tags":[]}]`
	gitleaksScript := `[ "$1" = version ] && echo 8.30.0 && exit 0
for a in "$@"; do case "$a" in --report-path=*) printf '%s' '` + gitleaksJSON + `' > "${a#*=}";; esac; done`

	runWithSnippet := func(snippet string) (overlap, plain model.Finding) {
		t.Helper()
		opengrepScript := `[ "$1" = --version ] && echo 1.10.0 && exit 0
for a in "$@"; do case "$a" in --output=*)
cat > "${a#*=}" <<'EOF'
{"results":[
  {"check_id":"r.overlap","path":"` + file + `","start":{"line":3},"end":{"line":3},"extra":{"message":"m","severity":"ERROR","lines":"` + snippet + `","metadata":{}}},
  {"check_id":"r.plain","path":"` + file + `","start":{"line":10},"end":{"line":10},"extra":{"message":"m","severity":"ERROR","lines":"safe_call(x)","metadata":{}}}
],"errors":[],"paths":{"scanned":["` + file + `"]}}
EOF
;; esac; done`
		mr1FakeTools(t, map[string]string{
			"gitleaks": gitleaksScript,
			"opengrep": opengrepScript,
		})
		cfg := Config{
			Options: scanner.Options{
				Target:     dir,
				TargetType: scanner.TargetDirectory,
				Offline:    true,
				Kinds:      map[model.Kind]bool{model.KindCode: true, model.KindSecret: true},
			},
		}
		r, err := Scan(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range r.Findings {
			switch f.RuleID {
			case "r.overlap":
				overlap = f
			case "r.plain":
				plain = f
			}
		}
		if overlap.RuleID == "" || plain.RuleID == "" {
			t.Fatalf("missing findings: %+v", r.Findings)
		}
		return overlap, plain
	}

	o1, p1 := runWithSnippet("tok = 'secret_one'")
	o2, _ := runWithSnippet("tok = 'secret_two'")
	if o1.Location.Snippet != "" || o2.Location.Snippet != "" {
		t.Fatalf("overlapping snippet was not hidden: %q, %q", o1.Location.Snippet, o2.Location.Snippet)
	}
	wantFP := Merge([]model.Finding{{
		Kind: model.KindCode, RuleID: "r.overlap",
		Location: model.Location{File: "a.py", StartLine: 3, EndLine: 3, Snippet: ""},
	}})[0].Fingerprint
	if o1.Fingerprint != wantFP || o2.Fingerprint != wantFP {
		t.Errorf("overlapping fingerprint depends on secret snippet: got %q and %q, want %q", o1.Fingerprint, o2.Fingerprint, wantFP)
	}
	if p1.Location.Snippet != "safe_call(x)" {
		t.Errorf("non-overlapping snippet modified: %q", p1.Location.Snippet)
	}
}

func TestV9MergeKeepsPrereleaseFixedVersion(t *testing.T) {
	for _, tc := range []struct {
		name, fixA, fixB, want string
	}{
		{"beta then empty", "0.0.0-beta.1", "", "0.0.0-beta.1"},
		{"empty then beta", "", "0.0.0-beta.1", "0.0.0-beta.1"},
		{"beta then stable", "0.0.0-beta.1", "0.0.0", "0.0.0"},
		{"stable then beta", "0.0.0", "0.0.0-beta.1", "0.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := sca("trivy", "CVE-1", "p", "0.0.0-alpha.1")
			a.Package.FixedVersion = tc.fixA
			b := sca("osv-scanner", "CVE-1", "p", "0.0.0-alpha.1")
			b.Package.FixedVersion = tc.fixB
			out := Merge([]model.Finding{a, b})
			if len(out) != 1 || out[0].Package.FixedVersion != tc.want {
				t.Fatalf("got %+v, want FixedVersion=%q", out, tc.want)
			}
		})
	}
}

func TestV10OnlySCADoesNotEmitLicenseFindings(t *testing.T) {
	trivyJSON := `{"Results":[{"Target":"Cargo.lock","Class":"lang-pkgs","Type":"cargo","Packages":[{"ID":"gpl-pkg@1.0.0","Name":"gpl-pkg","Version":"1.0.0","Relationship":"direct","Licenses":["GPL-3.0"],"Identifier":{"PURL":"pkg:cargo/gpl-pkg@1.0.0","UID":"u1"}}]}]}`
	trivyScript := `[ "$1" = --version ] && echo 0.77.0 && exit 0
for a in "$@"; do case "$a" in --output=*) printf '%s' '` + trivyJSON + `' > "${a#*=}";; esac; done`
	osvScript := `[ "$1" = --version ] && echo 2.0.0 && exit 0
for a in "$@"; do case "$a" in --output-file=*) printf '{"results":[]}' > "${a#*=}";; esac; done`
	mr1FakeTools(t, map[string]string{
		"trivy":       trivyScript,
		"osv-scanner": osvScript,
	})

	pol := policy.Default()
	pol.Licenses.Deny = []string{"GPL-3.0"}
	dir := t.TempDir()

	t.Run("only sca omits license findings", func(t *testing.T) {
		r, err := Scan(context.Background(), Config{
			Options: scanner.Options{Target: dir, TargetType: scanner.TargetDirectory, Offline: true, Kinds: map[model.Kind]bool{model.KindSCA: true}},
			Policy:  pol,
		})
		if err != nil {
			t.Fatal(err)
		}
		if r.Complete(model.KindLicense) {
			t.Fatal("expected KindLicense to be incomplete under --only sca")
		}
		for _, f := range r.Findings {
			if f.Kind == model.KindLicense {
				t.Fatalf("unexpected license finding under --only sca: %+v", f)
			}
		}
	})

	t.Run("with license kind emits license findings", func(t *testing.T) {
		r, err := Scan(context.Background(), Config{
			Options: scanner.Options{Target: dir, TargetType: scanner.TargetDirectory, Offline: true, Kinds: map[model.Kind]bool{model.KindSCA: true, model.KindLicense: true}},
			Policy:  pol,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !r.Complete(model.KindLicense) {
			t.Fatal("expected KindLicense to be complete")
		}
		found := false
		for _, f := range r.Findings {
			if f.Kind == model.KindLicense {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected a license finding, got %+v", r.Findings)
		}
	})
}

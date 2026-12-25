package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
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

func TestV6FailOnNoneAndUnknown(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want model.Severity
		ok   bool
	}{
		{"none", policy.FailNever, true},
		{"NONE", policy.FailNever, true},
		{"unknown", model.Unknown, true},
		{"UNKNOWN", model.Unknown, true},
		{"bogus", "", false},
	} {
		got, err := parseSeverity(tc.in)
		if (err == nil) != tc.ok || (tc.ok && got != tc.want) {
			t.Errorf("parseSeverity(%q) = (%q, %v), want (%q, ok=%v)", tc.in, got, err, tc.want, tc.ok)
		}
	}

	trivyJSON := `{"Results":[{"Target":"Cargo.lock","Class":"lang-pkgs","Type":"cargo","Packages":[{"ID":"foo@1.0.0","Name":"foo","Version":"1.0.0","Relationship":"direct","Identifier":{"PURL":"pkg:cargo/foo@1.0.0","UID":"u1"}}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"foo","InstalledVersion":"1.0.0","Severity":"UNKNOWN","PkgIdentifier":{"PURL":"pkg:cargo/foo@1.0.0","UID":"u1"}}]}]}`
	mr1FakeTools(t, map[string]string{
		"trivy": `[ "$1" = --version ] && echo 0.77.0 && exit 0
for a in "$@"; do case "$a" in --output=*) printf '%s' '` + trivyJSON + `' > "${a#*=}";; esac; done`,
		"osv-scanner": `[ "$1" = --version ] && echo 2.0.0 && exit 0
for a in "$@"; do case "$a" in --output-file=*) printf '{"results":[]}' > "${a#*=}";; esac; done`,
	})
	dir := t.TempDir()

	run := func(failOn string) error {
		c := rootCmd()
		c.SetOut(&strings.Builder{})
		c.SetErr(&strings.Builder{})
		c.SetArgs([]string{"scan", dir, "--only", "sca", "--offline", "--fail-on", failOn})
		return c.ExecuteContext(t.Context())
	}

	if err := run("none"); err != nil {
		t.Errorf("--fail-on none: got err=%v, want nil (exit 0)", err)
	}
	if err := run("unknown"); !errors.Is(err, errViolations) {
		t.Errorf("--fail-on unknown: got err=%v, want errViolations (exit 1)", err)
	}
	if err := run("low"); err != nil {
		t.Errorf("--fail-on low with only unknown finding: got err=%v, want nil (exit 0)", err)
	}
	if err := run("bogus"); err == nil || errors.Is(err, errViolations) {
		t.Errorf("--fail-on bogus: got err=%v, want usage/config error (exit 2)", err)
	}
}

func TestV11StrictExitsOnHelperError(t *testing.T) {
	r := &model.Report{Scanners: []model.ScannerRun{
		{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
		{Name: "intel", Kinds: []model.Kind{}, Status: "error", Error: "epss unavailable\ndetails"},
		{Name: "reach", Kinds: []model.Kind{}, Status: "error", Error: "govulncheck missing"},
		{Name: "coverage", Kinds: []model.Kind{}, Status: "ok", Error: "unlocked"},
		{Name: "intel-skipped", Kinds: []model.Kind{}, Status: "skipped", Error: "offline"},
	}}
	if failed := failedScanners(r); len(failed) != 0 {
		t.Errorf("failedScanners = %v, want empty (normal exit 0)", failed)
	}
	gaps := partialScanners(r)
	for _, want := range []string{"intel: epss unavailable", "reach: govulncheck missing", "coverage: unlocked"} {
		if !slices.Contains(gaps, want) {
			t.Errorf("partialScanners = %v, missing %q (--strict must exit 2)", gaps, want)
		}
	}
	for _, g := range gaps {
		if strings.Contains(g, "intel-skipped") {
			t.Errorf("skipped helper must not trigger --strict: %v", gaps)
		}
	}

	rWithScannerFail := &model.Report{Scanners: []model.ScannerRun{
		{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "error", Error: "boom"},
	}}
	if failed := failedScanners(rWithScannerFail); !slices.Contains(failed, "trivy: boom") {
		t.Errorf("failedScanners = %v, want trivy: boom (normal exit 2)", failed)
	}
}

func TestV26CLIExcludeValidation(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		pattern string
		ok      bool
	}{
		{"absolute path", "/etc/**", false},
		{"backslash", `src\a.js`, false},
		{"parent traversal", "../escape", false},
		{"valid relative glob", "src/**", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "ran")
			mr1FakeTools(t, map[string]string{
				"gitleaks": `[ "$1" = version ] && echo 8.30.0 && exit 0
touch ` + marker + `
for a in "$@"; do case "$a" in --report-path=*) printf '[]' > "${a#*=}";; esac; done`,
			})
			c := rootCmd()
			c.SetOut(&strings.Builder{})
			c.SetErr(&strings.Builder{})
			c.SetArgs([]string{"scan", dir, "--only", "secret", "--offline", "--exclude", tc.pattern})
			err := c.ExecuteContext(t.Context())
			_, statErr := os.Stat(marker)
			ran := statErr == nil
			if tc.ok {
				if err != nil || !ran {
					t.Errorf("valid --exclude %q: err=%v, ran=%v", tc.pattern, err, ran)
				}
				return
			}
			if err == nil || errors.Is(err, errViolations) {
				t.Errorf("invalid --exclude %q: got err=%v, want non-violation error (exit 2)", tc.pattern, err)
			}
			if ran {
				t.Errorf("invalid --exclude %q: scanner still ran", tc.pattern)
			}
		})
	}
}

func TestV26PushRefusesRedirects(t *testing.T) {
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			targetCalls := 0
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetCalls++
				if r.Header.Get("Authorization") != "" {
					t.Errorf("redirect leaked Authorization header to %s", r.URL.String())
				}
				w.Write([]byte(`{"new":0}`))
			}))
			defer target.Close()

			redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+"/api/ingest", code)
			}))
			defer redir.Close()

			_, err := (&pusher{endpoint: redir.URL + "/api/ingest", token: "wdr_secret_token"}).send(t.Context(), &model.Report{})
			if err == nil {
				t.Errorf("expected HTTP %d redirect to be rejected, got nil", code)
			}
			if targetCalls != 0 {
				t.Errorf("redirect target received %d request(s), want 0", targetCalls)
			}
		})
	}

	t.Run("direct 200 succeeds", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"new":1}`))
		}))
		defer srv.Close()
		res, err := (&pusher{endpoint: srv.URL + "/api/ingest", token: "wdr_secret_token"}).send(t.Context(), &model.Report{})
		if err != nil || res == nil || res.New != 1 {
			t.Errorf("direct 200 failed: res=%v err=%v", res, err)
		}
	})
}

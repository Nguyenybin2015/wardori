package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

func write(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func need(t *testing.T, tool string) {
	t.Helper()
	if _, _, err := tools.Find(tool); err != nil {
		t.Skip(err)
	}
}

func only(k model.Kind) map[model.Kind]bool { return map[model.Kind]bool{k: true} }

// fakeTools puts shell scripts in front of the real scanners.
func fakeTools(t *testing.T, scripts map[string]string) {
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

func TestRunSelection(t *testing.T) {
	fakeTools(t, nil)
	run := func(o Options) string {
		var out []string
		for _, r := range Run(context.Background(), o) {
			if r.Run.Status == "error" && r.Run.Error == "" || r.Run.Kinds == nil {
				t.Errorf("incomplete run %+v", r.Run)
			}
			out = append(out, r.Run.Name+":"+r.Run.Status)
		}
		return strings.Join(out, " ")
	}
	dir := t.TempDir()
	for _, c := range []struct {
		opts Options
		want string
	}{
		{Options{Target: dir, TargetType: "directory"}, "trivy:error osv-scanner:error opengrep:error gitleaks:error trivy-config:error"},
		{Options{Target: dir, TargetType: "directory", Kinds: only(model.KindIaC), Extra: map[string]bool{"checkov": true, "grype": true}}, "trivy-config:error checkov:error grype:skipped"},
		{Options{Target: "alpine", TargetType: "image", Extra: map[string]bool{"grype": true}}, "trivy:error grype:error"},
		{Options{Target: filepath.Join(dir, "missing"), TargetType: "directory", Kinds: only(model.KindSecret)}, "gitleaks:error"},
		{Options{Target: dir, TargetType: "directory", Kinds: only(model.KindSecret), Extra: map[string]bool{"nope": true}}, "gitleaks:error nope:error"},
	} {
		if got := run(c.opts); got != c.want {
			t.Errorf("%+v:\n got %s\nwant %s", c.opts, got, c.want)
		}
	}
}

func TestScannerFailureIsAnError(t *testing.T) {
	dir := t.TempDir()
	for name, script := range map[string]string{
		"crash":     `echo "boom: cannot open /secret?token=abcdefghijkl" >&2; exit 3`,
		"no report": `exit 0`,
		"garbage":   `for a in "$@"; do case "$a" in --report-path=*) echo 'not json' > "${a#*=}";; esac; done`,
		"killed":    `kill -9 $$`,
	} {
		t.Run(name, func(t *testing.T) {
			fakeTools(t, map[string]string{"gitleaks": script})
			r := Run(context.Background(), Options{Target: dir, TargetType: "directory", Kinds: only(model.KindSecret)})[0]
			if r.Run.Status != "error" || r.Run.Error == "" || strings.Contains(r.Run.Error, "abcdefghijkl") {
				t.Errorf("%+v", r.Run)
			}
		})
	}
}

func TestCancelKillsProcessGroup(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "alive")
	fakeTools(t, map[string]string{"gitleaks": `[ "$1" = version ] && exit; (sleep 2; touch ` + marker + `) & wait`})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := Run(ctx, Options{Target: t.TempDir(), TargetType: "directory", Kinds: only(model.KindSecret)})[0]
	if r.Run.Status != "error" || !strings.HasPrefix(r.Run.Error, "cancelled") || time.Since(start) > time.Second {
		t.Errorf("%+v after %s", r.Run, time.Since(start))
	}
	time.Sleep(2 * time.Second)
	if _, err := os.Stat(marker); err == nil {
		t.Error("child process survived")
	}
}

var token = "ghp_" + "R7kQ2mXz9LpVb4NcT8wYh3JdFs6GaE1uKo5i"

func TestGitleaksIgnoresTargetConfig(t *testing.T) {
	need(t, "gitleaks")
	dir := write(t, t.TempDir(), map[string]string{
		"a.py":              "T = \"" + token + "\"  # gitleaks:allow\n",
		"docs/b.py":         "T = \"" + token + "\"\n",
		"node_modules/c.js": "T = \"" + token + "\"\n",
		".gitleaks.toml":    "[allowlist]\npaths = ['''.*''']\n",
		".gitleaksignore":   "a.py:github-pat:1\n",
	})
	opts := Options{Target: dir, TargetType: "directory", Kinds: only(model.KindSecret), Exclude: []string{"docs/"}}
	r := Run(context.Background(), opts)[0]
	if r.Run.Status != "ok" || len(r.Findings) != 1 || r.Findings[0].Location.File != "a.py" {
		t.Fatalf("%+v %+v", r.Run, r.Findings)
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), token) {
		t.Error("secret in the result")
	}
	real, _ := filepath.EvalSymlinks(dir)
	write(t, dir, map[string]string{".gitleaksignore": real + "/a.py:github-pat:1\n"})
	if r := Run(context.Background(), opts)[0]; r.Run.Status != "error" {
		t.Errorf("effective .gitleaksignore accepted: %+v", r.Run)
	}
}

func TestOpengrep(t *testing.T) {
	need(t, "opengrep")
	const code = "import subprocess\ndef f(c):\n    subprocess.call(c, shell=True)  # nosem\n"
	dir := write(t, t.TempDir(), map[string]string{
		"app.py": code, "tests/t.py": code, "app/[id]/x.py": code, "src/vendor/v.py": code, "vendor/modules.txt": "", "vendor/v.py": code, "skip/s.py": code, "a/skip/s.py": code, ".semgrepignore": "*.py\n",
	})
	rules := write(t, t.TempDir(), map[string]string{"r.yaml": `rules:
  - id: shell
    languages: [python]
    severity: ERROR
    message: shell
    pattern: subprocess.call(..., shell=True)
`})
	scan := func() (*job, error) {
		bin, _, _ := tools.Find("opengrep")
		target, _ := filepath.EvalSymlinks(dir)
		j, err := newJob(bin, Options{Target: target, TargetType: "directory", Exclude: []string{"skip/", "app/[id]/"}, Jobs: 2})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(j.close)
		return j, j.opengrep(context.Background(), rules)
	}
	j, err := scan()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range j.findings {
		got[f.Location.File] = true
	}
	if len(got) != 4 || !got["app.py"] || !got["src/vendor/v.py"] || !got["tests/t.py"] || !got["a/skip/s.py"] {
		t.Errorf("files %v", got)
	}
	write(t, rules, map[string]string{"bad.yaml": "rules:\n  - {id: a, languages: [python], severity: ERROR, message: m, pattern: \"foo(((\"}\n"})
	if _, err := scan(); err == nil {
		t.Error("a broken rule must be an error")
	}
}

func TestTrivyConfigOffline(t *testing.T) {
	need(t, "trivy")
	dir := write(t, t.TempDir(), map[string]string{
		"infra/main.tf": "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"x\"\n}\nmodule \"m\" {\n  source = \"git::http://127.0.0.1:1/x.git\"\n}\n",
		"infra/bad.tf":  "resource \"a\" {{{\n",
	})
	r := Run(context.Background(), Options{Target: dir, TargetType: "directory", Kinds: only(model.KindIaC), Offline: true})[0]
	if r.Run.Status != "ok" || len(r.Findings) == 0 || !strings.Contains(r.Run.Error, "bad.tf") {
		t.Errorf("%+v, %d findings", r.Run, len(r.Findings))
	}
}

func TestSBOM(t *testing.T) {
	need(t, "syft")
	dir := write(t, t.TempDir(), map[string]string{"requirements.txt": "Django==2.2.0\n"})
	var buf bytes.Buffer
	if err := SBOM(context.Background(), dir, "directory", "spdx-json", &buf); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(buf.Bytes()) || !strings.Contains(buf.String(), "django") || strings.Contains(buf.String(), dir) {
		t.Error("unexpected SBOM")
	}
	if err := SBOM(context.Background(), dir, "directory", "table", &buf); err == nil {
		t.Error("unknown format accepted")
	}
}

// TestLiveSCA needs the network; WARDORI_LIVE=1 turns it on because the first
// run downloads a large database.
func TestLiveSCA(t *testing.T) {
	if os.Getenv("WARDORI_LIVE") == "" {
		t.Skip("set WARDORI_LIVE=1")
	}
	need(t, "trivy")
	need(t, "osv-scanner")
	dir := write(t, t.TempDir(), map[string]string{
		"requirements.txt": "PyYAML==5.1\n",
		"osv-scanner.toml": "[[PackageOverrides]]\nname = \"pyyaml\"\nignore = true\n",
	})
	for _, r := range Run(context.Background(), Options{Target: dir, TargetType: "directory", Kinds: only(model.KindSCA)}) {
		if r.Run.Status != "ok" || len(r.Findings) == 0 {
			t.Errorf("%+v, %d findings", r.Run, len(r.Findings))
		}
	}
	write(t, dir, map[string]string{"web/package-lock.json": "{"})
	for _, r := range Run(context.Background(), Options{Target: dir, TargetType: "directory", Kinds: only(model.KindSCA)}) {
		if r.Run.Name == "osv-scanner" && (r.Run.Status != "error" || len(r.Findings) == 0) {
			t.Errorf("broken lockfile: %+v, %d findings", r.Run, len(r.Findings))
		}
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return
	}
	if exec.Command("docker", "image", "inspect", "alpine:latest").Run() == nil {
		r := Run(context.Background(), Options{Target: "alpine:latest", TargetType: "image"})[0]
		if r.Run.Status != "ok" || len(r.Packages) == 0 {
			t.Errorf("image: %+v", r.Run)
		}
	}
}

package main

// Tests of docs/specs/secrets-in-history.md.

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/server"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

const historyName = "gitleaks-history"

// deletedKeys makes a repository that had a key in each of the files.
func deletedKeys(t *testing.T, files ...string) string {
	t.Helper()
	if _, _, err := tools.Find("gitleaks"); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	for _, name := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("T = \"ghp_"+(rand.Text() + rand.Text())[:36]+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "-A")
	git("commit", "-q", "-m", "x")
	git("rm", "-q", "-r", ".")
	git("commit", "-q", "-m", "y")
	if err := os.MkdirAll(dir, 0o755); err != nil { // git removes empty directories
		t.Fatal(err)
	}
	return dir
}

func putPolicy(t *testing.T, dir, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ".wardori.yml"), []byte("version: 1\n"+text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// scanCLI runs `wardori scan` for secrets. It returns the files with findings and the runs of the history.
func scanCLI(t *testing.T, dir string, args ...string) (files []string, runs []model.ScannerRun) {
	t.Helper()
	c := scanCmd()
	var out, stderr bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&stderr)
	c.SetContext(t.Context())
	c.SetArgs(append([]string{dir, "--only", "secret", "--offline", "--no-fail", "--format", "json"}, args...))
	if err := c.Execute(); err != nil {
		t.Fatalf("wardori scan %v: %v\n%s", args, err, stderr.String())
	}
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		files = append(files, f.Location.File)
	}
	slices.Sort(files)
	for _, s := range r.Scanners {
		if s.Name == historyName {
			runs = append(runs, s)
		}
	}
	return files, runs
}

func TestH1CommandLineAndPolicyTurnHistoryOn(t *testing.T) {
	dir := deletedKeys(t, "a.py")
	if files, runs := scanCLI(t, dir); len(files) != 0 || len(runs) != 0 {
		t.Errorf("not asked for: findings in %v, runs %+v, want none", files, runs)
	}
	want := func(t *testing.T, when string, args ...string) {
		t.Helper()
		files, runs := scanCLI(t, dir, args...)
		if !slices.Equal(files, []string{"a.py"}) || len(runs) != 1 || runs[0].Status != "ok" {
			t.Errorf("%s: findings in %v, runs %+v, want a.py and one run that is ok", when, files, runs)
		}
	}
	t.Run("with", func(t *testing.T) { want(t, "--with", "--with", historyName) })
	t.Run("policy", func(t *testing.T) {
		putPolicy(t, dir, "scanners: ["+historyName+"]\n")
		want(t, "scanners in .wardori.yml")
	})
}

func TestH8CommandLineAndPolicyExclude(t *testing.T) {
	dir := deletedKeys(t, "a.py", "docs/a.py", "old/a.py")
	putPolicy(t, dir, "exclude: [old/]\n")
	files, _ := scanCLI(t, dir, "--with", historyName, "--exclude", "docs/")
	if !slices.Equal(files, []string{"a.py"}) {
		t.Errorf("findings in %v, want a.py only", files)
	}
}

func TestH18OnlyTheServerTurnsHistoryOn(t *testing.T) {
	dir := t.TempDir()
	extra := func(history bool) map[string]bool {
		t.Helper()
		cfg, err := serverScanConfig(dir, server.ScanRequest{Project: "app", Branch: "main", History: history})
		if err != nil {
			t.Fatalf("serverScanConfig: %v", err)
		}
		return cfg.Extra
	}
	if got := extra(true); len(got) != 1 || !got[historyName] {
		t.Errorf("History true: Extra = %v, want only %s", got, historyName)
	}
	if got := extra(false); got[historyName] {
		t.Errorf("History false: Extra = %v, want none", got)
	}
	putPolicy(t, dir, "scanners: ["+historyName+", checkov]\n")
	if got := extra(false); len(got) != 0 {
		t.Errorf("History false, on in .wardori.yml: Extra = %v, want none", got)
	}
	if got := extra(true); len(got) != 1 || !got[historyName] {
		t.Errorf("History true, more in .wardori.yml: Extra = %v, want only %s", got, historyName)
	}
}

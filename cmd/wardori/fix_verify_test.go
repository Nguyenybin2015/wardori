package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func writeFixFixtureReport(t *testing.T, dir string) string {
	t.Helper()
	r := model.Report{
		SchemaVersion: 1,
		TargetType:    "directory",
		Scanners: []model.ScannerRun{
			{Name: "osv-scanner", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
		},
		Findings: []model.Finding{
			{
				Fingerprint: "fp1",
				Kind:        model.KindSCA,
				RuleID:      "CVE-2026-0001",
				Severity:    model.High,
				Package: &model.Package{
					Name:         "demo-pkg",
					Version:      "1.0.0",
					Ecosystem:    "pypi",
					FixedVersion: "1.1.0",
					File:         "requirements.txt",
				},
			},
		},
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "report.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFixVerifyCLI(t *testing.T) {
	// demo-pkg does not exist, so pretend to install it.
	bin := t.TempDir()
	fake := "#!/bin/sh\nmkdir -p \"$3/bin\"\nprintf '#!/bin/sh\\n' > \"$3/bin/python\"\nchmod +x \"$3/bin/python\"\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	t.Run("policy verify_cmd passes and keeps changes", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("demo-pkg==1.0.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".wardori.yml"), []byte("version: 1\nverify_cmd: 'grep -q \"demo-pkg==1.1.0\" requirements.txt'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rep := writeFixFixtureReport(t, t.TempDir())

		var stdout, stderr strings.Builder
		c := rootCmd()
		c.SetOut(&stdout)
		c.SetErr(&stderr)
		c.SetArgs([]string{"fix", "--from", rep, "--apply", "--verify", dir})
		if err := c.Execute(); err != nil {
			t.Fatalf("unexpected error: %v\nstderr: %s", err, stderr.String())
		}
		data, err := os.ReadFile(filepath.Join(dir, "requirements.txt"))
		if err != nil || string(data) != "demo-pkg==1.1.0\n" {
			t.Errorf("requirements.txt = %q, err = %v", string(data), err)
		}
		if !strings.Contains(stdout.String(), "verified:") {
			t.Errorf("stdout missing verified notice: %s", stdout.String())
		}
	})

	t.Run("verify-cmd override fails and rolls back", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("demo-pkg==1.0.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".wardori.yml"), []byte("version: 1\nverify_cmd: 'true'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rep := writeFixFixtureReport(t, t.TempDir())

		var stdout, stderr strings.Builder
		c := rootCmd()
		c.SetOut(&stdout)
		c.SetErr(&stderr)
		c.SetArgs([]string{"fix", "--from", rep, "--apply", "--verify-cmd", `echo "broken test" >&2; exit 1`, dir})
		err := c.Execute()
		if err == nil {
			t.Fatal("expected error on failing verify-cmd")
		}
		data, readErr := os.ReadFile(filepath.Join(dir, "requirements.txt"))
		if readErr != nil || string(data) != "demo-pkg==1.0.0\n" {
			t.Errorf("requirements.txt not rolled back: %q, err = %v", string(data), readErr)
		}
		if !strings.Contains(stderr.String(), "demo-pkg 1.0.0 -> 1.1.0") {
			t.Errorf("stderr should identify failing package: %s", stderr.String())
		}
	})

	t.Run("verify without verify_cmd returns clear error", func(t *testing.T) {
		dir := t.TempDir()
		rep := writeFixFixtureReport(t, t.TempDir())

		c := rootCmd()
		c.SetOut(&strings.Builder{})
		c.SetErr(&strings.Builder{})
		c.SetArgs([]string{"fix", "--from", rep, "--apply", "--verify", dir})
		err := c.Execute()
		if err == nil || !strings.Contains(err.Error(), "verify_cmd") {
			t.Errorf("got err = %v, want error mentioning verify_cmd", err)
		}
	})

	t.Run("policy-ref pins verify_cmd from trusted commit", func(t *testing.T) {
		dir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			full := append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)
			if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("demo-pkg==1.0.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".wardori.yml"), []byte("version: 1\nverify_cmd: 'grep -q \"demo-pkg==1.1.0\" requirements.txt'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit("init", "-q", "-b", "main")
		runGit("add", ".")
		runGit("commit", "-q", "-m", "trusted policy")

		// Untrusted working tree tampers with .wardori.yml to inject a command.
		marker := filepath.Join(dir, "pwned.txt")
		if err := os.WriteFile(filepath.Join(dir, ".wardori.yml"), []byte("version: 1\nverify_cmd: 'touch pwned.txt && exit 1'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rep := writeFixFixtureReport(t, t.TempDir())

		var stdout, stderr strings.Builder
		c := rootCmd()
		c.SetOut(&stdout)
		c.SetErr(&stderr)
		c.SetArgs([]string{"fix", "--from", rep, "--apply", "--verify", "--policy-ref", "main", dir})
		if err := c.Execute(); err != nil {
			t.Fatalf("unexpected error: %v\nstderr: %s", err, stderr.String())
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("untrusted working-tree verify_cmd was executed despite --policy-ref")
		}
		data, err := os.ReadFile(filepath.Join(dir, "requirements.txt"))
		if err != nil || string(data) != "demo-pkg==1.1.0\n" {
			t.Errorf("requirements.txt = %q, err = %v", string(data), err)
		}
	})
}

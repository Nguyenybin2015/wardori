package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookInstallDryRunDoesNotWrite(t *testing.T) {
	dir := initTestGitRepo(t)
	var out bytes.Buffer
	c := rootCmd()
	c.SetOut(&out)
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"hook", "install", "--dry-run", dir})
	if err := c.Execute(); err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	text := out.String()
	for _, want := range []string{"[dry-run]", "git", "claude", "cursor", "wardori verify --format agent"} {
		if !strings.Contains(text, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, text)
		}
	}
	for _, p := range []string{
		filepath.Join(dir, ".git", "hooks", "pre-commit"),
		filepath.Join(dir, ".claude", "settings.json"),
		filepath.Join(dir, ".cursor", "rules", "wardori-verify.mdc"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("dry-run unexpectedly created %s", p)
		}
	}
}

func TestHookInstallPreservesExistingHooksAndIsIdempotent(t *testing.T) {
	dir := initTestGitRepo(t)

	// Pre-populate an existing git pre-commit hook.
	preCommitPath := filepath.Join(dir, ".git", "hooks", "pre-commit")
	writeFile(t, preCommitPath, "#!/bin/sh\necho \"existing user hook\"\n")
	if err := os.Chmod(preCommitPath, 0o755); err != nil {
		t.Fatal(err)
	}

	// Pre-populate an existing Claude Code settings.json with permissions and another PostToolUse hook.
	claudePath := filepath.Join(dir, ".claude", "settings.json")
	existingClaude := `{
  "permissions": {
    "allow": ["Bash(go test *)"]
  },
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit",
        "hooks": [{"type": "command", "command": "gofmt -w ."}]
      }
    ]
  }
}`
	writeFile(t, claudePath, existingClaude)

	// Run wardori hook install.
	var out bytes.Buffer
	c := rootCmd()
	c.SetOut(&out)
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"hook", "install", dir})
	if err := c.Execute(); err != nil {
		t.Fatalf("hook install failed: %v", err)
	}

	// 1. Git pre-commit preserved existing hook and appended Wardori block.
	gitBytes, err := os.ReadFile(preCommitPath)
	if err != nil {
		t.Fatal(err)
	}
	gitText := string(gitBytes)
	if !strings.Contains(gitText, `echo "existing user hook"`) || !strings.Contains(gitText, gitHookStartMarker) || !strings.Contains(gitText, "wardori verify --staged --format agent") {
		t.Errorf("git pre-commit corrupted or missing content:\n%s", gitText)
	}

	// 2. Claude settings.json preserved permissions, prior PostToolUse hook, and added Stop hook.
	claudeBytes, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(claudeBytes, &parsed); err != nil {
		t.Fatalf("claude settings.json invalid JSON: %v\n%s", err, claudeBytes)
	}
	if parsed["permissions"] == nil {
		t.Errorf("existing permissions key was lost: %s", claudeBytes)
	}
	hooksMap := parsed["hooks"].(map[string]any)
	post := hooksMap["PostToolUse"].([]any)
	if len(post) != 1 {
		t.Errorf("expected existing PostToolUse entry preserved, got %d: %s", len(post), claudeBytes)
	}
	stop := hooksMap["Stop"].([]any)
	if len(stop) != 1 {
		t.Errorf("expected 1 Stop entry for wardori, got %d: %s", len(stop), claudeBytes)
	}

	// 3. Cursor rule created with valid .mdc frontmatter.
	cursorPath := filepath.Join(dir, ".cursor", "rules", "wardori-verify.mdc")
	cursorBytes, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	cursorText := string(cursorBytes)
	if !strings.HasPrefix(cursorText, "---\n") || !strings.Contains(cursorText, "alwaysApply: true") || !strings.Contains(cursorText, "wardori_verify") {
		t.Errorf("unexpected cursor rule content:\n%s", cursorText)
	}

	// 4. Second run must be idempotent (no duplicate blocks/entries).
	var out2 bytes.Buffer
	c2 := rootCmd()
	c2.SetOut(&out2)
	c2.SetErr(&bytes.Buffer{})
	c2.SetArgs([]string{"hook", "install", dir})
	if err := c2.Execute(); err != nil {
		t.Fatalf("second hook install failed: %v", err)
	}
	if strings.Count(out2.String(), "unchanged") != 3 {
		t.Errorf("expected all 3 targets unchanged on re-run, got:\n%s", out2.String())
	}
	gitBytes2, _ := os.ReadFile(preCommitPath)
	if strings.Count(string(gitBytes2), gitHookStartMarker) != 1 {
		t.Errorf("git pre-commit duplicated wardori block")
	}

	// 5. Custom-edited Cursor rule must NOT be overwritten.
	writeFile(t, cursorPath, "---\nalwaysApply: false\n---\ncustom user rule\n")
	var out3 bytes.Buffer
	c3 := rootCmd()
	c3.SetOut(&out3)
	c3.SetErr(&bytes.Buffer{})
	c3.SetArgs([]string{"hook", "install", "--target", "cursor", dir})
	if err := c3.Execute(); err != nil {
		t.Fatalf("cursor custom check failed: %v", err)
	}
	if !strings.Contains(out3.String(), "skipped") {
		t.Errorf("expected skipped for custom cursor rule, got:\n%s", out3.String())
	}
	cursorBytes3, _ := os.ReadFile(cursorPath)
	if !strings.Contains(string(cursorBytes3), "custom user rule") {
		t.Errorf("custom cursor rule was overwritten")
	}
}

func TestHookInstallRefusesInvalidClaudeJSON(t *testing.T) {
	dir := initTestGitRepo(t)
	writeFile(t, filepath.Join(dir, ".claude", "settings.json"), "{invalid json")

	c := rootCmd()
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"hook", "install", "--target", "claude", dir})
	if err := c.Execute(); err == nil {
		t.Error("expected fail-closed error on invalid .claude/settings.json")
	}
}

func TestHookInstallRejectsUnsafeBaseRef(t *testing.T) {
	dir := initTestGitRepo(t)
	unsafeRefs := []string{
		"main; touch /tmp/pwn",
		"$(id)",
		"`id`",
		"main\necho pwn",
		"main | cat",
		"main' && id",
		"main\" && id",
		"-flag",
		"main..HEAD",
		"main//branch",
		"/leading",
		"trailing/",
		"trailing.",
		"has space",
	}
	for _, ref := range unsafeRefs {
		c := rootCmd()
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs([]string{"hook", "install", "--base", ref, dir})
		if err := c.Execute(); err == nil {
			t.Errorf("expected error for unsafe --base %q, got nil", ref)
		}
	}

	// Valid ref succeeds and is single-quoted in git pre-commit and claude settings.json.
	c := rootCmd()
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"hook", "install", "--base", "origin/main", dir})
	if err := c.Execute(); err != nil {
		t.Fatalf("expected valid --base origin/main to succeed: %v", err)
	}
	wantCmd := "wardori verify --base 'origin/main' --format agent"
	gitBytes, err := os.ReadFile(filepath.Join(dir, ".git", "hooks", "pre-commit"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "wardori verify --staged --base 'origin/main' --format agent"; !strings.Contains(string(gitBytes), want) {
		t.Errorf("git pre-commit missing single-quoted command %q:\n%s", want, gitBytes)
	}
	claudeBytes, err := os.ReadFile(filepath.Join(dir, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	claudeText := string(claudeBytes)
	if !strings.Contains(claudeText, wantCmd) {
		t.Errorf("claude settings.json missing single-quoted command %q:\n%s", wantCmd, claudeText)
	}
	if !strings.Contains(claudeText, `if [ \"$rc\" -eq 1 ]; then`) || !strings.Contains(claudeText, "exit 2") ||
		!strings.Contains(claudeText, "policy violations found") || !strings.Contains(claudeText, "verification incomplete or scanner failed") {
		t.Errorf("claude settings.json missing exit 1 -> 2 blocking adapter:\n%s", claudeText)
	}
}

func TestHookInstallRejectsSymlinks(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked .claude/settings.json
	dir1 := initTestGitRepo(t)
	if err := os.MkdirAll(filepath.Join(dir1, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir1, ".claude", "settings.json")); err != nil {
		t.Fatal(err)
	}
	c1 := rootCmd()
	c1.SetOut(&bytes.Buffer{})
	c1.SetErr(&bytes.Buffer{})
	c1.SetArgs([]string{"hook", "install", "--target", "claude", dir1})
	if err := c1.Execute(); err == nil {
		t.Error("expected error for symlinked .claude/settings.json")
	}

	// 2. Symlinked .claude directory
	dir2 := initTestGitRepo(t)
	if err := os.Symlink(outside, filepath.Join(dir2, ".claude")); err != nil {
		t.Fatal(err)
	}
	c2 := rootCmd()
	c2.SetOut(&bytes.Buffer{})
	c2.SetErr(&bytes.Buffer{})
	c2.SetArgs([]string{"hook", "install", "--target", "claude", dir2})
	if err := c2.Execute(); err == nil {
		t.Error("expected error for symlinked .claude directory")
	}

	// 3. Symlinked .cursor/rules/wardori-verify.mdc
	dir3 := initTestGitRepo(t)
	if err := os.MkdirAll(filepath.Join(dir3, ".cursor", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir3, ".cursor", "rules", "wardori-verify.mdc")); err != nil {
		t.Fatal(err)
	}
	c3 := rootCmd()
	c3.SetOut(&bytes.Buffer{})
	c3.SetErr(&bytes.Buffer{})
	c3.SetArgs([]string{"hook", "install", "--target", "cursor", dir3})
	if err := c3.Execute(); err == nil {
		t.Error("expected error for symlinked .cursor/rules/wardori-verify.mdc")
	}

	// 4. Symlinked .git/hooks/pre-commit
	dir4 := initTestGitRepo(t)
	if err := os.MkdirAll(filepath.Join(dir4, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir4, ".git", "hooks", "pre-commit")); err != nil {
		t.Fatal(err)
	}
	c4 := rootCmd()
	c4.SetOut(&bytes.Buffer{})
	c4.SetErr(&bytes.Buffer{})
	c4.SetArgs([]string{"hook", "install", "--target", "git", dir4})
	if err := c4.Execute(); err == nil {
		t.Error("expected error for symlinked .git/hooks/pre-commit")
	}

	// Confirm victim file was never modified.
	data, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "untouched" {
		t.Errorf("symlink target was modified: %q", string(data))
	}
}

func TestGitHookSnippetReplacesOldBlock(t *testing.T) {
	old := "#!/bin/sh\nbefore\n\n" + gitPreCommitSnippet("wardori verify --format agent") + "after\n"
	want := "#!/bin/sh\nbefore\n\n" + gitPreCommitSnippet("wardori verify --staged --format agent") + "after\n"
	got, err := withGitHookSnippet(old, gitPreCommitSnippet("wardori verify --staged --format agent"))
	if err != nil || got != want {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := withGitHookSnippet(gitHookStartMarker+"\n", "x"); err == nil {
		t.Error("block without an end was accepted")
	}
}

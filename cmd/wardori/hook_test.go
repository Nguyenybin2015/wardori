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
	if !strings.Contains(gitText, `echo "existing user hook"`) || !strings.Contains(gitText, gitHookStartMarker) || !strings.Contains(gitText, "wardori verify --format agent") {
		t.Errorf("git pre-commit corrupted or missing content:\n%s", gitText)
	}

	// 2. Claude settings.json preserved permissions and prior PostToolUse hook.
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
	if len(post) != 2 {
		t.Errorf("expected 2 PostToolUse entries (existing + wardori), got %d: %s", len(post), claudeBytes)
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

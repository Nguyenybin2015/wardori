package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

const (
	gitHookStartMarker = "# >>> wardori pre-commit hook >>>"
	gitHookEndMarker   = "# <<< wardori pre-commit hook <<<"
)

func hookCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "hook",
		Short: "Install fail-closed verification hooks for git and AI coding agents",
	}
	c.AddCommand(hookInstallCmd())
	return c
}

func hookInstallCmd() *cobra.Command {
	var targets []string
	var dryRun bool
	var base string
	c := &cobra.Command{
		Use:   "install [directory]",
		Short: "Install Wardori verify hooks for git pre-commit, Claude Code, and Cursor",
		Long: "Install non-destructive, fail-closed verification hooks for git pre-commit, " +
			"Claude Code (.claude/settings.json), and Cursor (.cursor/rules/wardori-verify.mdc). " +
			"Existing user hooks and settings are preserved. Use --dry-run to preview changes.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			abs, err := resolveDir(dir)
			if err != nil {
				return err
			}
			selected, err := parseHookTargets(targets)
			if err != nil {
				return err
			}
			if strings.HasPrefix(base, "-") {
				return fmt.Errorf("invalid --base ref %q", base)
			}
			results, err := installHooks(c.Context(), abs, selected, base, dryRun)
			if err != nil {
				return err
			}
			out := c.OutOrStdout()
			for _, r := range results {
				prefix := ""
				if dryRun {
					prefix = "[dry-run] "
				}
				fmt.Fprintf(out, "%s%-10s %-10s %s\n", prefix, r.Target, r.Action, r.Path)
				if dryRun && r.Preview != "" {
					fmt.Fprintf(out, "--- preview (%s) ---\n%s\n", r.Target, strings.TrimRight(r.Preview, "\n"))
				}
			}
			return nil
		},
	}
	c.Flags().StringSliceVarP(&targets, "target", "t", []string{"all"}, "targets to install: all, git, claude, cursor")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "preview changes without writing any files")
	c.Flags().StringVar(&base, "base", "", "optional git ref to pass to wardori verify --base")
	return c
}

type hookInstallResult struct {
	Target  string
	Path    string
	Action  string // created, updated, unchanged, skipped
	Preview string
}

func parseHookTargets(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{"git", "claude", "cursor"}, nil
	}
	var out []string
	add := func(t string) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	for _, item := range raw {
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "all":
			add("git")
			add("claude")
			add("cursor")
		case "git", "pre-commit":
			add("git")
		case "claude", "claude-code":
			add("claude")
		case "cursor":
			add("cursor")
		default:
			return nil, fmt.Errorf("unknown hook target %q (use all, git, claude, or cursor)", item)
		}
	}
	return out, nil
}

func verifyCommandString(base string) string {
	if strings.TrimSpace(base) != "" {
		return fmt.Sprintf("wardori verify --base %s --format agent", strings.TrimSpace(base))
	}
	return "wardori verify --format agent"
}

func installHooks(ctx context.Context, dir string, targets []string, base string, dryRun bool) ([]hookInstallResult, error) {
	verifyCmdStr := verifyCommandString(base)
	var results []hookInstallResult
	for _, t := range targets {
		var (
			res hookInstallResult
			err error
		)
		switch t {
		case "git":
			res, err = installGitPreCommit(ctx, dir, verifyCmdStr, dryRun)
		case "claude":
			res, err = installClaudeHook(dir, verifyCmdStr, dryRun)
		case "cursor":
			res, err = installCursorRule(dir, verifyCmdStr, dryRun)
		}
		if err != nil {
			return nil, err
		}
		results = append(results, res)
	}
	return results, nil
}

func gitPreCommitSnippet(verifyCmdStr string) string {
	return fmt.Sprintf(`%s
if command -v wardori >/dev/null 2>&1; then
  %s
else
  echo "wardori: binary not found on PATH (fail-closed)" >&2
  exit 2
fi
%s
`, gitHookStartMarker, verifyCmdStr, gitHookEndMarker)
}

func installGitPreCommit(ctx context.Context, dir, verifyCmdStr string, dryRun bool) (hookInstallResult, error) {
	hooksDir, err := gitHooksDir(ctx, dir)
	if err != nil {
		return hookInstallResult{}, fmt.Errorf("git pre-commit hook: %w", err)
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	snippet := gitPreCommitSnippet(verifyCmdStr)

	existing, err := os.ReadFile(hookPath)
	if err != nil && !os.IsNotExist(err) {
		return hookInstallResult{}, fmt.Errorf("read %s: %w", hookPath, err)
	}

	if err == nil {
		if strings.Contains(string(existing), gitHookStartMarker) {
			return hookInstallResult{Target: "git", Path: hookPath, Action: "unchanged"}, nil
		}
		var b strings.Builder
		b.Write(existing)
		if len(existing) > 0 && !strings.HasSuffix(string(existing), "\n") {
			b.WriteByte('\n')
		}
		if len(existing) > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(snippet)
		updated := b.String()
		if !dryRun {
			mode := os.FileMode(0o755)
			if st, statErr := os.Stat(hookPath); statErr == nil {
				mode = st.Mode().Perm() | 0o111
			}
			if err := os.WriteFile(hookPath, []byte(updated), mode); err != nil {
				return hookInstallResult{}, fmt.Errorf("write %s: %w", hookPath, err)
			}
		}
		return hookInstallResult{Target: "git", Path: hookPath, Action: "updated", Preview: snippet}, nil
	}

	content := "#!/bin/sh\nset -e\n\n" + snippet
	if !dryRun {
		if err := os.MkdirAll(hooksDir, 0o755); err != nil {
			return hookInstallResult{}, fmt.Errorf("create %s: %w", hooksDir, err)
		}
		if err := os.WriteFile(hookPath, []byte(content), 0o755); err != nil {
			return hookInstallResult{}, fmt.Errorf("write %s: %w", hookPath, err)
		}
	}
	return hookInstallResult{Target: "git", Path: hookPath, Action: "created", Preview: content}, nil
}

func installClaudeHook(dir, verifyCmdStr string, dryRun bool) (hookInstallResult, error) {
	settingsPath := filepath.Join(dir, ".claude", "settings.json")
	root := map[string]any{}
	action := "created"

	raw, err := os.ReadFile(settingsPath)
	if err != nil && !os.IsNotExist(err) {
		return hookInstallResult{}, fmt.Errorf("read %s: %w", settingsPath, err)
	}
	if err == nil {
		action = "updated"
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &root); err != nil {
				return hookInstallResult{}, fmt.Errorf("parse existing %s (refusing to overwrite invalid JSON): %w", settingsPath, err)
			}
		}
	}

	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok {
		if root["hooks"] != nil {
			return hookInstallResult{}, fmt.Errorf("%s: existing \"hooks\" field is not a JSON object", settingsPath)
		}
		hooksMap = map[string]any{}
	}

	var postToolUse []any
	if existing, exists := hooksMap["PostToolUse"]; exists && existing != nil {
		arr, ok := existing.([]any)
		if !ok {
			return hookInstallResult{}, fmt.Errorf("%s: existing hooks.PostToolUse is not a JSON array", settingsPath)
		}
		postToolUse = arr
	}

	if hasWardoriClaudeHook(postToolUse) {
		return hookInstallResult{Target: "claude", Path: settingsPath, Action: "unchanged"}, nil
	}

	entry := map[string]any{
		"matcher": "Edit|Write",
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": verifyCmdStr,
			},
		},
	}
	postToolUse = append(postToolUse, entry)
	hooksMap["PostToolUse"] = postToolUse
	root["hooks"] = hooksMap

	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return hookInstallResult{}, err
	}
	encoded = append(encoded, '\n')

	if !dryRun {
		if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
			return hookInstallResult{}, fmt.Errorf("create %s: %w", filepath.Dir(settingsPath), err)
		}
		if err := os.WriteFile(settingsPath, encoded, 0o644); err != nil {
			return hookInstallResult{}, fmt.Errorf("write %s: %w", settingsPath, err)
		}
	}
	return hookInstallResult{Target: "claude", Path: settingsPath, Action: action, Preview: string(encoded)}, nil
}

func hasWardoriClaudeHook(entries []any) bool {
	for _, e := range entries {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		hs, ok := m["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range hs {
			hm, ok := h.(map[string]any)
			if !ok {
				continue
			}
			if cmd, ok := hm["command"].(string); ok && strings.Contains(cmd, "wardori verify") {
				return true
			}
		}
	}
	return false
}

func cursorRuleContent(verifyCmdStr string) string {
	return fmt.Sprintf(`---
description: Run Wardori fail-closed security verification on changed files before finishing edits
alwaysApply: true
---
# Wardori Security Verification

Before completing any code, dependency, or infrastructure change:
1. Run `+"`%s`"+` (or call the `+"`wardori_verify`"+` MCP tool) to verify only git-changed files.
2. Fix every reported finding using its `+"`exactFix`"+` guidance and re-run verification until clean.
3. Never ignore exit code 2 or `+"`incomplete: true`"+` (failed scanner or missing lockfile). Resolve the scanner or lockfile issue before reporting success.
`, verifyCmdStr)
}

func installCursorRule(dir, verifyCmdStr string, dryRun bool) (hookInstallResult, error) {
	rulePath := filepath.Join(dir, ".cursor", "rules", "wardori-verify.mdc")
	content := cursorRuleContent(verifyCmdStr)

	existing, err := os.ReadFile(rulePath)
	if err != nil && !os.IsNotExist(err) {
		return hookInstallResult{}, fmt.Errorf("read %s: %w", rulePath, err)
	}
	if err == nil {
		if string(existing) == content {
			return hookInstallResult{Target: "cursor", Path: rulePath, Action: "unchanged"}, nil
		}
		return hookInstallResult{Target: "cursor", Path: rulePath, Action: "skipped"}, nil
	}

	if !dryRun {
		if err := os.MkdirAll(filepath.Dir(rulePath), 0o755); err != nil {
			return hookInstallResult{}, fmt.Errorf("create %s: %w", filepath.Dir(rulePath), err)
		}
		if err := os.WriteFile(rulePath, []byte(content), 0o644); err != nil {
			return hookInstallResult{}, fmt.Errorf("write %s: %w", rulePath, err)
		}
	}
	return hookInstallResult{Target: "cursor", Path: rulePath, Action: "created", Preview: content}, nil
}

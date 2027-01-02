package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var validHookBaseRef = regexp.MustCompile(`^[A-Za-z0-9._/@~^][A-Za-z0-9._/@~^-]*$`)

func validateHookBaseRef(base string) (string, error) {
	if base == "" {
		return "", nil
	}
	if strings.TrimSpace(base) != base ||
		strings.HasPrefix(base, "-") ||
		strings.HasPrefix(base, "/") ||
		strings.HasSuffix(base, "/") ||
		strings.HasSuffix(base, ".") ||
		strings.Contains(base, "..") ||
		strings.Contains(base, "//") ||
		!validHookBaseRef.MatchString(base) {
		return "", fmt.Errorf("invalid --base ref %q", base)
	}
	return base, nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func checkNotSymlink(p string) error {
	st, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to follow symlink: %s", p)
	}
	return nil
}

func rejectSymlinksUnder(root, target string) error {
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(target)
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		// Target is outside root (e.g., git worktree shared hooks dir).
		if err := checkNotSymlink(filepath.Dir(cleanTarget)); err != nil {
			return err
		}
		return checkNotSymlink(cleanTarget)
	}
	cur := cleanRoot
	for _, seg := range strings.Split(rel, string(os.PathSeparator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if err := checkNotSymlink(cur); err != nil {
			return err
		}
	}
	return nil
}

func atomicWriteFile(root, target string, data []byte, perm os.FileMode) error {
	if err := rejectSymlinksUnder(root, target); err != nil {
		return err
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := rejectSymlinksUnder(root, target); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".wardori-hook-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file %s: %w", tmpName, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		if runtime.GOOS == "windows" {
			var renameErr error = err
			for i := range 5 {
				if st, serr := os.Lstat(target); serr == nil && st.Mode().IsRegular() {
					_ = os.Chmod(target, 0o600)
				}
				time.Sleep(time.Duration(i+1) * 25 * time.Millisecond)
				if renameErr = os.Rename(tmpName, target); renameErr == nil {
					return nil
				}
			}
			err = renameErr
		}
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename %s to %s: %w", tmpName, target, err)
	}
	return nil
}

const (
	gitHookStartMarker = "# >>> wardori pre-commit hook >>>"
	gitHookEndMarker   = "# <<< wardori pre-commit hook <<<"
)

func hookCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "hook",
		Short: "Install fail-closed verification hooks for git and AI coding agents",
	}
	c.AddCommand(hookInstallCmd(), hookUninstallCmd(), hookPreToolUseCmd())
	return c
}

func hookInstallCmd() *cobra.Command {
	var targets []string
	var dryRun bool
	var base string
	var fast, claudeCode bool
	c := &cobra.Command{
		Use:   "install [directory]",
		Short: "Install Wardori verify hooks for git pre-commit, Claude Code, and Cursor",
		Long: "Install non-destructive, fail-closed verification hooks for git pre-commit, " +
			"Claude Code (.claude/settings.json), and Cursor (.cursor/rules/wardori-verify.mdc). " +
			"Without --claude-code or --target claude, Claude Code is set up only if a .claude directory exists " +
			"in the project or your home. " +
			"Claude Code gets a Stop hook and a PreToolUse hook, which checks before git commit and push " +
			"and holds the absolute path of this binary: install again after it moves, for example after an upgrade. " +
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
			if claudeCode {
				targets = []string{"claude"}
			}
			selected, err := parseHookTargets(targets)
			if err != nil {
				return err
			}
			if _, err := validateHookBaseRef(base); err != nil {
				return err
			}
			var extra []string
			if fast {
				extra = []string{"--fast"}
			}
			// "all" does not set up Claude Code where it is not used: its hook
			// blocks shell commands when it cannot run.
			skipClaude := slices.Contains(selected, "claude") && !namesClaude(targets) && !claudeCodeInUse(abs)
			if skipClaude {
				selected = slices.DeleteFunc(selected, func(t string) bool { return t == "claude" })
			}
			results, err := installHooks(c.Context(), abs, selected, base, dryRun, extra...)
			if err != nil {
				return err
			}
			if skipClaude {
				results = append(results, hookInstallResult{Target: "claude", Action: "skipped",
					Path: filepath.Join(abs, ".claude", "settings.json"),
					Note: "no .claude directory here or in your home; use --claude-code to install"})
			}
			printHookResults(c.OutOrStdout(), results, dryRun)
			return nil
		},
	}
	c.Flags().StringSliceVarP(&targets, "target", "t", []string{"all"}, "targets to install: all, git, claude, cursor")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "preview changes without writing any files")
	c.Flags().StringVar(&base, "base", "", "optional git ref to pass to wardori verify --base")
	c.Flags().BoolVar(&fast, "fast", false, "pass --fast to wardori verify: seconds instead of minutes in large repositories, but flaws across files are left to CI")
	c.Flags().BoolVar(&claudeCode, "claude-code", false, "install the Claude Code hooks only (same as --target claude)")
	c.MarkFlagsMutuallyExclusive("claude-code", "target")
	return c
}

func printHookResults(out io.Writer, results []hookInstallResult, dryRun bool) {
	prefix := ""
	if dryRun {
		prefix = "[dry-run] "
	}
	for _, r := range results {
		fmt.Fprintf(out, "%s%-10s %-10s %s\n", prefix, r.Target, r.Action, r.Path)
		if r.Note != "" {
			fmt.Fprintf(out, "%-10s %-10s %s\n", r.Target, "note", r.Note)
		}
		if r.Backup != "" {
			fmt.Fprintf(out, "%-10s %-10s %s\n", r.Target, "backup", r.Backup)
		}
		if dryRun && r.Preview != "" {
			fmt.Fprintf(out, "--- preview (%s) ---\n%s\n", r.Target, strings.TrimRight(r.Preview, "\n"))
		}
	}
}

type hookInstallResult struct {
	Target  string
	Path    string
	Action  string // created, updated, unchanged, skipped, removed
	Preview string
	Backup  string
	Note    string
}

func namesClaude(targets []string) bool {
	return slices.ContainsFunc(targets, func(t string) bool {
		t = strings.ToLower(strings.TrimSpace(t))
		return t == "claude" || t == "claude-code"
	})
}

// claudeCodeInUse reports whether the project or the user has Claude Code files.
func claudeCodeInUse(dir string) bool {
	dirs := []string{dir}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, home)
	}
	return slices.ContainsFunc(dirs, func(d string) bool {
		st, err := os.Stat(filepath.Join(d, ".claude"))
		return err == nil && st.IsDir()
	})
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

func verifyCommandString(base string, staged bool, extra ...string) string {
	cmd := "wardori verify"
	if staged {
		cmd += " --staged"
	}
	if base != "" {
		cmd += " --base " + shellSingleQuote(base)
	}
	return strings.Join(append([]string{cmd}, extra...), " ") + " --format agent"
}

// claudeHookMark is in every command that this program wrote for Claude Code.
const claudeHookMark = "(exit 1 -> 2 to block Claude Code)"

// claudeVerifyCommandString wraps verifyCommandString for a Claude Code Stop
// hook. Exit code 2 sends Claude back to work with what is on stderr; exit code
// 1 shows the start of stderr to the user. Claude is sent back once per turn:
// it cannot clear a false positive or repair a scanner, and Claude Code would
// repeat this until its own limit and end the turn without an answer.
func claudeVerifyCommandString(base string, extra ...string) string {
	return `input=$(cat); out=$(` + verifyCommandString(base, false, extra...) + ` 2>&1); rc=$?; if [ "$rc" -eq 0 ]; then exit 0; fi; ` +
		`if [ "$rc" -eq 1 ]; then msg="policy violations found ` + claudeHookMark + `"; else msg="verification incomplete or scanner failed (exit $rc). This is not a pass"; fi; ` +
		`if printf '%s' "$input" | grep -Eq '"stop_hook_active": *true'; then printf 'wardori: still not clean, check it yourself: %s\n%s\n' "$msg" "$out" >&2; exit 1; fi; ` +
		`printf 'wardori: %s. Fix what is real without breaking the feature. If a finding is a false positive, leave the code and tell the user why.\n%s\n' "$msg" "$out" >&2; exit 2`
}

func installHooks(ctx context.Context, dir string, targets []string, base string, dryRun bool, extra ...string) ([]hookInstallResult, error) {
	validBase, err := validateHookBaseRef(base)
	if err != nil {
		return nil, err
	}
	verifyCmdStr := verifyCommandString(validBase, false, extra...)
	claudeCmdStr := claudeVerifyCommandString(validBase, extra...)
	var results []hookInstallResult
	for _, t := range targets {
		var (
			res hookInstallResult
			err error
		)
		switch t {
		case "git":
			res, err = installGitPreCommit(ctx, dir, verifyCommandString(validBase, true, extra...), dryRun)
		case "claude":
			exe := resolvedSelfExe()
			if !filepath.IsAbs(exe) {
				return nil, errors.New("claude hook: cannot tell the absolute path of the wardori binary")
			}
			pre := claudePreToolUseCommand(exe, validBase, slices.Contains(extra, "--fast"))
			res, err = installClaudeSettings(dir, claudeCmdStr, pre, dryRun)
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

// gitBashPath converts a Windows drive or UNC path into a Git-Bash-compatible
// forward-slash path (e.g. C:\Users\dev\wardori.exe -> /c/Users/dev/wardori.exe).
func gitBashPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	if len(s) >= 2 && s[1] == ':' && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) {
		return "/" + strings.ToLower(s[:1]) + s[2:]
	}
	return s
}

func resolvedSelfExe() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		return real
	}
	return exe
}

func gitPreCommitSnippet(verifyCmdStr string) string {
	return gitPreCommitSnippetFor(verifyCmdStr, runtime.GOOS, resolvedSelfExe())
}

func gitPreCommitSnippetFor(verifyCmdStr, goos, exePath string) string {
	verifyCmdStr = strings.ReplaceAll(verifyCmdStr, "\r\n", "\n")
	if goos != "windows" {
		return fmt.Sprintf(`%s
if command -v wardori >/dev/null 2>&1; then
  %s || exit $?
else
  echo "wardori: binary not found on PATH (fail-closed)" >&2
  exit 2
fi
%s
`, gitHookStartMarker, verifyCmdStr, gitHookEndMarker)
	}
	args := strings.TrimPrefix(verifyCmdStr, "wardori ")
	exeVerifyCmd := "wardori.exe " + args
	var fallback string
	if exePath != "" {
		slash := strings.ReplaceAll(exePath, `\`, "/")
		if i := strings.LastIndex(slash, "/"); i >= 0 {
			slash = slash[i+1:]
		}
		if strings.EqualFold(slash, "wardori.exe") {
			quoted := shellSingleQuote(gitBashPath(exePath))
			fallback = fmt.Sprintf("elif [ -x %s ]; then\n  %s %s || exit $?\n", quoted, quoted, args)
		}
	}
	return fmt.Sprintf(`%s
if command -v wardori >/dev/null 2>&1; then
  %s || exit $?
elif command -v wardori.exe >/dev/null 2>&1; then
  %s || exit $?
%selse
  echo "wardori: binary not found on PATH (fail-closed)" >&2
  exit 2
fi
%s
`, gitHookStartMarker, verifyCmdStr, exeVerifyCmd, fallback, gitHookEndMarker)
}

// withGitHookSnippet appends the Wardori block to a hook, or replaces the one
// that an earlier version wrote.
func withGitHookSnippet(hook, snippet string) (string, error) {
	snippet = strings.ReplaceAll(snippet, "\r\n", "\n")
	start := strings.Index(hook, gitHookStartMarker)
	if start < 0 {
		if hook != "" {
			hook = strings.TrimRight(hook, "\r\n") + "\n\n"
		}
		return hook + snippet, nil
	}
	length := strings.Index(hook[start:], gitHookEndMarker)
	if length < 0 {
		return "", fmt.Errorf("the Wardori block has no end marker %q; remove the block and try again", gitHookEndMarker)
	}
	end := start + length + len(gitHookEndMarker)
	tail := hook[end:]
	if strings.HasPrefix(tail, "\r\n") {
		tail = tail[1:]
	}
	return hook[:start] + strings.TrimSuffix(snippet, "\n") + tail, nil
}

func installGitPreCommit(ctx context.Context, dir, verifyCmdStr string, dryRun bool) (hookInstallResult, error) {
	if err := checkNotSymlink(filepath.Join(dir, ".git")); err != nil {
		return hookInstallResult{}, fmt.Errorf("git pre-commit hook: %w", err)
	}
	hooksDir, err := gitHooksDir(ctx, dir)
	if err != nil {
		return hookInstallResult{}, fmt.Errorf("git pre-commit hook: %w", err)
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	if err := rejectSymlinksUnder(dir, hookPath); err != nil {
		return hookInstallResult{}, fmt.Errorf("git pre-commit hook: %w", err)
	}
	snippet := gitPreCommitSnippet(verifyCmdStr)

	existing, err := os.ReadFile(hookPath)
	if err != nil && !os.IsNotExist(err) {
		return hookInstallResult{}, fmt.Errorf("read %s: %w", hookPath, err)
	}

	if err == nil {
		updated, err := withGitHookSnippet(string(existing), snippet)
		if err != nil {
			return hookInstallResult{}, fmt.Errorf("%s: %w", hookPath, err)
		}
		if updated == string(existing) {
			return hookInstallResult{Target: "git", Path: hookPath, Action: "unchanged"}, nil
		}
		if !dryRun {
			mode := os.FileMode(0o755)
			if st, statErr := os.Lstat(hookPath); statErr == nil {
				if st.Mode()&os.ModeSymlink != 0 {
					return hookInstallResult{}, fmt.Errorf("refusing to follow symlink: %s", hookPath)
				}
				mode = st.Mode().Perm() | 0o111
			}
			if err := atomicWriteFile(dir, hookPath, []byte(updated), mode); err != nil {
				return hookInstallResult{}, fmt.Errorf("write %s: %w", hookPath, err)
			}
		}
		return hookInstallResult{Target: "git", Path: hookPath, Action: "updated", Preview: snippet}, nil
	}

	content := "#!/bin/sh\nset -e\n\n" + snippet
	if !dryRun {
		if err := atomicWriteFile(dir, hookPath, []byte(content), 0o755); err != nil {
			return hookInstallResult{}, fmt.Errorf("write %s: %w", hookPath, err)
		}
	}
	return hookInstallResult{Target: "git", Path: hookPath, Action: "created", Preview: content}, nil
}

func installClaudeHook(dir, verifyCmdStr string, dryRun bool) (hookInstallResult, error) {
	return installClaudeSettings(dir, verifyCmdStr, "", dryRun)
}

// installClaudeSettings merges the Stop hook and, unless preCmd is empty, the
// PreToolUse hook into the project settings in one write.
func installClaudeSettings(dir, verifyCmdStr, preCmd string, dryRun bool) (hookInstallResult, error) {
	s, err := readClaudeSettings(dir, "settings.json")
	if err != nil {
		return hookInstallResult{}, fmt.Errorf("claude hook: %w", err)
	}
	hooksMap, err := s.hooks()
	if err != nil {
		return hookInstallResult{}, err
	}
	res := hookInstallResult{Target: "claude", Path: s.path, Action: "unchanged"}

	changed := false
	stopHooks, _ := hooksMap["Stop"].([]any)
	if old := wardoriClaudeHook(stopHooks); old == nil {
		hooksMap["Stop"] = append(stopHooks, map[string]any{
			"hooks": []any{
				map[string]any{
					"type":    "command",
					"command": verifyCmdStr,
				},
			},
		})
		changed = true
	} else if cmd, _ := old["command"].(string); cmd != verifyCmdStr && strings.Contains(cmd, claudeHookMark) {
		old["command"] = verifyCmdStr // written by an earlier version
		changed = true
	}
	if preCmd != "" {
		stale := staleBinary(hooksMap, preCmd)
		if addPreToolUse(hooksMap, preCmd) {
			changed, res.Note = true, stale
		}
	}
	if !changed {
		return res, nil
	}
	s.root["hooks"] = hooksMap

	encoded, err := s.encode()
	if err != nil {
		return hookInstallResult{}, err
	}
	res.Action, res.Preview = "created", string(encoded)
	if s.exists {
		res.Action = "updated"
	}
	if !dryRun {
		if res.Backup, err = s.write(dir, encoded); err != nil {
			return hookInstallResult{}, err
		}
	}
	return res, nil
}

// staleBinary says which other binary the installed PreToolUse hook runs, if
// the command that replaces it runs a different one.
func staleBinary(hooks map[string]any, command string) string {
	want, _ := preToolUseBinary(command)
	for _, h := range commandHooks(hooks["PreToolUse"], isPreToolUseCommand) {
		cmd, _ := h.hook["command"].(string)
		if old, ok := preToolUseBinary(cmd); ok && old != want {
			return fmt.Sprintf("refreshed the binary path of the PreToolUse hook: %s -> %s", old, want)
		}
	}
	return ""
}

// wardoriClaudeHook returns the hook that runs wardori verify, or nil.
func wardoriClaudeHook(entries []any) map[string]any {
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
				return hm
			}
		}
	}
	return nil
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
	if err := rejectSymlinksUnder(dir, rulePath); err != nil {
		return hookInstallResult{}, fmt.Errorf("cursor rule: %w", err)
	}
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
		if err := atomicWriteFile(dir, rulePath, []byte(content), 0o644); err != nil {
			return hookInstallResult{}, fmt.Errorf("write %s: %w", rulePath, err)
		}
	}
	return hookInstallResult{Target: "cursor", Path: rulePath, Action: "created", Preview: content}, nil
}

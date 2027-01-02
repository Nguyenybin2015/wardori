package main

import (
	"bytes"
	"context"
	"encoding/json"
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

	"github.com/Nguyenybin2015/wardori/internal/report"
)

const (
	// preToolUseMark ends every PreToolUse command that this program writes.
	preToolUseMark = "# wardori-pretooluse-guard"
	// Claude Code also runs Bash matchers for Monitor. On Windows the shell
	// tool can be PowerShell, which a Bash matcher never sees.
	preToolUseMatcher = "Bash|PowerShell"
	// The check gives up before Claude Code does. Versions before 2.1.295
	// ignore onFailure and let the command through when a hook times out.
	preToolUseTimeout = 600 * time.Second
	preToolUseBudget  = preToolUseTimeout - 30*time.Second
	maxHookInput      = 8 << 20
)

// claudePreToolUseCommand is the shell command of the hook. Claude Code stops a
// tool call on exit 2 only, so every other failure, including a missing or
// crashed binary, becomes 2. Nothing goes to stdout, where Claude Code reads
// decisions.
func claudePreToolUseCommand(exe, base string, fast bool) string {
	if runtime.GOOS == "windows" {
		exe = gitBashPath(exe)
	}
	cmd := shellSingleQuote(exe) + " hook pretooluse"
	if base != "" {
		cmd += " --base " + shellSingleQuote(base)
	}
	if fast {
		cmd += " --fast"
	}
	return cmd + " >/dev/null || exit 2 " + preToolUseMark
}

// claudeSettings is a .claude/settings.json as it was read.
type claudeSettings struct {
	path   string
	raw    []byte // nil when there is no file
	mode   os.FileMode
	root   map[string]any
	exists bool
}

func readClaudeSettings(dir, name string) (*claudeSettings, error) {
	s := &claudeSettings{path: filepath.Join(dir, ".claude", name), mode: 0o644, root: map[string]any{}}
	if err := rejectSymlinksUnder(dir, s.path); err != nil {
		return nil, err
	}
	st, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", s.path)
	}
	s.mode, s.exists = st.Mode().Perm(), true
	if s.raw, err = os.ReadFile(s.path); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(s.raw)) == 0 {
		return s, nil
	}
	// Numbers stay as written.
	dec := json.NewDecoder(bytes.NewReader(s.raw))
	dec.UseNumber()
	var root map[string]any
	err = dec.Decode(&root)
	if err == nil {
		if _, more := dec.Token(); !errors.Is(more, io.EOF) {
			err = errors.New("more than one JSON value")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("parse existing %s (refusing to overwrite invalid JSON): %w", s.path, err)
	}
	if root != nil {
		s.root = root
	}
	return s, nil
}

// hooks returns the "hooks" object and checks the events that we change.
func (s *claudeSettings) hooks() (map[string]any, error) {
	if s.root["hooks"] == nil {
		return map[string]any{}, nil
	}
	m, ok := s.root["hooks"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: existing \"hooks\" field is not a JSON object", s.path)
	}
	for _, event := range []string{"Stop", "PreToolUse"} {
		if _, ok := m[event].([]any); m[event] != nil && !ok {
			return nil, fmt.Errorf("%s: existing hooks.%s is not a JSON array", s.path, event)
		}
	}
	return m, nil
}

func (s *claudeSettings) encode() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(s.root)
	return b.Bytes(), err
}

// write replaces the file atomically, after a copy of the old one. It returns
// the path of the copy, or "" when there was no file.
func (s *claudeSettings) write(dir string, data []byte) (backup string, err error) {
	if s.exists {
		backup = s.path + ".wardori-backup-" + time.Now().UTC().Format("20060102T150405.000000000")
		if err := atomicWriteFile(dir, backup, s.raw, s.mode); err != nil {
			return "", fmt.Errorf("back up %s: %w", s.path, err)
		}
	}
	if err := atomicWriteFile(dir, s.path, data, s.mode); err != nil {
		return "", fmt.Errorf("write %s: %w", s.path, err)
	}
	return backup, nil
}

type commandHook struct {
	matcher string
	hook    map[string]any
}

// commandHooks lists the hooks of an event whose command matches.
func commandHooks(entries any, match func(string) bool) []commandHook {
	var found []commandHook
	list, _ := entries.([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		matcher, _ := m["matcher"].(string)
		hs, _ := m["hooks"].([]any)
		for _, h := range hs {
			hm, _ := h.(map[string]any)
			if cmd, ok := hm["command"].(string); ok && match(cmd) {
				found = append(found, commandHook{matcher, hm})
			}
		}
	}
	return found
}

// removeHooks takes the matching commands out of an event, and with them the
// entries and keys that are left empty by that.
func removeHooks(hooks map[string]any, event string, match func(string) bool) bool {
	entries, _ := hooks[event].([]any)
	kept := []any{}
	removed := false
	for _, e := range entries {
		m, ok := e.(map[string]any)
		hs, _ := m["hooks"].([]any)
		if !ok || len(commandHooks([]any{e}, match)) == 0 {
			kept = append(kept, e)
			continue
		}
		removed = true
		var rest []any
		for _, h := range hs {
			if len(commandHooks([]any{map[string]any{"hooks": []any{h}}}, match)) == 0 {
				rest = append(rest, h)
			}
		}
		if len(rest) > 0 {
			m["hooks"] = rest
			kept = append(kept, m)
		}
	}
	if !removed {
		return false
	}
	if len(kept) == 0 {
		delete(hooks, event)
	} else {
		hooks[event] = kept
	}
	return true
}

func isPreToolUseCommand(cmd string) bool { return strings.Contains(cmd, preToolUseMark) }

func isStopCommand(cmd string) bool { return strings.Contains(cmd, claudeHookMark) }

// addPreToolUse puts the one PreToolUse entry of Wardori into hooks.
func addPreToolUse(hooks map[string]any, command string) bool {
	entry := map[string]any{
		"matcher": preToolUseMatcher,
		"hooks": []any{map[string]any{
			"type":      "command",
			"command":   command,
			"timeout":   int(preToolUseTimeout / time.Second),
			"onFailure": "block",
		}},
	}
	want, _ := json.Marshal(entry)
	entries, _ := hooks["PreToolUse"].([]any)
	if len(commandHooks(entries, isPreToolUseCommand)) == 1 {
		for _, e := range entries {
			if got, _ := json.Marshal(e); bytes.Equal(got, want) {
				return false
			}
		}
	}
	removeHooks(hooks, "PreToolUse", isPreToolUseCommand)
	entries, _ = hooks["PreToolUse"].([]any)
	hooks["PreToolUse"] = append(entries, entry)
	return true
}

func uninstallClaudeHooks(dir string, dryRun bool) (hookInstallResult, error) {
	res := hookInstallResult{Target: "claude", Action: "unchanged"}
	s, err := readClaudeSettings(dir, "settings.json")
	if err != nil {
		return res, fmt.Errorf("claude hook: %w", err)
	}
	res.Path = s.path
	hooks, err := s.hooks()
	if err != nil {
		return res, err
	}
	pre := removeHooks(hooks, "PreToolUse", isPreToolUseCommand)
	stop := removeHooks(hooks, "Stop", isStopCommand)
	if !pre && !stop {
		return res, nil
	}
	if len(hooks) == 0 {
		delete(s.root, "hooks")
	}
	data, err := s.encode()
	if err != nil {
		return res, err
	}
	res.Action, res.Preview = "removed", string(data)
	if !dryRun {
		if res.Backup, err = s.write(dir, data); err != nil {
			return res, err
		}
	}
	return res, nil
}

func hookUninstallCmd() *cobra.Command {
	var claudeCode, dryRun bool
	c := &cobra.Command{
		Use:   "uninstall [directory]",
		Short: "Remove the Claude Code hooks that Wardori installed",
		Long: "Remove the PreToolUse and Stop hooks that `wardori hook install` wrote to .claude/settings.json. " +
			"Other hooks and settings are kept, and a backup of the file is written first. " +
			"The git and Cursor hooks are plain files that you can edit.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if !claudeCode {
				return errors.New("only the Claude Code hooks can be uninstalled: use --claude-code")
			}
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			abs, err := resolveDir(dir)
			if err != nil {
				return err
			}
			res, err := uninstallClaudeHooks(abs, dryRun)
			if err != nil {
				return err
			}
			printHookResults(c.OutOrStdout(), []hookInstallResult{res}, dryRun)
			return nil
		},
	}
	c.Flags().BoolVar(&claudeCode, "claude-code", false, "remove the Claude Code hooks")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "preview changes without writing any files")
	return c
}

var (
	gitWord     = regexp.MustCompile(`(?i)(^|[^\w.-])git(\.exe)?($|[^\w-])`)
	publishWord = regexp.MustCompile(`(^|[^\w.-])(commit|push)($|[^\w.-])`)
	unquote     = strings.NewReplacer("\\\r\n", "", "\\\n", "", "\\", "", `"`, "", "'", "", "`", "")
)

// publishesCode reports whether a shell command may commit or push. It does not
// parse the shell: a command that only mentions both words is checked too,
// which costs time but stops nothing that is clean. publishDirs then finds
// where it would commit.
func publishesCode(command string) bool {
	s := unquote.Replace(command)
	return gitWord.MatchString(s) && publishWord.MatchString(s)
}

func hookPreToolUseCmd() *cobra.Command {
	f := verifyFlags{format: "agent", jobs: 4}
	c := &cobra.Command{
		Use:    "pretooluse",
		Short:  "Decide on a Claude Code PreToolUse event read from stdin: exit 0 or 2",
		Hidden: true,
		Args:   cobra.NoArgs,
		// Any error that is returned becomes exit 2 with the text on stderr.
		RunE: func(c *cobra.Command, _ []string) error { return runPreToolUse(c, f) },
	}
	c.Flags().StringVar(&f.base, "base", "", "git ref to diff against")
	c.Flags().BoolVar(&f.fast, "fast", false, "check the code of each changed file by itself")
	return c
}

func runPreToolUse(c *cobra.Command, f verifyFlags) error {
	data, err := io.ReadAll(io.LimitReader(c.InOrStdin(), maxHookInput+1))
	if err != nil {
		return fmt.Errorf("blocked: read the hook input: %w", err)
	}
	if len(data) > maxHookInput {
		return errors.New("blocked: the hook input is too large to check")
	}
	var in struct {
		ToolName  string `json:"tool_name"`
		CWD       string `json:"cwd"`
		ToolInput struct {
			Command *string `json:"command"`
		} `json:"tool_input"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return fmt.Errorf("blocked: the hook input is not JSON: %w", err)
	}
	switch in.ToolName {
	case "":
		return errors.New("blocked: the hook input has no tool_name")
	case "Bash", "PowerShell":
		if in.ToolInput.Command == nil {
			return errors.New("blocked: the hook input has no command")
		}
	case "Monitor": // it can watch a WebSocket instead of running a command
		if in.ToolInput.Command == nil {
			return nil
		}
	default:
		return nil
	}
	if !publishesCode(*in.ToolInput.Command) {
		return nil
	}

	ctx, cancel := context.WithTimeout(c.Context(), preToolUseBudget)
	defer cancel()
	cwd := in.CWD
	if cwd == "" {
		cwd = "."
	}
	dir, err := resolveDir(cwd)
	if err != nil {
		return fmt.Errorf("blocked: %w", err)
	}
	dirs, err := publishDirs(*in.ToolInput.Command, dir, in.ToolName == "PowerShell")
	if err != nil {
		return fmt.Errorf("blocked: %w", err)
	}
	var tops []string
	for _, d := range dirs {
		d, err = resolveDir(d)
		if err != nil {
			return fmt.Errorf("blocked: %w", err)
		}
		// From the top, so that a commit from a subdirectory is checked whole.
		top := git(ctx, d, "rev-parse", "--show-toplevel")
		if top == "" {
			return fmt.Errorf("blocked: %s is not in a git repository, so nothing could be checked", d)
		}
		if !slices.Contains(tops, top) {
			tops = append(tops, top)
		}
	}
	for _, top := range tops {
		if err := checkBeforePublish(ctx, c, filepath.FromSlash(top), f); err != nil {
			return err
		}
	}
	return nil
}

// checkBeforePublish is nil only for a repository that passed the check.
func checkBeforePublish(ctx context.Context, c *cobra.Command, top string, f verifyFlags) error {
	res, err := executeVerify(ctx, top, f)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("blocked: the check of %s did not finish, which is not a pass: %w", top, err)
	}
	if !res.Incomplete && len(res.Violations) == 0 {
		return nil
	}
	opt := report.Options{Limit: 20, Known: res.Known, Passes: res.Passes}
	if err := report.Write(c.ErrOrStderr(), f.format, res.FilteredReport, opt); err != nil {
		return fmt.Errorf("blocked: %w", err)
	}
	if res.Incomplete {
		return fmt.Errorf("blocked: verification of %s incomplete, which is not a pass: %s",
			top, strings.Join(append(res.FailedScanners, res.CoverageGaps...), "; "))
	}
	return fmt.Errorf("blocked: %d new finding(s) in %s violate the policy. Fix what is real before you commit or push; "+
		"if a finding is a false positive, tell the user", len(res.Violations), top)
}

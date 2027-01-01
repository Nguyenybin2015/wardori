package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/tools"
)

// doctorTools is replaced by tests.
var doctorTools = tools.All

type doctor struct {
	out              io.Writer
	failed, warnings int
}

func (d *doctor) ok(format string, args ...any) {
	fmt.Fprintf(d.out, "ok    "+format+"\n", args...)
}

func (d *doctor) warn(fix, format string, args ...any) {
	d.warnings++
	fmt.Fprintf(d.out, "warn  "+format+"\n      fix: "+fix+"\n", args...)
}

func (d *doctor) fail(fix, format string, args ...any) {
	d.failed++
	fmt.Fprintf(d.out, "FAIL  "+format+"\n      fix: "+fix+"\n", args...)
}

func doctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor [directory]",
		Short: "Check the Wardori installation, its scanners and its hooks",
		Long: "Check the wardori binary, the SHA-256 of the installed scanners and the hooks of a project. " +
			"Nothing is changed and no scanner is run. Exits 0 when healthy, with or without warnings, " +
			"and 2 when something has to be fixed.",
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
			d := &doctor{out: c.OutOrStdout()}
			exe := resolvedSelfExe()
			if exe == "" {
				d.fail("reinstall Wardori", "cannot tell where the wardori binary is")
			} else {
				d.ok("wardori %s at %s", versionString(), exe)
			}
			d.checkTools()
			d.checkClaude(abs, exe)
			d.checkGitHook(c, abs)
			if d.failed > 0 {
				return fmt.Errorf("doctor found %d problem(s)", d.failed)
			}
			fmt.Fprintf(d.out, "healthy (%d warning(s))\n", d.warnings)
			return nil
		},
	}
}

func (d *doctor) checkTools() {
	for _, t := range doctorTools() {
		fix := "wardori tools install"
		if t.Optional {
			fix += " --all"
		}
		err := tools.Verify(t)
		switch {
		case err == nil:
			d.ok("%s %s: SHA-256 verified", t.Name, t.Version)
		case errors.Is(err, tools.ErrNotInstalled):
			switch p, lookErr := exec.LookPath(t.Name); {
			case t.Optional:
				d.ok("%s %s: not installed (optional)", t.Name, t.Version)
			case lookErr == nil:
				d.fail(fix, "%s %s: not installed; %s on PATH is not checked against the pinned SHA-256", t.Name, t.Version, p)
			default:
				d.fail(fix, "%s %s: not installed", t.Name, t.Version)
			}
		case errors.Is(err, tools.ErrNoBuild):
			d.warn("install "+t.Name+" yourself", "%v", err)
		default:
			d.fail(fix, "%v", err)
		}
	}
}

var preToolUseLine = regexp.MustCompile(`^'((?:[^']|'\\'')*)' hook pretooluse( --base '[^']*')?( --fast)? >/dev/null \|\| exit 2 ` +
	regexp.QuoteMeta(preToolUseMark) + `$`)

// matcherCovers reports whether a hook matcher selects the tool.
func matcherCovers(matcher, tool string) bool {
	return matcher == "" || matcher == "*" || slices.Contains(strings.Split(matcher, "|"), tool)
}

// preToolUseBinary is the binary that a hook command of ours runs.
func preToolUseBinary(cmd string) (string, bool) {
	m := preToolUseLine.FindStringSubmatch(cmd)
	if m == nil {
		return "", false
	}
	bin := strings.ReplaceAll(m[1], `'\''`, "'")
	if runtime.GOOS == "windows" {
		bin = fromGitBashPath(bin)
	}
	return bin, true
}

func runnable(st os.FileInfo) bool {
	return st.Mode().IsRegular() && (runtime.GOOS == "windows" || st.Mode().Perm()&0o111 != 0)
}

const movedBinary = "PreToolUse hook in %s: %s is missing or not executable (moved or removed, for example by an upgrade), " +
	"so Claude Code blocks every shell command; run the fix in your own terminal"

// checkStaleHook is for the settings files that hook install does not write here.
func (d *doctor) checkStaleHook(s *claudeSettings, fix string) {
	hooks, err := s.hooks()
	if err != nil {
		d.warn("check the file", "Claude Code settings: %v", err)
		return
	}
	for _, h := range commandHooks(hooks["PreToolUse"], isPreToolUseCommand) {
		cmd, _ := h.hook["command"].(string)
		bin, ok := preToolUseBinary(cmd)
		if !ok {
			continue
		}
		if st, err := os.Stat(bin); err != nil || !runnable(st) {
			d.fail(fix, movedBinary, s.path, bin)
		}
	}
}

func (d *doctor) checkClaude(dir, exe string) {
	install := "wardori hook install --claude-code " + shellSingleQuote(dir)
	const repair = "repair the JSON, then run wardori hook install --claude-code"

	files := []struct{ dir, name string }{{dir, "settings.json"}, {dir, "settings.local.json"}}
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) != filepath.Clean(dir) {
		files = append(files, struct{ dir, name string }{home, "settings.json"})
	}
	var project *claudeSettings
	var disabledIn []string
	for i, f := range files {
		s, err := readClaudeSettings(f.dir, f.name)
		if err != nil {
			// Only the project file has to be a file that we could rewrite.
			if i < 2 {
				d.fail(repair, "Claude Code settings: %v", err)
			} else {
				d.warn("check the file", "Claude Code user settings: %v", err)
			}
			continue
		}
		switch {
		case i == 0:
			project = s
		case i == 1:
			d.checkStaleHook(s, "remove the Wardori entry from "+shellSingleQuote(s.path))
		default:
			d.checkStaleHook(s, "wardori hook install --claude-code "+shellSingleQuote(f.dir))
		}
		if off, _ := s.root["disableAllHooks"].(bool); off {
			disabledIn = append(disabledIn, s.path)
		}
	}
	if project == nil {
		return
	}
	hooks, err := project.hooks()
	if err != nil {
		d.fail(repair, "Claude Code settings: %v", err)
		return
	}
	pre := commandHooks(hooks["PreToolUse"], isPreToolUseCommand)
	if len(pre) == 0 {
		d.warn(install, "Claude Code PreToolUse hook: not installed in %s", project.path)
	}
	stop := commandHooks(hooks["Stop"], isStopCommand)
	if len(pre)+len(stop) > 0 {
		for _, p := range disabledIn {
			d.fail(`remove "disableAllHooks" from that file`, "Claude Code hooks are off: disableAllHooks is set in %s", p)
		}
	}
	if len(stop) > 0 {
		d.checkOnPath(exe, "Claude Code Stop hook")
	}
	for _, h := range pre {
		before := d.failed
		if !matcherCovers(h.matcher, "Bash") || runtime.GOOS == "windows" && !matcherCovers(h.matcher, "PowerShell") {
			d.fail(install, "PreToolUse hook: matcher %q does not cover the shell tools", h.matcher)
		}
		if h.hook["type"] != "command" || h.hook["onFailure"] != "block" || h.hook["async"] == true || h.hook["asyncRewake"] == true {
			d.fail(install, `PreToolUse hook: not fail-closed; it needs "type": "command", "onFailure": "block" and no async`)
		}
		cmd, _ := h.hook["command"].(string)
		bin, ok := preToolUseBinary(cmd)
		if !ok {
			d.fail(install, "PreToolUse hook: the command was changed and may not block: %s", cmd)
			continue
		}
		if !filepath.IsAbs(bin) {
			d.fail(install, "PreToolUse hook: %q is not an absolute path", bin)
			continue
		}
		st, err := os.Stat(bin)
		if err != nil || !runnable(st) {
			d.fail(install, movedBinary, project.path, bin)
			continue
		}
		if self, err := os.Stat(exe); err == nil && !os.SameFile(self, st) {
			d.warn(install, "PreToolUse hook: runs %s, not this wardori", bin)
		}
		if d.failed == before {
			d.ok("Claude Code PreToolUse hook: checks git commit and push, fail-closed, runs %s", bin)
		}
	}
}

// checkOnPath is for the hooks that find wardori on PATH.
func (d *doctor) checkOnPath(exe, hook string) {
	found, err := exec.LookPath("wardori")
	if err != nil {
		d.fail("add the directory of "+exe+" to PATH", "%s: wardori is not on PATH", hook)
		return
	}
	a, errA := os.Stat(found)
	b, errB := os.Stat(exe)
	if errA == nil && errB == nil && !os.SameFile(a, b) {
		d.warn("remove the older copy, or run its doctor", "%s: runs %s from PATH, not this wardori", hook, found)
		return
	}
	d.ok("%s: wardori is on PATH", hook)
}

func (d *doctor) checkGitHook(c *cobra.Command, dir string) {
	hooksDir, err := gitHooksDir(c.Context(), dir)
	if err != nil {
		return // not a git repository
	}
	data, err := os.ReadFile(filepath.Join(hooksDir, "pre-commit"))
	if err != nil || !strings.Contains(string(data), gitHookStartMarker) {
		return
	}
	d.checkOnPath(resolvedSelfExe(), "git pre-commit hook")
}

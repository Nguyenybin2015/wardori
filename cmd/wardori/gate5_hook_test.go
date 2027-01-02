package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// runStdin runs a command with input and returns the exit code main would give.
func runStdin(t *testing.T, input string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	c := rootCmd()
	c.SetIn(strings.NewReader(input))
	c.SetOut(&out)
	c.SetErr(&errOut)
	c.SetArgs(args)
	err := c.ExecuteContext(t.Context())
	switch {
	case err == nil:
	case err == errViolations:
		code = exitViolations
	default:
		code = exitError
		errOut.WriteString("wardori: " + err.Error() + "\n")
	}
	return code, out.String(), errOut.String()
}

func bashPayload(t *testing.T, cwd, command string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"tool_name": "Bash", "cwd": cwd, "tool_input": map[string]any{"command": command}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeGitleaks finds one secret in app.py when leak is true.
func fakeGitleaks(t *testing.T, leak bool, exit string) {
	t.Helper()
	body := `[]`
	if leak {
		body = `[{"RuleID":"aws-access-token","Description":"AWS","File":"%s/app.py","StartLine":1,"Secret":"k3y","Match":"key=k3y"}]`
	}
	args := `out=
last=
for a in "$@"; do
  last=$a
  case "$a" in
    --version|version) echo 1.0.0; exit 0;;
    --output=*|--report-path=*) out="${a#*=}";;
  esac
done
`
	mr1FakeTools(t, map[string]string{
		"gitleaks": args + `printf '` + body + `' "$last" > "$out"
exit ` + exit,
		"opengrep": args + gapOpengrepOK,
	})
}

func repoWithChange(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(initTestGitRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "app.py"), "key = 'k3y'\n")
	return dir
}

func TestPreToolUseBlocksFindingsWithExit2OnStderr(t *testing.T) {
	dir := repoWithChange(t)
	fakeGitleaks(t, true, "0")
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"git commit -m x", "cd . && git push origin main", `"git" commit -am x`, "g\\it commit", "git -c a=b commit",
		"bash -c 'git commit -m x'", "git \\\n commit",
	} {
		code, stdout, stderr := runStdin(t, bashPayload(t, sub, command), "hook", "pretooluse")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "app.py") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", command, code, stdout, stderr)
		}
	}
}

func TestPreToolUseAllows(t *testing.T) {
	dir := repoWithChange(t)
	fakeGitleaks(t, false, "0")
	code, stdout, stderr := runStdin(t, bashPayload(t, dir, "git commit -m x"), "hook", "pretooluse")
	if code != 0 || stdout != "" {
		t.Errorf("clean commit: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	// A finding must not stop the commands that are needed to repair it.
	fakeGitleaks(t, true, "0")
	for _, command := range []string{"ls -la", "git status", "git diff", "cat .git/hooks/pre-commit", "echo commit"} {
		code, stdout, stderr := runStdin(t, bashPayload(t, dir, command), "hook", "pretooluse")
		if code != 0 || stdout != "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", command, code, stdout, stderr)
		}
	}
	for _, payload := range []string{
		`{"tool_name":"Edit","tool_input":{"file_path":"a"}}`,
		`{"tool_name":"Monitor","tool_input":{"ws":{"url":"wss://x"}}}`,
	} {
		if code, _, stderr := runStdin(t, payload, "hook", "pretooluse"); code != 0 {
			t.Errorf("%s: exit %d %s", payload, code, stderr)
		}
	}
}

func TestPreToolUseFailsClosed(t *testing.T) {
	dir := repoWithChange(t)
	fakeGitleaks(t, false, "3")
	for name, payload := range map[string]string{
		"scanner failure": bashPayload(t, dir, "git commit -m x"),
		"not a git repo":  bashPayload(t, t.TempDir(), "git commit -m x"),
		"empty":           "",
		"not JSON":        "{",
		"no command":      `{"tool_name":"Bash","tool_input":{}}`,
		"no tool name":    `{"tool_input":{"command":"ls"}}`,
	} {
		code, stdout, stderr := runStdin(t, payload, "hook", "pretooluse")
		if code != 2 || stdout != "" || stderr == "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
}

// Claude Code goes ahead on every exit code but 2, so the command line itself
// has to turn each failure into 2.
func TestPreToolUseCommandLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	bin := filepath.Join(t.TempDir(), "it's here")
	for _, c := range []struct {
		script string
		want   int
	}{
		{"exit 0", 0}, {"echo noise; exit 0", 0}, {"echo why >&2; exit 2", 2}, {"exit 1", 2}, {"exit 139", 2}, {"kill -9 $$", 2}, {"", 2},
	} {
		exe := filepath.Join(bin, "wardori")
		_ = os.Remove(exe)
		if c.script != "" {
			writeFile(t, exe, "#!/bin/sh\n"+c.script+"\n")
			if err := os.Chmod(exe, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", "-c", claudePreToolUseCommand(exe, "origin/main", true))
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		_ = cmd.Run()
		if got := cmd.ProcessState.ExitCode(); got != c.want || stdout.Len() != 0 {
			t.Errorf("%q: exit %d, want %d, stdout %q", c.script, got, c.want, stdout.String())
		}
	}
}

type settingsFile struct {
	Permissions map[string]any `json:"permissions"`
	Big         json.Number    `json:"big"`
	Hooks       map[string][]struct {
		Matcher string `json:"matcher"`
		Hooks   []struct {
			Type      string `json:"type"`
			Command   string `json:"command"`
			Timeout   int    `json:"timeout"`
			OnFailure string `json:"onFailure"`
		} `json:"hooks"`
	} `json:"hooks"`
}

func readSettings(t *testing.T, path string) (settingsFile, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s settingsFile
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return s, string(raw)
}

const userSettings = `{
  "big": 12345678901234567890,
  "permissions": {"allow": ["Bash(a && b > c)"]},
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my-guard hook pretooluse"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "my-wrapper wardori verify"}]}]
  }
}
`

func TestHookInstallClaudeCodePreToolUse(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, ".claude", "settings.json")
	writeFile(t, settings, userSettings)
	if err := os.Chmod(settings, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runStdin(t, "", "hook", "install", "--claude-code", dir)
	if code != 0 {
		t.Fatal(stderr)
	}
	s, raw := readSettings(t, settings)
	pre := s.Hooks["PreToolUse"]
	if len(pre) != 2 || pre[0].Hooks[0].Command != "my-guard hook pretooluse" {
		t.Fatalf("user hook lost: %s", raw)
	}
	h := pre[1].Hooks[0]
	exe := resolvedSelfExe()
	if pre[1].Matcher != "Bash|PowerShell" || h.Type != "command" || h.OnFailure != "block" || h.Timeout <= 0 ||
		!filepath.IsAbs(exe) || !strings.HasPrefix(h.Command, shellSingleQuote(gitBashPath(exe))+" hook pretooluse") {
		t.Errorf("PreToolUse entry: %s", raw)
	}
	if s.Big.String() != "12345678901234567890" || !strings.Contains(raw, "Bash(a && b > c)") || s.Permissions == nil {
		t.Errorf("user settings changed: %s", raw)
	}
	backups, _ := filepath.Glob(settings + ".wardori-backup-*")
	if len(backups) != 1 || !strings.Contains(stdout, backups[0]) {
		t.Fatalf("backups %v, output %s", backups, stdout)
	}
	for _, p := range []string{backups[0], settings} {
		if st, err := os.Stat(p); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
			t.Errorf("%s: %v %v", p, st.Mode(), err)
		}
	}
	if b, _ := os.ReadFile(backups[0]); string(b) != userSettings {
		t.Errorf("backup = %s", b)
	}
	for _, p := range []string{filepath.Join(dir, ".cursor"), filepath.Join(dir, ".git")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("--claude-code also wrote %s", p)
		}
	}

	code, stdout, stderr = runStdin(t, "", "hook", "install", "--claude-code", dir)
	if code != 0 || !strings.Contains(stdout, "unchanged") {
		t.Fatal(stdout, stderr)
	}
	if _, again := readSettings(t, settings); again != raw {
		t.Errorf("second install changed the file: %s", again)
	}
	if b, _ := filepath.Glob(settings + ".wardori-backup-*"); len(b) != 1 {
		t.Errorf("second install wrote a backup: %v", b)
	}

	// Changed flags replace the entry instead of adding one.
	if code, _, stderr := runStdin(t, "", "hook", "install", "--claude-code", "--fast", dir); code != 0 {
		t.Fatal(stderr)
	}
	s, raw = readSettings(t, settings)
	if len(s.Hooks["PreToolUse"]) != 2 || !strings.Contains(s.Hooks["PreToolUse"][1].Hooks[0].Command, "--fast") {
		t.Errorf("reinstall: %s", raw)
	}
}

func TestHookUninstallClaudeCode(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, ".claude", "settings.json")
	writeFile(t, settings, userSettings)
	if code, _, stderr := runStdin(t, "", "hook", "install", "--claude-code", dir); code != 0 {
		t.Fatal(stderr)
	}
	installed, _ := os.ReadFile(settings)

	if code, _, stderr := runStdin(t, "", "hook", "uninstall", "--claude-code", "--dry-run", dir); code != 0 {
		t.Fatal(stderr)
	}
	if b, _ := os.ReadFile(settings); !bytes.Equal(b, installed) {
		t.Error("dry run wrote the file")
	}
	code, stdout, stderr := runStdin(t, "", "hook", "uninstall", "--claude-code", dir)
	if code != 0 || !strings.Contains(stdout, "removed") {
		t.Fatal(stdout, stderr)
	}
	s, raw := readSettings(t, settings)
	if len(s.Hooks["PreToolUse"]) != 1 || s.Hooks["PreToolUse"][0].Hooks[0].Command != "my-guard hook pretooluse" ||
		len(s.Hooks["Stop"]) != 1 || s.Hooks["Stop"][0].Hooks[0].Command != "my-wrapper wardori verify" || s.Permissions == nil {
		t.Errorf("after uninstall: %s", raw)
	}
	code, stdout, _ = runStdin(t, "", "hook", "uninstall", "--claude-code", dir)
	if code != 0 || !strings.Contains(stdout, "unchanged") {
		t.Errorf("second uninstall: %s", stdout)
	}

	// Nothing of ours, nothing else: the keys we added go away again.
	clean := t.TempDir()
	for _, verb := range []string{"install", "uninstall"} {
		if code, _, stderr := runStdin(t, "", "hook", verb, "--claude-code", clean); code != 0 {
			t.Fatal(stderr)
		}
	}
	if _, raw := readSettings(t, filepath.Join(clean, ".claude", "settings.json")); strings.TrimSpace(raw) != "{}" {
		t.Errorf("left %s", raw)
	}
	// No settings file: nothing is created.
	empty := t.TempDir()
	if code, _, stderr := runStdin(t, "", "hook", "uninstall", "--claude-code", empty); code != 0 {
		t.Fatal(stderr)
	}
	if _, err := os.Stat(filepath.Join(empty, ".claude")); !os.IsNotExist(err) {
		t.Error("uninstall created .claude")
	}
}

func TestHookInstallClaudeSettingsEdgeCases(t *testing.T) {
	for content, ok := range map[string]bool{
		"null": true, "": true, "[]": false, "{} {}": false,
		`{"hooks":{"PreToolUse":{}}}`: false,
	} {
		dir := t.TempDir()
		settings := filepath.Join(dir, ".claude", "settings.json")
		writeFile(t, settings, content)
		code, _, stderr := runStdin(t, "", "hook", "install", "--claude-code", dir)
		if (code == 0) != ok {
			t.Errorf("%q: exit %d %s", content, code, stderr)
		}
		if b, _ := os.ReadFile(settings); !ok && string(b) != content {
			t.Errorf("%q: refused file was changed to %q", content, b)
		}
	}
}

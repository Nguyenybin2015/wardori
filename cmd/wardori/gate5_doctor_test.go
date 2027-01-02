package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/tools"
)

// doctorFixture has one required and one optional scanner, the required one
// installed, and the Claude Code hooks installed in the returned directory.
func doctorFixture(t *testing.T) (dir, toolPath string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	home := t.TempDir()
	t.Setenv("WARDORI_HOME", home)
	sum := sha256.Sum256([]byte("program"))
	asset := map[string]tools.Asset{runtime.GOOS + "/" + runtime.GOARCH: {URL: "https://example.invalid/demo", SHA256: hex.EncodeToString(sum[:])}}
	was := doctorTools
	doctorTools = func() []tools.Tool {
		return []tools.Tool{{Name: "demo", Version: "1", Assets: asset}, {Name: "extra", Version: "1", Optional: true, Assets: asset}}
	}
	t.Cleanup(func() { doctorTools = was })
	name := "demo"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	toolPath = filepath.Join(home, "tools", "demo-1", name)
	writeFile(t, toolPath, "program")
	if err := os.Chmod(toolPath, 0o755); err != nil {
		t.Fatal(err)
	}
	// The Stop hook finds wardori on PATH.
	bin := t.TempDir()
	if err := os.Symlink(resolvedSelfExe(), filepath.Join(bin, "wardori")); err != nil {
		t.Skip("needs symlinks:", err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir = t.TempDir()
	if code, _, stderr := runStdin(t, "", "hook", "install", "--claude-code", dir); code != 0 {
		t.Fatal(stderr)
	}
	return dir, toolPath
}

func TestDoctorHealthy(t *testing.T) {
	dir, _ := doctorFixture(t)
	code, stdout, stderr := runStdin(t, "", "doctor", dir)
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{versionString(), resolvedSelfExe(), "demo 1", "SHA-256 verified", "PreToolUse", "extra 1", "healthy"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "FAIL") {
		t.Error(stdout)
	}
}

func TestDoctorWithoutHookWarns(t *testing.T) {
	dir, _ := doctorFixture(t)
	if code, _, stderr := runStdin(t, "", "hook", "uninstall", "--claude-code", dir); code != 0 {
		t.Fatal(stderr)
	}
	code, stdout, stderr := runStdin(t, "", "doctor", dir)
	if code != 0 || !strings.Contains(stdout, "warn") || !strings.Contains(stdout, "wardori hook install --claude-code") {
		t.Errorf("exit %d\n%s%s", code, stdout, stderr)
	}
}

func TestDoctorDegraded(t *testing.T) {
	edit := func(old, new string) func(*testing.T, string, string) {
		return func(t *testing.T, dir, _ string) {
			p := filepath.Join(dir, ".claude", "settings.json")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), old) {
				t.Fatalf("%q not in %s", old, b)
			}
			writeFile(t, p, strings.Replace(string(b), old, new, 1))
		}
	}
	exe := gitBashPath(resolvedSelfExe())
	const reinstall = "wardori hook install --claude-code"
	for name, c := range map[string]struct {
		damage    func(t *testing.T, dir, tool string)
		want, fix string
	}{
		"missing tool": {func(t *testing.T, _, tool string) {
			if err := os.Remove(tool); err != nil {
				t.Fatal(err)
			}
		}, "not installed", "wardori tools install"},
		"tampered tool": {func(t *testing.T, _, tool string) { writeFile(t, tool, "other") }, "integrity", "wardori tools install"},
		"tampered optional tool": {func(t *testing.T, _, tool string) {
			writeFile(t, strings.ReplaceAll(tool, "demo", "extra"), "other")
		}, "integrity", "wardori tools install --all"},
		"not on PATH":     {func(t *testing.T, _, _ string) { t.Setenv("PATH", t.TempDir()) }, "not on PATH", "fix:"},
		"broken JSON":     {func(t *testing.T, dir, _ string) { writeFile(t, filepath.Join(dir, ".claude", "settings.json"), "{") }, "settings.json", "fix:"},
		"not fail-closed": {edit(`"onFailure": "block"`, `"onFailure": "continue"`), "onFailure", reinstall},
		"wrong matcher":   {edit(`"Bash|PowerShell"`, `"Edit"`), "matcher", reinstall},
		"binary gone":     {edit(exe, "/nonexistent/wardori"), "/nonexistent/wardori", reinstall},
		"relative binary": {edit("'"+exe+"'", "'wardori'"), "absolute", reinstall},
		"exit swallowed":  {edit("|| exit 2", "|| exit 0"), "command", reinstall},
		"all hooks off":   {edit(`"hooks": {`, `"disableAllHooks": true, "hooks": {`), "disableAllHooks", "fix:"},
		"off locally": {func(t *testing.T, dir, _ string) {
			writeFile(t, filepath.Join(dir, ".claude", "settings.local.json"), `{"disableAllHooks":true}`)
		}, "disableAllHooks", "fix:"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, tool := doctorFixture(t)
			c.damage(t, dir, tool)
			code, stdout, stderr := runStdin(t, "", "doctor", dir)
			if code != 2 || !strings.Contains(stdout, "FAIL") || !strings.Contains(stdout, c.want) || !strings.Contains(stdout, c.fix) {
				t.Errorf("exit %d\n%s%s", code, stdout, stderr)
			}
		})
	}
}

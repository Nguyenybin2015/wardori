package fix

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestMoveFileCrossDeviceFallback(t *testing.T) {
	orig := renameFile
	t.Cleanup(func() { renameFile = orig })
	renameFile = func(_, _ string) error {
		return &os.LinkError{Op: "rename", Err: syscall.EXDEV}
	}

	t.Run("same_directory", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "src.tmp")
		dst := filepath.Join(dir, "dst.txt")
		if err := os.WriteFile(src, []byte("new-content"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("old-content"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := moveFile(src, dst, 0o640); err != nil {
			t.Fatalf("moveFile failed: %v", err)
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != "new-content" {
			t.Fatalf("dst = %q, err = %v; want new-content", got, err)
		}
		if _, err := os.Lstat(src); !os.IsNotExist(err) {
			t.Errorf("src still exists after moveFile: err=%v", err)
		}
	})

	t.Run("different_directories", func(t *testing.T) {
		srcDir := t.TempDir()
		dstDir := t.TempDir()
		src := filepath.Join(srcDir, "staged.bin")
		dst := filepath.Join(dstDir, "target.json")
		if err := os.WriteFile(src, []byte(`{"ok":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeFileAtomic(dst, []byte(`{"v":1}`), 0o600); err != nil {
			t.Fatalf("writeFileAtomic under EXDEV failed: %v", err)
		}
		if got, err := os.ReadFile(dst); err != nil || string(got) != `{"v":1}` {
			t.Fatalf("dst = %q, err = %v", got, err)
		}
		if err := moveFile(src, dst, 0o600); err != nil {
			t.Fatalf("moveFile across dirs failed: %v", err)
		}
		if got, err := os.ReadFile(dst); err != nil || string(got) != `{"ok":true}` {
			t.Fatalf("dst = %q, err = %v; want {\"ok\":true}", got, err)
		}
		if _, err := os.Lstat(src); !os.IsNotExist(err) {
			t.Errorf("src still exists after cross-dir moveFile: err=%v", err)
		}
	})
}

func TestRemoveAllReadOnlyFilesAndDirs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ro-tree")
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(sub, "locked.txt")
	if err := os.WriteFile(file, []byte("data"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := removeAll(dir); err != nil {
		t.Fatalf("removeAll failed on read-only tree: %v", err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Errorf("dir still exists after removeAll: err=%v", err)
	}
}

func TestResolveToolPathWindowsShims(t *testing.T) {
	available := map[string]string{
		"npm":      `C:\Program Files\nodejs\npm`,
		"npm.cmd":  `C:\Program Files\nodejs\npm.cmd`,
		"pnpm.cmd": `C:\tools\pnpm.cmd`,
		"yarn.bat": `C:\tools\yarn.bat`,
		"go.exe":   `C:\Go\bin\go.exe`,
		"uv.exe":   `C:\tools\uv.exe`,
		"poetry":   `C:\tools\poetry`,
	}
	lookup := func(name string) (string, error) {
		if p, ok := available[name]; ok {
			return p, nil
		}
		return "", errors.New("not found")
	}

	for name, want := range map[string]string{
		"npm":    `C:\Program Files\nodejs\npm.cmd`,
		"pnpm":   `C:\tools\pnpm.cmd`,
		"yarn":   `C:\tools\yarn.bat`,
		"go":     `C:\Go\bin\go.exe`,
		"uv":     `C:\tools\uv.exe`,
		"poetry": `C:\tools\poetry`,
	} {
		got, err := resolveToolPath("windows", name, lookup)
		if err != nil || got != want {
			t.Errorf("resolveToolPath(windows, %q) = (%q, %v), want (%q, nil)", name, got, err, want)
		}
	}

	if _, err := resolveToolPath("windows", "missing", lookup); err == nil {
		t.Errorf("expected error for missing tool")
	}
	if got, err := resolveToolPath("linux", "npm", lookup); err != nil || got != `C:\Program Files\nodejs\npm` {
		t.Errorf("resolveToolPath(linux, npm) = (%q, %v)", got, err)
	}
}

func TestVerifyShellSpec(t *testing.T) {
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}

	prog, args := verifyShellSpec("linux", "go test ./...", env(nil))
	if prog != "/bin/sh" || !slices.Equal(args, []string{"-c", "go test ./..."}) {
		t.Errorf("linux spec = (%q, %v)", prog, args)
	}

	prog, args = verifyShellSpec("windows", "go test ./...", env(nil))
	if prog != "cmd.exe" || !slices.Equal(args, []string{"/D", "/S", "/C", "go test ./..."}) {
		t.Errorf("windows default spec = (%q, %v)", prog, args)
	}

	prog, args = verifyShellSpec("windows", "go test ./...", env(map[string]string{"COMSPEC": `C:\Windows\System32\cmd.exe`}))
	if prog != `C:\Windows\System32\cmd.exe` || !slices.Equal(args, []string{"/D", "/S", "/C", "go test ./..."}) {
		t.Errorf("windows COMSPEC spec = (%q, %v)", prog, args)
	}

	prog, args = verifyShellSpec("windows", "npm test", env(map[string]string{"WARDORI_SHELL": "powershell"}))
	if prog != "powershell.exe" || !slices.Equal(args, []string{"-NoProfile", "-NonInteractive", "-Command", "npm test"}) {
		t.Errorf("windows powershell spec = (%q, %v)", prog, args)
	}

	prog, args = verifyShellSpec("windows", "npm test", env(map[string]string{"WARDORI_SHELL": "pwsh"}))
	if prog != "pwsh.exe" || !slices.Equal(args, []string{"-NoProfile", "-NonInteractive", "-Command", "npm test"}) {
		t.Errorf("windows pwsh spec = (%q, %v)", prog, args)
	}
}

func TestVenvAndSanitizedEnvWindows(t *testing.T) {
	if got := venvBinDir("venv", "windows"); got != filepath.Join("venv", "Scripts") {
		t.Errorf("venvBinDir(windows) = %q", got)
	}
	if got := venvPythonPath("venv", "windows"); got != filepath.Join("venv", "Scripts", "python.exe") {
		t.Errorf("venvPythonPath(windows) = %q", got)
	}
	if got := venvBinDir("venv", "linux"); got != filepath.Join("venv", "bin") {
		t.Errorf("venvBinDir(linux) = %q", got)
	}
	if got := venvPythonPath("venv", "linux"); got != filepath.Join("venv", "bin", "python") {
		t.Errorf("venvPythonPath(linux) = %q", got)
	}

	winPy := findPython("windows", func(name string) (string, error) {
		if name == "python" {
			return `C:\Python312\python.exe`, nil
		}
		return "", errors.New("not found")
	})
	if winPy != "python" {
		t.Errorf("findPython(windows) = %q, want python", winPy)
	}

	t.Setenv("Path", `C:\old`)
	env := sanitizedEnv([]string{`PATH=C:\new`})
	count := 0
	for _, kv := range env {
		if strings.HasPrefix(strings.ToUpper(kv), "PATH=") {
			count++
			if kv != `PATH=C:\new` {
				t.Errorf("unexpected PATH entry %q", kv)
			}
		}
	}
	if count != 1 {
		t.Errorf("expected 1 deduplicated PATH entry, got %d (%v)", count, env)
	}
}

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/tools"
)

// A cloned repository can contain the files of a bare repository, whose config
// names a command. Git runs it for whoever works in that directory.
func TestVerifyRunsNoCommandOfEmbeddedRepository(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the command is written for a POSIX shell")
	}
	dir, mark := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	for _, d := range []string{"objects", "refs"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for file, data := range map[string]string{
		"HEAD":   "ref: refs/heads/main\n",
		"config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch " + mark + "; false\"\n",
		"a.py":   "x = 1\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if exec.Command("git", "-C", dir, "status").Run(); !exists(mark) {
		t.Skip("this git does not run the command, so there is nothing to test")
	}
	if err := os.Remove(mark); err != nil {
		t.Fatal(err)
	}

	if _, err := gitChangedFiles(t.Context(), dir, "", false); err == nil {
		t.Error("the embedded repository was used, want an error")
	}
	gitInfo(t.Context(), dir)
	if _, _, err := tools.Find("gitleaks"); err == nil {
		code, stdout, _, err := runCLI(t, "scan", dir, "--only", "secret", "--offline", "--with", historyName)
		if code != exitError || !strings.Contains(fmt.Sprint(stdout, err), "bare git repository") {
			t.Errorf("scan of the history: exit code %d, %v\n%s", code, err, stdout)
		}
	}
	if exists(mark) {
		t.Error("a command from the scanned repository was run")
	}
}

func exists(name string) bool { _, err := os.Stat(name); return err == nil }

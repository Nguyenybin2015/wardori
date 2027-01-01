package tools

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// pinnedFixture installs the "demo" tool by hand and puts another demo on PATH.
func pinnedFixture(t *testing.T) (tool Tool, onPath string) {
	t.Helper()
	t.Setenv("WARDORI_HOME", t.TempDir())
	t.Setenv("WARDORI_STRICT_TOOLS", "")
	tool = demoTool("https://example.invalid/demo", sumOf([]byte("program")))
	bin := t.TempDir()
	onPath = filepath.Join(bin, binaryName("demo", runtime.GOOS))
	writeBin(t, onPath, "unpinned")
	t.Setenv("PATH", bin)
	return tool, onPath
}

func writeBin(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestFindVerifiesTheManagedBinary(t *testing.T) {
	tool, _ := pinnedFixture(t)
	writeBin(t, tool.path(), "program")
	if p, pinned, err := find([]Tool{tool}, "demo"); err != nil || !pinned || p != tool.path() {
		t.Fatalf("intact: %q %v %v", p, pinned, err)
	}
	writeBin(t, tool.path(), "tampered")
	if p, _, err := find([]Tool{tool}, "demo"); !errors.Is(err, ErrIntegrity) || p != "" {
		t.Errorf("tampered: %q %v, want ErrIntegrity and no PATH fallback", p, err)
	}
}

func TestFindDoesNotReplaceADamagedInstallFromPATH(t *testing.T) {
	tool, _ := pinnedFixture(t)
	if err := os.MkdirAll(filepath.Dir(tool.path()), 0o755); err != nil {
		t.Fatal(err)
	}
	if p, _, err := find([]Tool{tool}, "demo"); !errors.Is(err, ErrIntegrity) || p != "" {
		t.Errorf("binary removed: %q %v", p, err)
	}
}

func TestFindFallsBackToPATHOnlyWhenNothingIsManagedAndNotStrict(t *testing.T) {
	tool, onPath := pinnedFixture(t)
	if p, pinned, err := find([]Tool{tool}, "demo"); err != nil || pinned || p != onPath {
		t.Fatalf("never installed: %q %v %v", p, pinned, err)
	}
	t.Setenv("WARDORI_STRICT_TOOLS", "1")
	if p, _, err := find([]Tool{tool}, "demo"); !errors.Is(err, ErrUnpinned) || p != "" {
		t.Errorf("strict: %q %v, want ErrUnpinned", p, err)
	}
}

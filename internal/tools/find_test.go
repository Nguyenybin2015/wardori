package tools

import (
	"context"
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

func TestFindDoesNotReplaceADeletedInstallFromPATH(t *testing.T) {
	url, _ := served(t, []byte("program"))
	t.Setenv("WARDORI_HOME", t.TempDir())
	t.Setenv("WARDORI_STRICT_TOOLS", "")
	tool := demoTool(url+"/demo", sumOf([]byte("program")))
	bin := t.TempDir()
	writeBin(t, filepath.Join(bin, binaryName("demo", runtime.GOOS)), "unpinned")
	t.Setenv("PATH", bin)

	// The second round is an install that finds the files already there,
	// as after an upgrade from a version that kept no record.
	for _, round := range []string{"downloaded", "already there"} {
		if round == "already there" {
			writeBin(t, tool.path(), "program")
		}
		if err := Install(context.Background(), tool); err != nil {
			t.Fatal(round, err)
		}
		if err := os.RemoveAll(filepath.Dir(tool.path())); err != nil {
			t.Fatal(err)
		}
		if p, _, err := find([]Tool{tool}, "demo"); !errors.Is(err, ErrIntegrity) || p != "" {
			t.Errorf("%s, version directory deleted: %q %v, want ErrIntegrity", round, p, err)
		}
		if err := Verify(tool); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s, Verify: %v, want ErrIntegrity", round, err)
		}
		// A new pinned version does not make the scanner one that was never here.
		next := tool
		next.Version = "2"
		if p, _, err := find([]Tool{next}, "demo"); !errors.Is(err, ErrIntegrity) || p != "" {
			t.Errorf("%s, next version: %q %v, want ErrIntegrity", round, p, err)
		}
		if err := os.RemoveAll(Dir()); err != nil {
			t.Fatal(err)
		}
	}
}

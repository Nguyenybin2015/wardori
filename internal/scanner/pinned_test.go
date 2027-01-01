package scanner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

// A changed managed binary must not run, and the one on PATH must not replace it.
func TestRunRejectsATamperedManagedBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	t.Setenv("WARDORI_HOME", t.TempDir())
	var version string
	for _, tool := range tools.All() {
		if tool.Name == "gitleaks" {
			version = tool.Version
		}
	}
	ran := filepath.Join(t.TempDir(), "ran")
	script := []byte("#!/bin/sh\necho x >>'" + ran + "'\necho 1.0.0\n")
	managed := filepath.Join(tools.Dir(), "gitleaks-"+version, "gitleaks")
	onPath := filepath.Join(t.TempDir(), "gitleaks")
	for _, p := range []string{managed, onPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, script, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", filepath.Dir(onPath)+":/usr/bin:/bin")
	res := Run(context.Background(), Options{Target: t.TempDir(), TargetType: TargetDirectory,
		Kinds: map[model.Kind]bool{model.KindSecret: true}})
	if len(res) != 1 || res[0].Run.Status != statusError || !strings.Contains(res[0].Run.Error, "integrity") {
		t.Errorf("result: %+v", res)
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Error("an unverified binary was executed")
	}
}

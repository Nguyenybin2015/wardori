package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Files marked as binary are not shown by git, unless their attributes are not read.
func TestHistoryIgnoresAttributesOfTheRepository(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	g.commit("2026-01-01", map[string]string{".gitattributes": "*.py -diff\n*.env binary\n"})
	c := g.commit("2026-01-02", map[string]string{"a.py": line(newPAT(t)), "b.env": line(newPAT(t))})
	g.commit("2026-01-03", map[string]string{"a.py": "", "b.env": ""})
	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" a.py "+c, historyName+" b.env "+c)
}

// A subdirectory whose name has characters of patterns, and files with other letters.
func TestHistoryUnusualNames(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	c := g.commit("2026-01-01", map[string]string{"a [b]+/tên khóa.py": line(newPAT(t)), "a [b]+/node_modules/x.py": line(newPAT(t))})
	g.commit("2026-01-02", map[string]string{"a [b]+/tên khóa.py": "", "a [b]+/node_modules/x.py": "", "a [b]+/keep.txt": "x"})
	r := scanSecrets(t, g.dir+"/a [b]+", true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" tên khóa.py "+c)
}

// The attributes of the clone and of the user hide nothing either.
func TestHistoryIgnoresAttributesOfTheClone(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	c := g.commit("2026-01-01", map[string]string{"a.py": line(newPAT(t)), "b.env": line(newPAT(t))})
	g.commit("2026-01-02", map[string]string{"a.py": "", "b.env": ""})
	attributes := filepath.Join(t.TempDir(), "attributes")
	for file, text := range map[string]string{attributes: "*.py -diff\n", filepath.Join(g.dir, ".git", "info", "attributes"): "*.env binary\n"} {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	g.git("config", "core.attributesFile", attributes)
	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" a.py "+c, historyName+" b.env "+c)
}

// Without the secrets of the current code nobody knows which ones are gone from it.
func TestHistoryNeedsTheCurrentCode(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	g.commit("2026-01-01", map[string]string{"a.py": line(newPAT(t)), ".gitleaksignore": strings.Repeat("#\n", 1<<20)})
	r := scanSecrets(t, g.dir, true)
	wantPlaces(t, r)
	if run := historyRun(t, r); run.Status != "error" || run.Error == "" {
		t.Errorf("run: status %q, error %q, want an error", run.Status, run.Error)
	}
}

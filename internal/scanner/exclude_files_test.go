package scanner

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestFileGlobs(t *testing.T) {
	dir := writeTree(t, map[string]string{"next.js/a.ts": "", ".venv/x.rb/y": "", "src/a.js": "", "src/a_test.go": ""})
	got := fileGlobs(dir, []string{"**/*_test.go", "**/*.js", "gen/**", "src/*.ts", "a{b}.py", "x[1].py", "??.py", "src/a.js ", "**/*.rb"})
	if want := []string{"**/*_test.go", "src/*.ts", "**/*.rb"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// An excluded file is not read, so it cannot pass data to code that is not
// excluded, and a pattern for files hides no directory.
func TestExcludedFilesAreNotScanned(t *testing.T) {
	need(t, "opengrep")
	const evil = "import subprocess\nfrom flask import request\ndef f(): subprocess.run(request.args['c'], shell=True)\n"
	dir := writeTree(t, map[string]string{
		"sink.py":        "import subprocess\ndef run(c): return subprocess.check_output(c, shell=True)\n",
		"gen_a.py":       "from flask import request\nfrom sink import run\ndef a(): return run(request.args['d'])\n",
		"pkg/gen_b.py":   evil,
		"pkg/app.py":     evil,
		"lib.x.py/in.py": evil,
	})
	for _, c := range []struct {
		exclude, want []string
	}{
		{nil, []string{"lib.x.py/in.py", "pkg/app.py", "pkg/gen_b.py", "sink.py"}},
		{[]string{"**/gen_*.py", "**/*.x.py"}, []string{"lib.x.py/in.py", "pkg/app.py"}},
	} {
		r := Run(context.Background(), Options{Target: dir, TargetType: TargetDirectory, Kinds: only(model.KindCode), Exclude: c.exclude})[0]
		if r.Run.Status != "ok" {
			t.Fatalf("%+v", r.Run)
		}
		var got []string
		for _, f := range r.Findings {
			got = append(got, f.Location.File)
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("exclude %q: found in %q, want %q", c.exclude, got, c.want)
		}
	}
}

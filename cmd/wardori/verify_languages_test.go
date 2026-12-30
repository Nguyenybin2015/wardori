package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/rules"
)

func TestVerifyLanguages(t *testing.T) {
	for _, tc := range []struct{ files, want []string }{
		{[]string{"a/b.go", "README.md"}, []string{"go"}},
		{[]string{"a.tsx", "b.PY", "c.mjs"}, []string{"javascript", "python"}},
		{[]string{"web/tsconfig.base.json"}, []string{"javascript"}},
		{[]string{"go.mod", "Dockerfile", "deploy/k8s.yaml"}, []string{"go"}},
		{[]string{"a.go", "bin/tool"}, nil}, // it may be Python
		{[]string{"a.go", "k8s/tool"}, nil},
		{[]string{"a.go", "data.json"}, nil},
		{[]string{"README.md"}, nil},
	} {
		if got := verifyLanguages(tc.files); !slices.Equal(got, tc.want) {
			t.Errorf("%q: %q, want %q", tc.files, got, tc.want)
		}
	}
	for _, l := range codeLanguages {
		dir, err := rules.Materialize(t.TempDir(), l)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadDir(dir); len(got) != 1 || got[0].Name() != l {
			t.Errorf("%s: rules for %v", l, got)
		}
	}
	if _, err := rules.Materialize(t.TempDir(), "cobol"); err == nil {
		t.Error("no error for a language without rules")
	}
}

func TestGitChangedFilesGone(t *testing.T) {
	dir := initTestGitRepo(t)
	writeFile(t, filepath.Join(dir, "gone.py"), "x = 1\n")
	writeFile(t, filepath.Join(dir, "again.py"), "x = 1\n")
	writeFile(t, filepath.Join(dir, "kept.py"), "x = 1\n")
	writeFile(t, filepath.Join(dir, "old.rb"), "a line that is long enough to recognise the file\n")
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "more")
	runGit(t, dir, "rm", "-q", "gone.py")
	runGit(t, dir, "mv", "old.rb", "new.rb")
	runGit(t, dir, "rm", "-q", "again.py")
	writeFile(t, filepath.Join(dir, "again.py"), "y = 1\n") // not in the index, but there
	runGit(t, dir, "rm", "-q", "--cached", "kept.py")
	c, err := gitChangedFiles(t.Context(), dir, "", false)
	if err != nil || !slices.Equal(c.Files, []string{"new.rb", "again.py", "kept.py"}) || !slices.Equal(c.Gone, []string{"gone.py", "old.rb"}) {
		t.Errorf("files %q, gone %q, %v", c.Files, c.Gone, err)
	}
}

package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestIsTestPath(t *testing.T) {
	for file, want := range map[string]bool{
		"pkg/a_test.go": true, "tests/app.py": true, "a/testdata/x.yaml": true, "src/x.spec.ts": true, "src/__tests__/x.js": true,
		"test_app.py": true, "conftest.py": true,
		"pkg/a.go": false, "contest/app.py": false, "latest/x.go": false, "src/testing.ts": false, "integration/app.go": false,
		"src/spec/x.ts": false, "attest.py": false, "test": false, "Tests/app.py": false,
	} {
		if got := IsTestPath(file); got != want {
			t.Errorf("IsTestPath(%q) = %t", file, got)
		}
	}
}

// A finding in shipped code belongs to the tests only if it is gone without them.
func TestFlowsFromTests(t *testing.T) {
	need(t, "opengrep")
	dir := t.TempDir()
	for name, src := range map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n",
		"only.go": `package app

import "os"

func onlyTests(name string) { os.ReadFile("/data/" + name) }
`,
		"both.go": `package app

import (
	"net/http"
	"os"
)

func both(name string) { os.ReadFile("/data/" + name) }

func handler(w http.ResponseWriter, r *http.Request) { both(r.FormValue("name")) }
`,
		// Another rule, so that more than one needs the second scan.
		"cmd.go": `package app

import (
	"net/http"
	"os/exec"
)

func command(name string) { exec.Command("sh", "-c", name).Run() }

func handler2(w http.ResponseWriter, r *http.Request) { command(r.FormValue("name")) }
`,
		"app_test.go": `package app

import (
	"net/http"
	"os"
)

func fake(w http.ResponseWriter, r *http.Request) {
	onlyTests(r.FormValue("name"))
	both(r.FormValue("name"))
	command(r.FormValue("name"))
	os.ReadFile("/data/" + r.FormValue("name"))
}
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]bool{}
	for _, r := range Run(context.Background(), Options{Target: dir, TargetType: TargetDirectory, Kinds: only(model.KindCode)}) {
		if r.Run.Status != "ok" {
			t.Fatalf("%+v", r.Run)
		}
		for _, f := range r.Findings {
			got[f.Location.File] = f.Test
		}
	}
	// The engine marks app_test.go by its path.
	if len(got) != 4 || !got["only.go"] || got["both.go"] || got["cmd.go"] || got["app_test.go"] {
		t.Errorf("file -> needs tests: %v", got)
	}
}

func TestOnlyRules(t *testing.T) {
	need(t, "opengrep")
	dir := t.TempDir()
	src := "import subprocess, hashlib\nfrom flask import request\ndef f():\n    hashlib.md5(b'x')\n    subprocess.run(request.args['c'], shell=True)\n"
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rules  []string
		status string
		found  int
	}{
		{[]string{"wdr-py-command-injection"}, "ok", 1},
		{[]string{"wdr-py-sql-injection"}, "ok", 0},
		{[]string{"no-such-rule"}, "error", 0}, // never clean without a check
	} {
		r := Run(context.Background(), Options{Target: dir, TargetType: TargetDirectory, Kinds: only(model.KindCode), Rules: c.rules})[0]
		if r.Run.Status != c.status || len(r.Findings) != c.found {
			t.Errorf("%v: status %s, %d findings; want %s, %d (%s)", c.rules, r.Run.Status, len(r.Findings), c.status, c.found, r.Run.Error)
		}
	}
}

package fix

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// npmRegistry serves demo 1.0.0 and 1.0.1. Each version exports its number.
func npmRegistry(t *testing.T) string {
	t.Helper()
	tarballs := map[string][]byte{}
	for _, v := range []string{"1.0.0", "1.0.1"} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for name, data := range map[string]string{
			"package/package.json": `{"name":"demo","version":"` + v + `"}`,
			"package/index.js":     `module.exports = "` + v + `"`,
		} {
			_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))})
			_, _ = tw.Write([]byte(data))
		}
		_, _ = tw.Close(), gz.Close()
		tarballs["/demo-"+v+".tgz"] = buf.Bytes()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if data, ok := tarballs[r.URL.Path]; ok {
			_, _ = w.Write(data)
			return
		}
		if r.URL.Path != "/demo" {
			http.NotFound(w, r)
			return
		}
		versions := map[string]any{}
		for _, v := range []string{"1.0.0", "1.0.1"} {
			sum := sha512.Sum512(tarballs["/demo-"+v+".tgz"])
			versions[v] = map[string]any{"name": "demo", "version": v, "dist": map[string]string{
				"tarball":   "http://" + r.Host + "/demo-" + v + ".tgz",
				"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
			}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "demo", "dist-tags": map[string]string{"latest": "1.0.1"}, "versions": versions})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// The test must see the new version although the old one is installed.
func TestApplyVerifiedTestsUpgradedNPMPackage(t *testing.T) {
	if _, err := exec.LookPath("npm"); err != nil {
		t.Skip("npm is not installed")
	}
	t.Setenv("NPM_CONFIG_REGISTRY", npmRegistry(t))
	t.Setenv("NPM_CONFIG_CACHE", t.TempDir())
	dir := t.TempDir()
	write(t, dir, map[string]string{"package.json": `{"name":"app","version":"1.0.0","dependencies":{"demo":"1.0.0"}}`})
	if _, err := run(context.Background(), dir, nil, "npm", "install", "--no-audit", "--no-fund"); err != nil {
		t.Fatal(err)
	}
	lock := read(t, dir, "package-lock.json")
	plan := Plan{Upgrades: []Upgrade{{Ecosystem: "npm", Name: "demo", From: "1.0.0", To: "1.0.1", File: "package-lock.json", Direct: true}}}
	check := func(v string) string {
		return fmt.Sprintf(`touch junk; node -e 'if (require("demo") !== %q) throw "tested " + require("demo")'`, v)
	}

	var ve *VerifyError
	if changed, err := ApplyVerified(context.Background(), dir, plan, check("1.0.0")); !errors.As(err, &ve) || len(changed) != 0 {
		t.Fatalf("a test that needs the old version passed: %v, %v", changed, err)
	}
	if read(t, dir, "package-lock.json") != lock {
		t.Error("lockfile changed although the test failed")
	}
	if _, err := ApplyVerified(context.Background(), dir, plan, check("1.0.1")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, dir, "package-lock.json"), "demo-1.0.1.tgz") {
		t.Error("lockfile was not upgraded")
	}
	if exists(dir, "junk") {
		t.Error("the test ran in the project itself")
	}
}

func TestApplyVerifiedInstallFailure(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte("#!/bin/sh\necho no venv >&2; exit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir := t.TempDir()
	write(t, dir, map[string]string{"requirements.txt": "a==1.0\n"})
	plan := Plan{Upgrades: []Upgrade{{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements.txt"}}}
	changed, err := ApplyVerified(context.Background(), dir, plan, "true")
	var ve *VerifyError
	if !errors.As(err, &ve) || len(changed) != 0 || read(t, dir, "requirements.txt") != "a==1.0\n" {
		t.Errorf("changed = %v, err = %v", changed, err)
	}
}

func TestApplyVerifiedInstallsRequirements(t *testing.T) {
	log := fakePython(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{"requirements.txt": "b==1.0\n", "requirements-dev.txt": "a==1.0\n"})
	plan := Plan{Upgrades: []Upgrade{{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements-dev.txt"}}}
	if _, err := ApplyVerified(context.Background(), dir, plan, `test -n "$VIRTUAL_ENV"`); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(data), "/requirements.txt -r ") || !strings.Contains(string(data), "/requirements-dev.txt") {
		t.Errorf("pip arguments = %q, %v", data, err)
	}
}

func TestApplyVerifiedKeepsConcurrentEdit(t *testing.T) {
	fakePython(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{"requirements.txt": "a==1.0\n"})
	plan := Plan{Upgrades: []Upgrade{{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements.txt"}}}
	_, err := ApplyVerified(context.Background(), dir, plan, "echo edited > '"+filepath.Join(dir, "requirements.txt")+"'")
	if err == nil || read(t, dir, "requirements.txt") != "edited\n" {
		t.Errorf("err = %v, file = %q", err, read(t, dir, "requirements.txt"))
	}
}

func TestCopyProject(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "copy")
	write(t, src, map[string]string{
		"main.js": "x", "web/node_modules/a/i.js": "old", "tools/node_modules/b/i.js": "keep",
		".venv/pyvenv.cfg": "", ".git/HEAD": "ref", ".git/objects/ab/cd": "blob",
		"wt/.git": "gitdir: /elsewhere/.git/worktrees/wt\n", "sub/.git": "gitdir: ../.git/modules/sub\n",
	})
	if err := os.Symlink(filepath.Join(src, "main.js"), filepath.Join(src, "link.js")); err != nil {
		t.Fatal(err)
	}
	if err := copyProject(context.Background(), src, dst, t.TempDir(), []string{"web"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"main.js", "tools/node_modules/b/i.js", ".git/HEAD", ".git/objects/info/alternates", "sub/.git"} {
		if !exists(dst, name) {
			t.Errorf("%s is missing", name)
		}
	}
	for _, name := range []string{"web/node_modules", ".venv", ".git/objects/ab", "wt/.git"} {
		if exists(dst, name) {
			t.Errorf("%s was copied", name)
		}
	}
	if got, _ := os.Readlink(filepath.Join(dst, "link.js")); got != filepath.Join(dst, "main.js") {
		t.Errorf("link points to %s", got)
	}
}

package fix

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestBumpPin(t *testing.T) {
	u := Upgrade{Name: "Foo_Bar", From: "1.0", To: "1.2.1"}
	const in = "# foo-bar==1.0\r\nother==1.0\nfoo.bar [x,y] == 1.0.0 ; python_version < \"3.9\"  # keep\r\nfoo-bar==2.0\nfoo-bar==1.0"
	const want = "# foo-bar==1.0\r\nother==1.0\nfoo.bar [x,y] == 1.2.1 ; python_version < \"3.9\"  # keep\r\nfoo-bar==2.0\nfoo-bar==1.2.1"
	if got, err := bumpPin(in, u); err != nil || got != want {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range []string{
		"foo-bar>=1.0\n",
		"foo-bar==1.0,<2\n",
		"foo-bar==1.0 --hash=sha256:aa\n",
		"foo-bar==1.0 \\\n    --hash=sha256:aa\n",
		"--require-hashes\nfoo-bar==1.0\n",
		"foo-bar===1.0\n",
	} {
		if got, err := bumpPin(bad, u); err == nil {
			t.Errorf("%q: want an error, got %q", bad, got)
		}
	}
}

func TestBumpRange(t *testing.T) {
	for in, want := range map[string]string{
		"^1.2.3": "^1.4.0", "~1.2.3": "~1.4.0", ">=1.2.3": ">=1.4.0", "1.2.3": "1.4.0", "=1.2.3": "=1.4.0",
		"1": "^1.4.0", "1.x": "^1.4.0", "1.2": "~1.4.0", "1.2.x": "~1.4.0", "^1.2": "^1.4.0", "*": ">=1.4.0", "1.2.3-rc.1": "1.4.0",
	} {
		if got, _, ok := bumpRange(in, "1.4.0"); !ok || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"latest", ">=1 <2", "1.2.3 || 2.0.0", "npm:x@1.2.3", "file:../x", "git+https://x/y", "workspace:*", "1.2.3 - 1.3.0"} {
		if got, _, ok := bumpRange(bad, "1.4.0"); ok {
			t.Errorf("%q: must be refused, got %q", bad, got)
		}
	}
}

func TestManifestEdits(t *testing.T) {
	direct := Upgrade{Name: "a", From: "1.2.3", To: "1.4.0", Direct: true}
	trans := Upgrade{Name: "@s/b", From: "2.0.0", To: "2.0.1"}
	for name, tc := range map[string]struct{ in, want string }{
		"tabs, order, no final newline": {
			"{\n\t\"z\": 1,\n\t\"devDependencies\": {\n\t\t\"b\": \">=1\",\n\t\t\"a\": \"^1.2.3\"\n\t},\n\t\"name\": \"<x>\"\n}",
			"{\n\t\"z\": 1,\n\t\"devDependencies\": {\n\t\t\"b\": \">=1\",\n\t\t\"a\": \"^1.4.0\"\n\t},\n\t\"name\": \"<x>\",\n\t\"overrides\": {\n\t\t\"@s/b\": \"2.0.1\"\n\t}\n}",
		},
		"existing overrides, crlf": {
			"{\r\n  \"dependencies\": { \"a\": \"1.2.3\" },\r\n  \"overrides\": {\r\n    \"c\": \"1.0.0\"\r\n  }\r\n}\r\n",
			"{\r\n  \"dependencies\": { \"a\": \"1.4.0\" },\r\n  \"overrides\": {\r\n    \"c\": \"1.0.0\",\r\n    \"@s/b\": \"2.0.1\"\r\n  }\r\n}\r\n",
		},
		"override that pins the bad version": {
			"{\n  \"dependencies\": {\"a\": \"~1.2.0\"},\n  \"overrides\": {\"@s/b\": \"2.0.0\"}\n}\n",
			"{\n  \"dependencies\": {\"a\": \"~1.4.0\"},\n  \"overrides\": {\"@s/b\": \"2.0.1\"}\n}\n",
		},
		"empty overrides": {
			"{\n  \"dependencies\": {\"a\": \"1.2.3\"},\n  \"overrides\": {}\n}\n",
			"{\n  \"dependencies\": {\"a\": \"1.4.0\"},\n  \"overrides\": {\n    \"@s/b\": \"2.0.1\"\n  }\n}\n",
		},
		"minified": {
			`{"dependencies":{"a":"1.2.3"}}`,
			`{"dependencies":{"a":"1.4.0"},"overrides":{"@s/b":"2.0.1"}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := &npmProject{files: map[string][]byte{npmManifest: []byte(tc.in)}}
			if edited, err := p.editDirect(direct); err != nil || !edited {
				t.Fatal(edited, err)
			}
			if edited, err := p.editDirect(trans); err != nil || edited {
				t.Fatal(edited, err)
			}
			if err := p.addOverride(trans, true); err != nil {
				t.Fatal(err)
			}
			if got := string(p.files[npmManifest]); got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
	p := &npmProject{files: map[string][]byte{npmManifest: []byte(`{"dependencies":{"a":"^3.0.0"}}`)}}
	if edited, err := p.editDirect(direct); err != nil || edited {
		t.Errorf("a declaration of another release line must be left alone: %v %v", edited, err)
	}
}

func TestFilterNPMRC(t *testing.T) {
	in := "registry=https://r.example/\n@x:registry = https://y.example\ngit=./evil.sh\nnode-options=--require ./evil.js\n" +
		"@z:registry=https://e/${GITHUB_TOKEN}\n//r.example/:_authToken=abc\nignore-scripts=false\nlegacy-peer-deps=true\n"
	want := "registry=https://r.example/\n@x:registry=https://y.example\nlegacy-peer-deps=true\n"
	if got := string(filterNPMRC([]byte(in))); got != want {
		t.Errorf("got %q", got)
	}
}

func TestApplyPartialFailure(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"requirements.txt": "a==1.0\nb>=1.0\n", "app/requirements-dev.txt": "c==1.0\n"})
	up := func(name, file string) Upgrade {
		return Upgrade{Ecosystem: "pypi", Name: name, From: "1.0", To: "1.1", File: file}
	}
	changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
		up("b", "requirements.txt"), up("a", "requirements.txt"), up("c", "app/requirements-dev.txt"),
	}})
	if !slices.Equal(changed, []string{"app/requirements-dev.txt", "requirements.txt"}) {
		t.Errorf("changed %v", changed)
	}
	if failed := Failed(err); len(failed) != 1 || failed[0].Name != "b" || !strings.Contains(err.Error(), "b 1.0 -> 1.1") {
		t.Errorf("failed %v, err %v", failed, err)
	}
	if got := read(t, dir, "requirements.txt"); got != "a==1.1\nb>=1.0\n" {
		t.Errorf("got %q", got)
	}
}

func TestApplyRejectsUnsafeInput(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, map[string]string{"requirements.txt": "a==1.0\n"})
	dir := t.TempDir()
	write(t, dir, map[string]string{"x": ""})
	for link, target := range map[string]string{"requirements.txt": filepath.Join(outside, "requirements.txt"), "sub": outside} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	rel, _ := filepath.Rel(dir, filepath.Join(outside, "requirements.txt"))
	for _, u := range []Upgrade{
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements.txt"},
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "sub/requirements.txt"},
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: filepath.ToSlash(rel)},
		{Ecosystem: "pypi", Name: "a", From: "1.0", To: "0.9", File: "requirements.txt"},
		{Ecosystem: "go", Name: "-exec=evil", From: "1.0.0", To: "1.1.0", File: "go.mod"},
		{Ecosystem: "maven", Name: "a:b", From: "1.0", To: "1.1", File: "pom.xml"},
	} {
		changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{u}})
		if err == nil || len(changed) != 0 || len(Failed(err)) != 1 {
			t.Errorf("%+v: changed %v, err %v", u, changed, err)
		}
	}
	if got := read(t, outside, "requirements.txt"); got != "a==1.0\n" {
		t.Errorf("file outside dir was changed: %q", got)
	}
}

func TestApplyRestoresOnCommandFailure(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\necho broken >go.mod; echo x >go.sum; echo \"boom $GITHUB_TOKEN\" >&2; exit 1\n"
	for _, name := range []string{"npm", "go"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GITHUB_TOKEN", "s3cret")
	files := map[string]string{
		"go.mod":            "module x\n\ngo 1.20\n\nrequire golang.org/x/text v0.3.0\n",
		"package.json":      `{"dependencies":{"a":"1.0.0"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"}}}`,
	}
	dir := t.TempDir()
	write(t, dir, files)
	changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
		{Ecosystem: "go", Name: "golang.org/x/text", From: "v0.3.0", To: "v0.3.8", File: "go.mod"},
		{Ecosystem: "npm", Name: "a", From: "1.0.0", To: "1.0.1", File: "package-lock.json", Direct: true},
	}})
	if len(changed) != 0 || len(Failed(err)) != 2 || !strings.Contains(err.Error(), "boom") {
		t.Errorf("changed %v, err %v", changed, err)
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Error("package manager saw a secret of the environment")
	}
	for name, want := range files {
		if got := read(t, dir, name); got != want {
			t.Errorf("%s not restored: %q", name, got)
		}
	}
	if exists(dir, "go.sum") {
		t.Error("go.sum was left behind")
	}
}

func TestFailedNil(t *testing.T) {
	if Failed(nil) != nil || Failed(errors.New("x")) != nil {
		t.Error("want no upgrades")
	}
}

// The tests below download real packages. Run them with
// WARDORI_NETWORK_TESTS=1 go test ./internal/fix -run Network -v
func needNetwork(t *testing.T, tool string) {
	if os.Getenv("WARDORI_NETWORK_TESTS") == "" {
		t.Skip("set WARDORI_NETWORK_TESTS=1 to run")
	}
	if _, err := exec.LookPath(tool); err != nil {
		t.Skip(err)
	}
}

func sh(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

func TestNetworkNPM(t *testing.T) {
	needNetwork(t, "npm")
	lodash := Upgrade{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "package-lock.json"}
	const async = `"async": "2.6.3"`
	for name, tc := range map[string]struct {
		lockVersion, before, after string // package.json when locking and when fixing
		direct                     bool
		want                       string // in package.json
	}{
		"direct":              {"3", `{"dependencies": {` + async + `, "lodash": "4.17.15"}}`, `{"dependencies": {` + async + `, "lodash": "^4.17.15"}}`, true, `"lodash": "^4.17.21"}`},
		"transitive":          {"3", `{"dependencies": {` + async + `}, "overrides": {"lodash": "4.17.15"}}`, `{"dependencies": {` + async + `}}`, false, `"lodash":"4.17.21"`},
		"transitive, lock v1": {"1", `{"dependencies": {` + async + `}, "overrides": {"lodash": "4.17.15"}}`, `{"dependencies": {` + async + `}}`, false, `"lodash":"4.17.21"`},
		"exact elsewhere":     {"2", `{"dependencies": {"lodash": "4.17.15", "inquirer": "7.0.0"}, "overrides": {"inquirer": {"lodash": "4.17.15"}}}`, `{"dependencies": {"lodash": "4.17.15", "inquirer": "7.0.0"}}`, true, `"lodash": "4.17.21"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, map[string]string{"package.json": tc.before})
			sh(t, dir, "npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--lockfile-version="+tc.lockVersion)
			if !strings.Contains(read(t, dir, "package-lock.json"), "lodash-4.17.15.tgz") {
				t.Fatal("setup did not lock the vulnerable version")
			}
			write(t, dir, map[string]string{"package.json": tc.after})
			u := lodash
			u.Direct = tc.direct
			changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{u}})
			if err != nil || len(changed) != 2 {
				t.Fatal(changed, err)
			}
			manifest, lock := read(t, dir, "package.json"), read(t, dir, "package-lock.json")
			if !strings.Contains(manifest, tc.want) {
				t.Errorf("package.json: %s", manifest)
			}
			if strings.Contains(lock, "lodash-4.17.15.tgz") || !strings.Contains(lock, `"lockfileVersion": `+tc.lockVersion) {
				t.Errorf("lockfile: %s", lock)
			}
			if strings.Contains(lock, "wardori") {
				t.Errorf("staging directory leaked into the lockfile: %s", lock)
			}
			// npm ci refuses a lockfile that does not match package.json.
			sh(t, dir, "npm", "ci", "--ignore-scripts", "--no-audit")
		})
	}
}

// mkdirp pins minimist to exactly the vulnerable version, so changing the
// direct dependency alone leaves a second copy behind.
func TestNetworkNPMPinnedElsewhere(t *testing.T) {
	needNetwork(t, "npm")
	dir := t.TempDir()
	write(t, dir, map[string]string{"package.json": "{\n  \"dependencies\": {\n    \"minimist\": \"0.0.8\",\n    \"mkdirp\": \"0.5.1\"\n  }\n}\n"})
	sh(t, dir, "npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit")
	if _, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
		{Ecosystem: "npm", Name: "minimist", From: "0.0.8", To: "0.2.4", File: "package-lock.json", Direct: true}}}); err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"dependencies\": {\n    \"minimist\": \"0.2.4\",\n    \"mkdirp\": \"0.5.1\"\n  },\n  \"overrides\": {\n    \"minimist\": \"$minimist\"\n  }\n}\n"
	if got := read(t, dir, "package.json"); got != want {
		t.Errorf("got %s", got)
	}
	if strings.Contains(read(t, dir, "package-lock.json"), "minimist-0.0.8.tgz") {
		t.Error("vulnerable copy still locked")
	}
	sh(t, dir, "npm", "ci", "--ignore-scripts", "--no-audit")
}

// Only the vulnerable one of two installed release lines may change.
func TestNetworkNPMTwoVersions(t *testing.T) {
	needNetwork(t, "npm")
	dir := t.TempDir()
	write(t, dir, map[string]string{"package.json": `{"dependencies": {"minimist": "1.2.8", "mkdirp": "0.5.1"}}`})
	sh(t, dir, "npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit")
	if _, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
		{Ecosystem: "npm", Name: "minimist", From: "0.0.8", To: "0.2.4", File: "package-lock.json"}}}); err != nil {
		t.Fatal(err)
	}
	if want, got := `{"dependencies": {"minimist": "1.2.8", "mkdirp": "0.5.1"},"overrides":{"minimist@0.0.8 || 0.2.4":"0.2.4"}}`, read(t, dir, "package.json"); got != want {
		t.Errorf("got %s", got)
	}
	lock := read(t, dir, "package-lock.json")
	if strings.Contains(lock, "minimist-0.0.8.tgz") || !strings.Contains(lock, "minimist-0.2.4.tgz") || !strings.Contains(lock, "minimist-1.2.8.tgz") {
		t.Error(lock)
	}
	sh(t, dir, "npm", "ci", "--ignore-scripts", "--no-audit")
}

func TestNetworkNPMWorkspace(t *testing.T) {
	needNetwork(t, "npm")
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"package.json":            "{\n  \"private\": true,\n  \"workspaces\": [\"packages/*\"]\n}\n",
		"packages/a/package.json": "{\n  \"name\": \"a\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"lodash\": \"4.17.15\"\n  }\n}\n",
	})
	sh(t, dir, "npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit")
	changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
		{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "package-lock.json", Direct: true}}})
	if err != nil || !slices.Equal(changed, []string{"package-lock.json", "packages/a/package.json"}) {
		t.Fatal(changed, err)
	}
	sh(t, dir, "npm", "ci", "--ignore-scripts", "--no-audit")
}

func TestNetworkGo(t *testing.T) {
	needNetwork(t, "go")
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"svc/go.mod":  "module example.com/x\n\ngo 1.20\n\nrequire golang.org/x/text v0.3.5\n",
		"svc/main.go": "package main\n\nimport \"golang.org/x/text/language\"\n\nfunc main() { println(language.English.String()) }\n",
	})
	up := Upgrade{Ecosystem: "go", Name: "golang.org/x/text", From: "v0.3.5", To: "v0.3.8", File: "svc/go.mod", Direct: true}
	changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{up}})
	if err != nil || !slices.Equal(changed, []string{"svc/go.mod", "svc/go.sum"}) {
		t.Fatal(changed, err)
	}
	if mod := read(t, dir, "svc/go.mod"); !strings.Contains(mod, "golang.org/x/text v0.3.8") {
		t.Error(mod)
	}
	sh(t, filepath.Join(dir, "svc"), "go", "build", "-mod=readonly", "-o", os.DevNull, ".")

	mod := read(t, dir, "svc/go.mod")
	up.From, up.To = "v0.3.8", "v0.3.999"
	if changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{up}}); err == nil || len(changed) != 0 {
		t.Errorf("missing version: %v %v", changed, err)
	}
	if read(t, dir, "svc/go.mod") != mod {
		t.Error("go.mod not restored")
	}
}

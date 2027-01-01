package scanner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestCover(t *testing.T) {
	const npm, gem = `{"dependencies":{"lodash":"4.17.4"}}`, "gem 'rails'\n"
	dir := write(t, t.TempDir(), map[string]string{
		"bare/package.json":              npm,
		"tool/package.json":              `{"name":"no dependencies"}`,
		"ok/package.json":                npm,
		"ok/yarn.lock":                   "",
		"mono/package.json":              `{"workspaces":["pkgs/*"]}`,
		"mono/package-lock.json":         "{}",
		"mono/pkgs/a/package.json":       npm,
		"ok/examples/x/package.json":     npm, // the lockfile above does not cover it
		"py/pyproject.toml":              "[project]\ndependencies = [\n  \"django==2.0\",\n]\n",
		"poetry/pyproject.toml":          "[tool.poetry.dependencies]\npython = \"3\"\n",
		"poetry/poetry.lock":             "",
		"lint/pyproject.toml":            "[tool.ruff]\nline-length = 100\n",
		"req/requirements.txt":           "# comment\ndjango==2.0\nflask>=1\n",
		"req2/requirements-dev.txt":      "-r base.txt\ndjango==2.0 ; python_version > '3'\nuvicorn[standard]==0.1 # x\n--index-url https://example.com\n",
		"ruby/Gemfile":                   gem,
		"php/composer.json":              `{"require":{"php":">=8","a/b":"1.0"}}`,
		"phpext/composer.json":           `{"require":{"php":">=8"}}`,
		"rust/Cargo.toml":                "[dependencies]\nserde = \"1\"\n",
		"net/App.csproj":                 `<PackageReference Include="X" Version="1" />`,
		"node_modules/dep/package.json":  npm,
		"vendor/bundle/x/Gemfile":        gem,
		"src/vendor/widget/package.json": npm,
		"skipped/package.json":           npm,
		"skipped/other":                  "",
	})
	c, err := Cover(context.Background(), Options{Target: dir, TargetType: TargetDirectory, Exclude: []string{"skipped/"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bare/package.json", "net/App.csproj", "ok/examples/x/package.json", "php/composer.json", "py/pyproject.toml",
		"req/requirements.txt", "ruby/Gemfile", "rust/Cargo.toml", "src/vendor/widget/package.json"}
	slices.Sort(c.Unlocked)
	if !slices.Equal(c.Unlocked, want) {
		t.Errorf("unlocked\n got %v\nwant %v", c.Unlocked, want)
	}
	if c.Excluded != 2 || len(c.Unreadable) != 0 {
		t.Errorf("%+v", c)
	}
	if run := c.Run(nil); run.Status != statusOK || !strings.Contains(run.Error, "and 6 more") {
		t.Errorf("%+v", run)
	}
	if c, _ := Cover(context.Background(), Options{Target: dir, Kinds: only(model.KindSecret)}); len(c.Unlocked) != 0 {
		t.Errorf("dependencies were not asked for: %v", c.Unlocked)
	}
}

func TestCoverUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX chmod read denial not supported on Windows")
	}
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	dir := write(t, t.TempDir(), map[string]string{"conf.py": "x", "d/x": "", "ignored/x": ""})
	for _, p := range []string{"conf.py", "d", "ignored/x"} {
		if err := os.Chmod(filepath.Join(dir, p), 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "d"), 0o700) })
	c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{"ignored/"}})
	if err != nil || !slices.Equal(c.Unreadable, []string{"conf.py", "d"}) {
		t.Errorf("%+v %v", c, err)
	}
	if run := c.Run([]model.Kind{model.KindSecret}); run.Status != statusError || len(run.Kinds) != 1 {
		t.Errorf("unreadable files must make the scan incomplete: %+v", run)
	}
}

func TestSecretTag(t *testing.T) {
	leak := func(secret string) model.Finding {
		j := testJob(TargetDirectory)
		j.parseGitleaks([]gitleak{{RuleID: "r", File: "/scan/target/a", Match: "key=" + secret, Secret: secret}})
		return j.findings[0]
	}
	a, b := leak("first-secret"), leak("second-secret")
	if a.Location.Snippet != b.Location.Snippet || strings.Contains(a.Location.Snippet, "secret") {
		t.Errorf("%q %q", a.Location.Snippet, b.Location.Snippet)
	}
	if a.SecretTag == b.SecretTag || len(a.SecretTag) != 4 {
		t.Errorf("tags %q %q", a.SecretTag, b.SecretTag)
	}
}

func TestTargetInsideDependencies(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node_modules", "x")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := checkTarget(dir, TargetDirectory); err == nil {
		t.Error("scanners report nothing below node_modules")
	}
}

func TestCover_GoModAndMavenLockfiles(t *testing.T) {
	const pomWithDep = `<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.0</version>
    </dependency>
  </dependencies>
</project>
`
	const pomUnpinned = `<project>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
  </dependencies>
</project>
`
	dir := write(t, t.TempDir(), map[string]string{
		"go-single-unlocked/go.mod":           "module example.com/a\n\ngo 1.24\n\nrequire github.com/pkg/errors v0.9.1\n",
		"go-block-unlocked/go.mod":            "module example.com/b\n\ngo 1.24\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n)\n",
		"go-locked/go.mod":                    "module example.com/c\n\ngo 1.24\n\nrequire github.com/pkg/errors v0.9.1\n",
		"go-locked/go.sum":                    "github.com/pkg/errors v0.9.1 h1:abc=\n",
		"go-stdlib/go.mod":                    "module example.com/std\n\ngo 1.24\n\n// require github.com/fake/dep v1.0.0\nrequire (\n\t// empty\n)\n",
		"go-ws/go.work":                       "go 1.24\n\nuse ./mod\n",
		"go-ws/go.work.sum":                   "github.com/pkg/errors v0.9.1 h1:abc=\n",
		"go-ws/mod/go.mod":                    "module example.com/ws\n\nrequire github.com/pkg/errors v0.9.1\n",
		"maven-unlocked/pom.xml":              pomWithDep,
		"maven-unpinned/pom.xml":              pomUnpinned,
		"maven-locked/pom.xml":                pomWithDep,
		"maven-locked/dependencies-lock.json": `{"dependencies":[]}`,
		"maven-empty/pom.xml":                 "<project><version>2</version></project>\n",
		"maven-commented/pom.xml":             "<project><!-- <dependency><groupId>a</groupId><artifactId>b</artifactId></dependency> --></project>\n",
		"maven-multi/pom.xml":                 "<project><modules><module>sub</module></modules></project>\n",
		"maven-multi/dependencies-lock.json":  `{"dependencies":[]}`,
		"maven-multi/sub/pom.xml":             pomWithDep,
	})

	c, err := Cover(context.Background(), Options{Target: dir, TargetType: TargetDirectory})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(c.Unlocked)
	want := []string{
		"go-block-unlocked/go.mod",
		"go-single-unlocked/go.mod",
		"maven-unlocked/pom.xml",
		"maven-unpinned/pom.xml",
	}
	if !slices.Equal(c.Unlocked, want) {
		t.Errorf("unlocked\n got %v\nwant %v", c.Unlocked, want)
	}
}

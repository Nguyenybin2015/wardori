package fix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func installFakeCLI(t *testing.T, name, script string) string {
	t.Helper()
	bin := t.TempDir()
	path := filepath.Join(bin, name)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return path
}

func TestFilterAvailableToolsFailClosed(t *testing.T) {
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })

	lookPath = func(file string) (string, error) {
		if file == "pnpm" || file == "poetry" {
			return "", errors.New("not found")
		}
		return "/usr/bin/" + file, nil
	}

	in := Plan{
		Upgrades: []Upgrade{
			{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "pnpm-lock.yaml"},
			{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "yarn.lock"},
			{Ecosystem: "pypi", Name: "django", From: "3.2", To: "3.2.13", File: "poetry.lock"},
			{Ecosystem: "pypi", Name: "django", From: "3.2", To: "3.2.13", File: "uv.lock"},
			{Ecosystem: "pypi", Name: "requests", From: "2.28.0", To: "2.31.0", File: "pyproject.toml"},
		},
	}

	got := FilterAvailableTools(in)
	if len(got.Upgrades) != 3 {
		t.Fatalf("expected 3 automatic upgrades (yarn, uv, pyproject), got %+v", got.Upgrades)
	}
	if len(got.Manual) != 2 {
		t.Fatalf("expected 2 manual upgrades (pnpm, poetry), got %+v", got.Manual)
	}
	for _, m := range got.Manual {
		if !strings.Contains(m.Reason, "is not installed on PATH") {
			t.Errorf("manual upgrade %s missing fail-closed reason: %+v", m.File, m)
		}
	}
}

func TestApplyPNPMDirectAndTransitive(t *testing.T) {
	installFakeCLI(t, "pnpm", "#!/bin/sh\necho 'lockfileVersion: 9.0\n# updated by fake pnpm' > pnpm-lock.yaml\n")

	dir := t.TempDir()
	write(t, dir, map[string]string{
		"package.json":   "{\n  \"name\": \"demo\",\n  \"dependencies\": {\n    \"lodash\": \"^4.17.15\"\n  }\n}\n",
		"pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
	})

	changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
		{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "pnpm-lock.yaml", Direct: true},
		{Ecosystem: "npm", Name: "minimist", From: "0.0.8", To: "0.2.4", File: "pnpm-lock.yaml", Direct: false},
	}})
	if err != nil {
		t.Fatalf("Apply pnpm failed: %v", err)
	}
	if !slices.Equal(changed, []string{"package.json", "pnpm-lock.yaml"}) {
		t.Fatalf("changed = %v", changed)
	}
	pkg := read(t, dir, "package.json")
	if !strings.Contains(pkg, `"lodash": "^4.17.21"`) {
		t.Errorf("direct dependency not bumped in package.json: %s", pkg)
	}
	if !strings.Contains(pkg, `"minimist": "0.2.4"`) || !strings.Contains(pkg, `"overrides"`) {
		t.Errorf("transitive override not written to pnpm.overrides: %s", pkg)
	}
	if lock := read(t, dir, "pnpm-lock.yaml"); !strings.Contains(lock, "updated by fake pnpm") {
		t.Errorf("pnpm-lock.yaml not refreshed: %s", lock)
	}
}

func TestApplyYarnClassicAndBerry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		version  string
		wantFlag string
	}{
		{"classic v1", "1.22.22", "--ignore-scripts"},
		{"berry v4", "4.5.0", "--mode=update-lockfile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installFakeCLI(t, "yarn", "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '"+tc.version+"'; exit 0; fi\necho \"# yarn $*\" > yarn.lock\n")

			dir := t.TempDir()
			write(t, dir, map[string]string{
				"package.json": "{\n  \"name\": \"demo\",\n  \"dependencies\": {\n    \"lodash\": \"~4.17.15\"\n  }\n}\n",
				"yarn.lock":    "# initial\n",
			})

			changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
				{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "yarn.lock", Direct: true},
				{Ecosystem: "npm", Name: "minimist", From: "0.0.8", To: "0.2.4", File: "yarn.lock", Direct: false},
			}})
			if err != nil {
				t.Fatalf("Apply yarn failed: %v", err)
			}
			if !slices.Equal(changed, []string{"package.json", "yarn.lock"}) {
				t.Fatalf("changed = %v", changed)
			}
			pkg := read(t, dir, "package.json")
			if !strings.Contains(pkg, `"lodash": "~4.17.21"`) {
				t.Errorf("direct dependency not bumped: %s", pkg)
			}
			if !strings.Contains(pkg, `"resolutions"`) || !strings.Contains(pkg, `"minimist": "0.2.4"`) {
				t.Errorf("transitive resolution not added: %s", pkg)
			}
			lock := read(t, dir, "yarn.lock")
			if !strings.Contains(lock, tc.wantFlag) {
				t.Errorf("yarn.lock missing expected flag %q: %s", tc.wantFlag, lock)
			}
		})
	}
}

func TestApplyMissingCLIFailsClosedWithoutMutation(t *testing.T) {
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(string) (string, error) { return "", errors.New("not found") }

	dir := t.TempDir()
	files := map[string]string{
		"package.json":   `{"dependencies":{"lodash":"4.17.15"}}`,
		"pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
		"pyproject.toml": "[project]\ndependencies = [\"django==3.2\"]\n",
		"poetry.lock":    "[[package]]\nname = \"django\"\nversion = \"3.2\"\n",
	}
	write(t, dir, files)

	changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
		{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "pnpm-lock.yaml", Direct: true},
		{Ecosystem: "pypi", Name: "django", From: "3.2", To: "3.2.13", File: "poetry.lock", Direct: true},
	}})
	if err == nil || len(changed) != 0 || len(Failed(err)) != 2 {
		t.Fatalf("expected fail-closed error for both, got changed=%v err=%v", changed, err)
	}
	for name, want := range files {
		if got := read(t, dir, name); got != want {
			t.Errorf("%s was mutated despite missing CLI: %q", name, got)
		}
	}
}

func TestBumpPyProject(t *testing.T) {
	in := `[project]
name = "demo"
dependencies = [
  "Django>=3.2,<4.0",
  'requests[security]==2.28.0',
]

[tool.poetry.dependencies]
python = "^3.11"
urllib3 = "^1.26.5"
jinja2 = { version = ">=3.0.0", optional = true }
`
	out, err := bumpPyProject(in, Upgrade{Name: "django", From: "3.2", To: "3.2.13"})
	if err != nil {
		t.Fatal(err)
	}
	out, err = bumpPyProject(out, Upgrade{Name: "requests", From: "2.28.0", To: "2.31.0"})
	if err != nil {
		t.Fatal(err)
	}
	out, err = bumpPyProject(out, Upgrade{Name: "urllib3", From: "1.26.5", To: "1.26.19"})
	if err != nil {
		t.Fatal(err)
	}
	out, err = bumpPyProject(out, Upgrade{Name: "jinja2", From: "3.0.0", To: "3.1.4"})
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		`"Django>=3.2.13,<4.0"`,
		`'requests[security]==2.31.0'`,
		`urllib3 = "^1.26.19"`,
		`jinja2 = { version = ">=3.1.4", optional = true }`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in:\n%s", want, out)
		}
	}
}

func TestApplyPoetryAndUV(t *testing.T) {
	t.Run("poetry", func(t *testing.T) {
		installFakeCLI(t, "poetry", "#!/bin/sh\necho \"# poetry $*\" > poetry.lock\n")
		dir := t.TempDir()
		write(t, dir, map[string]string{
			"pyproject.toml": "[tool.poetry.dependencies]\ndjango = \"^3.2\"\n",
			"poetry.lock":    "# old\n",
		})
		changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
			{Ecosystem: "pypi", Name: "django", From: "3.2", To: "3.2.13", File: "poetry.lock", Direct: true},
		}})
		if err != nil {
			t.Fatalf("Apply poetry failed: %v", err)
		}
		if !slices.Equal(changed, []string{"poetry.lock", "pyproject.toml"}) {
			t.Fatalf("changed = %v", changed)
		}
		if !strings.Contains(read(t, dir, "pyproject.toml"), `django = "^3.2.13"`) {
			t.Error("pyproject.toml not updated")
		}
		if !strings.Contains(read(t, dir, "poetry.lock"), "update --lock --no-interaction django") {
			t.Errorf("poetry.lock not refreshed: %s", read(t, dir, "poetry.lock"))
		}
	})

	t.Run("uv", func(t *testing.T) {
		installFakeCLI(t, "uv", "#!/bin/sh\necho \"# uv $*\" > uv.lock\n")
		dir := t.TempDir()
		write(t, dir, map[string]string{
			"pyproject.toml": "[project]\ndependencies = [\"django==3.2\"]\n",
			"uv.lock":        "# old\n",
		})
		changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{
			{Ecosystem: "pypi", Name: "django", From: "3.2", To: "3.2.13", File: "uv.lock", Direct: true},
		}})
		if err != nil {
			t.Fatalf("Apply uv failed: %v", err)
		}
		if !slices.Equal(changed, []string{"pyproject.toml", "uv.lock"}) {
			t.Fatalf("changed = %v", changed)
		}
		if !strings.Contains(read(t, dir, "pyproject.toml"), `"django==3.2.13"`) {
			t.Error("pyproject.toml not updated")
		}
		if !strings.Contains(read(t, dir, "uv.lock"), "--upgrade-package django==3.2.13") {
			t.Errorf("uv.lock not refreshed: %s", read(t, dir, "uv.lock"))
		}
	})
}

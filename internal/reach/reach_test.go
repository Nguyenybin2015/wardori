package reach

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func finding(eco, name, file string, direct bool) model.Finding {
	return model.Finding{Kind: model.KindSCA, RuleID: "CVE-2020-0001",
		Package: &model.Package{Name: name, Ecosystem: eco, File: file, Direct: direct}}
}

func analyze(t *testing.T, dir string, fs ...model.Finding) []model.Reachability {
	t.Helper()
	if err := Analyze(context.Background(), dir, nil, fs, false); err != nil {
		t.Fatal(err)
	}
	var out []model.Reachability
	for _, f := range fs {
		out = append(out, f.Reachability)
	}
	return out
}

func TestJSImports(t *testing.T) {
	src := `
import React, { useState } from 'react';
import "side-effect/register";
import * as d from "@scope/pkg/deep/file";
import type { T } from "types-only";
import cfg = require("legacy");
export { x } from "re-exported";
// import a from "line-comment"
/* require("block-comment") */
const re = /['"]\/\/ [/"]/g, half = a / b;
const { map } = require("lodash");
const lazy = () => import('lazy-one');
const s = ` + "`text ${require(`in-template`)} from \"nope\"`" + `;
const el = <p>It's from "jsx-text"</p>;
other.require("not-a-require"); import.meta.url;
require("moment/locale/" + lang); require("./local/" + x); require("node:fs");
require("style-loader!css-loader?x!./a.css");
`
	f := parseJS("a.tsx", src)
	want := []string{"react", "side-effect", "@scope/pkg", "legacy", "re-exported", "lodash", "lazy-one", "in-template", "moment", "style-loader", "css-loader"}
	for _, w := range want {
		if !f.imports[w] {
			t.Errorf("missing import %q", w)
		}
		delete(f.imports, w)
	}
	if len(f.imports) > 0 {
		t.Errorf("unexpected imports %v", f.imports)
	}
	if f.dynamic {
		t.Error("file has no computed package name")
	}
	for _, src := range []string{"require(name)", "import(`${x}/y`)", "const r = require; r('a')", `import("pre" + x)`} {
		if !parseJS("a.js", src).dynamic {
			t.Errorf("%s: not seen as dynamic", src)
		}
	}
	vue := parseJS("a.vue", "<template><p>don't</p></template>\n<script setup lang=\"ts\">\nimport x from 'vue-dep'\n</script>")
	if !vue.imports["vue-dep"] {
		t.Error("script block of a .vue file not read")
	}
}

const (
	lodashManifest = `{"dependencies":{"lodash":"4.17.20"}}`
	lodashLock     = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20"}}}`
)

func TestNpm(t *testing.T) {
	base := func(extra ...string) map[string]string {
		m := map[string]string{
			"package.json": lodashManifest, "package-lock.json": lodashLock,
			"src/a.js": "const x = 1", "README.md": "we use lodash",
			"node_modules/z/i.js": `require("lodash")`,
		}
		for i := 0; i < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	tests := []struct {
		name  string
		files map[string]string
		want  model.Reachability
	}{
		{"imported", base("src/b.ts", `import _ from "lodash/fp"`), model.ReachImported},
		{"absent", base(), model.ReachNotImported},
		{"similar name", base("src/b.ts", `import _ from "lodash.merge"; import y from "lodash-es"`), model.ReachNotImported},
		{"dynamic require", base("src/b.js", `require(name)`), model.ReachUnknown},
		{"string mention", base("src/b.js", `use(["lodash"])`), model.ReachUnknown},
		{"type import", base("src/b.ts", `import type { X } from "lodash"`), model.ReachUnknown},
		{"npm script", base("package.json", `{"scripts":{"x":"lodash build"},"dependencies":{"lodash":"1"}}`), model.ReachUnknown},
		{"alias", base("package.json", `{"dependencies":{"lodash":"1","l":"npm:lodash@4"}}`), model.ReachUnknown},
		{"html", base("i.html", `<script src="node_modules/lodash/x.js"></script>`), model.ReachUnknown},
		{"peer of another package", base("package-lock.json", `{"packages":{"node_modules/lodash":{},"node_modules/p":{"peerDependencies":{"lodash":"*"}}}}`), model.ReachUnknown},
		{"huge file", base("src/big.js", strings.Repeat(" ", maxFileSize+1)), model.ReachUnknown},
		{"no source", map[string]string{"package.json": lodashManifest, "package-lock.json": lodashLock}, model.ReachUnknown},
		{"no lockfile", map[string]string{"package.json": lodashManifest, "a.js": "1"}, model.ReachUnknown},
		{"only in minified bundle", base("static/x.min.js", `require("lodash")`), model.ReachUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := analyze(t, writeTree(t, tt.files), finding("npm", "lodash", "package-lock.json", true))
			if got[0] != tt.want {
				t.Errorf("got %s, want %s", got[0], tt.want)
			}
		})
	}
	dir := writeTree(t, base())
	if got := analyze(t, dir, finding("npm", "lodash", "package-lock.json", false)); got[0] != model.ReachUnknown {
		t.Errorf("transitive dependency: %s", got[0])
	}
	container := finding("npm", "lodash", "package-lock.json", true)
	container.Kind = model.KindContainer
	if got := analyze(t, dir, container); got[0] != model.ReachUnknown {
		t.Errorf("container package: %s", got[0])
	}
}

func TestNestedProjectsAreSeparate(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"a/package.json": lodashManifest, "a/package-lock.json": lodashLock, "a/x.js": `require("lodash")`,
		"b/package.json": lodashManifest, "b/package-lock.json": lodashLock, "b/x.js": `1`,
	})
	got := analyze(t, dir, finding("npm", "lodash", "a/package-lock.json", true), finding("npm", "lodash", "b/package-lock.json", true))
	if want := []model.Reachability{model.ReachImported, model.ReachNotImported}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestLockfileDependents(t *testing.T) {
	yarn := "ws@^7:\n  version \"7\"\n\nother@1:\n  dependencies:\n    %s \"^7\"\n"
	pnpm := "importers:\n  .:\n    dependencies:\n      ws:\n        specifier: ^7\n        version: 7.0.0\nsnapshots:\n  other@1:\n    dependencies:\n      %s: 7.0.0\n"
	for file, text := range map[string]string{"yarn.lock": yarn, "pnpm-lock.yaml": pnpm} {
		if !hasDependent(file, []byte(strings.Replace(text, "%s", "ws", 1)), "ws") {
			t.Errorf("%s: dependent not found", file)
		}
		if hasDependent(file, []byte(strings.Replace(text, "%s", "ws-extra", 1)), "ws") {
			t.Errorf("%s: false dependent", file)
		}
	}
}

func TestPython(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"requirements.txt": "",
		"app/main.py": `"""
import requests
"""
import os, yaml as y  # import flask
from PIL import (
    Image,
    ImageDraw)
from google.cloud import storage
from . import click
s = "import django"; import jwt
if True:
    from helpers.x import y
m = importlib.import_module("redis.client")
`,
		"helpers/__init__.py":              "",
		".venv/lib/x.py":                   "import tornado",
		"myenv/pyvenv.cfg":                 "",
		"myenv/lib/site-packages/a/aio.py": "import aiohttp",
	})
	want := map[string]model.Reachability{
		"PyYAML": model.ReachImported, "Pillow": model.ReachImported, "google-cloud-storage": model.ReachImported,
		"PyJWT": model.ReachImported, "redis": model.ReachImported,
		"requests": model.ReachUnknown, "flask": model.ReachUnknown, "click": model.ReachUnknown,
		"django": model.ReachUnknown, "tornado": model.ReachUnknown, "aiohttp": model.ReachUnknown,
		"google-cloud-kms": model.ReachUnknown, "helpers": model.ReachUnknown,
	}
	for name, w := range want {
		if got := analyze(t, dir, finding("pypi", name, "requirements.txt", true)); got[0] != w {
			t.Errorf("%s: got %s, want %s", name, got[0], w)
		}
	}
}

func TestGo(t *testing.T) {
	files := map[string]string{
		"go.mod": `module example.com/app
go 1.22
require (
	example.com/lib v1.0.0
	example.com/lib/sub v1.0.0
	example.com/unused v1.0.0
	example.com/old v1.0.0
	example.com/ind v1.0.0 // indirect
)
replace example.com/old => example.com/fork v1.0.0
`,
		"main.go":            "package main\nimport (\n\t_ \"example.com/lib/sub/x\"\n\t_ \"example.com/old\"\n)",
		"testdata/x.go":      `package x; import _ "example.com/unused"`,
		"other/go.mod":       "module example.com/other\nrequire example.com/unused v1.0.0\n",
		"other/main.go":      `package main; import _ "example.com/unused/y"`,
		"vendor/v/vendor.go": `package v; import _ "example.com/lib"`,
	}
	check := func(want map[string]model.Reachability) {
		t.Helper()
		dir := writeTree(t, files)
		for name, w := range want {
			if got := analyze(t, dir, finding("go", name, "go.mod", true)); got[0] != w {
				t.Errorf("%s: got %s, want %s", name, got[0], w)
			}
		}
	}
	check(map[string]model.Reachability{
		"example.com/lib/sub": model.ReachImported,
		"example.com/lib":     model.ReachNotImported,
		"example.com/unused":  model.ReachNotImported,
		"example.com/fork":    model.ReachImported,
		"example.com/ind":     model.ReachUnknown,
		"stdlib":              model.ReachUnknown,
	})
	files["gen.go"] = `package main; import _ "example.com/app/pb"` // generated, not committed
	check(map[string]model.Reachability{"example.com/unused": model.ReachUnknown})
}

const vulnOutput = `{"config":{"protocol_version":"v1.0.0","scan_level":"symbol","scan_mode":"source"}}
{"osv":{"id":"GO-1","aliases":["CVE-2020-0001","GHSA-a"]}}
{"osv":{"id":"GO-2","aliases":["CVE-2020-0002"]}}
{"osv":{"id":"GO-3","aliases":["CVE-2020-0003"]}}
{"finding":{"osv":"GO-1","trace":[{"module":"example.com/lib","version":"v1"}]}}
{"finding":{"osv":"GO-1","trace":[{"module":"example.com/lib","package":"p","function":"F"},{"module":"example.com/app","function":"main"}]}}
{"finding":{"osv":"GO-2","trace":[{"module":"example.com/lib","package":"p"}]}}
`

func TestDeep(t *testing.T) {
	bin := t.TempDir()
	script := func(body string) {
		if err := os.WriteFile(filepath.Join(bin, "govulncheck"), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	dir := writeTree(t, map[string]string{
		"go.mod":     "module example.com/app\nrequire example.com/lib v1.0.0\nreplace example.com/lib => ./lib\n",
		"main.go":    `package main; import _ "example.com/lib"`,
		"lib/go.mod": "module example.com/lib\n",
		"lib/lib.go": "package lib\n",
	})
	run := func() ([]model.Reachability, error) {
		var fs []model.Finding
		for _, id := range []string{"CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003", "CVE-2020-0004"} {
			f := finding("go", "example.com/lib", "go.mod", true)
			f.RuleID = id
			fs = append(fs, f)
		}
		err := Analyze(context.Background(), dir, nil, fs, true)
		var got []model.Reachability
		for _, f := range fs {
			got = append(got, f.Reachability)
		}
		return got, err
	}
	imported := slices.Repeat([]model.Reachability{model.ReachImported}, 4)

	script("cat <<'X'\n" + vulnOutput + "X\n")
	got, err := run()
	if want := []model.Reachability{model.ReachCalled, model.ReachNotCalled, model.ReachImported, model.ReachImported}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v, want %v", got, err, want)
	}
	script("cat <<'X'\n" + strings.Replace(vulnOutput, `"symbol"`, `"package"`, 1) + "X\n")
	if got, _ := run(); got[1] != model.ReachImported {
		t.Errorf("package level scan gave %s", got[1])
	}
	script("cat <<'X'\n" + vulnOutput + "X\necho broken build >&2; exit 1\n")
	if got, err := run(); err == nil || !strings.Contains(err.Error(), "broken build") || !slices.Equal(got, imported) {
		t.Errorf("failed run gave %v, %v", got, err)
	}
	t.Setenv("PATH", t.TempDir())
	if got, err := run(); err == nil || !slices.Equal(got, imported) {
		t.Errorf("missing binary gave %v, %v", got, err)
	}
}

// The govulncheck scan runs with CGO_ENABLED=0, so "not called" must not be
// concluded when cgo-gated code — first-party or in a dependency — could
// hold the call. A called finding is still reported either way.
func TestDeepCgoAbsenceNotTrusted(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\ncat <<'X'\n" + vulnOutput + "X\n"
	if err := os.WriteFile(filepath.Join(bin, "govulncheck"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	t.Setenv("GOMODCACHE", t.TempDir()) // no dependency is cached
	base := map[string]string{
		"go.mod":     "module example.com/app\nrequire example.com/lib v1.0.0\nreplace example.com/lib => ./lib\n",
		"main.go":    `package main; import _ "example.com/lib"`,
		"lib/go.mod": "module example.com/lib\n",
		"lib/lib.go": "package lib\n",
	}
	for name, extra := range map[string]map[string]string{
		"first-party build tag":   {"cgo.go": "//go:build cgo\n\npackage main\n"},
		"first-party legacy tag":  {"cgo.go": "// +build cgo\n\npackage main\n"},
		"dependency import C":     {"lib/cgo.go": "package lib\n\nimport \"C\"\n"},
		"dependency build tag":    {"lib/cgo.go": "//go:build cgo\n\npackage lib\n"},
		"dependency not examined": {"go.mod": "module example.com/app\nrequire example.com/lib v1.0.0\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files := maps.Clone(base)
			maps.Copy(files, extra)
			var fs []model.Finding
			for _, id := range []string{"CVE-2020-0001", "CVE-2020-0002"} {
				f := finding("go", "example.com/lib", "go.mod", true)
				f.RuleID = id
				fs = append(fs, f)
			}
			if err := Analyze(context.Background(), writeTree(t, files), nil, fs, true); err != nil {
				t.Fatal(err)
			}
			if fs[0].Reachability != model.ReachCalled {
				t.Errorf("called finding: got %s, want %s", fs[0].Reachability, model.ReachCalled)
			}
			if fs[1].Reachability == model.ReachNotCalled {
				t.Errorf("absence trusted despite cgo risk: got %s", fs[1].Reachability)
			}
		})
	}
}

// Run with WARDORI_LIVE=1 and govulncheck on PATH.
func TestLiveGovulncheck(t *testing.T) {
	if os.Getenv("WARDORI_LIVE") == "" {
		t.Skip("needs the network and govulncheck")
	}
	dir := writeTree(t, map[string]string{
		"go.mod":  "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.7\n",
		"go.sum":  "golang.org/x/text v0.3.7 h1:olpwvP2KacW1ZWvsR7uQhoyTYvKAupfQrRGBFM352Gk=\ngolang.org/x/text v0.3.7/go.mod h1:u+2+/6zg+i71rQMx5EYifcz6MCKuco9NR6JIITiCfzQ=\n",
		"main.go": "package main\n\nimport \"golang.org/x/text/language\"\n\nfunc main() { language.ParseAcceptLanguage(\"en\") }\n",
	})
	called, unused := finding("go", "golang.org/x/text", "go.mod", true), finding("go", "golang.org/x/text", "go.mod", true)
	called.RuleID, unused.RuleID = "CVE-2022-32149", "GO-2026-5970"
	fs := []model.Finding{called, unused}
	if err := Analyze(context.Background(), dir, nil, fs, true); err != nil {
		t.Fatal(err)
	}
	if fs[0].Reachability != model.ReachCalled || fs[1].Reachability != model.ReachNotCalled {
		t.Errorf("got %s and %s", fs[0].Reachability, fs[1].Reachability)
	}
}

func FuzzParsers(f *testing.F) {
	f.Add("import a from `x${b}`; /re/ \\")
	f.Add("from a import (b, # c\n\"\"\"d")
	f.Fuzz(func(_ *testing.T, src string) {
		parseJS("a.ts", src)
		parseJS("a.astro", src)
		pythonImports(src)
	})
}

// An absent import proves nothing when something else may load the package.
func TestJSNoFalseAbsence(t *testing.T) {
	lock := func(extra string) string {
		return `{"lockfileVersion":3,"packages":{"":{"dependencies":{"mysql2":"3.9.0"}},"node_modules/mysql2":{"version":"3.9.0"}` + extra + `}}`
	}
	base := map[string]string{"package.json": `{"dependencies":{"mysql2":"3.9.0"}}`, "index.js": `require("express")`}
	for name, c := range map[string]struct {
		files map[string]string
		want  model.Reachability
	}{
		"unused":             {map[string]string{"package-lock.json": lock("")}, model.ReachNotImported},
		"optional peer":      {map[string]string{"package-lock.json": lock(`,"node_modules/sequelize":{"peerDependenciesMeta":{"mysql2":{"optional":true}}}`)}, ""},
		"first-party vendor": {map[string]string{"package-lock.json": lock(""), "src/vendor/db.js": `require("mysql2")`}, ""},
		"yarn v1":            {map[string]string{"yarn.lock": "# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\nmysql2@3.9.0:\n  version \"3.9.0\"\n"}, ""},
	} {
		files := maps.Clone(base)
		maps.Copy(files, c.files)
		got := analyze(t, writeTree(t, files), finding("npm", "mysql2", "package-lock.json", true))[0]
		if (got == model.ReachNotImported) != (c.want == model.ReachNotImported) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestFileCgoRiskIgnoresBuildIgnore(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want bool
	}{
		{"go:build ignore with import C", "//go:build ignore\n\npackage main\nimport \"C\"\nfunc main() {}\n", false},
		{"+build ignore with import C", "// +build ignore\n\npackage main\nimport \"C\"\nfunc main() {}\n", false},
		{"go:build cgo with import C", "//go:build cgo\n\npackage main\nimport \"C\"\nfunc main() {}\n", true},
		{"go:build linux || ignore with import C", "//go:build linux || ignore\n\npackage main\nimport \"C\"\nfunc main() {}\n", true},
	}
	for _, tc := range cases {
		if got := fileCgoRisk([]byte(tc.src)); got != tc.want {
			t.Errorf("%s: fileCgoRisk = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestGovulncheckRelatedMatching(t *testing.T) {
	calledJSON := `
{"config":{"scan_level":"symbol","scan_mode":"source"}}
{"osv":{"id":"GO-2023-2102","aliases":["CVE-2023-39325"],"related":["CVE-2023-44487"]}}
{"finding":{"osv":"GO-2023-2102","trace":[{"module":"golang.org/x/net","function":"http2.Server.ServeConn"}]}}
`
	res, err := parseGovulncheck(strings.NewReader(calledJSON))
	if err != nil {
		t.Fatal(err)
	}
	fRelated := model.Finding{
		Kind:    model.KindSCA,
		RuleID:  "CVE-2023-44487",
		Package: &model.Package{Ecosystem: "go", Name: "golang.org/x/net", File: "go.mod"},
	}
	res.apply(&fRelated, true)
	if fRelated.Reachability != model.ReachCalled {
		t.Errorf("related CVE when symbol called: got %q, want %q", fRelated.Reachability, model.ReachCalled)
	}

	uncalledJSON := `
{"config":{"scan_level":"symbol","scan_mode":"source"}}
{"osv":{"id":"GO-2023-2102","aliases":["CVE-2023-39325"],"related":["CVE-2023-44487"]}}
{"finding":{"osv":"GO-2023-2102","trace":[{"module":"golang.org/x/net","function":""}]}}
`
	res2, err := parseGovulncheck(strings.NewReader(uncalledJSON))
	if err != nil {
		t.Fatal(err)
	}
	fDirect := model.Finding{
		Kind:    model.KindSCA,
		RuleID:  "CVE-2023-39325",
		Package: &model.Package{Ecosystem: "go", Name: "golang.org/x/net", File: "go.mod"},
	}
	fRelated2 := model.Finding{
		Kind:    model.KindSCA,
		RuleID:  "CVE-2023-44487",
		Package: &model.Package{Ecosystem: "go", Name: "golang.org/x/net", File: "go.mod"},
	}
	res2.apply(&fDirect, true)
	res2.apply(&fRelated2, true)
	if fDirect.Reachability != model.ReachNotCalled {
		t.Errorf("direct alias when symbol not called: got %q, want %q", fDirect.Reachability, model.ReachNotCalled)
	}
	if fRelated2.Reachability != "" {
		t.Errorf("related-only CVE when symbol not called must not be marked not_called: got %q", fRelated2.Reachability)
	}
}

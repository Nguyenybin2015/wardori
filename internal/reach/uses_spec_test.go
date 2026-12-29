package reach

// Tests of docs/specs/package-usage.md. They read the findings as JSON, as every consumer of a report does.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	usesNpmLock  = "package-lock.json"
	usesPyPIFile = "requirements.txt"
)

func npmFinding(pkg string) model.Finding  { return finding("npm", pkg, usesNpmLock, true) }
func pypiFinding(pkg string) model.Finding { return finding("pypi", pkg, usesPyPIFile, true) }

func findingJSON(t *testing.T, f model.Finding) map[string]any {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// usesText is the uses of a finding as "name file:line", in their order, with " (advisory)" behind those that it names.
func usesText(t *testing.T, f model.Finding) []string {
	t.Helper()
	b, err := json.Marshal(findingJSON(t, f)["uses"])
	if err != nil {
		t.Fatal(err)
	}
	var list []struct {
		Name       string
		File       string
		Line       int
		InAdvisory bool
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatalf("uses: %v: %s", err, b)
	}
	out := []string{}
	for _, u := range list {
		s := fmt.Sprintf("%s %s:%d", u.Name, u.File, u.Line)
		if u.InAdvisory {
			s += " (advisory)"
		}
		out = append(out, strings.TrimSpace(s))
	}
	return out
}

// analyzed runs Analyze on the files. The package has to be imported, or the test is wrong.
func analyzed(t *testing.T, files map[string]string, f model.Finding) model.Finding {
	t.Helper()
	fs := []model.Finding{f}
	if err := Analyze(context.Background(), writeTree(t, files), nil, fs, false); err != nil {
		t.Fatal(err)
	}
	if fs[0].Reachability != model.ReachImported {
		t.Fatalf("reachability of %s is %s, want imported", f.Package.Name, fs[0].Reachability)
	}
	return fs[0]
}

func wantUses(t *testing.T, files map[string]string, f model.Finding, want ...string) {
	t.Helper()
	if got := usesText(t, analyzed(t, files, f)); !slices.Equal(got, want) {
		t.Errorf("uses %q, want %q", got, want)
	}
}

type usesCase struct {
	name, pkg, src string
	want           []string // "name line"; only a line for an import without a name
}

func runUsesCases(t *testing.T, file string, find func(string) model.Finding, cases []usesCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var want []string
			for _, w := range tc.want {
				name, line, ok := strings.Cut(w, " ")
				if !ok {
					name, line = "", w
				}
				want = append(want, strings.TrimSpace(name+" "+file+":"+line))
			}
			wantUses(t, map[string]string{file: tc.src}, find(tc.pkg), want...)
		})
	}
}

func TestU1FieldsAndWhichFindingsHaveUses(t *testing.T) {
	files := map[string]string{
		"src/a.js":       "import jwt from 'jsonwebtoken';\njwt.verify(x);\njwt.sign(y);\n",
		"src/b.js":       "import 'side-effect';\n",
		"main.py":        "import yaml\nyaml.load(f)\n",
		"go.mod":         "module example.com/app\nrequire example.com/lib v1.0.0\n",
		"main.go":        "package main\nimport \"example.com/lib\"\nfunc main() { lib.Run() }\n",
		"package.json":   lodashManifest,
		usesNpmLock:      lodashLock,
		usesPyPIFile:     "pyyaml\n",
		"docs/readme.md": "lodash",
	}
	jwt := npmFinding("jsonwebtoken")
	jwt.Title = "`verify` accepts unsigned tokens"
	for _, tc := range []struct {
		f    model.Finding
		want string // uses as JSON
	}{
		{jwt, `[{"file":"src/a.js","inAdvisory":true,"line":2,"name":"verify"},{"file":"src/a.js","line":3,"name":"sign"}]`},
		{npmFinding("side-effect"), `[{"file":"src/b.js","line":1}]`},
		{pypiFinding("PyYAML"), `[{"file":"main.py","line":2,"name":"yaml.load"}]`},
	} {
		b, err := json.Marshal(findingJSON(t, analyzed(t, files, tc.f))["uses"])
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != tc.want {
			t.Errorf("%s: uses %s, want %s", tc.f.Package.Name, b, tc.want)
		}
	}

	container := npmFinding("jsonwebtoken")
	container.Kind = model.KindContainer
	fs := []model.Finding{finding("go", "example.com/lib", "go.mod", true), npmFinding("lodash"), pypiFinding("requests"), container}
	if err := Analyze(context.Background(), writeTree(t, files), nil, fs, false); err != nil {
		t.Fatal(err)
	}
	for i, reach := range []model.Reachability{model.ReachImported, model.ReachNotImported, model.ReachUnknown, model.ReachUnknown} {
		if fs[i].Reachability != reach {
			t.Fatalf("reachability of %s is %s, want %s", fs[i].Package.Name, fs[i].Reachability, reach)
		}
		if got, ok := findingJSON(t, fs[i])["uses"]; ok {
			t.Errorf("%s finding of %s (%s, %s) has uses %v, want no such field", fs[i].Kind, fs[i].Package.Name, fs[i].Package.Ecosystem, reach, got)
		}
	}
}

func TestU2OneEntryPerName(t *testing.T) {
	wantUses(t, map[string]string{
		"src/a.js": "const _ = require('lodash');\n\n_.merge(a);\n_.merge(b);\n_.template(c);\n",
		"src/b.js": "const _ = require('lodash');\n_.template(a);\n_.merge(b);\n",
	}, npmFinding("lodash"), "merge src/a.js:3", "template src/a.js:5")
	wantUses(t, map[string]string{
		"a.py": "import yaml\nyaml.load(a)\nyaml.load(b)\n",
		"b.py": "from yaml import load\nload(a)\n",
	}, pypiFinding("pyyaml"), "yaml.load a.py:2")
}

func TestU2AtMostTen(t *testing.T) {
	for _, n := range []int{9, 10, 11} {
		js, py := "import _ from 'lodash';\n", "import yaml\n"
		var wantJS, wantPy []string
		for i := range n {
			name := "fn" + string(rune('a'+i))
			js += "_." + name + "(x);\n"
			py += "yaml." + name + "(x)\n"
			if i < 10 {
				wantJS = append(wantJS, fmt.Sprintf("%s a.js:%d", name, i+2))
				wantPy = append(wantPy, fmt.Sprintf("yaml.%s a.py:%d", name, i+2))
			}
		}
		t.Run(fmt.Sprintf("%d names", n), func(t *testing.T) {
			wantUses(t, map[string]string{"a.js": js}, npmFinding("lodash"), wantJS...)
			wantUses(t, map[string]string{"a.py": py}, pypiFinding("pyyaml"), wantPy...)
		})
	}
}

func TestU2ImportWithoutAName(t *testing.T) {
	for _, src := range []string{"\nimport 'lodash';\n", "// x\nimport _ from 'lodash';\n", "\nconst { merge } = require('lodash');\n"} {
		wantUses(t, map[string]string{"a.js": src, "b.js": src}, npmFinding("lodash"), "a.js:2")
	}
	wantUses(t, map[string]string{"a.py": "import os\nimport yaml\n", "b.py": "import yaml\n"}, pypiFinding("pyyaml"), "a.py:2")
	// One name is enough for no such entry.
	wantUses(t, map[string]string{"a.js": "import 'lodash';\n", "b.js": "import _ from 'lodash';\n_.merge(x);\n"}, npmFinding("lodash"), "merge b.js:2")
}

func TestU3JavaScriptNames(t *testing.T) {
	runUsesCases(t, "src/a.tsx", npmFinding, []usesCase{
		{"default import", "jsonwebtoken", "import jwt from 'jsonwebtoken'; jwt.verify(x)", []string{"verify 1"}},
		{"namespace import", "js-yaml", "import * as y from 'js-yaml'; y.load()", []string{"load 1"}},
		{"require", "lodash", "const _ = require('lodash'); _.template(x)", []string{"template 1"}},
		{"renamed import", "jsonwebtoken", "import { verify as v } from 'jsonwebtoken'; v(x)", []string{"verify 1"}},
		{"renamed require", "jsonwebtoken", "const { verify: v } = require('jsonwebtoken');\nv(x)", []string{"verify 2"}},
		{"plain named import", "jsonwebtoken", "import { sign, verify } from 'jsonwebtoken';\nverify(x);\nsign(x);", []string{"verify 2", "sign 3"}},
		{"member of require", "js-yaml", "\nrequire('js-yaml').load(x)", []string{"load 2"}},
		{"path in the package", "lodash", "import template from 'lodash/template';\ntemplate(x)", []string{"template 2"}},
		{"path with .js", "lodash", "import t from 'lodash/template.js';\nt(x)", []string{"template 2"}},
		{"the package itself", "express", "const express = require('express');\nconst app = express();\napp.use(express.static('public'));", []string{"express 2", "static 3"}},
		{"the package under another name", "express", "import web from 'express';\nweb();", []string{"express 2"}},
		{"nested member", "lib", "import a from 'lib';\na.b.c()", []string{"b.c 2"}},
		{"three parts", "lib", "import a from 'lib';\na.b.c.d()", []string{"b.c.d 2"}},
		{"four parts", "lib", "import a from 'lib';\na.b.c.d.e()", []string{"b.c.d 2"}},
		{"member of a named import", "xlsx", "import { utils as u } from 'xlsx';\nu.decode(x)", []string{"utils.decode 2"}},
		{"optional chaining", "lib", "import a from 'lib';\na?.verify(x);\na.b?.c(x);", []string{"verify 2", "b.c 3"}},
	})
}

func TestU3UsesThatAreNotCalls(t *testing.T) {
	runUsesCases(t, "src/a.tsx", npmFinding, []usesCase{
		{"new", "lib", "import { Foo } from 'lib';\nconst f = new Foo();", []string{"Foo 2"}},
		{"new member", "ws", "import WebSocket from 'ws';\nconst s = new WebSocket.Server(o);", []string{"Server 2"}},
		{"extends", "lib", "import { Foo } from 'lib';\nclass A extends Foo {}", []string{"Foo 2"}},
		{"element", "lib", "import { Foo } from 'lib';\nconst e = <Foo />;", []string{"Foo 2"}},
		{"argument", "lib", "import { Foo } from 'lib';\nregister(Foo);", []string{"Foo 2"}},
		{"member as argument", "lib", "import lib from 'lib';\nregister(1, lib.Foo);", []string{"Foo 2"}},
	})
}

func TestU3NotCounted(t *testing.T) {
	runUsesCases(t, "src/a.ts", npmFinding, []usesCase{
		{"key of an object", "jsonwebtoken", "import { verify } from 'jsonwebtoken';\nconst o = { verify: 1, a: 2 };", []string{"1"}},
		{"member of something else", "jsonwebtoken", "import { verify } from 'jsonwebtoken';\nother.verify(x);\nother?.verify(x);\nother.a.verify(x);", []string{"1"}},
		{"package variable as a member", "jsonwebtoken", "import jwt from 'jsonwebtoken';\nthis.jwt.verify(x);", []string{"1"}},
		{"type import", "jsonwebtoken", "import type { Payload } from 'jsonwebtoken';\nimport { verify } from 'jsonwebtoken';\nlet p: Payload;\nverify(p);", []string{"verify 4"}},
		{"the import itself", "jsonwebtoken", "\nimport jwt, { sign, verify as v } from 'jsonwebtoken';", []string{"2"}},
		{"comments and strings", "jsonwebtoken", "import jwt from 'jsonwebtoken';\n// jwt.verify(x)\n/* jwt.verify(x) */\nconst s = 'jwt.verify(x)';", []string{"1"}},
	})
}

func TestU4PythonNames(t *testing.T) {
	runUsesCases(t, "main.py", pypiFinding, []usesCase{
		{"import as", "pyyaml", "import yaml as y; y.safe_load(f)", []string{"yaml.safe_load 1"}},
		{"plain import", "pyyaml", "import yaml\nyaml.safe_load(f)", []string{"yaml.safe_load 2"}},
		{"from", "pillow", "from PIL import Image; Image.open(p)", []string{"PIL.Image.open 1"}},
		{"from as", "pyyaml", "from yaml import load as l; l(f)", []string{"yaml.load 1"}},
		{"dotted import", "a", "import a.b; a.b.c()", []string{"a.b.c 1"}},
		{"several names", "pyyaml", "from yaml import (\n    dump,\n    load as l,\n)\nl(f)\ndump(x)", []string{"yaml.load 5", "yaml.dump 6"}},
		{"five parts", "lib", "import lib as x\nx.a.b.c.d(f)", []string{"lib.a.b.c.d 2"}},
		{"six parts", "lib", "import lib as x\nx.a.b.c.d.e(f)", []string{"lib.a.b.c.d 2"}},
	})
}

func TestU4NotCounted(t *testing.T) {
	runUsesCases(t, "main.py", pypiFinding, []usesCase{
		{"string", "pyyaml", "import yaml\ns = \"yaml.load(f)\"\nr = 'yaml.load(f)'", []string{"1"}},
		{"long string", "pyyaml", "import yaml\ns = \"\"\"\nyaml.load(f)\n\"\"\"", []string{"1"}},
		{"comment", "pyyaml", "import yaml\nx = 1  # yaml.load(f)\n# yaml.load(f)", []string{"1"}},
		{"keyword argument", "pyyaml", "from yaml import load\nf(load=1)\nf(1, load = 2)", []string{"1"}},
		{"attribute of something else", "pyyaml", "from yaml import load\nother.load(f)\nself.a.load(f)", []string{"1"}},
		{"module as an attribute", "pyyaml", "import yaml\nself.yaml.load(f)", []string{"1"}},
	})
}

func TestU5NamedInTheAdvisory(t *testing.T) {
	const (
		verify = "import jwt from 'jsonwebtoken';\njwt.verify(x);\n"
		merge  = "import lib from 'lib';\nlib.utils.merge(x);\n"
		load   = "import yaml\nyaml.load(x)\n"
		open   = "from PIL import Image\nImage.open(x)\n"
	)
	for _, tc := range []struct {
		name, pkg, src, title, description string
		want                               bool
	}{
		{"backticks in the title", "jsonwebtoken", verify, "Flaw in `verify`", "", true},
		{"backticks in the description", "jsonwebtoken", verify, "Weak check", "The function `verify` accepts it.", true},
		{"parenthesis", "jsonwebtoken", verify, "verify() accepts unsigned tokens", "", true},
		{"dotted", "jsonwebtoken", verify, "jwt.verify accepts unsigned tokens", "", true},
		{"dotted lodash", "lodash", "import _ from 'lodash';\n_.template(x);\n", "Code injection", "The flaw is in _.template of lodash.", true},
		{"dotted, in backticks", "jsonwebtoken", verify, "Flaw in `jwt.verify`", "", true},
		{"nothing", "jsonwebtoken", verify, "Weak check", "Tokens are accepted.", false},
		{"another name", "jsonwebtoken", verify, "Flaw in `decode`", "See jwt.sign and verifyAll().", false},
		{"plain word", "jsonwebtoken", verify, "Users cannot verify the token", "They have to verify. And verify, again", false},
		{"other case", "jsonwebtoken", verify, "Flaw in `Verify`", "VERIFY() and jwt.Verify", false},
		{"code block", "jsonwebtoken", verify, "Weak check", "Example:\n\n```js\njwt.verify(token)\n```\n\nUpgrade.", false},
		{"behind a code block", "jsonwebtoken", verify, "Weak check", "Example:\n\n```js\nrun(token)\n```\n\nDo not use `verify`.", true},
		{"two parts, last one alone", "lib", merge, "Flaw in `merge`", "", true},
		{"two parts, both", "lib", merge, "Flaw in `utils.merge`", "", true},
		{"two parts behind a variable", "lib", merge, "Flaw in x.utils.merge", "", true},
		{"two parts, one differs", "lib", merge, "Flaw in x.helpers.merge", "", false},

		{"python", "pyyaml", load, "Flaw in yaml.load", "", true},
		{"python, last part", "pyyaml", load, "Flaw in `load`", "", true},
		{"python, plain word", "pyyaml", load, "It can load the page", "", false},
		{"python, another module", "pyyaml", load, "Flaw in `json.load`", "", false},
		{"python, another function", "pyyaml", load, "Flaw in yaml.safe_load", "", false},
		{"python, shorter in the advisory", "pillow", open, "Flaw in Image.open", "", true},
		{"python, shorter and different", "pillow", open, "Flaw in ImageFile.open", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, f := "a.js", npmFinding(tc.pkg)
			if strings.HasPrefix(tc.name, "python") {
				file, f = "a.py", pypiFinding(tc.pkg)
			}
			f.Title, f.Description = tc.title, tc.description
			got := usesText(t, analyzed(t, map[string]string{file: tc.src}, f))
			if len(got) != 1 {
				t.Fatalf("uses %q, want one", got)
			}
			if named := strings.HasSuffix(got[0], " (advisory)"); named != tc.want {
				t.Errorf("inAdvisory of %q is %t, want %t; title %q, description %q", got[0], named, tc.want, tc.title, tc.description)
			}
		})
	}
}

func TestU6Order(t *testing.T) {
	f := npmFinding("jsonwebtoken")
	f.Title = "Flaw in `verify`"
	const load = "import jwt from 'jsonwebtoken';\n"
	wantUses(t, map[string]string{
		"__tests__/a.js": load + "jwt.early(x);\njwt.sign(x);\n",
		"src/a.js":       load + strings.Repeat("\n", 7) + "jwt.zeta(x);\njwt.decode(x);\n",
		"src/a.spec.js":  load + "jwt.late(x);\n",
		"src/b.js":       load + "jwt.sign(x);\n",
		"test/z.js":      load + "jwt.verify(x);\n",
	}, f,
		"verify test/z.js:2 (advisory)", "zeta src/a.js:9", "decode src/a.js:10", "sign src/b.js:2", "early __tests__/a.js:2", "late src/a.spec.js:2")

	py := pypiFinding("pyyaml")
	py.Title = "Flaw in yaml.load"
	wantUses(t, map[string]string{
		"app/z.py":        "import yaml\nyaml.dump(x)\nyaml.load(x)\n",
		"app/test_a.py":   "import yaml\nyaml.scan(x)\nyaml.dump(x)\n",
		"tests/helper.py": "import yaml\nyaml.parse(x)\n",
	}, py, "yaml.load app/z.py:3 (advisory)", "yaml.dump app/z.py:2", "yaml.scan app/test_a.py:2", "yaml.parse tests/helper.py:2")

	// An import without a name is the first one in the same order.
	wantUses(t, map[string]string{"__tests__/a.js": "import 'lodash';\n", "src/a.js": "\nimport 'lodash';\n"}, npmFinding("lodash"), "src/a.js:2")
}

func TestU6TheLimitKeepsTheFirstOnes(t *testing.T) {
	f := npmFinding("lodash")
	f.Title = "Flaw in _.template"
	src := "import _ from 'lodash';\n"
	want := []string{"template a.js:12 (advisory)"}
	for i := range 10 {
		name := "fn" + string(rune('a'+i))
		src += "_." + name + "(x);\n"
		if i < 9 {
			want = append(want, fmt.Sprintf("%s a.js:%d", name, i+2))
		}
	}
	wantUses(t, map[string]string{"a.js": src + "_.template(x);\n"}, f, want...)
}

func TestU7WhichFiles(t *testing.T) {
	files := map[string]string{
		"a/package.json": lodashManifest, "a/package-lock.json": lodashLock, "a/x.js": "import _ from 'lodash';\n_.merge(x);\n",
		"b/package.json": lodashManifest, "b/package-lock.json": lodashLock, "b/x.js": "import _ from 'lodash';\n\n_.template(x);\n",
	}
	fs := []model.Finding{finding("npm", "lodash", "a/package-lock.json", true), finding("npm", "lodash", "b/package-lock.json", true)}
	if err := Analyze(context.Background(), writeTree(t, files), nil, fs, false); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"merge a/x.js:2", "template b/x.js:3"} {
		if got := usesText(t, fs[i]); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: uses %q, want %q", fs[i].Package.File, got, want)
		}
	}

	const other = "import _ from 'lodash';\n_.other(x);\n"
	wantUses(t, map[string]string{
		"a.min.js": other, "a.bundle.js": other, "node_modules/z/i.js": other, "src/a.js": "import _ from 'lodash';\n_.merge(x);\n",
	}, npmFinding("lodash"), "merge src/a.js:2")
	wantUses(t, map[string]string{
		".venv/lib/a.py": "import yaml\nyaml.other(x)\n", "main.py": "import yaml\nyaml.load(x)\n",
	}, pypiFinding("pyyaml"), "yaml.load main.py:2")
}

func TestU7Lines(t *testing.T) {
	const code = "import _ from 'lodash';\n_.merge(x);\n"
	for _, tc := range []struct{ name, file, src, want string }{
		{"vue", "a.vue", "<template>\n  <p>don't</p>\n</template>\n\n<script setup lang=\"ts\">\n" + code + "</script>\n", "merge a.vue:7"},
		{"vue, second script", "a.vue", "<script>\nexport default {}\n</script>\n\n<script setup>\n" + code + "</script>\n<style>\n</style>\n", "merge a.vue:7"},
		{"vue, import only", "a.vue", "<template>\n</template>\n<script>\nimport 'lodash';\n</script>\n", "a.vue:4"},
		{"svelte", "a.svelte", "<h1>Hi</h1>\n<script>\n" + code + "</script>\n", "merge a.svelte:4"},
		{"astro", "a.astro", "---\n" + code + "---\n<p>Hi</p>\n", "merge a.astro:3"},
		{"astro script", "a.astro", "---\nconst a = 1;\n---\n<p>Hi</p>\n<script>\n" + code + "</script>\n", "merge a.astro:7"},
		{"template string", "a.js", "const s = `one\ntwo ${1}\nthree`;\n" + code, "merge a.js:5"},
		{"comments", "a.js", "/* one\n * two\n */\n// three\n" + code, "merge a.js:6"},
	} {
		t.Run(tc.name, func(t *testing.T) { wantUses(t, map[string]string{tc.file: tc.src}, npmFinding("lodash"), tc.want) })
	}
	for _, tc := range []struct{ name, src, want string }{
		{"long string", "\"\"\"One\ntwo\n\"\"\"\nimport yaml\ns = '''\n\n'''\nyaml.load(x)\n", "yaml.load a.py:8"},
		{"comments", "# one\n\n# two\nimport yaml  # three\n# four\nyaml.load(x)\n", "yaml.load a.py:6"},
		{"import only", "\"\"\"One\ntwo\n\"\"\"\nimport yaml\n", "a.py:4"},
		{"inside parentheses", "import yaml\nx = f(\n    1,\n    yaml.load(x),\n)\n", "yaml.load a.py:4"},
		{"continued line", "import yaml\nx = 1 + \\\n    2\nyaml.load(x)\n", "yaml.load a.py:4"},
	} {
		t.Run("python, "+tc.name, func(t *testing.T) { wantUses(t, map[string]string{"a.py": tc.src}, pypiFinding("pyyaml"), tc.want) })
	}
}

func TestU8NothingElseChanges(t *testing.T) {
	named, plain := npmFinding("jsonwebtoken"), npmFinding("jsonwebtoken")
	named.Fingerprint, named.Score, named.Title, named.Severity = "low", 10, "Flaw in `verify`", model.Low
	plain.Fingerprint, plain.Score, plain.Title, plain.Severity = "high", 900, "Weak check", model.High
	fs := []model.Finding{plain, named}
	dir := writeTree(t, map[string]string{"a.js": "import jwt from 'jsonwebtoken';\njwt.verify(x);\n"})
	if err := Analyze(context.Background(), dir, nil, fs, false); err != nil {
		t.Fatal(err)
	}
	for i, before := range []model.Finding{plain, named} {
		if got, want := usesText(t, fs[i]), "verify a.js:2"; len(got) != 1 || !strings.HasPrefix(got[0], want) {
			t.Errorf("finding %d: uses %q, want %q", i, got, want)
		}
		want, got := findingJSON(t, before), findingJSON(t, fs[i])
		want["reachability"] = "imported"
		delete(got, "uses")
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("finding %d is %v, want %v", i, got, want)
		}
	}
}

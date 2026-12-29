package reach

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// usedText analyses one file and returns what it uses of a package.
func usedText(t *testing.T, ecosystem, pkg, file, src string) (model.Reachability, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := []model.Finding{{Kind: model.KindSCA, Package: &model.Package{Name: pkg, Version: "1.0.0", Ecosystem: ecosystem, File: "lock"}}}
	if err := Analyze(context.Background(), dir, nil, fs, false); err != nil {
		t.Fatal(err)
	}
	return fs[0].Reachability, model.UsesText(fs[0].Uses, func(s string) string { return s })
}

func TestUsesReview(t *testing.T) {
	long := strings.Repeat("n", 301)
	for name, tc := range map[string]struct{ ecosystem, pkg, file, src, want string }{
		"type annotation":          {"npm", "jsonwebtoken", "a.ts", "const jwt: any = require('jsonwebtoken')\njwt.verify(t as any)", "verify (a.ts:2)"},
		"annotated pattern":        {"npm", "jsonwebtoken", "a.ts", "const { verify: v }: any = require('jsonwebtoken')\nv(t as any)", "verify (a.ts:2)"},
		"second declaration":       {"npm", "lodash", "a.js", "const a = 1, _ = require('lodash')\n_.map(a)", "map (a.js:2)"},
		"require.resolve":          {"npm", "lodash", "a.js", "\nconst p = require.resolve('lodash')", "imported (a.js:2)"},
		"computed path":            {"npm", "moment", "a.js", "\nrequire('moment/locale/' + lang)", "imported (a.js:2)"},
		"scripts on one line":      {"npm", "lodash", "a.vue", "<script>x() // note</script><script setup>import _ from 'lodash'; _.map(x)</script>", "map (a.vue:1)"},
		"script below on one line": {"npm", "lodash", "a.vue", "<script>x() // note</script><script>y()</script>\n<script>import _ from 'lodash'\n_.map(x)</script>", "map (a.vue:3)"},
		"member of a type":         {"npm", "jsonwebtoken", "a.ts", "import { verify } from 'jsonwebtoken'\ntype O = { a: string; verify: boolean }\ninterface P { verify?: boolean }\nverify(t)", "verify (a.ts:4)"},
		"method":                   {"npm", "jsonwebtoken", "a.ts", "import { verify } from 'jsonwebtoken'\nclass A {\n  verify(t) {\n    return verify(t) } }", "verify (a.ts:4)"},
		"trailing slash":           {"npm", "left-pad", "a.js", "const p = require('left-pad/')\np.exit()\np()", "exit (a.js:2), left-pad (a.js:3)"},
		"long name":                {"npm", "lodash", "a.js", "import _ from 'lodash'\n_." + long + "()", "imported (a.js:1)"},
		"long name, python":        {"pypi", "pyyaml", "a.py", "import yaml\nyaml." + long + "()", "imported (a.py:1)"},
		"parentheses, python":      {"pypi", "pyyaml", "a.py", "from yaml import (load,  # a\n  dump as d)\nd(1)", "yaml.dump (a.py:3)"},
		"parenthesis never closes": {"pypi", "pyyaml", "a.py", "import yaml\nyaml.load(1)\nfrom yaml import (dump\n", "yaml.load (a.py:2)"},
	} {
		t.Run(name, func(t *testing.T) {
			reach, got := usedText(t, tc.ecosystem, tc.pkg, tc.file, tc.src)
			if reach != model.ReachImported || got != tc.want {
				t.Errorf("%s: %q, want imported: %q", reach, got, tc.want)
			}
		})
	}
}

// Repositories are not trusted: a file must not take much longer than its size suggests.
func TestUsesOfHostileFiles(t *testing.T) {
	members := strings.Repeat(".a", 400_000)
	for name, tc := range map[string]struct{ ecosystem, file, src string }{
		"long path, many uses":    {"npm", "a.js", "const x=require('yaml')" + members + ";" + strings.Repeat("x;", 200_000)},
		"open parentheses":        {"pypi", "a.py", "import yaml\n" + strings.Repeat("from a import (\n", 120_000)},
		"open braces":             {"npm", "a.js", "import 'yaml';" + strings.Repeat("import {", 200_000)},
		"long identifier, python": {"pypi", "a.py", "import yaml\nfrom " + strings.Repeat("a", 900_000) + " import a as b\n" + strings.Repeat("b\n", 400_000)},
		"long identifier":         {"npm", "a.js", "import x from 'yaml';x." + strings.Repeat("a", 900_000) + ";" + strings.Repeat("x;", 400_000)},
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				usedText(t, tc.ecosystem, map[string]string{"npm": "yaml", "pypi": "pyyaml"}[tc.ecosystem], tc.file, tc.src)
			}()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("still running after 20 seconds")
			}
		})
	}
}

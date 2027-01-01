package fix

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestVersionOrder(t *testing.T) {
	for _, tc := range []struct {
		eco    string
		sorted []string
	}{
		{"npm", []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0", "1.2.0", "1.10.0", "2.0.0"}},
		{"go", []string{"v0.0.0-20210101000000-aaaaaaaaaaaa", "0.0.0-20220101000000-aaaaaaaaaaaa", "v0.3.0", "0.3.8", "v1.0.0", "v2.0.0+incompatible"}},
		{"pypi", []string{"1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0+abc", "1.0+5", "1.0.post1.dev2", "1.0.post1", "1.0.1", "1.9", "1.10", "2022.12.7", "1!0.1"}},
		{"maven", []string{"1.2", "1.2.3", "1.2.3.4", "1.10"}},
	} {
		for i := range tc.sorted[1:] {
			a, okA := parseVersion(tc.eco, tc.sorted[i])
			b, okB := parseVersion(tc.eco, tc.sorted[i+1])
			if !okA || !okB || a.compare(b) >= 0 || b.compare(a) <= 0 {
				t.Errorf("%s: want %s < %s (parsed %v %v)", tc.eco, tc.sorted[i], tc.sorted[i+1], okA, okB)
			}
		}
	}
	for _, eq := range [][3]string{{"pypi", "1.0", "1.0.0"}, {"pypi", "1.0-1", "1.0.post1"}, {"pypi", "1.0RC1", "1.0c1"}, {"npm", "1.0.0+a", "v1.0.0+b"}} {
		a, okA := parseVersion(eq[0], eq[1])
		b, okB := parseVersion(eq[0], eq[2])
		if !okA || !okB || a.compare(b) != 0 {
			t.Errorf("%v: want equal", eq)
		}
	}
	for _, bad := range [][2]string{{"npm", "1.2"}, {"npm", "01.2.3"}, {"npm", "^1.2.3"}, {"npm", "--x"}, {"go", "(devel)"}, {"pypi", "1.0.*"}, {"pypi", "latest"}, {"maven", "1.0.Final"}, {"npm", ""}, {"pypi", "99999999999999999999999"}} {
		if _, ok := parseVersion(bad[0], bad[1]); ok {
			t.Errorf("%s %q must not parse", bad[0], bad[1])
		}
	}
}

func finding(id, eco, name, version, fixed, file string) model.Finding {
	return model.Finding{Kind: model.KindSCA, RuleID: id, Package: &model.Package{
		Ecosystem: eco, Name: name, Version: version, FixedVersion: fixed, File: file, Direct: true}}
}

func TestChooseVersion(t *testing.T) {
	const manual = "manual"
	for name, tc := range map[string]struct {
		eco, pkg, file, from string
		fixed                []string
		allowMajor           bool
		want                 string // "manual[ to]" or the target version
		major                bool
	}{
		"highest of all findings":       {"npm", "lodash", "package-lock.json", "4.17.15", []string{"4.17.19", "4.17.21", "4.17.20"}, false, "4.17.21", false},
		"same major release line":       {"npm", "qs", "package-lock.json", "6.5.1", []string{"6.2.4, 6.3.3, 6.5.3, 7.0.1"}, false, "6.5.3", false},
		"range operator":                {"npm", "qs", "package-lock.json", "6.5.1", []string{">=6.5.3"}, false, "6.5.3", false},
		"line without own fix":          {"npm", "a", "package-lock.json", "1.2.0", []string{"1.1.5, 1.3.3"}, false, "1.3.3", false},
		"must fix both":                 {"npm", "a", "package-lock.json", "1.2.0", []string{"1.2.5, 1.3.3", "1.3.0"}, false, "1.3.3", false},
		"major needed":                  {"npm", "a", "package-lock.json", "1.2.0", []string{"2.0.1"}, false, manual + " 2.0.1", true},
		"major allowed":                 {"npm", "a", "package-lock.json", "1.2.0", []string{"1.2.5, 2.0.3", "2.0.1"}, true, "2.0.3", true},
		"same major although allowed":   {"npm", "a", "package-lock.json", "2.0.0", []string{"3.0.0, 2.5.0"}, true, "2.5.0", false},
		"npm 0.x minor is breaking":     {"npm", "axios", "package-lock.json", "0.21.0", []string{"0.28.0"}, false, manual + " 0.28.0", true},
		"never downgrade":               {"npm", "a", "package-lock.json", "3.0.0", []string{"2.0.1"}, true, manual, false},
		"no prerelease":                 {"npm", "a", "package-lock.json", "1.0.0", []string{"1.0.1-beta.1"}, false, manual, false},
		"unparseable current":           {"npm", "a", "package-lock.json", "git+x", []string{"1.0.1"}, false, manual + " 1.0.1", false},
		"unparseable fix":               {"npm", "a", "package-lock.json", "1.0.0", []string{"1.0.1", "see advisory"}, false, manual + " see advisory", false},
		"argument injection":            {"npm", "--registry=evil", "package-lock.json", "1.0.0", []string{"1.0.1"}, false, manual + " 1.0.1", false},
		"path escape":                   {"npm", "a", "../package-lock.json", "1.0.0", []string{"1.0.1"}, false, manual + " 1.0.1", false},
		"yarn":                          {"npm", "a", "yarn.lock", "1.0.0", []string{"1.0.1"}, false, "1.0.1", false},
		"pnpm":                          {"npm", "a", "pnpm-lock.yaml", "1.0.0", []string{"1.0.1"}, false, "1.0.1", false},
		"bun text lockfile":             {"npm", "a", "bun.lock", "1.0.0", []string{"1.0.1"}, false, "1.0.1", false},
		"bun binary still manual":       {"npm", "a", "bun.lockb", "1.0.0", []string{"1.0.1"}, false, manual + " 1.0.1", false},
		"go keeps v":                    {"go", "golang.org/x/text", "go.mod", "v0.3.0", []string{"0.3.7", "0.3.8"}, false, "v0.3.8", false},
		"go without v":                  {"go", "golang.org/x/net", "sub/go.mod", "0.1.0", []string{"0.38.0"}, false, "0.38.0", false},
		"go pseudo-version":             {"go", "golang.org/x/crypto", "go.mod", "v0.0.0-20200101000000-aaaaaaaaaaaa", []string{"0.0.0-20220314234659-1baeb1ce4c0b"}, false, "v0.0.0-20220314234659-1baeb1ce4c0b", false},
		"go standard library":           {"go", "stdlib", "go.mod", "1.22.0", []string{"1.22.5"}, false, manual + " 1.22.5", false},
		"go major lives at other path":  {"go", "github.com/a/b", "go.mod", "v1.0.0", []string{"2.0.0"}, true, manual + " v2.0.0", true},
		"go incompatible":               {"go", "github.com/a/b", "go.mod", "v20.1.0+incompatible", []string{"20.2.0"}, false, "v20.2.0", false},
		"pypi short version":            {"pypi", "Django", "requirements.txt", "3.2", []string{"2.2.28, 3.2.13, 4.0.4"}, false, "3.2.13", false},
		"pypi poetry lockfile":          {"pypi", "django", "poetry.lock", "3.2", []string{"3.2.13"}, false, "3.2.13", false},
		"pypi uv lockfile":              {"pypi", "django", "uv.lock", "3.2", []string{"3.2.13"}, false, "3.2.13", false},
		"pypi pyproject":                {"pypi", "django", "pyproject.toml", "3.2", []string{"3.2.13"}, false, "3.2.13", false},
		"pypi local build":              {"pypi", "torch", "requirements.txt", "1.10.0+cu111", []string{"1.13.1"}, false, manual + " 1.13.1", false},
		"maven is recommended, not run": {"maven", "org.a:b", "pom.xml", "2.9.1", []string{"2.9.10.8, 2.10.0"}, false, manual + " 2.9.10.8", false},
	} {
		t.Run(name, func(t *testing.T) {
			r := &model.Report{}
			for _, f := range tc.fixed {
				r.Findings = append(r.Findings, finding("CVE-"+f, tc.eco, tc.pkg, tc.from, f, tc.file))
			}
			p := BuildPlan(r, tc.allowMajor)
			all := slices.Concat(p.Upgrades, p.Manual)
			if len(all) != 1 {
				t.Fatalf("want one upgrade, got %+v", p)
			}
			got := all[0].To
			if len(p.Manual) == 1 {
				got = manual
				if all[0].To != "" {
					got += " " + all[0].To
				}
			}
			if got != tc.want || all[0].Major != tc.major {
				t.Errorf("got %q major=%v, want %q major=%v", got, all[0].Major, tc.want, tc.major)
			}
		})
	}
}

func TestBuildPlanGrouping(t *testing.T) {
	ignored := finding("CVE-9", "npm", "a", "1.0.0", "1.0.9", "package-lock.json")
	ignored.Ignored = true
	code := finding("CVE-8", "npm", "a", "1.0.0", "1.0.8", "package-lock.json")
	code.Kind = model.KindContainer
	transitive := finding("CVE-2", "npm", "a", "1.0.0", "1.0.2", "package-lock.json")
	transitive.Package.Direct = false
	noFile := finding("CVE-4", "pypi", "my_pkg", "1.0", "1.1", "")
	noFile.Location.File = "requirements.txt"
	r := &model.Report{Findings: []model.Finding{
		transitive, ignored, code,
		finding("CVE-1", "npm", "a", "1.0.0", "1.0.1", "package-lock.json"),
		finding("CVE-1", "npm", "a", "1.0.0", "1.0.1", "package-lock.json"),
		finding("CVE-1", "npm", "a", "2.0.0", "2.0.1", "package-lock.json"),
		finding("CVE-1", "npm", "a", "1.0.0", "1.0.1", "web/package-lock.json"),
		finding("CVE-3", "npm", "b", "1.0.0", "", "package-lock.json"),
		noFile,
		finding("CVE-5", "pypi", "My.Pkg", "1.0", "1.2", "requirements.txt"),
	}, Packages: []model.Package{{Ecosystem: "npm", Name: "x", File: "web/yarn.lock"}}}
	want := Plan{
		Upgrades: []Upgrade{
			{Ecosystem: "npm", Name: "a", From: "1.0.0", To: "1.0.2", File: "package-lock.json", Direct: true, Fixes: []string{"CVE-1", "CVE-2"}},
			{Ecosystem: "npm", Name: "a", From: "2.0.0", To: "2.0.1", File: "package-lock.json", Direct: true, Fixes: []string{"CVE-1"}},
			{Ecosystem: "pypi", Name: "My.Pkg", From: "1.0", To: "1.2", File: "requirements.txt", Direct: true, Fixes: []string{"CVE-4", "CVE-5"}},
		},
		Manual: []Upgrade{{Ecosystem: "npm", Name: "a", From: "1.0.0", To: "1.0.1", File: "web/package-lock.json", Direct: true, Fixes: []string{"CVE-1"}}},
	}
	for range 10 {
		if got := BuildPlan(r, false); !reflect.DeepEqual(got, want) {
			t.Fatalf("got  %+v\nwant %+v", got, want)
		}
		slices.Reverse(r.Findings)
	}
}

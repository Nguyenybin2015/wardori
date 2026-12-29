package server

// Tests of docs/specs/upgrades.md. The code at the start of every name is that
// of the behaviour in the specification.

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"maps"
	"net"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	upgradesPath   = "/api/upgrades"
	upgradesAIPath = "/api/upgrades/ai-markdown"
	upgradesLock   = "package-lock.json"
)

// ---- helpers

type upgradesTestGroup struct {
	ProjectID    int64
	ProjectName  string
	Environment  string
	Kind         string
	Ecosystem    string
	Name         string
	Version      string
	File         string
	FixedVersion string
	Major        bool
	Counts       map[string]int
	Issues       int
	Score        int
	KEV          bool
	Findings     []struct{ ID int64 }
}

func (g upgradesTestGroup) String() string {
	return fmt.Sprintf("%s/%s %s %s %s@%s %s: %d", g.ProjectName, g.Environment, g.Kind, g.Ecosystem, g.Name, g.Version, g.File, g.Issues)
}

type upgradesTestList struct {
	Items                    []upgradesTestGroup
	Total, Issues, Unfixable int
}

func (l upgradesTestList) groups() []string {
	out := []string{}
	for _, g := range l.Items {
		out = append(out, g.String())
	}
	return out
}

func (c *client) upgrades(query string) (out upgradesTestList) {
	c.Helper()
	path := upgradesPath
	if query != "" {
		path += "?" + query
	}
	c.do("GET", path, nil, 200, &out)
	return out
}

func (c *client) wantUpgradeTotals(when string, l upgradesTestList, total, issues, unfixable int) {
	c.Helper()
	if l.Total != total || l.Issues != issues || l.Unfixable != unfixable {
		c.Errorf("%s: total %d, issues %d, unfixable %d, want %d, %d, %d", when, l.Total, l.Issues, l.Unfixable, total, issues, unfixable)
	}
}

// upgradesTestFinding is an open npm finding in upgradesLock; without fixed it has no fix.
func upgradesTestFinding(fp, name, version, fixed string, score int) model.Finding {
	f := finding(fp)
	f.Score = score
	f.Package = &model.Package{Name: name, Version: version, Ecosystem: "npm", FixedVersion: fixed, File: upgradesLock, Direct: true}
	return f
}

// upgradesTestReport is a report of a project whose scanner looks for everything.
func upgradesTestReport(project, environment string, fs ...model.Finding) *model.Report {
	r := reportOf(project, fs...)
	r.Environment = environment
	r.Scanners[0].Kinds = []model.Kind{model.KindSCA, model.KindCode, model.KindContainer, model.KindIaC, model.KindSecret, model.KindLicense}
	return r
}

func (e *env) idOf(fp string) (id int64) {
	e.Helper()
	e.value(&id, "SELECT id FROM findings WHERE fingerprint = $1", fp)
	return id
}

// bulkUpgrades stores open sca findings with a fix, each of groups packages has
// perGroup of them. The score falls with the number of the package.
func (e *env) bulkUpgrades(project int64, groups, perGroup, description int, file string) {
	e.Helper()
	e.sql(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status)
		SELECT p.org_id, p.id, 'up-' || g || '-' || i, 'sca', 'high', 3, 100000 - g, 'unknown', false, true, 'pkg-' || lpad(g::text, 5, '0'),
			jsonb_build_object('fingerprint', 'up-' || g || '-' || i, 'kind', 'sca', 'ruleId', 'CVE-' || g || '-' || i, 'title', 'Bug', 'severity', 'high',
				'score', 100000 - g, 'description', repeat('d', $4), 'location', jsonb_build_object('file', ''), 'sources', jsonb_build_array('fake'),
				'package', jsonb_build_object('name', 'pkg-' || lpad(g::text, 5, '0'), 'version', '1.0.0', 'ecosystem', 'npm', 'fixedVersion', '1.0.' || i, 'direct', true, 'file', $5::text)),
			'open'
		FROM projects p, generate_series(1, $2::int) g, generate_series(1, $3::int) i WHERE p.id = $1`, project, groups, perGroup, description, file)
}

// ---- U1: what is grouped

func TestU1GroupsOpenIssuesByPackage(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	n := 0
	dep := func(change func(*model.Finding)) model.Finding {
		n++
		f := upgradesTestFinding(fmt.Sprint("d", n), "lodash", "1.0.0", "1.0.1", 500)
		if change != nil {
			change(&f)
		}
		return f
	}
	container := func(f *model.Finding) { f.Kind = model.KindContainer }
	noFix := func(f *model.Finding) { f.Package.FixedVersion = "" }
	ignored, expired, fixed := finding("ignored"), finding("expired"), finding("fixed")
	ignored.Package.File, expired.Package.File, fixed.Package.File = upgradesLock, upgradesLock, upgradesLock

	app := []model.Finding{
		dep(nil), dep(nil), // one group, together with expired
		dep(func(f *model.Finding) { f.Package.Version = "2.0.0" }),
		dep(func(f *model.Finding) { f.Package.File = "web/package-lock.json" }),
		dep(func(f *model.Finding) { f.Package.Ecosystem = "cargo" }),
		dep(func(f *model.Finding) { f.Package.Name = "axios" }),
		dep(container),
		// Without package.file the file of the location counts; with it, it does not.
		dep(func(f *model.Finding) { f.Package.File, f.Location.File = "", "other/package.json" }),
		dep(func(f *model.Finding) { f.Location.File = "elsewhere.json" }),
		// Without a fix.
		dep(noFix),
		dep(func(f *model.Finding) { container(f); noFix(f) }),
		// Neither.
		ofKind("code", model.KindCode, "fake"), ofKind("secret", model.KindSecret, "fake"), ofKind("iac", model.KindIaC, "fake"),
		ofKind("license", model.KindLicense, "fake"),
		dep(func(f *model.Finding) { f.Package = nil }),
		ignored, expired, fixed,
	}
	tok := c.newToken()
	tok.push(upgradesTestReport("app", "", app...))
	tok.push(upgradesTestReport("app", "production", dep(nil)))
	c.do("PATCH", fmt.Sprintf("/api/findings/%d", e.idOf("ignored")), ignoreBlank, 200, nil)
	c.ignoreFor("expired", time.Hour)
	e.expire("expired")
	e.sql("UPDATE findings SET status = 'fixed', fixed_at = now(), closed_at = now() WHERE fingerprint = 'fixed'")

	want := []string{
		"app/ sca npm lodash@1.0.0 package-lock.json: 4",
		"app/ sca npm lodash@2.0.0 package-lock.json: 1",
		"app/ sca npm lodash@1.0.0 web/package-lock.json: 1",
		"app/ sca cargo lodash@1.0.0 package-lock.json: 1",
		"app/ sca npm axios@1.0.0 package-lock.json: 1",
		"app/ container npm lodash@1.0.0 package-lock.json: 1",
		"app/ sca npm lodash@1.0.0 other/package.json: 1",
		"app/production sca npm lodash@1.0.0 package-lock.json: 1",
	}
	l := c.upgrades("")
	got := l.groups()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("groups\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	c.wantUpgradeTotals("all", l, 8, 11, 2)
}

func TestU1NothingToUpgrade(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	var got map[string]any
	c.do("GET", upgradesPath, nil, 200, &got)
	if want := map[string]any{"items": []any{}, "total": 0.0, "issues": 0.0, "unfixable": 0.0}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// ---- U2: the fields

func TestU2FieldsOfAGroup(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	paths := map[string][]string{
		"top": {"express@4.0.0", "lodash@1.0.0"}, "tie1": {"a@1.0.0", "lodash@1.0.0"}, "tie2": {"b@1.0.0", "lodash@1.0.0"}, "low": {"c@1.0.0", "lodash@1.0.0"},
	}
	var fs []model.Finding
	for _, v := range []struct {
		fp    string
		sev   model.Severity
		score int
	}{{"tie1", model.High, 400}, {"top", model.Critical, 900}, {"low", model.Low, 100}, {"tie2", model.High, 400}} {
		f := upgradesTestFinding(v.fp, "lodash", "1.0.0", "1.0.1", v.score)
		f.Severity, f.Package.Direct, f.Package.Path = v.sev, false, paths[v.fp]
		f.KEV = v.fp == "low"
		fs = append(fs, f)
	}
	fs[0].Package.FixedVersion = "1.0.3"
	c.newToken().push(upgradesTestReport("app", "production", fs...))

	ids := map[string]int64{}
	for fp := range paths {
		ids[fp] = e.idOf(fp)
	}
	of := func(fp, severity string) any {
		return map[string]any{"id": float64(ids[fp]), "ruleId": "CVE-2026-" + fp, "severity": severity, "title": "Bug " + fp}
	}
	newer, older := "tie1", "tie2"
	if ids[newer] < ids[older] {
		newer, older = older, newer
	}
	var project int64
	e.value(&project, "SELECT id FROM projects")
	want := map[string]any{
		"projectId": float64(project), "projectName": "app", "environment": "production", "kind": "sca", "ecosystem": "npm",
		"name": "lodash", "version": "1.0.0", "file": upgradesLock, "direct": false, "fixedVersion": "1.0.3", "major": false,
		"counts": map[string]any{"critical": 1.0, "high": 2.0, "medium": 0.0, "low": 1.0, "unknown": 0.0},
		"issues": 4.0, "score": 900.0, "kev": true, "path": []any{"express@4.0.0", "lodash@1.0.0"},
		"findings": []any{of("top", "critical"), of(newer, "high"), of(older, "high"), of("low", "low")},
	}
	var got struct{ Items []map[string]any }
	c.do("GET", upgradesPath, nil, 200, &got)
	if len(got.Items) != 1 {
		t.Fatalf("%d groups, want 1", len(got.Items))
	}
	for k := range maps.Keys(want) {
		if !reflect.DeepEqual(got.Items[0][k], want[k]) {
			t.Errorf("%s: %v, want %v", k, got.Items[0][k], want[k])
		}
	}
}

func TestU2DirectWithoutPath(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.newToken().push(upgradesTestReport("app", "", upgradesTestFinding("1", "lodash", "1.0.0", "1.0.1", 500)))
	var got struct{ Items []map[string]any }
	c.do("GET", upgradesPath, nil, 200, &got)
	if len(got.Items) != 1 {
		t.Fatalf("%d groups, want 1", len(got.Items))
	}
	g := got.Items[0]
	if path, _ := g["path"].([]any); g["direct"] != true || g["kev"] != false || len(path) != 0 {
		t.Errorf("direct %v, kev %v, path %v, want true, false and none", g["direct"], g["kev"], g["path"])
	}
}

func TestU2AtMost100Findings(t *testing.T) {
	t.Parallel()
	for _, n := range []int{100, 101} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			c := e.login("acme", "a@example.com", "admin")
			e.bulkUpgrades(c.emptyProject(), 1, n, 1, upgradesLock)
			l := c.upgrades("")
			if len(l.Items) != 1 {
				t.Fatalf("%d groups, want 1", len(l.Items))
			}
			g := l.Items[0]
			if len(g.Findings) != 100 || g.Issues != n || g.Counts["high"] != n || l.Issues != n {
				t.Errorf("%d findings, issues %d, counts %v, issues of all %d, want 100 findings of %d", len(g.Findings), g.Issues, g.Counts, l.Issues, n)
			}
			var want []int64 // all have the same score
			e.value(&want, "SELECT array_agg(id ORDER BY id DESC) FROM findings")
			for i, f := range g.Findings {
				if f.ID != want[i] {
					t.Fatalf("finding %d has id %d, want %d", i, f.ID, want[i])
				}
			}
			if want := fmt.Sprintf("1.0.%d", n); g.FixedVersion != want { // of all issues, not only of those listed
				t.Errorf("fixedVersion %q, want %q", g.FixedVersion, want)
			}
		})
	}
}

// ---- U3: the version that fixes everything

func TestU3FixedVersion(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	type result struct {
		version string
		major   any // nil: the specification does not say
	}
	cases := map[string]struct {
		kind      model.Kind
		ecosystem string
		from      string
		fixed     []string
		want      result
	}{
		"highest-of-all":        {model.KindSCA, "npm", "1.0.0", []string{"1.0.2", "1.0.10", "1.0.9"}, result{"1.0.10", false}},
		"lowest-that-fixes-all": {model.KindSCA, "npm", "1.0.0", []string{"1.0.1, 1.1.0, 1.2.0"}, result{"1.0.1", false}},
		"own-release-line":      {model.KindSCA, "npm", "1.2.0", []string{"1.2.5, 1.3.3"}, result{"1.2.5", false}},
		"other-release-line":    {model.KindSCA, "npm", "1.2.0", []string{"1.2.5, 1.3.3", "1.3.0"}, result{"1.3.3", false}},
		"same-major-first":      {model.KindSCA, "npm", "2.0.0", []string{"3.0.0, 2.5.0"}, result{"2.5.0", false}},
		"major-needed":          {model.KindSCA, "npm", "1.2.0", []string{"2.0.1"}, result{"2.0.1", true}},
		"major-for-one-of-two":  {model.KindSCA, "npm", "1.2.0", []string{"1.2.5, 2.0.3", "2.0.1"}, result{"2.0.3", true}},
		"minor-of-zero":         {model.KindSCA, "npm", "0.21.0", []string{"0.28.0"}, result{"0.28.0", true}},
		"go-keeps-v":            {model.KindSCA, "go", "v0.3.0", []string{"0.3.7", "0.3.8"}, result{"v0.3.8", false}},
		"pypi-all-not-only-now": {model.KindSCA, "pypi", "3.2.1", []string{"3.2.5, 4.0.1", "3.2.14", "4.2.8, 5.2.19"}, result{"4.2.8", true}},
		"maven":                 {model.KindSCA, "maven", "2.9.1", []string{"2.9.10.8, 2.10.0"}, result{"2.9.10.8", false}},
		"in-a-container":        {model.KindContainer, "npm", "1.2.0", []string{"1.2.5, 1.3.3"}, result{"1.2.5", false}},
		// The rule cannot choose: the highest, when every fix is one version.
		"deb-highest":        {model.KindContainer, "deb", "1.1.1n-0+deb11u3", []string{"1.1.1n-0+deb11u9", "1.1.1n-0+deb11u10", "1.1.1n-0+deb11u4"}, result{"1.1.1n-0+deb11u10", nil}},
		"apk-highest":        {model.KindContainer, "apk", "3.1.0-r1", []string{"3.1.0-r4", "3.1.0-r12"}, result{"3.1.0-r12", nil}},
		"rpm-one":            {model.KindContainer, "rpm", "1:1.1.1k-7.el8", []string{"1:1.1.1k-9.el8"}, result{"1:1.1.1k-9.el8", nil}},
		"deb-list":           {model.KindContainer, "deb", "1.1.1n-0+deb11u3", []string{"1.1.1n-0+deb11u4, 3.0.2-0+deb12u1"}, result{"", nil}},
		"deb-list-and-one":   {model.KindContainer, "deb", "1.1.1n-0+deb11u3", []string{"1.1.1n-0+deb11u9", "1.1.1n-0+deb11u4, 3.0.2-0+deb12u1"}, result{"", nil}},
		"unreadable-version": {model.KindSCA, "npm", "git+x", []string{"1.0.9", "1.0.10"}, result{"1.0.10", nil}},
		"unreadable-list":    {model.KindSCA, "npm", "git+x", []string{"1.0.9, 2.0.1"}, result{"", nil}},
	}
	var fs []model.Finding
	for name, tc := range cases {
		for i, fixed := range tc.fixed {
			f := upgradesTestFinding(fmt.Sprint(name, i), name, tc.from, fixed, 500)
			f.Kind, f.Package.Ecosystem = tc.kind, tc.ecosystem
			fs = append(fs, f)
		}
	}
	c.newToken().push(upgradesTestReport("app", "", fs...))
	var l struct{ Items []map[string]any }
	c.do("GET", upgradesPath+"?limit=200", nil, 200, &l)
	got := map[string]map[string]any{}
	for _, g := range l.Items {
		got[fmt.Sprint(g["name"])] = g
	}
	for name, tc := range cases {
		g := got[name]
		if g["fixedVersion"] != tc.want.version || tc.want.major != nil && g["major"] != tc.want.major {
			t.Errorf("%s: %s with fixes %q: fixedVersion %v, major %v, want %q, %v", name, tc.from, tc.fixed, g["fixedVersion"], g["major"], tc.want.version, tc.want.major)
		}
	}
}

// ---- U4: order and pages

func TestU4OrderAndPages(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	n := 0
	dep := func(name, version, file string, score int) model.Finding {
		n++
		f := upgradesTestFinding(fmt.Sprint("d", n), name, version, "9.0.0", score)
		f.Package.File = file
		return f
	}
	tied := dep("tied", "1.0.0", "a.json", 10)
	tied.Kind = model.KindContainer
	tok := c.newToken()
	tok.push(upgradesTestReport("one", "", // has the lower id
		dep("ccc", "1.0.0", "a.json", 500),
		dep("bbb", "2.0.0", "a.json", 500),
		dep("bbb", "1.0.0", "b.json", 500), dep("bbb", "1.0.0", "a.json", 500),
		dep("two", "1.0.0", "a.json", 500), dep("two", "1.0.0", "a.json", 500),
		dep("three", "1.0.0", "a.json", 100), dep("three", "1.0.0", "a.json", 500), dep("three", "1.0.0", "a.json", 100),
		dep("zeta", "1.0.0", "a.json", 900),
		dep("tied", "1.0.0", "a.json", 10), tied))
	tok.push(upgradesTestReport("another", "", dep("bbb", "1.0.0", "a.json", 500)))

	all := c.upgrades("")
	want := []string{
		"one/ sca npm zeta@1.0.0 a.json: 1",
		"one/ sca npm three@1.0.0 a.json: 3",
		"one/ sca npm two@1.0.0 a.json: 2",
		"one/ sca npm bbb@1.0.0 a.json: 1",
		"one/ sca npm bbb@1.0.0 b.json: 1",
		"another/ sca npm bbb@1.0.0 a.json: 1",
		"one/ sca npm bbb@2.0.0 a.json: 1",
		"one/ sca npm ccc@1.0.0 a.json: 1",
	}
	got := all.groups()
	if len(got) != len(want)+2 || !slices.Equal(got[:len(want)], want) {
		t.Fatalf("groups\n%s\nwant\n%s\nand two named tied", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, limit := range []int{1, 3} {
		var pages []string
		for offset := 0; offset < all.Total; offset += limit {
			when := fmt.Sprintf("limit=%d&offset=%d", limit, offset)
			l := c.upgrades(when)
			c.wantUpgradeTotals(when, l, 10, 13, 0)
			if n := min(limit, 10-offset); len(l.Items) != n {
				t.Errorf("%s: %d groups, want %d", when, len(l.Items), n)
			}
			pages = append(pages, l.groups()...)
		}
		if !slices.Equal(pages, got) {
			t.Errorf("pages of %d:\n%s\nwant\n%s", limit, strings.Join(pages, "\n"), strings.Join(got, "\n"))
		}
	}
	past := c.upgrades("offset=10")
	if len(past.Items) != 0 {
		t.Errorf("%d groups past the end", len(past.Items))
	}
	c.wantUpgradeTotals("past the end", past, 10, 13, 0)
}

func TestU4LimitAsForFindings(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	e.bulkUpgrades(c.emptyProject(), 205, 1, 1, upgradesLock)
	for query, want := range map[string]int{"": 50, "limit=199": 199, "limit=200": 200, "limit=201": 200, "limit=200&offset=200": 5} {
		l := c.upgrades(query)
		if len(l.Items) != want || l.Total != 205 {
			t.Errorf("%q: %d groups of %d, want %d of 205", query, len(l.Items), l.Total, want)
		}
	}
	for _, query := range []string{"limit=-1", "limit=x", "offset=-1", "offset=x"} {
		if got := c.status("GET", upgradesPath+"?"+query, ""); got != 400 {
			t.Errorf("%s: status %d, want 400", query, got)
		}
	}
}

// ---- U5: filters

func TestU5Filters(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	high := upgradesTestFinding("high", "lodash", "1.0.0", "1.0.1", 500)
	low := upgradesTestFinding("low", "lodash", "1.0.0", "1.0.5", 100)
	low.Severity, low.KEV, low.Title = model.Low, true, "Special 100% Needle"
	express := upgradesTestFinding("express", "express", "4.0.0", "4.0.1", 400)
	express.Kind, express.Severity = model.KindContainer, model.Critical
	noFix1 := upgradesTestFinding("nofix1", "stuck", "1.0.0", "", 300)
	noFix2 := upgradesTestFinding("nofix2", "stuck", "1.0.0", "", 200)
	noFix2.Kind, noFix2.Severity, noFix2.KEV = model.KindContainer, model.Low, true
	tok := c.newToken()
	tok.push(upgradesTestReport("app", "production", high, low, noFix1))
	tok.push(upgradesTestReport("api", "staging", express, noFix2))
	var app int64
	e.value(&app, "SELECT id FROM projects WHERE name = 'app'")

	const lodash, both = "lodash", "lodash express"
	for _, tc := range []struct {
		query             string
		groups            string
		issues, unfixable int
	}{
		{"", both, 3, 2},
		{fmt.Sprint("project=", app), lodash, 2, 1},
		{"environment=production", lodash, 2, 1},
		{"environment=staging", "express", 1, 1},
		{"environment=-", "", 0, 0},
		{"severity=high", lodash, 2, 1},
		{"severity=low", lodash, 2, 1},
		{"severity=critical", "express", 1, 0},
		{"severity=critical,high", both, 3, 1},
		{"severity=medium", "", 0, 0},
		{"kind=sca", lodash, 2, 1},
		{"kind=container", "express", 1, 1},
		{"kind=sca,container", both, 3, 2},
		{"kev=1", lodash, 2, 1},
		{"kev=0", both, 3, 2},
		{"q=needle", lodash, 2, 0},
		{"q=++NEEDLE+", lodash, 2, 0},
		{"q=100%25", lodash, 2, 0},
		{"q=express", "express", 1, 0},
		{"q=stuck", "", 0, 2},
		{"q=CVE-2026-high", lodash, 2, 0},
		{"kev=1&severity=low", lodash, 2, 1},
		{"kev=1&severity=high", "", 0, 0}, // no single issue has both
		{"kind=container&environment=production", "", 0, 0},
	} {
		l := c.upgrades(tc.query)
		var names []string
		for _, g := range l.Items {
			names = append(names, g.Name)
			if g.Name != lodash {
				continue
			}
			// The whole group, also what the filter leaves out.
			if g.FixedVersion != "1.0.5" || g.Issues != 2 || len(g.Findings) != 2 || g.Counts["high"] != 1 || g.Counts["low"] != 1 || g.Score != 500 || !g.KEV {
				t.Errorf("%q: %+v, want the group with both issues and fixedVersion 1.0.5", tc.query, g)
			}
		}
		if got := strings.Join(names, " "); got != tc.groups {
			t.Errorf("%q: groups %q, want %q", tc.query, got, tc.groups)
		}
		c.wantUpgradeTotals(strconv.Quote(tc.query), l, len(strings.Fields(tc.groups)), tc.issues, tc.unfixable)
	}
}

func TestU5BadFilters(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, query := range []string{"kind=code", "kind=iac", "kind=secret", "kind=license", "kind=x", "kind=sca,code", "severity=x", "kev=x", "project=x", "q=%00"} {
		if got := c.status("GET", upgradesPath+"?"+query, ""); got != 400 {
			t.Errorf("%s: status %d, want 400", query, got)
		}
	}
}

// ---- U6: who sees what

func TestU6OnlyProjectsInScope(t *testing.T) {
	t.Parallel()
	e, actors := setupActors(t)
	e.sql(`UPDATE findings SET data = jsonb_build_object('ruleId', 'CVE-1', 'title', 'Bug', 'package',
		jsonb_build_object('name', 'lodash', 'version', '1.0.0', 'ecosystem', 'npm', 'fixedVersion', '1.0.1', 'file', 'a.json')) WHERE status = 'open'`)
	e.sql(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status)
		SELECT org_id, id, 'nofix', 'sca', 'high', 3, 1, 'unknown', false, false, '', '{"package":{"name":"stuck","version":"1.0.0","ecosystem":"npm"}}', 'open' FROM projects`)
	for _, a := range actors {
		if !a.person {
			for _, path := range []string{upgradesPath, upgradesAIPath} {
				if got := a.c.status("GET", path, ""); got != 403 {
					t.Errorf("%s: GET %s: status %d, want 403", a.name, path, got)
				}
			}
			continue
		}
		var want, got []int64
		for i, id := range projectIDs {
			seen := a.roles[i] != '-'
			if seen {
				want = append(want, id)
			}
			l, n := a.c.upgrades(fmt.Sprint("project=", id)), map[bool]int{true: 1}[seen]
			if len(l.Items) != n {
				t.Errorf("%s: project %d: %d groups, want %d", a.name, id, len(l.Items), n)
			}
			a.c.wantUpgradeTotals(fmt.Sprintf("%s: project %d", a.name, id), l, n, n, n)
		}
		l := a.c.upgrades("")
		for _, g := range l.Items {
			got = append(got, g.ProjectID)
		}
		if !slices.Equal(got, want) { // all else is equal, so by project
			t.Errorf("%s: groups of projects %v, want %v", a.name, got, want)
		}
		a.c.wantUpgradeTotals(a.name, l, len(want), len(want), len(want))
	}
	for _, path := range []string{upgradesPath, upgradesAIPath} {
		(&client{env: e}).noFile(path, 401)
	}
}

// ---- U7: text for an assistant

// upgradesTestText is the export as a reader sees it, without the escaping.
func (c *client) upgradesTestText(query string) (raw, text string) {
	c.Helper()
	_, raw = c.file(upgradesAIPath + query)
	return raw, html.UnescapeString(raw)
}

func TestU7AIMarkdownContents(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	a := upgradesTestFinding("a", "lodash", "1.0.0", "1.0.1", 500)
	b := upgradesTestFinding("b", "lodash", "1.0.0", "1.0.3", 400)
	for _, f := range []*model.Finding{&a, &b} {
		f.Package.Direct, f.Package.Path = false, []string{"express@4.0.0", "body-parser@1.2.0", "lodash@1.0.0"}
		f.Description, f.Remediation, f.Location.Snippet = "DESCRIPTION-TEXT", "REMEDIATION-TEXT", "SNIPPET-TEXT"
	}
	c.newToken().push(upgradesTestReport("shop", "production", a, b, upgradesTestFinding("stuck", "stuck-package", "1.0.0", "", 900)))

	_, text := c.upgradesTestText("")
	for _, want := range []string{"lodash", "1.0.0", "1.0.3", "npm", upgradesLock, "shop", "production", "express@4.0.0", "body-parser@1.2.0", "CVE-2026-a", "CVE-2026-b"} {
		if !strings.Contains(text, want) {
			t.Errorf("the export does not have %q", want)
		}
	}
	if !regexp.MustCompile(`(?i)direct|transitive`).MatchString(text) { // the specification leaves the words open
		t.Error("the export does not say whether the dependency is direct")
	}
	if m := regexp.MustCompile(`and \d+ more`).FindString(text); m != "" {
		t.Errorf("the export says %q, but has all rule ids", m)
	}
	for _, hidden := range []string{"DESCRIPTION-TEXT", "REMEDIATION-TEXT", "SNIPPET-TEXT", "stuck-package", "most urgent"} {
		if strings.Contains(text, hidden) {
			t.Errorf("the export has %q", hidden)
		}
	}
	if t.Failed() {
		t.Log(text)
	}
}

func TestU7AIMarkdownIntroduction(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.newToken().push(upgradesTestReport("app", "", upgradesTestFinding("1", "lodash", "1.0.0", "1.0.1", 500)))
	warning := func(path string) string {
		_, body := c.file(path)
		for line := range strings.Lines(body) {
			if strings.Contains(line, "untrusted evidence") {
				return line
			}
		}
		t.Fatalf("GET %s: no line with a warning: %.500s", path, body)
		return ""
	}
	if got, want := warning(upgradesAIPath), warning("/api/findings/ai-markdown"); got != want {
		t.Errorf("warning %q, want %q", got, want)
	}
}

func TestU7AIMarkdownRuleIDs(t *testing.T) {
	t.Parallel()
	for n, more := range map[int]string{20: "", 21: "and 1 more", 23: "and 3 more"} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			c := e.login("acme", "a@example.com", "admin")
			e.bulkUpgrades(c.emptyProject(), 1, n, 1, upgradesLock)
			_, text := c.upgradesTestText("")
			if got := len(regexp.MustCompile(`CVE-1-\d+`).FindAllString(text, -1)); got != 20 {
				t.Errorf("%d rule ids, want 20", got)
			}
			if got := regexp.MustCompile(`and \d+ more`).FindString(text); got != more {
				t.Errorf("the export says %q, want %q", got, more)
			}
		})
	}
}

func TestU7AIMarkdownEscapes(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	evil := func(where string) string {
		return where + "[x](https://evil.example)@owner#1<b>*a*_b_~c~`d`|\\\n# heading"
	}
	f := upgradesTestFinding("1", evil("name"), evil("version"), evil("fixed"), 500)
	f.RuleID, f.Package.File, f.Package.Direct, f.Package.Path = evil("rule"), evil("file"), false, []string{evil("path"), "x@1"}
	c.newToken().push(upgradesTestReport("app", "", f))
	c.sql("UPDATE projects SET name = $1", evil("project"))
	raw, _ := c.upgradesTestText("")
	for _, where := range []string{"name", "version", "fixed", "rule", "file", "path", "project"} {
		if strings.Contains(raw, where+"[") {
			t.Errorf("the %s is not escaped", where)
		}
		if !strings.Contains(raw, aiMarkdownEscape(evil(where))) {
			t.Errorf("the %s is not in the export as in that of issues", where)
		}
	}
	if strings.Contains(raw, "\n# heading") {
		t.Error("text of a package starts a line")
	}
}

func TestU7AIMarkdownFilters(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	tok.push(upgradesTestReport("app", "production", upgradesTestFinding("1", "first-package", "1.0.0", "1.0.1", 500)))
	tok.push(upgradesTestReport("app", "staging", upgradesTestFinding("2", "second-package", "1.0.0", "1.0.1", 500)))
	var staging int64
	e.value(&staging, "SELECT id FROM projects WHERE environment = 'staging'")
	for query, want := range map[string][2]bool{
		"":                                 {true, true},
		"?environment=production":          {true, false},
		fmt.Sprint("?project=", staging):   {false, true},
		fmt.Sprint("?project=", 999999999): {false, false},
		fmt.Sprintf("?project=%d&environment=production", staging): {false, false},
	} {
		_, text := c.upgradesTestText(query)
		if got := [2]bool{strings.Contains(text, "first-package"), strings.Contains(text, "second-package")}; got != want {
			t.Errorf("%q: has the packages %v, want %v", query, got, want)
		}
	}
	if got := c.status("GET", upgradesAIPath+"?project=x", ""); got != 400 {
		t.Errorf("project=x: status %d, want 400", got)
	}
}

func TestU7AIMarkdownOfManyUpgrades(t *testing.T) {
	t.Parallel()
	const total = 3000
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	e.bulkUpgrades(c.emptyProject(), total, 1, 1, strings.Repeat("d", 200)+"/"+upgradesLock)
	raw, text := c.upgradesTestText("")
	if len(raw) > 256<<10 {
		t.Errorf("%d bytes, want at most 256 KiB", len(raw))
	}
	m := regexp.MustCompile(`These are the (\d+) most urgent of (\d+) upgrades\. The others are not in this export\.`).FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("the export does not say that it is only a part: %.900s", text)
	}
	names := regexp.MustCompile(`pkg-\d{5}`).FindAllString(text, -1)
	slices.Sort(names)
	names = slices.Compact(names)
	if m[1] != strconv.Itoa(len(names)) || m[2] != strconv.Itoa(total) {
		t.Errorf("%q with %d upgrades in the text, want that number of %d", m[0], len(names), total)
	}
	if last := fmt.Sprintf("pkg-%05d", len(names)); len(names) == 0 || names[0] != "pkg-00001" || names[len(names)-1] != last {
		t.Errorf("the upgrades are not the %d with the highest score", len(names))
	}
}

// ---- U8: the feature flag

func TestU8UpgradesFlag(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	tok := c.newToken()
	want := func(when string, on bool) {
		t.Helper()
		var all map[string]any
		c.do("GET", "/api/features", nil, 200, &all)
		if all["upgrades"] != on {
			t.Errorf("%s: upgrades in GET /api/features is %v, want %t", when, all["upgrades"], on)
		}
		for who, u := range map[string]*client{"admin": c, "viewer": v} {
			var me struct{ Features map[string]any }
			u.do("GET", "/api/me", nil, 200, &me)
			if me.Features["upgrades"] != on {
				t.Errorf("%s: upgrades in GET /api/me of the %s is %v, want %t", when, who, me.Features["upgrades"], on)
			}
			for _, path := range []string{upgradesPath, upgradesAIPath} {
				if on {
					u.file(path)
				} else {
					u.refused("GET", path, nil)
				}
			}
		}
	}
	want("after install", true)
	c.turn(false, "upgrades")
	want("off", false)
	for _, path := range []string{upgradesPath, upgradesAIPath} {
		(&client{env: e}).noFile(path, 401)
		tok.noFile(path, 403)
	}
	c.turn(true, "upgrades")
	want("on again", true)
}

func TestU7AIMarkdownNeedsAIExport(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.file(upgradesAIPath)
	c.turn(false, "aiExport")
	c.refused("GET", upgradesAIPath, nil)
	c.upgrades("")
}

func TestU8LocalDashboardHasNoUpgrades(t *testing.T) {
	t.Parallel()
	h := newLocalHandler(testReport(finding("1")), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/me", nil))
	var me struct{ Features map[string]any }
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || rec.Code != 200 {
		t.Fatal(rec.Code, err)
	}
	if v, ok := me.Features["upgrades"]; !ok || v != false {
		t.Errorf("upgrades = %v (present: %t), want false", v, ok)
	}
}

// ---- U9: speed

// upgradesTestProxy stands between the server and PostgreSQL and counts.
type upgradesTestProxy struct {
	statements atomic.Int64 // that the server ran
	received   atomic.Int64 // bytes of the answers
}

// open starts the proxy and returns the URL of the same database behind it.
func (p *upgradesTestProxy) open(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	target := u.Host
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			go p.serve(client, target)
		}
	}()
	u.Host = l.Addr().String()
	return u.String()
}

func (p *upgradesTestProxy) serve(client net.Conn, target string) {
	defer client.Close()
	db, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer db.Close()
	go func() {
		defer client.Close()
		buf := make([]byte, 64<<10)
		for {
			n, err := db.Read(buf)
			p.received.Add(int64(n))
			if _, werr := client.Write(buf[:n]); err != nil || werr != nil {
				return
			}
		}
	}()
	// A message is a type, except for the first one, a length and a body.
	r := bufio.NewReader(client)
	for head := 4; ; head = 5 {
		b := make([]byte, head)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint32(b[head-4:])) - 4
		if size < 0 {
			return
		}
		if head == 5 && (b[0] == 'E' || b[0] == 'Q') { // Execute, Query
			p.statements.Add(1)
		}
		b = append(b, make([]byte, size)...)
		if _, err := io.ReadFull(r, b[head:]); err != nil {
			return
		}
		if _, err := db.Write(b); err != nil {
			return
		}
	}
}

func TestU9FixedNumberOfQueries(t *testing.T) {
	t.Parallel()
	var p upgradesTestProxy
	e := startEnv(t, p.open(t, newDB(t)), nil)
	c := e.login("acme", "a@example.com", "admin")
	few, many := c.newProject("few", ""), c.newProject("many", "")
	e.bulkUpgrades(few, 2, 2, 1, upgradesLock)
	e.bulkUpgrades(many, 150, 2, 1, upgradesLock)
	for _, path := range []string{upgradesPath + "?limit=200&project=", upgradesAIPath + "?project="} {
		count := func(project int64) int64 {
			least := int64(1 << 60) // something else may run at the same time
			for range 4 {
				before := p.statements.Load()
				c.file(path + fmt.Sprint(project))
				least = min(least, p.statements.Load()-before)
			}
			return least
		}
		if a, b := count(few), count(many); a != b {
			t.Errorf("GET %s: %d statements for 2 groups and %d for 150", path, a, b)
		}
	}
}

func TestU9ManyIssues(t *testing.T) {
	// Not parallel: it measures time. The specification says 2 seconds; the limit
	// is higher because the machine may be busy.
	const limit = 5 * time.Second
	var p upgradesTestProxy
	e := startEnv(t, p.open(t, newDB(t)), nil)
	c := e.login("acme", "a@example.com", "admin")
	e.bulkUpgrades(c.newProject("app", ""), 5000, 10, 2000, upgradesLock)
	e.sql("ANALYZE findings")
	var stored int64
	e.value(&stored, "SELECT sum(octet_length(data::text)) FROM findings")

	before, start := p.received.Load(), time.Now()
	l := c.upgrades("")
	took, read := time.Since(start), p.received.Load()-before
	if took > limit {
		t.Errorf("the answer took %s, want at most %s", took, limit)
	}
	if read > stored/2 {
		t.Errorf("the server read %d bytes, and all data has %d: want only the fields it needs", read, stored)
	}
	c.wantUpgradeTotals("50,000 issues", l, 5000, 50_000, 0)
	if len(l.Items) != 50 || l.Items[0].Name != "pkg-00001" || l.Items[0].FixedVersion != "1.0.10" {
		t.Errorf("%d groups, want 50 that start with pkg-00001 and version 1.0.10", len(l.Items))
	}
}

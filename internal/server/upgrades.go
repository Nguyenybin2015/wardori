package server

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/fix"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

const (
	maxUpgradeFindings = 100 // listed for one upgrade
	maxUpgradeRules    = 20  // named for one upgrade in the text for an assistant
)

var upgradeKinds = set("sca", "container")

// upgrade is one change of a dependency, and the open findings that it ends.
type upgrade struct {
	ProjectID    int64            `json:"projectId"`
	ProjectName  string           `json:"projectName"`
	Environment  string           `json:"environment"`
	Kind         string           `json:"kind"`
	Ecosystem    string           `json:"ecosystem"`
	Name         string           `json:"name"`
	Version      string           `json:"version"`
	File         string           `json:"file"`
	Direct       bool             `json:"direct"`
	FixedVersion string           `json:"fixedVersion"` // ends all findings; empty when no single version is known to
	Major        bool             `json:"major"`
	Counts       counts           `json:"counts"`
	Issues       int              `json:"issues"`
	Score        int              `json:"score"`
	KEV          bool             `json:"kev"`
	Path         []string         `json:"path,omitempty"`
	Findings     []upgradeFinding `json:"findings"`

	matches bool // at least one finding matches the filters
	fixes   []string
}

type upgradeFinding struct {
	ID       int64          `json:"id"`
	RuleID   string         `json:"ruleId"`
	Severity model.Severity `json:"severity"`
	Title    string         `json:"title"`
	score    int
}

type upgradeKey struct {
	project                              int64
	kind, ecosystem, name, version, file string
}

type upgradeList struct {
	Items     []*upgrade `json:"items"`
	Total     int        `json:"total"`
	Issues    int        `json:"issues"`
	Unfixable int        `json:"unfixable"`
}

// upgradeFilter has the conditions on findings f of one request: what the
// caller may see and chose to look at, and what a finding must match for its
// upgrade to be listed. An upgrade always counts all its findings.
type upgradeFilter struct {
	args         args
	scope, match string
}

func (c *caller) upgradeFilter(q *query) *upgradeFilter {
	f := &upgradeFilter{match: "true"}
	f.scope = "f.project_id IN (" + c.scope(&f.args, viewer, q.environment()) + ") AND f.org_id = " + f.args.add(c.org) +
		" AND f.kind IN ('sca', 'container') AND " + effectiveOpenF
	if v := q.Get("project"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			q.reject("project")
		}
		f.scope += " AND f.project_id = " + f.args.add(id)
	}
	if v := q.list("severity", severities); v != nil {
		f.match += " AND f.severity = ANY(" + f.args.add(v) + ")"
	}
	if v := q.list("kind", upgradeKinds); v != nil {
		f.match += " AND f.kind = ANY(" + f.args.add(v) + ")"
	}
	if q.flag("kev") {
		f.match += " AND f.kev"
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		f.match += " AND f.search LIKE " + f.args.add(likePattern(v))
	}
	return f
}

// loadUpgrades returns one page of upgrades, the most urgent first. It reads
// all findings with a fix, but only the columns to group them by.
func loadUpgrades(ctx context.Context, tx pgx.Tx, f *upgradeFilter, limit, offset int) (*upgradeList, error) {
	groups := map[upgradeKey]*upgrade{}
	// OFFSET 0 keeps the package apart, so that the row is unpacked once.
	rows, _ := tx.Query(ctx, `SELECT f.id, f.project_id, f.kind, f.severity, f.score, f.kev, `+f.match+`, f.data->>'ruleId',
			coalesce(p.p->>'ecosystem', ''), p.p->>'name', coalesce(p.p->>'version', ''), coalesce(nullif(p.p->>'file', ''), f.data->'location'->>'file', ''),
			coalesce(p.p->>'fixedVersion', ''), coalesce((p.p->>'direct')::boolean, false)
		FROM findings f, LATERAL (SELECT f.data->'package' AS p OFFSET 0) p
		WHERE `+f.scope+` AND f.fixable AND p.p->>'name' <> ''`, f.args...)
	var id, project int64
	var severity model.Severity
	var kind, rule, ecosystem, name, version, file, fixed string
	var score int
	var kev, match, direct bool
	_, err := pgx.ForEachRow(rows, []any{&id, &project, &kind, &severity, &score, &kev, &match, &rule, &ecosystem, &name, &version, &file, &fixed, &direct}, func() error {
		k := upgradeKey{project, kind, ecosystem, scanner.NormalizeName(ecosystem, name), version, file}
		u := groups[k]
		if u == nil {
			u = &upgrade{ProjectID: project, Kind: kind, Ecosystem: ecosystem, Name: name, Version: version, File: file}
			groups[k] = u
		}
		u.Name = min(u.Name, name)
		u.Direct, u.KEV, u.matches = u.Direct || direct, u.KEV || kev, u.matches || match
		u.Score = max(u.Score, score)
		u.Issues++
		u.Counts.add(severity)
		if !slices.Contains(u.fixes, fixed) {
			u.fixes = append(u.fixes, fixed)
		}
		u.Findings = append(u.Findings, upgradeFinding{ID: id, RuleID: rule, Severity: severity, score: score})
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := &upgradeList{Items: []*upgrade{}}
	for _, u := range groups {
		if u.matches {
			out.Items = append(out.Items, u)
			out.Issues += u.Issues
		}
	}
	out.Total = len(out.Items)
	slices.SortFunc(out.Items, func(a, b *upgrade) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.Issues, a.Issues), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version),
			cmp.Compare(a.ProjectID, b.ProjectID), cmp.Compare(a.File, b.File), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Ecosystem, b.Ecosystem))
	})
	out.Items = out.Items[min(offset, out.Total):min(offset+limit, out.Total)]
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM findings f WHERE "+f.scope+" AND "+f.match+" AND NOT f.fixable AND f.data->'package'->>'name' <> ''", f.args...).Scan(&out.Unfixable); err != nil {
		return nil, err
	}
	return out, out.complete(ctx, tx)
}

// complete adds to the upgrades on the page what grouping did not need.
func (l *upgradeList) complete(ctx context.Context, tx pgx.Tx) error {
	var ids, top, projects []int64
	findings, first := map[int64]*upgradeFinding{}, map[int64]*upgrade{}
	for _, u := range l.Items {
		slices.SortFunc(u.Findings, func(a, b upgradeFinding) int {
			return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(b.ID, a.ID))
		})
		u.Findings = slices.Clip(u.Findings[:min(len(u.Findings), maxUpgradeFindings)])
		u.FixedVersion, u.Major = upgradeTarget(u.Ecosystem, u.Name, u.Version, u.fixes)
		for i := range u.Findings {
			ids = append(ids, u.Findings[i].ID)
			findings[u.Findings[i].ID] = &u.Findings[i]
		}
		top, first[u.Findings[0].ID] = append(top, u.Findings[0].ID), u
		projects = append(projects, u.ProjectID)
	}
	var id int64
	var title string
	var path []string
	rows, _ := tx.Query(ctx, `SELECT id, coalesce(data->>'title', ''), CASE WHEN id = ANY($2) THEN data->'package'->'path' END FROM findings WHERE id = ANY($1)`, ids, top)
	if _, err := pgx.ForEachRow(rows, []any{&id, &title, &path}, func() error {
		findings[id].Title = title
		if u := first[id]; u != nil {
			u.Path = path
		}
		return nil
	}); err != nil {
		return err
	}
	names := map[int64][2]string{}
	var name, environment string
	rows, _ = tx.Query(ctx, "SELECT id, name, environment FROM projects WHERE id = ANY($1)", projects)
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &environment}, func() error {
		names[id] = [2]string{name, environment}
		return nil
	}); err != nil {
		return err
	}
	for _, u := range l.Items {
		u.ProjectName, u.Environment = names[u.ProjectID][0], names[u.ProjectID][1]
	}
	return nil
}

// upgradeTarget picks the version that fixes every finding, as `wardori fix`
// does. Packages of a Linux distribution have versions that it cannot read:
// then it is the highest one, unless a fix names one version per release.
func upgradeTarget(ecosystem, name, version string, fixes []string) (to string, major bool) {
	if to, major, ok := fix.Target(ecosystem, name, version, fixes); ok {
		return to, major
	}
	for _, f := range fixes {
		if strings.Contains(f, ",") {
			return "", false
		}
		if to == "" || scanner.CompareVersions(f, to) > 0 {
			to = f
		}
	}
	if scanner.CompareVersions(to, version) <= 0 {
		return "", false // the fix is in an older release line
	}
	return to, false
}

func (s *server) upgrades(ctx context.Context, c *caller, f *upgradeFilter, limit, offset int, flags ...flag) (out *upgradeList, err error) {
	err = s.db.readTx(ctx, func(tx pgx.Tx) error {
		if err := requireFlags(ctx, tx, c.org, append(flags, flagUpgrades)); err != nil {
			return err
		}
		out, err = loadUpgrades(ctx, tx, f, limit, offset)
		return err
	})
	return out, err
}

func (s *server) listUpgrades(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	f := c.upgradeFilter(q)
	limit, offset := q.limit(), q.int("offset", 0)
	if q.err != nil {
		return q.err
	}
	out, err := s.upgrades(r.Context(), c, f, limit, offset)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) upgradesAIMarkdown(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	f := c.upgradeFilter(q)
	if q.err != nil {
		return q.err
	}
	out, err := s.upgrades(r.Context(), c, f, aiMarkdownMaxIssues, 0, flagAIExport)
	if err != nil {
		return err
	}
	return writeAIMarkdown(w, "wardori-upgrades.md", formatAIUpgrades(out))
}

func formatAIUpgrades(l *upgradeList) string {
	entries := make([]string, len(l.Items))
	for n, u := range l.Items {
		entries[n] = formatAIUpgrade(n+1, u)
	}
	return aiMarkdownDocument("# Wardori upgrades\n\n", "## Upgrades\n\nEach upgrade ends all open issues that are listed with it, unless it says that no single version is known.\n\n", "upgrades", entries, l.Total)
}

func formatAIUpgrade(n int, u *upgrade) string {
	var b strings.Builder
	fact := func(name, value string) {
		if value != "" {
			fmt.Fprintf(&b, "- %s: %s\n", name, value)
		}
	}
	fmt.Fprintf(&b, "### %d. %s\n\n", n, aiMarkdownText(u.Name, 160))
	fact("Installed version", aiMarkdownText(u.Version, 160))
	if u.FixedVersion != "" {
		major := ""
		if u.Major {
			major = " (a new major version: check for breaking changes)"
		}
		fact("Upgrade to", aiMarkdownText(u.FixedVersion, 160)+" or later"+major)
	} else {
		fact("Upgrade to", "no single version is known to fix all of these issues; check each one")
	}
	fact("Ecosystem", aiMarkdownText(u.Ecosystem, 40))
	fact("File", aiMarkdownText(u.File, 300))
	fact("Project", aiMarkdownText(u.ProjectName, 160))
	fact("Environment", aiMarkdownText(u.Environment, 160))
	if u.Direct {
		fact("Dependency", "direct")
	} else {
		fact("Dependency", "transitive")
		path := make([]string, len(u.Path))
		for i, p := range u.Path {
			path[i] = aiMarkdownText(p, 160)
		}
		fact("Comes in through", strings.Join(path, " &gt; "))
	}
	if u.KEV {
		fact("Known exploited", "yes")
	}
	rules := make([]string, min(len(u.Findings), maxUpgradeRules))
	for i := range rules {
		rules[i] = aiMarkdownText(u.Findings[i].RuleID, 120)
	}
	more := ""
	if u.Issues > len(rules) {
		more = fmt.Sprintf(" and %d more", u.Issues-len(rules))
	}
	fact("Fixes", strings.Join(rules, ", ")+more)
	b.WriteString("\n")
	return b.String()
}

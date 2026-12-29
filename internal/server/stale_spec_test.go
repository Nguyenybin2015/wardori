package server

// Tests of docs/specs/stale-projects.md. The code at the start of every name is
// that of the behaviour in the specification.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ---- helpers

// pastScan is a scan that was created, and finished if its status says so, some time ago.
type pastScan struct {
	status string
	ago    time.Duration
}

// oldProject creates a project some time ago, with its scans in order. The
// clock is that of the database.
func (c *client) oldProject(name, environment string, created time.Duration, scans ...pastScan) int64 {
	c.Helper()
	var p struct{ ID int64 }
	c.do("POST", "/api/projects", map[string]string{"name": name, "environment": environment}, 201, &p)
	c.sql("UPDATE projects SET created_at = now() - make_interval(secs => $2) WHERE id = $1", p.ID, created.Seconds())
	for _, s := range scans {
		c.sql(`INSERT INTO scans (project_id, status, trigger, created_at, finished_at) VALUES ($1, $2::text, 'push', now() - make_interval(secs => $3),
			CASE WHEN $2::text IN ('done', 'failed') THEN now() - make_interval(secs => $3) END)`, p.ID, s.status, s.ago.Seconds())
	}
	return p.ID
}

func done(ago time.Duration) pastScan { return pastScan{"done", ago} }

func (c *client) projectList(query string) []map[string]any {
	c.Helper()
	var out []map[string]any
	c.do("GET", "/api/projects"+query, nil, 200, &out)
	return out
}

// wantStaleInList checks the field in the list, by name of the project.
func (c *client) wantStaleInList(when string, want map[string]bool) {
	c.Helper()
	got := map[string]any{}
	for _, p := range c.projectList("") {
		got[p["name"].(string)] = p["stale"]
	}
	for name, stale := range want {
		if got[name] != stale {
			c.Errorf("%s: project %q has stale %v, want %t", when, name, got[name], stale)
		}
	}
}

// wantStaleEverywhere checks a project in the list, on its own and in the overview.
func (c *client) wantStaleEverywhere(when string, id int64, want bool) {
	c.Helper()
	var one map[string]any
	c.do("GET", fmt.Sprintf("/api/projects/%d", id), nil, 200, &one)
	var o struct{ TopProjects []map[string]any }
	c.do("GET", "/api/overview", nil, 200, &o)
	for where, ps := range map[string][]map[string]any{"list": c.projectList(""), "detail": {one}, "topProjects": o.TopProjects} {
		i := slices.IndexFunc(ps, func(p map[string]any) bool { return p["id"] == float64(id) })
		if i < 0 {
			c.Errorf("%s: project %d is not in %s", when, id, where)
		} else if ps[i]["stale"] != want {
			c.Errorf("%s: project %d in %s has stale %v, want %t", when, id, where, ps[i]["stale"], want)
		}
	}
}

func (c *client) wantProjects(query, want string) {
	c.Helper()
	var names []string
	for _, p := range c.projectList(query) {
		names = append(names, p["name"].(string))
	}
	slices.Sort(names)
	if got := strings.Join(names, " "); got != want {
		c.Errorf("GET /api/projects%s: %q, want %q", query, got, want)
	}
}

func (c *client) wantStaleCount(query string, want int) {
	c.Helper()
	var o map[string]any
	c.do("GET", "/api/overview"+query, nil, 200, &o)
	if got := o["staleProjects"]; got != float64(want) {
		c.Errorf("GET /api/overview%s: staleProjects is %v, want %d", query, got, want)
	}
}

func (c *client) wantStaleDays(want int) {
	c.Helper()
	var got map[string]any
	c.do("GET", "/api/stale-projects", nil, 200, &got)
	if !reflect.DeepEqual(got, map[string]any{"days": float64(want)}) {
		c.Errorf("GET /api/stale-projects: %v, want only days %d", got, want)
	}
}

func (c *client) setStaleDays(n int) {
	c.Helper()
	var got map[string]any
	c.do("PUT", "/api/stale-projects", map[string]int{"days": n}, 200, &got)
	if !reflect.DeepEqual(got, map[string]any{"days": float64(n)}) {
		c.Errorf("PUT /api/stale-projects: %v, want only days %d", got, n)
	}
}

// ---- S1: what is stale

func TestS1StaleByLastCompleteScan(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	want := map[string]bool{}
	add := func(name string, stale bool, created time.Duration, scans ...pastScan) {
		t.Helper()
		c.oldProject(name, "", created, scans...)
		want[name] = stale
	}
	const n = 14 * day
	add("scanned just under 14 days ago", false, 100*day, done(n-time.Minute))
	add("scanned just over 14 days ago", true, 100*day, done(n+time.Minute))
	add("never scanned, just under 14 days old", false, n-time.Minute)
	add("never scanned, just over 14 days old", true, n+time.Minute)
	// The creation counts only without a complete scan.
	add("new, with an old scan", true, time.Hour, done(20*day))
	// Other scans do not count.
	for _, status := range []string{"failed", "queued", "running"} {
		add("old scan, then "+status, true, 100*day, done(20*day), pastScan{status, time.Hour})
		add("only "+status, true, 20*day, pastScan{status, time.Hour})
		add("recent scan, then "+status, false, 100*day, done(day), pastScan{status, time.Hour})
		add("new, only "+status, false, day, pastScan{status, time.Hour})
	}
	c.wantStaleInList("default days", want)
}

func TestS1StaleFollowsLastScanAt(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	// lastScanAt is of the newest scan, even when an earlier one finished later.
	c.oldProject("newest finished long ago", "", 100*day, done(day), done(20*day))
	c.oldProject("newest finished recently", "", 100*day, done(20*day), done(day))
	for _, p := range c.projectList("") {
		var at time.Time
		if err := at.UnmarshalText([]byte(fmt.Sprint(p["lastScanAt"]))); err != nil {
			t.Fatal(err)
		}
		if want := time.Since(at) > 14*day; p["stale"] != want {
			t.Errorf("%s: lastScanAt %s and stale %v, want %t", p["name"], at, p["stale"], want)
		}
	}
	c.wantStaleInList("two complete scans", map[string]bool{"newest finished long ago": true, "newest finished recently": false})
}

// ---- S2: the number of days

func TestS2StaleDaysPerOrganisation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	a, b := e.login("acme", "a@example.com", "admin"), e.login("beta", "b@example.com", "admin")
	for _, c := range []*client{a, b} {
		c.oldProject("ten", "", 100*day, done(10*day))
		c.oldProject("twenty", "", 100*day, done(20*day))
		c.oldProject("new", "", 10*day)
	}
	e.wantCount(0, "org_settings")
	byDefault := map[string]bool{"ten": false, "twenty": true, "new": false}
	a.wantStaleInList("without settings", byDefault)
	a.wantStaleDays(14)

	a.setStaleDays(30)
	a.wantStaleInList("30 days", map[string]bool{"ten": false, "twenty": false, "new": false})
	a.setStaleDays(5)
	a.wantStaleInList("5 days", map[string]bool{"ten": true, "twenty": true, "new": true})
	b.wantStaleInList("the other organisation", byDefault)
	b.wantStaleDays(14)
}

func TestS2StaleDaysColumn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login("acme", "a@example.com", "admin")
	e.sql("INSERT INTO org_settings (org_id) SELECT id FROM orgs")
	e.wantCount(1, `information_schema.columns WHERE table_schema = 'public' AND table_name = 'org_settings' AND column_name = 'stale_days'
		AND data_type = 'integer' AND is_nullable = 'NO' AND column_default = '14'`)
	for _, tc := range []struct {
		days any
		code string // SQLSTATE; empty when the value is allowed
	}{{0, "23514"}, {1, ""}, {365, ""}, {366, "23514"}, {nil, "23502"}} {
		_, err := e.s.db.exec(context.Background(), "UPDATE org_settings SET stale_days = $1::int", tc.days)
		var pe *pgconn.PgError
		code := ""
		if errors.As(err, &pe) {
			code = pe.Code
		} else if err != nil {
			t.Fatal(err)
		}
		if code != tc.code {
			t.Errorf("stale_days = %v: SQLSTATE %q, want %q", tc.days, code, tc.code)
		}
	}
}

func TestS2StaleDaysUpgrade(t *testing.T) {
	t.Parallel()
	dsn := newDB(t)
	ctx := t.Context()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name < "migrations/013" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (name) VALUES ('acme')")
	exec("INSERT INTO org_settings (org_id, sla, sla_critical, sla_high) SELECT id, true, 3, 10 FROM orgs")

	e := startEnv(t, dsn, nil)
	c := e.login("acme", "a@example.com", "admin")
	e.wantCount(1, "schema_migrations WHERE name = 'migrations/013_stale_projects.sql'")
	c.wantSLA(3, 10, nil, nil)
	c.wantStaleDays(14)
}

// ---- S3: the API of the number of days

func TestS3AdminChangesStaleDays(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	wantAudit := func(want ...string) { // newest first
		t.Helper()
		if got := c.audits("stale.update"); !slices.Equal(got, want) {
			t.Errorf("audit %q, want %q", got, want)
		}
	}
	c.wantStaleDays(14)
	c.setStaleDays(14) // changes nothing
	wantAudit()
	c.setStaleDays(30)
	c.wantStaleDays(30)
	wantAudit("days: 14 -> 30")
	c.setStaleDays(30) // changes nothing
	wantAudit("days: 14 -> 30")
	for _, n := range []int{1, 365} {
		c.setStaleDays(n)
		c.wantStaleDays(n)
	}
	wantAudit("days: 1 -> 365", "days: 30 -> 1", "days: 14 -> 30")
}

func TestS3OnlyAdminsUseStaleDays(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	callers := map[string]*client{"token": c.newToken()}
	for _, role := range []string{"viewer", "developer", "member"} {
		callers[role], _ = c.addUser(role+"@example.com", role)
	}
	check := func(who string, u *client, want int) {
		t.Helper()
		for _, method := range []string{"GET", "PUT"} {
			if got := u.status(method, "/api/stale-projects", `{"days":30}`); got != want {
				t.Errorf("%s: %s /api/stale-projects: status %d, want %d", who, method, got, want)
			}
		}
	}
	for who, u := range callers {
		check(who, u, 403)
	}
	check("anonymous", &client{env: e}, 401)
	c.wantStaleDays(14)
}

func TestS3BadStaleDays(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, body := range []string{
		`{"days":0}`, `{"days":366}`, `{"days":-1}`, `{}`, `{"days":null}`, `{"days":"30"}`, `{"days":1.5}`,
		`{"days":30,"nope":1}`, `{"nope":30}`,
	} {
		if got := c.status("PUT", "/api/stale-projects", body); got != 400 {
			t.Errorf("PUT %s: status %d, want 400", body, got)
		}
	}
	if got := c.audits("stale.update"); len(got) != 0 {
		t.Errorf("audit %q, want none", got)
	}
	c.wantStaleDays(14)
}

func TestS3OtherSettingsAreKept(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.setStaleDays(30) // the first setting of the organisation
	c.wantSLA(7, 30, 90, 180)
	c.wantFlags()
	c.wantFeatures(false, false)

	c.setFeatures(`{"sla":true,"packages":false}`)
	c.wantStaleDays(30)
	c.do("PUT", "/api/sla", `{"critical":3,"high":10,"medium":null,"low":200}`, 200, nil)
	c.wantStaleDays(30)

	c.setStaleDays(45)
	c.wantSLA(3, 10, nil, 200)
	c.wantFlags("packages")
	c.wantFeatures(true, false)
	c.wantStaleDays(45)
}

// ---- S4: the feature flag

func TestS4StaleFlag(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	want := func(when string, on bool) {
		t.Helper()
		var all map[string]any
		c.do("GET", "/api/features", nil, 200, &all)
		if all["staleProjects"] != on {
			t.Errorf("%s: staleProjects in GET /api/features is %v, want %t", when, all["staleProjects"], on)
		}
		for who, u := range map[string]*client{"admin": c, "viewer": v} {
			var me struct{ Features map[string]any }
			u.do("GET", "/api/me", nil, 200, &me)
			if me.Features["staleProjects"] != on {
				t.Errorf("%s: staleProjects in GET /api/me of the %s is %v, want %t", when, who, me.Features["staleProjects"], on)
			}
		}
	}
	want("after install", true)
	for _, on := range []bool{false, true} {
		var out map[string]any
		c.do("PATCH", "/api/features", map[string]bool{"staleProjects": on}, 200, &out)
		if out["staleProjects"] != on {
			t.Errorf("PATCH: staleProjects is %v, want %t", out["staleProjects"], on)
		}
		want("after PATCH", on)
	}
}

func TestS4StaleProjectsOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	id := c.oldProject("old", "", 100*day, done(20*day))
	c.wantStaleEverywhere("on", id, true)
	c.wantStaleCount("", 1)

	c.turn(false, "staleProjects")
	for _, u := range []*client{c, v} {
		u.wantStaleEverywhere("off", id, false)
		u.wantStaleCount("", 0)
		u.refused("GET", "/api/projects?stale=1", nil)
		u.wantProjects("", "old")
	}
	c.wantStaleDays(14)
	c.setStaleDays(10)
	c.wantStaleDays(10)
	c.wantStaleEverywhere("off, after a change of the days", id, false)

	c.turn(true, "staleProjects")
	c.wantStaleDays(10)
	c.wantStaleEverywhere("on again", id, true)
	c.wantStaleCount("", 1)
	c.wantProjects("?stale=1", "old")
}

// ---- S5: the field

func TestS5StaleInEveryAnswer(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	old := c.oldProject("old", "", 100*day, done(20*day))
	never := c.oldProject("never", "", 20*day)
	fresh := c.oldProject("fresh", "", 100*day, done(day))
	for _, u := range []*client{c, v} {
		u.wantStaleEverywhere("scanned 20 days ago", old, true)
		u.wantStaleEverywhere("never scanned", never, true)
		u.wantStaleEverywhere("scanned yesterday", fresh, false)
	}
}

// ---- S6: the filter

func TestS6StaleFilter(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.oldProject("old-none", "", 100*day, done(20*day))
	c.oldProject("old-prod", "production", 100*day, done(20*day))
	c.oldProject("never-staging", "staging", 20*day)
	c.oldProject("fresh-prod", "production", 100*day, done(day))
	c.oldProject("fresh-staging", "staging", day)
	const all = "fresh-prod fresh-staging never-staging old-none old-prod"

	c.wantProjects("?stale=1", "never-staging old-none old-prod")
	c.wantProjects("?stale=1&environment=production", "old-prod")
	c.wantProjects("?stale=1&environment=staging", "never-staging")
	c.wantProjects("?stale=1&environment=-", "old-none")
	c.wantProjects("?environment=production", "fresh-prod old-prod")
	c.wantProjects("?stale=", all)

	// Other values mean what they mean for overdue in /api/findings.
	c.setFeatures(`{"sla":true}`)
	for _, v := range []string{"0", "false", "true", "2", "yes", "TRUE", "-1"} {
		want := c.status("GET", "/api/findings?overdue="+v, "")
		if got := c.status("GET", "/api/projects?stale="+v, ""); got != want {
			t.Errorf("stale=%s: status %d, want %d as for overdue=%s", v, got, want, v)
		}
	}
	c.wantProjects("?stale=true", "never-staging old-none old-prod")
	c.wantProjects("?stale=0", all)
	c.wantProjects("?stale=false", all)
	if got := c.status("GET", "/api/projects?stale=yes", ""); got != 400 {
		t.Errorf("stale=yes: status %d, want 400", got)
	}
}

// ---- S7: the number in the overview

func TestS7StaleCountInScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c, other := e.login("acme", "a@example.com", "admin"), e.login("beta", "b@example.com", "admin")
	c.wantStaleCount("", 0)
	// More than the overview lists.
	for i := range 6 {
		c.oldProject(fmt.Sprintf("pay-%d", i), "production", 100*day, done(20*day))
	}
	c.oldProject("pay-s", "staging", 20*day)
	c.oldProject("blog", "", 100*day, done(20*day))
	c.oldProject("pay-fresh", "production", 100*day, done(day))
	c.oldProject("fresh", "", day)

	limited, id := c.addUser("limited@example.com", "none")
	c.do("POST", "/api/grants", map[string]any{"subjectType": "user", "subjectId": id, "role": "viewer", "project": "pay-*", "environment": nil}, 201, nil)
	nobody, _ := c.addUser("nobody@example.com", "none")

	for _, tc := range []struct {
		who                              string
		u                                *client
		all, production, staging, noneOf int
	}{
		{"admin", c, 8, 6, 1, 1},
		{"viewer of pay-*", limited, 7, 6, 1, 0},
		{"nobody", nobody, 0, 0, 0, 0},
		{"other organisation", other, 0, 0, 0, 0},
	} {
		t.Log(tc.who)
		tc.u.wantStaleCount("", tc.all)
		tc.u.wantStaleCount("?environment=production", tc.production)
		tc.u.wantStaleCount("?environment=staging", tc.staging)
		tc.u.wantStaleCount("?environment=-", tc.noneOf)
	}
	var o map[string]json.RawMessage
	c.do("GET", "/api/overview", nil, 200, &o)
	if string(o["projects"]) != "10" {
		t.Errorf("projects is %s, want 10", o["projects"])
	}
}

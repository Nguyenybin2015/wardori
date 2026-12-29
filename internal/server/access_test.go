package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The fixture: four projects of acme, one of evil. Each has one open finding of
// a severity of its own, so every count shows which projects went into it.
const fixture = `
	DELETE FROM projects;
	INSERT INTO projects (id, org_id, name, environment, repo_url) OVERRIDING SYSTEM VALUE
		SELECT v.id, o.id, v.name, v.env, 'https://github.com/a/b' FROM (VALUES
			(101, 'acme', 'pay-api', 'production'), (102, 'acme', 'pay-web', 'staging'), (103, 'acme', 'blog', ''),
			(104, 'acme', 'pay-api', 'staging'), (105, 'evil', 'pay-api', 'production')) v (id, org, name, env) JOIN orgs o ON o.name = v.org;
	INSERT INTO findings (id, org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status) OVERRIDING SYSTEM VALUE
		SELECT p.id + 1000000, p.org_id, p.id, 'f' || p.id, 'sca', v.sev, 1, 100, 'unknown', true, true, 'needle', '{}', 'open'
		FROM projects p JOIN (VALUES (101, 'critical'), (102, 'high'), (103, 'medium'), (104, 'low'), (105, 'critical')) v (id, sev) USING (id);
	INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status, fixed_at, closed_at)
		SELECT org_id, id, 'old', 'sca', 'high', 1, 1, 'unknown', false, false, '', '{}', 'fixed', now(), now() FROM projects;
	INSERT INTO packages (project_id, name, version, data) SELECT id, 'p', '1', '{"name":"p"}' FROM projects;
	INSERT INTO scans (project_id, status, trigger) SELECT id, 'done', 'push' FROM projects`

var projectIDs = []int64{101, 102, 103, 104, 105}
var severityOf = []string{"critical", "high", "medium", "low", ""}
var envOf = []string{"production", "staging", "-", "staging", "production"}

type actor struct {
	name     string
	roles    string // on the five projects: - v d m a
	person   bool
	admin    bool
	creates  string // may create pay-x/production, pay-x/staging, zzz/unassigned, zzz/production
	moves102 int    // PATCH pay-web from staging to production
	c        *client
}

// spec says what a route needs. Exactly one of the fields is used.
type spec struct {
	public  int    // status for everybody
	person  int    // status for users; tokens get 403
	admin   int    // status for organisation admins; everybody else gets 403
	token   int    // status for tokens; users get 403
	list    bool   // every caller gets 200; contents are checked in TestListScopes
	need    byte   // role on the project in the path
	ok      int    // status with that role
	finding bool   // the id is that of a finding
	path    string // instead of the pattern's path
	body    string
}

// Admin routes use harmless requests: 400 and 404 mean the caller got past the role check.
var matrix = map[string]spec{
	"POST /api/login":               {public: 401, body: `{"email":"x@example.com","password":"x"}`},
	"POST /api/logout":              {public: 204, body: "no cookie"},
	"GET /api/auth-config":          {public: 200},
	"GET /api/sso/start":            {public: 303},
	"GET /api/sso/callback/{org}":   {public: 303},
	"GET /api/me":                   {list: true},
	"POST /api/me/password":         {person: 400, body: `{}`},
	"GET /api/environments":         {person: 200},
	"GET /api/overview":             {list: true},
	"GET /api/projects":             {list: true},
	"GET /api/findings":             {list: true},
	"GET /api/findings/ai-markdown": {person: 200},
	"GET /api/findings/export":      {person: 200, path: "/api/findings/export?format=csv"},
	"GET /api/upgrades":             {person: 200},
	"GET /api/report":               {person: 200},
	"GET /api/upgrades/ai-markdown": {person: 200},
	"POST /api/projects":            {list: true, body: "checked in TestMatrix"},
	"GET /api/projects/{id}":        {need: 'v', ok: 200}, "PATCH /api/projects/{id}": {need: 'm', ok: 200, body: `{"branch":"dev"}`},
	"DELETE /api/projects/{id}": {need: 'm', ok: 204}, "POST /api/projects/{id}/scan": {need: 'd', ok: 202},
	"GET /api/projects/{id}/scans": {need: 'v', ok: 200}, "GET /api/projects/{id}/packages": {need: 'v', ok: 200},
	"GET /api/projects/{id}/owners":      {need: 'm', ok: 200},
	"GET /api/findings/{id}":             {need: 'v', ok: 200, finding: true},
	"PATCH /api/findings/{id}":           {need: 'm', ok: 200, finding: true, body: `{"status":"ignored","reason":"x"}`},
	"POST /api/findings/{id}/ticket":     {need: 'm', ok: 409, finding: true, body: `{"target":"jira"}`}, // 409: turned off
	"PUT /api/findings/{id}/ticket":      {need: 'm', ok: 409, finding: true, body: `{"url":"https://acme.atlassian.net/browse/ABC-1"}`},
	"POST /api/findings/{id}/suggestion": {need: 'm', ok: 409, finding: true, body: `{}`}, // 409: turned off
	"GET /api/ai":                        {admin: 200},
	"PUT /api/ai":                        {admin: 400, body: `{}`},
	"DELETE /api/ai":                     {admin: 404},
	"GET /api/jira":                      {admin: 200},
	"PUT /api/jira":                      {admin: 400, body: `{}`},
	"DELETE /api/jira":                   {admin: 404},
	"GET /api/trackers/{target}":         {admin: 200, path: "/api/trackers/gitlab"},
	"PUT /api/trackers/{target}":         {admin: 400, body: `{}`, path: "/api/trackers/gitlab"},
	"DELETE /api/trackers/{target}":      {admin: 404, path: "/api/trackers/gitlab"},
	"POST /api/ingest":                   {token: 400, body: `{}`},
	"GET /api/sso":                       {admin: 200},
	"PUT /api/sso":                       {admin: 400, body: `{}`},
	"DELETE /api/sso":                    {admin: 404},
	"POST /api/environments":             {admin: 400, body: `{"name":"Not Valid"}`},
	"DELETE /api/environments/{name}":    {admin: 404, path: "/api/environments/nope"},
	"GET /api/groups":                    {admin: 200},
	"POST /api/groups":                   {admin: 400, body: `{}`},
	"PUT /api/groups/{id}":               {admin: 404, body: `{"name":"x"}`, path: "/api/groups/999999"},
	"DELETE /api/groups/{id}":            {admin: 404, path: "/api/groups/999999"},
	"GET /api/grants":                    {admin: 200},
	"POST /api/grants":                   {admin: 400, body: `{}`},
	"DELETE /api/grants/{id}":            {admin: 404, path: "/api/grants/0"},
	"GET /api/tokens":                    {admin: 200},
	"POST /api/tokens":                   {admin: 400, body: `{}`},
	"DELETE /api/tokens/{id}":            {admin: 404, path: "/api/tokens/999999"},
	"GET /api/users":                     {admin: 200},
	"POST /api/users":                    {admin: 400, body: `{}`},
	"PATCH /api/users/{id}":              {admin: 404, body: `{"role":"admin"}`, path: "/api/users/999999"},
	"DELETE /api/users/{id}":             {admin: 404, path: "/api/users/999999"},
	"GET /api/users/{id}/access":         {admin: 404, path: "/api/users/999999/access"},
	"GET /api/audit":                     {admin: 200},
	"GET /api/features":                  {admin: 200},
	"PATCH /api/features":                {admin: 400, body: `{}`},
	"GET /api/sla":                       {admin: 200},
	"PUT /api/sla":                       {admin: 400, body: `{}`},
	"GET /api/stale-projects":            {admin: 200},
	"PUT /api/stale-projects":            {admin: 400, body: `{}`},
	"GET /api/report-schedule":           {admin: 200},
	"PUT /api/report-schedule":           {admin: 400, body: `{}`},
	"POST /api/report-schedule/test":     {admin: 409},
	"GET /api/automation/rules":          {admin: 409},
	"POST /api/automation/rules":         {admin: 409, body: `{}`},
	"PUT /api/automation/rules/{id}":     {admin: 409, body: `{}`, path: "/api/automation/rules/999999"},
	"DELETE /api/automation/rules/{id}":  {admin: 409, path: "/api/automation/rules/999999"},
	"POST /api/automation/rules/preview": {admin: 409, body: `{}`},
}

var testKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

func ptr(s string) *string { return &s }

func setupActors(t *testing.T) (*env, []actor) {
	e := newEnv(t, func(c *Config) { c.Scan, c.SecretKey = noScan, testKey })
	root := e.login("acme", "root@example.com", "admin")
	evil := e.login("evil", "evil@example.com", "admin")

	mk := func(name, orgRole string, group bool, gs ...map[string]any) *client {
		email := strings.ReplaceAll(name, " ", ".") + "@example.com"
		var u user
		root.do("POST", "/api/users", map[string]string{"email": email, "password": password, "role": orgRole}, 201, &u)
		subject, id := "user", u.ID
		if group {
			var g struct{ ID int64 }
			root.do("POST", "/api/groups", map[string]any{"name": name, "memberIds": []int64{u.ID}}, 201, &g)
			subject, id = "group", g.ID
		}
		for _, g := range gs {
			g["subjectType"], g["subjectId"] = subject, id
			root.do("POST", "/api/grants", g, 201, nil)
		}
		return e.session(email)
	}
	g := func(role string, project, env any) map[string]any {
		return map[string]any{"role": role, "project": project, "environment": env}
	}
	tok := func(project, env *string) *client {
		var out struct{ Token string }
		root.do("POST", "/api/tokens", map[string]any{"name": "t", "project": project, "environment": env, "expiresInDays": 1}, 201, &out)
		return &client{env: e, bearer: out.Token}
	}
	actors := []actor{
		{"admin", "aaaa-", true, true, "yyyy", 200, root},
		{"org member", "mmmm-", true, false, "yyyy", 200, mk("org member", "member", false)},
		{"org developer", "dddd-", true, false, "nnnn", 403, mk("org developer", "developer", false)},
		{"org viewer", "vvvv-", true, false, "nnnn", 403, mk("org viewer", "viewer", false)},
		{"nobody", "-----", true, false, "nnnn", 404, mk("nobody", "none", false)},
		{"member of prefix", "mm-m-", true, false, "yynn", 200, mk("member of prefix", "none", false, g("member", "pay-*", nil))},
		{"viewer of production", "v----", true, false, "nnnn", 404, mk("viewer of production", "none", false, g("viewer", nil, "production"))},
		{"developer of blog", "--d--", true, false, "nnnn", 404, mk("developer of blog", "none", false, g("developer", "blog", nil))},
		{"member of one", "---m-", true, false, "nnnn", 404, mk("member of one", "none", false, g("member", "pay-api", "staging"))},
		{"member of unassigned", "--m--", true, false, "nnyn", 404, mk("member of unassigned", "none", false, g("member", nil, ""))},
		{"member of staging", "vmvm-", true, false, "nynn", 403, mk("member of staging", "viewer", false, g("member", nil, "staging"))},
		{"mixed", "d-vd-", true, false, "nnnn", 404, mk("mixed", "none", false, g("developer", "pay-api", nil), g("viewer", "pay-api", nil), g("viewer", "blog", ""))},
		{"group member", "m----", true, false, "ynny", 404, mk("group member", "none", true, g("member", nil, "production"))},
		{"group admin", "aaaa-", true, true, "yyyy", 200, mk("group admin", "none", true, g("admin", nil, nil))},
		{"literal wildcard characters", "-----", true, false, "nnnn", 404, mk("wild", "none", false, g("member", "pay_api", nil), g("member", "pay%*", nil))},
		{"token", "vvvv-", false, false, "nnnn", 403, tok(nil, nil)},
		{"scoped token", "v----", false, false, "nnnn", 403, tok(ptr("pay-*"), ptr("production"))},
		{"other organisation", "----a", true, true, "yyyy", 404, evil},
	}
	e.sql(fixture)
	return e, actors
}

func rank(b byte) int { return strings.IndexByte("-vdma", b) }

func TestMatrix(t *testing.T) {
	t.Parallel()
	e, actors := setupActors(t)
	e.s.logins.period = 0 // no rate limits here

	registered := map[string]bool{}
	for _, rt := range e.s.routes() {
		registered[rt.pattern] = true
		if _, ok := matrix[rt.pattern]; !ok {
			t.Errorf("%s is not in the access matrix", rt.pattern)
		}
	}
	for p := range matrix {
		if !registered[p] {
			t.Errorf("%s is in the matrix, but not a route", p)
		}
	}

	try := func(a actor, method, path, body string, want int) {
		t.Helper()
		// Not c.do, which stops at the first wrong status.
		if got := a.c.status(method, path, body); got != want {
			t.Errorf("%s: %s %s: status %d, want %d", a.name, method, path, got, want)
		}
		if method != "GET" {
			e.sql(fixture)
		}
	}
	for pattern, sp := range matrix {
		method, path, _ := strings.Cut(pattern, " ")
		if sp.path != "" {
			path = sp.path
		}
		anon := actor{name: "anonymous", c: &client{env: e}}
		if sp.public == 0 {
			try(anon, method, strings.ReplaceAll(path, "{id}", "101"), sp.body, 401)
		}
		for _, a := range actors {
			switch {
			case sp.public != 0:
				if a.name == "admin" && pattern == "POST /api/logout" {
					continue // would end the session
				}
				try(anon, method, path, sp.body, sp.public)
			case sp.person != 0:
				try(a, method, path, sp.body, map[bool]int{true: sp.person, false: 403}[a.person])
			case sp.admin != 0:
				try(a, method, path, sp.body, map[bool]int{true: sp.admin, false: 403}[a.admin])
			case sp.token != 0:
				try(a, method, path, sp.body, map[bool]int{true: 403, false: sp.token}[a.person])
			case sp.list:
				if !a.person {
					try(a, method, path, sp.body, 403)
				}
			case sp.need != 0:
				for i, id := range projectIDs {
					want := sp.ok
					if !a.person {
						want = 403
					} else if have := a.roles[i]; have == '-' {
						want = 404
					} else if rank(have) < rank(sp.need) {
						want = 403
					}
					if sp.finding {
						id += 1000000
					}
					try(a, method, strings.ReplaceAll(path, "{id}", fmt.Sprint(id)), sp.body, want)
				}
			}
		}
	}

	for _, a := range actors {
		for i, body := range []string{
			`{"name":"pay-x","environment":"production"}`, `{"name":"pay-x","environment":"staging"}`, `{"name":"zzz"}`, `{"name":"zzz","environment":"production"}`,
		} {
			try(a, "POST", "/api/projects", body, map[byte]int{'y': 201, 'n': 403}[a.creates[i]])
		}
		try(a, "PATCH", "/api/projects/102", `{"environment":"production"}`, a.moves102)
		if !a.person {
			try(a, "GET", "/api/me", "", 403)
			continue
		}
		var me profile
		a.c.do("GET", "/api/me", nil, 200, &me)
		// A member of a scope that the four attempts above do not hit can still create projects there.
		elsewhere := a.name == "member of one" || strings.HasPrefix(a.name, "literal")
		if me.CanCreateProjects != (strings.Contains(a.creates, "y") || elsewhere) {
			t.Errorf("%s: %+v", a.name, me)
		}
	}
}

func (c *client) status(method, path, body string) int {
	c.Helper()
	req, _ := http.NewRequest(method, c.ts.URL+path, strings.NewReader(body))
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	} else {
		req.Header.Set("X-Wardori", "1")
	}
	resp, err := http.DefaultTransport.RoundTrip(req) // does not follow redirects
	if err != nil {
		c.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestListScopes checks that lists, filters, totals and trends contain exactly the visible projects.
func TestListScopes(t *testing.T) {
	t.Parallel()
	_, actors := setupActors(t)
	for _, a := range actors {
		if !a.person {
			for _, env := range []string{"", "production", "staging", "-", "development"} {
				for _, path := range []string{"/api/projects", "/api/overview", "/api/findings", "/api/environments"} {
					if got := a.c.status("GET", path+"?environment="+env, ""); got != 403 {
						t.Errorf("%s: GET %s?environment=%s: status %d, want 403", a.name, path, env, got)
					}
				}
			}
			continue
		}
		for _, env := range []string{"", "production", "staging", "-", "development"} {
			var ids []int64
			want := map[string]int{}
			for i, id := range projectIDs {
				if a.roles[i] != '-' && (env == "" || env == envOf[i]) {
					ids = append(ids, id)
					sev := severityOf[i]
					if sev == "" {
						sev = "critical"
					}
					want[sev]++
				}
			}
			n := len(ids)
			where := a.name + " " + env
			var ps []project
			a.c.do("GET", "/api/projects?environment="+env, nil, 200, &ps)
			var got []int64
			for _, p := range ps {
				got = append(got, p.ID)
				if i := slices.Index(projectIDs, p.ID); roleNames[rank(a.roles[i])] != p.Role {
					t.Errorf("%s: role on %d is %s", where, p.ID, p.Role)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, ids) {
				t.Errorf("%s: projects %v, want %v", where, got, ids)
			}

			var ov overview
			a.c.do("GET", "/api/overview?environment="+env, nil, 200, &ov)
			open := counts{Critical: want["critical"], High: want["high"], Medium: want["medium"], Low: want["low"]}
			today := ov.Trend[29]
			if ov.Projects != n || ov.Open != open || ov.ByKind["sca"] != n || ov.KEV != n || ov.Fixable != n || ov.FixedLast30d != n || len(ov.TopProjects) != n ||
				(ov.MTTRDays != nil) != (n > 0) || (counts{today.Critical, today.High, today.Medium, today.Low, 0}) != open {
				t.Errorf("%s: overview %+v, want %d projects, %+v", where, ov, n, open)
			}

			for _, q := range []string{"", "&q=needle", "&status=open", "&severity=critical,high,medium,low", "&kev=1", "&fixable=1", "&sort=newest", "&limit=1", "&kind=sca&reach=unknown"} {
				total := n
				if q == "" || q == "&sort=newest" || q == "&limit=1" || strings.HasPrefix(q, "&severity") || strings.HasPrefix(q, "&kind") {
					total = 2 * n // with the fixed ones
				}
				var p page[issue]
				a.c.do("GET", "/api/findings?environment="+env+q, nil, 200, &p)
				if p.Total != total {
					t.Errorf("%s: findings %s: total %d, want %d", where, q, p.Total, total)
				}
				for _, i := range p.Items {
					if !slices.Contains(ids, i.ProjectID) || i.CanTriage != (rank(a.roles[slices.Index(projectIDs, i.ProjectID)]) >= 3) {
						t.Errorf("%s: unexpected issue %+v", where, i)
					}
				}
			}
		}
		for i, id := range projectIDs {
			var p page[issue]
			a.c.do("GET", fmt.Sprintf("/api/findings?project=%d", id), nil, 200, &p)
			if (p.Total == 0) != (a.roles[i] == '-') {
				t.Errorf("%s: %d findings in project %d", a.name, p.Total, id)
			}
		}
		if a.person {
			var envs []environment
			a.c.do("GET", "/api/environments", nil, 200, &envs)
			for _, x := range envs {
				n := 0
				for i := range projectIDs {
					if envOf[i] == x.Name && a.roles[i] != '-' {
						n++
					}
				}
				if x.Projects != n {
					t.Errorf("%s: environment %+v, want %d projects", a.name, x, n)
				}
			}
		}
	}
}

func TestIngestScope(t *testing.T) {
	t.Parallel()
	e, actors := setupActors(t)
	push := func(c *client, project, env string, want int) {
		t.Helper()
		r := testReport()
		r.Project, r.Environment = project, env
		c.do("POST", "/api/ingest", r, want, nil)
	}
	for _, a := range actors {
		switch a.name {
		case "token":
			push(a.c, "new", "", 200)
			push(a.c, "new", "staging", 200)
			push(a.c, "new", "nope", 422)
			push(a.c, "new", "Not a slug", 422)
		case "scoped token":
			push(a.c, "pay-api", "production", 200)
			push(a.c, "pay-new", "production", 200)
			push(a.c, "pay-secret", "staging", 403)
			push(a.c, "pay-secret", "", 403)
			push(a.c, "secret", "production", 403)
			push(a.c, "pay-secret", "nope", 403)
			e.sql("UPDATE tokens SET expires_at = now()")
			push(a.c, "pay-api", "production", 401)
		}
	}
	var ps []project
	actors[0].c.do("GET", "/api/projects", nil, 200, &ps)
	for _, p := range ps {
		if strings.Contains(p.Name, "secret") {
			t.Errorf("refused report created %+v", p)
		}
	}
	if len(ps) != 7 { // four, plus new, new/staging, pay-new
		t.Errorf("%d projects", len(ps))
	}
}

// TestConcurrentRevoke changes rights after the request was authenticated, but before it writes.
func TestConcurrentRevoke(t *testing.T) {
	t.Parallel()
	e, actors := setupActors(t)
	var c *client
	for _, a := range actors {
		if a.name == "member of one" {
			c = a.c
		}
	}
	ctx := t.Context()
	for name, change := range map[string]func(pgx.Tx) error{
		"environment move": func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE projects SET environment = 'development' WHERE id = 104")
			return err
		},
		"revoke": func(tx pgx.Tx) error {
			if err := lockAccess(ctx, tx, orgID(e, "acme")); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "DELETE FROM grants WHERE project = 'pay-api' AND environment = 'staging'")
			return err
		},
	} {
		for _, req := range []string{"PATCH /api/findings/1000104", "POST /api/projects/104/scan", "DELETE /api/projects/104", "PATCH /api/projects/104"} {
			e.sql(fixture)
			method, path, _ := strings.Cut(req, " ")
			got := make(chan int, 1)
			e.sql(`INSERT INTO grants (org_id, user_id, role, project, environment, created_by)
				SELECT org_id, id, 'member', 'pay-api', 'staging', '' FROM users WHERE email = 'member.of.one@example.com' ON CONFLICT DO NOTHING`)
			err := e.s.db.tx(ctx, func(tx pgx.Tx) error {
				if err := change(tx); err != nil {
					return err
				}
				go func() { got <- c.status(method, path, `{"status":"ignored","reason":"x","branch":"b"}`) }()
				select {
				case code := <-got:
					return fmt.Errorf("%s: did not wait, status %d", req, code)
				case <-time.After(150 * time.Millisecond):
					return nil
				}
			})
			if err != nil {
				t.Fatal(name, err)
			}
			if code := <-got; code != 404 {
				t.Errorf("%s during %s: status %d, want 404", req, name, code)
			}
		}
	}
}

func orgID(e *env, name string) (id int64) {
	e.s.db.conn(context.Background(), func(db *pgx.Conn) error {
		return db.QueryRow(context.Background(), "SELECT id FROM orgs WHERE name = $1", name).Scan(&id)
	})
	return id
}

func TestAccessAdministration(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "root@example.com", "admin")
	other := e.login("evil", "evil@example.com", "admin")
	var root, foreign, u user
	c.do("GET", "/api/me", nil, 200, &root)
	other.do("GET", "/api/me", nil, 200, &foreign)
	c.do("POST", "/api/users", map[string]string{"email": "u@example.com", "password": password, "role": "none"}, 201, &u)

	// environments
	c.do("POST", "/api/environments", `{"name":"qa"}`, 201, nil)
	c.do("POST", "/api/environments", `{"name":"qa"}`, 409, nil)
	for _, bad := range []string{"", "-x", "QA", "a_b", strings.Repeat("a", 41)} {
		c.do("POST", "/api/environments", map[string]string{"name": bad}, 400, nil)
	}
	var p project
	c.do("POST", "/api/projects", `{"name":"app","environment":"qa"}`, 201, &p)
	c.do("POST", "/api/projects", `{"name":"app","environment":"qa"}`, 409, nil)
	c.do("POST", "/api/projects", `{"name":"app","environment":"nope"}`, 422, nil)
	c.do("POST", "/api/projects", `{"name":"app"}`, 201, nil)
	c.do("DELETE", "/api/environments/qa", nil, 409, nil)
	path := fmt.Sprintf("/api/projects/%d", p.ID)
	c.do("PATCH", path, `{"environment":""}`, 409, nil)
	c.do("PATCH", path, `{"environment":"nope"}`, 422, nil)
	c.do("PATCH", path, `{"environment":"staging","branch":"main"}`, 200, &p)
	if p.Environment != "staging" || p.Branch != "main" || p.Role != "admin" {
		t.Errorf("%+v", p)
	}

	// grants
	grant := func(want int, kv ...any) (g grantRow) {
		t.Helper()
		in := map[string]any{"subjectType": "user", "subjectId": u.ID, "role": "viewer"}
		for i := 0; i < len(kv); i += 2 {
			in[kv[i].(string)] = kv[i+1]
		}
		c.do("POST", "/api/grants", in, want, &g)
		return g
	}
	g := grant(201, "environment", "qa")
	if g.SubjectName != "u@example.com" || g.CreatedBy != "root@example.com" || g.Project != nil || *g.Environment != "qa" {
		t.Errorf("%+v", g)
	}
	grant(409, "environment", "qa")
	grant(422, "environment", "nope")
	grant(400, "role", "admin", "project", "x")
	grant(400, "role", "admin", "environment", "qa")
	grant(400, "role", "none")
	grant(400, "project", "")
	grant(400, "subjectType", "users")
	grant(400, "subjectId", foreign.ID)
	c.do("DELETE", "/api/environments/qa", nil, 409, nil)
	other.do("DELETE", fmt.Sprintf("/api/grants/%d", g.ID), nil, 404, nil)
	c.do("DELETE", fmt.Sprintf("/api/grants/%d", g.ID), nil, 204, nil)
	c.do("DELETE", "/api/environments/qa", nil, 204, nil)

	// groups and effective access
	var gr group
	c.do("POST", "/api/groups", map[string]any{"name": "devs", "externalName": "ext", "memberIds": []int64{u.ID, u.ID}}, 201, &gr)
	if len(gr.Members) != 1 || gr.Members[0].Via != "manual" || *gr.ExternalName != "ext" {
		t.Errorf("%+v", gr)
	}
	c.do("POST", "/api/groups", map[string]any{"name": "devs"}, 409, nil)
	c.do("POST", "/api/groups", map[string]any{"name": "x", "memberIds": []int64{foreign.ID}}, 400, nil)
	gpath := fmt.Sprintf("/api/groups/%d", gr.ID)
	other.do("PUT", gpath, `{"name":"x"}`, 404, nil)
	other.do("DELETE", gpath, nil, 404, nil)
	grant(201, "subjectType", "group", "subjectId", gr.ID, "role", "member", "project", "app")
	grant(201, "environment", "staging")
	var acc struct {
		OrgRole  string
		Projects []projectAccess
	}
	upath := fmt.Sprintf("/api/users/%d", u.ID)
	c.do("GET", upath+"/access", nil, 200, &acc)
	other.do("GET", upath+"/access", nil, 404, nil)
	if got := fmt.Sprint(acc.OrgRole, acc.Projects); !strings.Contains(got, "none[{") || !strings.Contains(got, "app  member [group devs]") || !strings.Contains(got, "app staging member [group devs grant]") {
		t.Error(got)
	}
	us := e.session("u@example.com")
	us.do("GET", path, nil, 200, nil)
	c.do("PUT", gpath, `{"name":"devs2","memberIds":[]}`, 200, &gr)
	us.do("DELETE", path, nil, 403, nil) // still a viewer in staging
	c.do("DELETE", gpath, nil, 204, nil)

	// roles and the last admin
	other.do("PATCH", upath, `{"role":"viewer"}`, 404, nil)
	c.do("PATCH", upath, `{"role":"boss"}`, 400, nil)
	c.do("PATCH", fmt.Sprintf("/api/users/%d", root.ID), `{"role":"member"}`, 409, nil)
	c.do("PATCH", upath, `{"role":"admin"}`, 200, &u)
	e.sql("UPDATE users SET password_hash = NULL WHERE id = $1", u.ID) // cannot sign in without SSO, so does not count
	c.do("PATCH", fmt.Sprintf("/api/users/%d", root.ID), `{"role":"member"}`, 409, nil)
	us.do("DELETE", fmt.Sprintf("/api/users/%d", root.ID), nil, 409, nil)

	var au page[auditEntry]
	c.do("GET", "/api/audit?limit=200", nil, 200, &au)
	for _, want := range []string{"environment.create", "environment.delete", "project.update", "grant.create", "grant.delete", "group.create", "group.update", "group.delete", "user.role"} {
		if !slices.ContainsFunc(au.Items, func(a auditEntry) bool { return a.Action == want }) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func TestConcurrentDemotion(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	a, b := e.login("acme", "a@example.com", "admin"), e.login("acme", "b@example.com", "admin")
	var ua, ub user
	a.do("GET", "/api/me", nil, 200, &ua)
	b.do("GET", "/api/me", nil, 200, &ub)
	done := make(chan int, 2)
	go func() { done <- a.status("PATCH", fmt.Sprintf("/api/users/%d", ua.ID), `{"role":"viewer"}`) }()
	go func() { done <- b.status("DELETE", fmt.Sprintf("/api/users/%d", ua.ID), "") }()
	go func() { done <- b.status("PATCH", fmt.Sprintf("/api/users/%d", ub.ID), `{"role":"viewer"}`) }()
	codes := []int{<-done, <-done, <-done}
	var n int
	e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		return db.QueryRow(t.Context(), "SELECT count(*) FROM users WHERE role = 'admin'").Scan(&n)
	})
	if n != 1 {
		t.Errorf("%d admins left, codes %v", n, codes)
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "viewer")
	second := e.session("a@example.com")
	c.do("POST", "/api/me/password", map[string]string{"current": "wrong", "new": "another long password"}, 403, nil)
	c.do("POST", "/api/me/password", map[string]string{"current": password, "new": "short"}, 400, nil)
	c.do("POST", "/api/me/password", map[string]string{"current": password, "new": "another long password"}, 204, nil)
	c.do("GET", "/api/me", nil, 200, nil)
	second.do("GET", "/api/me", nil, 401, nil)
	(&client{env: e}).do("POST", "/api/login", map[string]string{"email": "a@example.com", "password": password}, 401, nil)
	(&client{env: e}).do("POST", "/api/login", map[string]string{"email": "a@example.com", "password": "another long password"}, 200, nil)
}

// TestUpgrade starts from a database as version 1 left it.
func TestUpgrade(t *testing.T) {
	t.Parallel()
	dsn := newDB(t)
	ctx := t.Context()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	v1, _ := migrations.ReadFile("migrations/001_init.sql")
	pw, err := (&server{bcryptSem: make(chan struct{}, 1)}).hashPassword(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		"CREATE TABLE schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())",
		"INSERT INTO schema_migrations (name) VALUES ('migrations/001_init.sql')", string(v1),
		"INSERT INTO orgs (name) VALUES ('acme'), ('beta')",
		"INSERT INTO users (org_id, email, password_hash, role) SELECT id, r || '@' || name, '" + string(pw) + "', r FROM orgs, unnest(ARRAY['viewer', 'member', 'admin']) r",
		"INSERT INTO projects (org_id, name) SELECT id, 'app' FROM orgs",
		fmt.Sprintf(`INSERT INTO tokens (org_id, name, prefix, token_hash) SELECT id, 'ci', 'wst_', '\x%x' FROM orgs WHERE name = 'acme'`, hash("wst_old")),
	} {
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	db.Close(ctx)

	e := startEnv(t, dsn, nil)
	for role, want := range map[string]int{"viewer": 403, "member": 200, "admin": 200} {
		c := e.session(role + "@acme")
		var me profile
		c.do("GET", "/api/me", nil, 200, &me)
		var ps []project
		c.do("GET", "/api/projects", nil, 200, &ps)
		if me.Role != role || len(ps) != 1 || ps[0].Environment != "" || ps[0].Role != role {
			t.Errorf("%s: %+v %+v", role, me, ps)
		}
		c.do("PATCH", fmt.Sprintf("/api/projects/%d", ps[0].ID), `{"branch":"main"}`, want, nil)
	}
	r := testReport(finding("1"))
	res := (&client{env: e, bearer: "wst_old"}).push(r)
	c := e.session("admin@acme")
	var ps []project
	c.do("GET", "/api/projects", nil, 200, &ps)
	var envs []environment
	c.do("GET", "/api/environments", nil, 200, &envs)
	if len(ps) != 1 || ps[0].ID != res.ProjectID || len(envs) != 3 || envs[0].Name != "development" {
		t.Errorf("%+v %+v", ps, envs)
	}
	var toks []tokenRow
	c.do("GET", "/api/tokens", nil, 200, &toks)
	if toks[0].Project != nil || toks[0].Environment != nil || toks[0].ExpiresAt != nil {
		t.Errorf("%+v", toks)
	}
	startEnv(t, dsn, nil) // a second start changes nothing
}

func TestSecretKey(t *testing.T) {
	for key, ok := range map[string]bool{"": true, testKey: true, "short": false, base64.StdEncoding.EncodeToString(make([]byte, 16)): false, "!!!": false} {
		if _, err := newAEAD(key); (err == nil) != ok {
			t.Errorf("%q: %v", key, err)
		}
	}
	a, _ := newAEAD(testKey)
	sealed := a.Seal(nil, nil, []byte("x"), secretContext(1, "https://a"))
	if _, err := a.Open(nil, nil, sealed, secretContext(2, "https://a")); err == nil {
		t.Error("secret of another organisation decrypts")
	}
}

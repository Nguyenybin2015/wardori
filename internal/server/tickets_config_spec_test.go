package server

// Tests of docs/specs/tickets.md, and of part D, F9 and F11 of
// docs/specs/triage-sla-export-tickets.md: the flag, the settings of Jira and
// the confirmation of repositories. The code at the start of every name is that
// of the example in the specification.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// ---- helpers

func (c *client) wantTicketsFlag(when string, want bool) {
	c.Helper()
	var me struct {
		Role     string
		Features map[string]any
	}
	c.do("GET", "/api/me", nil, 200, &me)
	if v, ok := me.Features["tickets"]; !ok || v != want {
		c.Errorf("%s: tickets in /api/me is %v (present: %t), want %t", when, v, ok, want)
	}
	if me.Role == "admin" {
		var all map[string]any
		c.do("GET", "/api/features", nil, 200, &all)
		if v, ok := all["tickets"]; !ok || v != want {
			c.Errorf("%s: tickets in /api/features is %v (present: %t), want %t", when, v, ok, want)
		}
	}
}

func jiraState(configured, available bool, more ...any) map[string]any {
	in := map[string]any{"configured": configured, "available": available, "tokenSet": configured}
	if configured {
		for k, v := range specJira(more...) {
			if k != "token" {
				in[k] = v
			}
		}
	}
	return in
}

// wantJira checks GET /api/jira. Without settings only the three switches matter.
func (c *client) wantJira(when string, want map[string]any) {
	c.Helper()
	a := c.ask("GET", "/api/jira", nil)
	a.want(c.T, when+": GET /api/jira", 200)
	c.wantJiraIn(when, a, want)
}

func (c *client) wantJiraIn(when string, a httpAnswer, want map[string]any) {
	c.Helper()
	if a.code != 200 {
		return
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(a.body), &got); err != nil {
		c.Errorf("%s: %v: %s", when, err, a.body)
	}
	for k, v := range want {
		if got[k] != v {
			c.Errorf("%s: %s of Jira is %v, want %v", when, k, got[k], v)
		}
	}
	for _, k := range []string{"configured", "available", "site", "email", "projectKey", "issueType", "tokenSet"} {
		if _, ok := got[k]; !ok {
			c.Errorf("%s: %s is missing in %s", when, k, a.body)
		}
		delete(got, k)
	}
	if len(got) != 0 {
		c.Errorf("%s: unexpected fields %v", when, got)
	}
}

// ---- F9, F11, T1 to T3: the flag

func TestT1FlagIsOffByDefault(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	other := e.login("beta", "b@example.com", "admin")
	for _, u := range []*client{c, v, other} {
		u.wantTicketsFlag("installed", false)
	}
	c.ask("PATCH", "/api/features", `{"tickets":true}`).want(t, "turning tickets on", 200)
	c.wantTicketsFlag("turned on", true)
	v.wantTicketsFlag("turned on", true)
	other.wantTicketsFlag("turned on in another organisation", false)
	c.ask("PATCH", "/api/features", `{"tickets":false}`).want(t, "turning tickets off", 200)
	c.wantTicketsFlag("turned off", false)
	if got := c.audits("features.update"); !slices.Equal(got, []string{"tickets: true -> false", "tickets: false -> true"}) {
		t.Errorf("audit %q", got)
	}
}

func TestT1Upgrade(t *testing.T) {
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
		if name < "migrations/009" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (name) VALUES ('acme')")
	exec(`INSERT INTO org_settings (org_id, flags) SELECT id, '{"packages":false}' FROM orgs`)
	exec("INSERT INTO projects (id, org_id, name, repo_url, repo_key) OVERRIDING SYSTEM VALUE SELECT 77, id, 'app', $1, 'github.com/acme/app' FROM orgs", testRepo)
	exec(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status)
		SELECT org_id, id, '1', 'sca', 'high', 1, 1, 'unknown', false, false, '', '{"fingerprint":"1"}', 'open' FROM projects`)

	c := startEnv(t, dsn, ticketConfig).login("acme", "a@example.com", "admin")
	c.wantTicketsFlag("upgraded", false)
	c.wantFlags("packages")
	c.wantTicket("upgraded", "1", "null")
	c.wantTargets("upgraded", "1", "")
	c.wantGitHub("upgraded: an old project needs to be confirmed once", 77, "unconfirmed")
}

func TestT1LocalDashboard(t *testing.T) {
	h := newLocalHandler(testReport(finding("1")), nil)
	get := func(path string, out any) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil || rec.Code != 200 {
			t.Fatalf("GET %s: status %d, %v", path, rec.Code, err)
		}
	}
	var me struct{ Features map[string]any }
	get("/api/me", &me)
	if v, ok := me.Features["tickets"]; !ok || v != false {
		t.Errorf("tickets is %v (present: %t), want false", v, ok)
	}
	var p page[ticketed]
	get("/api/findings", &p)
	var one ticketed
	get("/api/findings/1", &one)
	if len(p.Items) != 1 || ticketText(p.Items[0].Ticket) != "null" || ticketText(one.Ticket) != "null" {
		t.Errorf("ticket in the list %v and in the detail %s, want null", p.Items, ticketText(one.Ticket))
	}
	if one.TicketTargets == nil || len(*one.TicketTargets) != 0 {
		t.Errorf("ticketTargets %v, want []", one.TicketTargets)
	}
}

func TestT2TurnedOff(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "done", "unknown", "none")
	v, _ := x.admin.addUser("v@example.com", "viewer")
	d, _ := x.admin.addUser("d@example.com", "developer")
	n, _ := x.admin.addUser("n@example.com", "none")
	x.m.postTicket("done", askJira).want(t, "creating a ticket", 200)
	x.unknown("unknown", "jira")
	x.tr.take()

	x.admin.prepare("PATCH", "/api/features", `{"tickets":false}`)
	const link = `{"url":"https://acme.atlassian.net/browse/ABC-9"}`
	for _, fp := range []string{"done", "unknown", "none"} {
		path := x.admin.findingPath(fp) + "/ticket"
		for _, r := range []struct{ method, body string }{{"POST", askJira}, {"POST", askGitHub}, {"POST", `{"target":"jira","retry":true}`}, {"PUT", link}} {
			when := fmt.Sprintf("turned off, %s %s on %s", r.method, r.body, fp)
			for _, u := range []*client{x.m, x.admin} {
				a := u.ask(r.method, path, r.body)
				if a.want(t, when, 409); a.message() != turnedOff {
					t.Errorf("%s: error %q, want %q", when, a.message(), turnedOff)
				}
			}
			v.wantCode("viewer", r.method, path, r.body, 403)
			d.wantCode("developer", r.method, path, r.body, 403)
			n.wantCode("no role", r.method, path, r.body, 404)
			x.tok.wantCode("token", r.method, path, r.body, 403)
			(&client{env: x.env}).wantCode("anonymous", r.method, path, r.body, 401)
		}
		x.m.wantCode("member, bad input", "POST", path, `{"target":"linear"}`, 400)
		x.m.wantTicket("turned off", fp, "null")
		x.m.wantTargets("turned off", fp, "")
	}
	x.tr.wantCalls("turned off", "")

	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.m.wantTicket("turned on again", "done", "jira done https://acme.atlassian.net/browse/ABC-1 by m@example.com")
	x.m.wantTicket("turned on again", "unknown", "jira unknown - by m@example.com")
	x.m.wantTicket("turned on again", "none", "null")
	x.m.wantTargets("turned on again", "none", "jira github")
	x.admin.wantJira("turned on again", jiraState(true, true))
	x.m.wantGitHub("turned on again", x.project, "confirmed")
}

func TestT3SettingsWhileTurnedOff(t *testing.T) {
	t.Parallel()
	x := bareTickets(t, nil, "1")
	path := fmt.Sprintf("/api/projects/%d", x.project)
	x.admin.wantJira("before", jiraState(false, true))
	x.admin.ask("PUT", "/api/jira", specJira()).want(t, "PUT /api/jira", 200)
	x.admin.wantJira("stored", jiraState(true, true))
	x.m.ask("PATCH", path, `{"githubIssues":true}`).want(t, "confirming the repository", 200)
	x.m.wantGitHub("confirmed", x.project, "confirmed")
	x.m.ask("PATCH", path, `{"githubIssues":false}`).want(t, "taking the confirmation back", 200)
	x.m.wantGitHub("taken back", x.project, "unconfirmed")
	x.admin.ask("DELETE", "/api/jira", nil).want(t, "DELETE /api/jira", 204)
	x.admin.wantJira("deleted", jiraState(false, true))
	x.admin.wantTicketsFlag("still", false)
	x.tr.wantCalls("settings only", "")
}

func TestF9TurnedOnWithoutTargets(t *testing.T) {
	t.Parallel()
	x := bareTickets(t, nil, "1")
	v, _ := x.admin.addUser("v@example.com", "viewer")
	d, _ := x.admin.addUser("d@example.com", "developer")
	x.admin.ask("PATCH", "/api/features", `{"tickets":true}`).want(t, "turning tickets on", 200)
	x.m.wantTargets("nothing set up", "1", "")
	x.m.postTicket("1", askJira).want(t, "Jira not set up", 409)
	x.m.postTicket("1", askGitHub).want(t, "repository not confirmed", 409)
	x.m.wantTicket("refused", "1", "null")
	x.confirm(true)
	x.m.wantTargets("only GitHub", "1", "github")
	x.admin.prepare("PUT", "/api/jira", specJira())
	x.m.wantTargets("both", "1", "jira github")
	v.wantTargets("viewer", "1", "")
	d.wantTargets("developer", "1", "")
	x.confirm(false)
	x.m.wantTargets("only Jira", "1", "jira")
	x.tr.wantCalls("no ticket was asked for", "")

	var p page[map[string]any]
	x.m.do("GET", "/api/findings", nil, 200, &p)
	if _, ok := p.Items[0]["ticketTargets"]; ok {
		t.Error("ticketTargets is in the list, want it only in GET /api/findings/{id}")
	}
}

func TestF11TurnedOffWhileCreating(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2")
	p := x.begin(x.m, "1", askJira, onCreate)
	x.admin.ask("PATCH", "/api/features", `{"tickets":false}`).want(t, "turning tickets off", 200)
	x.m.postTicket("2", askJira).want(t, "a new request", 409, turnedOff)
	p.wait().want(t, "the request that was on its way", 200)
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.m.wantTicket("turned on again", "1", "jira done https://acme.atlassian.net/browse/ABC-1 by m@example.com")
	x.m.wantTicket("turned on again", "2", "null")
	x.admin.wantRecorded("turned on again", "1", "m@example.com https://acme.atlassian.net/browse/ABC-1")
	x.tr.wantCalls("both requests", "POST")
}

// ---- D1, D2, D8, T4 to T7: the settings of Jira

func TestD1JiraSettings(t *testing.T) {
	t.Parallel()
	x := bareTickets(t, nil, "1")
	x.admin.wantJira("not set up", jiraState(false, true))
	a := x.admin.ask("PUT", "/api/jira", specJira())
	a.want(t, "PUT /api/jira", 200)
	x.admin.wantJiraIn("PUT /api/jira", a, jiraState(true, true))
	x.admin.wantJira("stored", jiraState(true, true))
	if a.code == 200 {
		x.wantCount(1, "jira_config")
		x.wantCount(0, "jira_config WHERE position(convert_to($1, 'UTF8') IN token) > 0", testJiraToken)
	}
	audits := x.admin.audits("jira.update")
	if len(audits) != 1 {
		t.Fatalf("audit jira.update %q, want one entry", audits)
	}
	for _, w := range []string{testJiraSite, testJiraEmail, "ABC", "Bug", "token changed true"} {
		if !strings.Contains(audits[0], w) {
			t.Errorf("audit %q lacks %q", audits[0], w)
		}
	}
	wantNoToken(t, "the audit log", audits[0])

	// Otherwise the token could be sent to a server of somebody's choice.
	x.admin.ask("PUT", "/api/jira", specJira("token", nil, "site", "https://other.atlassian.net")).want(t, "another site without the token", 400)
	x.admin.ask("PUT", "/api/jira", specJira("token", nil, "email", "other@acme.example")).want(t, "another email without the token", 400)
	x.admin.wantJira("refused", jiraState(true, true))
	x.admin.ask("PUT", "/api/jira", specJira("site", "https://other.atlassian.net", "email", "other@acme.example")).want(t, "another site and email with the token", 200)
	x.admin.wantJira("moved", jiraState(true, true, "site", "https://other.atlassian.net", "email", "other@acme.example"))
}

func TestD2JiraNeedsTheSecretKey(t *testing.T) {
	t.Parallel()
	x := bareTickets(t, func(c *Config) { c.SecretKey = "" }, "1")
	x.admin.wantJira("before", jiraState(false, false))
	x.admin.ask("PUT", "/api/jira", specJira()).want(t, "PUT without a key on the server", 409, "WARDORI_SECRET_KEY")
	x.admin.wantJira("refused", jiraState(false, false))
}

func TestT4OnlyAdminsSetUpJira(t *testing.T) {
	t.Parallel()
	x := bareTickets(t, nil, "1")
	x.admin.prepare("PUT", "/api/jira", specJira())
	for _, role := range []string{"member", "developer", "viewer"} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			u.wantCode(role, method, "/api/jira", jsonOf(specJira("projectKey", "EVIL")), 403)
		}
	}
	x.admin.wantJira("refused", jiraState(true, true))
}

func TestT5BadJiraSettings(t *testing.T) {
	t.Parallel()
	x := bareTickets(t, nil, "1")
	long := func(n int) string { return strings.Repeat("a", n-len("@example.com")) + "@example.com" }
	bad := []map[string]any{
		{}, specJira("site", nil), specJira("email", nil), specJira("projectKey", nil), specJira("issueType", nil),
		specJira("email", ""), specJira("email", "bot.example.com"), specJira("email", long(321)), specJira("email", 1),
		specJira("projectKey", ""), specJira("projectKey", "A"), specJira("projectKey", "abc"), specJira("projectKey", "1AB"), specJira("projectKey", "A-B"),
		specJira("projectKey", "A"+strings.Repeat("B", 31)), specJira("projectKey", 1),
		specJira("issueType", ""), specJira("issueType", strings.Repeat("ế", 101)), specJira("issueType", "Bu\ng"), specJira("issueType", "Bug\x7f"), specJira("issueType", true),
		specJira("token", strings.Repeat("t", 2001)), specJira("token", 5),
	}
	for _, site := range []any{
		"", 1, "acme.atlassian.net", "http://acme.atlassian.net", "ftp://acme.atlassian.net", "https://", "https://acme.atlassian.net/jira",
		"https://acme.atlassian.net?x=1", "https://acme.atlassian.net#x", "https://bot:pw@acme.atlassian.net", "https://bot@acme.atlassian.net",
		"https://acme.atlassian.net:99999", "https://acme atlassian.net", "javascript:alert(1)",
		"https://localhost", "https://127.0.0.1", "https://10.0.0.1", "https://192.168.1.1", "https://169.254.169.254", "https://[::1]", "https://2130706433",
	} {
		bad = append(bad, specJira("site", site))
	}
	refuse := func(when string, state map[string]any) {
		t.Helper()
		for _, in := range bad {
			x.admin.ask("PUT", "/api/jira", in).want(t, fmt.Sprintf("%s, PUT %.200s", when, jsonOf(in)), 400)
		}
		x.admin.ask("PUT", "/api/jira", "{").want(t, when+", broken JSON", 400)
		x.admin.wantJira(when, state)
	}
	refuse("nothing stored", jiraState(false, true))
	x.admin.ask("PUT", "/api/jira", specJira("token", nil)).want(t, "the first time without a token", 400)
	if got := x.admin.audits("jira.update"); len(got) != 0 {
		t.Errorf("audit %q, want none", got)
	}
	x.admin.prepare("PUT", "/api/jira", specJira())
	refuse("stored before", jiraState(true, true))

	for _, more := range [][]any{
		{"email", long(320)}, {"projectKey", "AB"}, {"projectKey", "A" + strings.Repeat("B", 30)}, {"projectKey", "A_1"},
		{"issueType", "B"}, {"issueType", strings.Repeat("ế", 100)}, {"site", "https://jira.example.com:8443"},
	} {
		x.admin.ask("PUT", "/api/jira", specJira(more...)).want(t, fmt.Sprintf("PUT with %.60v", more), 200)
		x.admin.wantJira(fmt.Sprintf("after PUT with %.60v", more), jiraState(true, true, more...))
	}
	x.admin.ask("PUT", "/api/jira", specJira("token", strings.Repeat("t", 2000))).want(t, "a token of 2000 characters", 200)
}

func TestT6TokenIsKept(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2")
	for i, more := range [][]any{{"projectKey", "NEW"}, {"projectKey", "NEW", "issueType", "Task"}} {
		x.admin.ask("PUT", "/api/jira", specJira(append(more, "token", nil)...)).want(t, fmt.Sprintf("PUT %v without a token", more), 200)
		x.admin.wantJira(fmt.Sprint(more), jiraState(true, true, more...))
		x.m.postTicket(fmt.Sprint(i+1), askJira).want(t, "a ticket with the old token", 200)
		calls := x.tr.wantCalls("a ticket with the old token", "POST")
		if len(calls) != 1 {
			continue
		}
		if got := calls[0].header.Get("Authorization"); got != "Basic "+basicOf(testJiraEmail, testJiraToken) {
			t.Errorf("Authorization %q, want that of the stored token", got)
		}
		var in sentJira
		json.Unmarshal([]byte(calls[0].body), &in)
		if want := specJira(more...); in.Fields.Project.Key != want["projectKey"] || in.Fields.IssueType.Name != want["issueType"] {
			t.Errorf("sent %+v, want the new settings %v", in.Fields, more)
		}
	}
	if got := x.admin.audits("jira.update"); len(got) != 3 || !strings.Contains(got[0], "token changed false") || !strings.Contains(got[2], "token changed true") {
		t.Errorf("audit %q, want three entries, the newest with %q", got, "token changed false")
	}
}

func TestT7DeletingJira(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2")
	x.m.postTicket("1", askJira).want(t, "creating a ticket", 200)
	x.m.wantTargets("before", "2", "jira github")
	x.tr.take()
	x.admin.ask("DELETE", "/api/jira", nil).want(t, "DELETE /api/jira", 204)
	x.admin.wantJira("deleted", jiraState(false, true))
	x.m.wantTicket("deleted", "1", "jira done https://acme.atlassian.net/browse/ABC-1 by m@example.com")
	x.m.wantTargets("deleted", "2", "github")
	x.m.postTicket("2", askJira).want(t, "Jira is gone", 409)
	x.m.wantTicket("Jira is gone", "2", "null")
	x.tr.wantCalls("Jira is gone", "")
	x.admin.ask("DELETE", "/api/jira", nil).want(t, "deleting it twice", 404)
	got := x.admin.audits("jira.delete")
	if len(got) != 1 {
		t.Fatalf("audit jira.delete %q, want one entry", got)
	}
	wantNoToken(t, "the audit log", got[0])
}

// ---- T20, T22, T28: whose token, and with which key

func TestT20Organisations(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	b := x.login("beta", "b@example.com", "admin")
	b.prepare("PATCH", "/api/features", `{"tickets":true}`)
	p := b.newProject("theirs", testRepo)
	b.newToken().push(reportOf("theirs", finding("b1")))

	b.wantJira("set up by another organisation", jiraState(false, true))
	b.wantTargets("other organisation", "b1", "")
	b.postTicket("b1", askJira).want(t, "Jira of another organisation", 409)
	b.wantGitHub("other organisation than GitTokenOrg", p, "")
	b.ask("PATCH", fmt.Sprintf("/api/projects/%d", p), `{"githubIssues":true}`).want(t, "confirming in another organisation than GitTokenOrg", 409)
	b.postTicket("b1", askGitHub).want(t, "GitHub for another organisation", 409)
	b.wantTicket("refused", "b1", "null")
	path := x.admin.findingPath("1") + "/ticket"
	b.ask("POST", path, askJira).want(t, "a finding of another organisation", 404)
	b.ask("PUT", path, `{"url":"https://acme.atlassian.net/browse/ABC-1"}`).want(t, "a finding of another organisation", 404)
	b.ask("DELETE", "/api/jira", nil).want(t, "deleting what is not there", 404)
	x.admin.wantJira("not changed", jiraState(true, true))

	// A row copied to another organisation is of no use there.
	x.try(`INSERT INTO jira_config (org_id, site, email, token, project_key, issue_type)
		SELECT $1, site, email, token, project_key, issue_type FROM jira_config`, orgID(x.env, "beta"))
	if a := b.postTicket("b1", askJira); a.code == 200 {
		t.Errorf("the token of another organisation works: %s", a.body)
	}
	x.tr.wantCalls("other organisation", "")
	x.m.postTicket("1", askJira).want(t, "the organisation that set it up", 200)
}

const otherKey = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="

func TestT22AnotherSecretKey(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2").again(func(c *Config) { c.SecretKey = otherKey })
	x.m.postTicket("1", askJira).want(t, "with another key", 409, "token")
	x.m.wantTicket("with another key", "1", "null")
	x.tr.wantCalls("with another key", "")
	x.admin.ask("PUT", "/api/jira", specJira()).want(t, "entering the token again", 200)
	x.m.postTicket("1", askJira).want(t, "after entering the token again", 200)
	x.tr.take()

	// The token belongs to its site and email.
	for _, set := range []string{"site = 'https://evil.example.com'", "email = 'other@acme.example'"} {
		x.admin.prepare("PUT", "/api/jira", specJira())
		x.try("UPDATE jira_config SET " + set)
		if a := x.m.postTicket("2", askJira); a.code == 200 {
			t.Errorf("the token works after %s: %s", set, a.body)
		}
		x.tr.wantCalls("after "+set, "")
	}
}

func TestT28SecretKeyRemoved(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1").again(func(c *Config) { c.SecretKey = "" })
	x.admin.wantJira("without a key", jiraState(true, false))
	x.m.wantTargets("without a key", "1", "github")
	x.m.postTicket("1", askJira).want(t, "without a key", 409)
	x.m.wantTicket("without a key", "1", "null")
	x.tr.wantCalls("without a key", "")
	x.m.postTicket("1", askGitHub).want(t, "GitHub does not need the key", 200)
}

// ---- D6, T23, T29: which repositories

func TestD6WhichRepositories(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, repo string
		change     func(*Config)
		want       string
	}{
		{"plain", "https://github.com/acme/app", nil, "unconfirmed"},
		{".git", "https://github.com/Acme/App.git", nil, "unconfirmed"},
		{"without GitToken", "https://github.com/acme/app", func(c *Config) { c.GitToken = "" }, "unconfirmed"},
		{"GitHub Enterprise", "https://git.example.com/acme/app", func(c *Config) { c.GitTokenHost = "git.example.com" }, "unconfirmed"},
		{"without IssuesToken", "https://github.com/acme/app", func(c *Config) { c.IssuesToken = "" }, ""},
		{"another organisation", "https://github.com/acme/app", func(c *Config) { c.GitTokenOrg = "default" }, ""},
		{"another host", "https://gitlab.com/acme/app", nil, ""},
		{"one part", "https://github.com/acme", nil, ""},
		{"three parts", "https://github.com/acme/app/more", nil, ""},
		{"no repository", "", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := bareTickets(t, tc.change)
			x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
			p := x.admin.newProject("other", tc.repo)
			x.tok.push(reportOf("other", finding("o")))
			path := fmt.Sprintf("/api/projects/%d", p)
			x.m.wantGitHub("new", p, tc.want)
			x.m.wantTargets("new", "o", "")
			x.m.postTicket("o", askGitHub).want(t, "not confirmed", 409)
			x.tr.wantCalls("not confirmed", "")
			if tc.want == "" {
				x.m.ask("PATCH", path, `{"githubIssues":true}`).want(t, "confirming what cannot be used", 409)
				x.m.wantGitHub("after the refusal", p, "")
				x.m.postTicket("o", askGitHub).want(t, "after the refusal", 409)
				x.tr.wantCalls("after the refusal", "")
				return
			}
			x.m.ask("PATCH", path, `{"githubIssues":true}`).want(t, "confirming", 200)
			x.m.wantGitHub("confirmed", p, "confirmed")
			x.m.wantTargets("confirmed", "o", "github")
			x.m.postTicket("o", askGitHub).want(t, "confirmed", 200)
			calls := x.tr.wantCalls("confirmed", "GET POST")
			api := "https://api.github.com"
			if tc.name == "GitHub Enterprise" {
				api = "https://git.example.com/api/v3"
			}
			for i, want := range []string{api + "/repos/acme/app", api + "/repos/acme/app/issues"} {
				if i < len(calls) && !strings.EqualFold(calls[i].url, want) {
					t.Errorf("request %d went to %s, want %s", i+1, calls[i].url, want)
				}
			}
		})
	}
}

func TestD6AnotherRepositoryNeedsConfirmation(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	x.m.wantGitHub("confirmed", x.project, "confirmed")
	x.sql("UPDATE projects SET repo_url = 'https://github.com/acme/public', repo_key = 'github.com/acme/public'")
	x.m.wantGitHub("another repository", x.project, "unconfirmed")
	x.m.wantTargets("another repository", "1", "jira")
	x.m.postTicket("1", askGitHub).want(t, "another repository", 409)
	x.tr.wantCalls("another repository", "")
}

func TestT23WhoConfirms(t *testing.T) {
	t.Parallel()
	x := bareTickets(t, nil, "1")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	path := fmt.Sprintf("/api/projects/%d", x.project)
	only, id := x.admin.addUser("only@example.com", "none")
	x.admin.grant(id, "member", "app", nil)

	only.ask("PATCH", path, `{"githubIssues":true}`).want(t, "a member of the project only", 403)
	x.m.wantGitHub("refused", x.project, "unconfirmed")
	only.ask("PATCH", path, `{"githubIssues":true,"branch":"dev"}`).want(t, "together with the branch", 403)
	var p project
	x.m.do("GET", path, nil, 200, &p)
	if p.Branch == "dev" {
		t.Error("a refused request changed the branch")
	}
	for role, want := range map[string]int{"viewer": 403, "developer": 403, "none": 404} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		u.ask("PATCH", path, `{"githubIssues":true}`).want(t, role, want)
	}
	for _, body := range []string{`{"githubIssues":"yes"}`, `{"githubIssues":1}`} {
		x.m.ask("PATCH", path, body).want(t, body, 400)
	}
	x.m.wantGitHub("refused", x.project, "unconfirmed")

	before := len(x.admin.audits("project.update"))
	x.m.ask("PATCH", path, `{"githubIssues":true,"branch":"dev","environment":"staging"}`).want(t, "a member of the organisation", 200)
	x.m.wantGitHub("confirmed", x.project, "confirmed")
	x.m.do("GET", path, nil, 200, &p)
	if p.Branch != "dev" || p.Environment != "staging" {
		t.Errorf("branch %q and environment %q, want dev and staging", p.Branch, p.Environment)
	}
	if got := x.admin.audits("project.update"); len(got) <= before {
		t.Errorf("audit project.update %q, want an entry about the confirmation", got)
	}
	only.wantTargets("confirmed", "1", "github")
	only.postTicket("1", askGitHub).want(t, "a ticket by a member of the project only", 200)

	only.ask("PATCH", path, `{"githubIssues":false}`).want(t, "a member of the project only takes it back", 403)
	x.m.wantGitHub("refused", x.project, "confirmed")
	before = len(x.admin.audits("project.update"))
	x.m.ask("PATCH", path, `{"githubIssues":false}`).want(t, "a member of the organisation takes it back", 200)
	x.m.wantGitHub("taken back", x.project, "unconfirmed")
	if got := x.admin.audits("project.update"); len(got) != before+1 {
		t.Errorf("%d entries project.update, want %d", len(got), before+1)
	}
}

func TestT29OnlyTheIssuesToken(t *testing.T) {
	t.Parallel()
	x := bareTickets(t, func(c *Config) { c.GitToken = "" }, "1")
	only, id := x.admin.addUser("only@example.com", "none")
	x.admin.grant(id, "member", "team-*", nil)
	p := only.newProject("team-app", "https://github.com/acme/secret")
	only.wantGitHub("created by a member of the project only", p, "unconfirmed")
	only.ask("PATCH", fmt.Sprintf("/api/projects/%d", p), `{"githubIssues":true}`).want(t, "confirming one's own project", 403)
	only.wantGitHub("refused", p, "unconfirmed")
	x.m.ask("PATCH", fmt.Sprintf("/api/projects/%d", p), `{"githubIssues":true}`).want(t, "a member of the organisation", 200)
	only.wantGitHub("confirmed", p, "confirmed")
}

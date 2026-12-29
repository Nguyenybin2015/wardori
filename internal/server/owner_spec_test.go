package server

// Tests of docs/specs/risk-owner.md, and of part B and F7 of
// docs/specs/triage-sla-export-tickets.md. The code at the start of every name
// is that of the example in the specification.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	badOwner    = "the owner must be a user with access to this project"
	policyOwned = "this finding is ignored by the project's policy file; change it there"
)

// ---- helpers

type ownedIssue struct {
	ID          int64
	Fingerprint string
	Status      string
	IgnoredBy   *string
	Owner       json.RawMessage // nil when the field is missing
	History     []event
}

// String shows who ignores a finding and who answers for it.
func (i ownedIssue) String() string {
	by, owner := "missing", "missing"
	if i.IgnoredBy != nil {
		by = fmt.Sprintf("%q", *i.IgnoredBy)
	}
	if i.Owner != nil {
		owner = string(i.Owner)
		var o map[string]any
		if json.Unmarshal(i.Owner, &o) == nil && len(o) == 3 {
			owner = fmt.Sprintf("%v %v access=%v", o["id"], o["email"], o["hasAccess"])
		}
	}
	return fmt.Sprintf("%s by %s, owner %s", i.Status, by, owner)
}

func ownedBy(id int64, email string, access bool) string {
	return fmt.Sprintf(`ignored by "user", owner %d %s access=%t`, id, email, access)
}

const (
	openNoOwner   = `open by "", owner null`
	fixedNoOwner  = `fixed by "", owner null`
	userNoOwner   = `ignored by "user", owner null`
	policyNoOwner = `ignored by "policy", owner null`
)

func (c *client) findingID(fp string) int64 {
	c.Helper()
	m, _ := c.dues("")
	if m[fp].ID == 0 {
		c.Fatalf("finding %s is not in the list", fp)
	}
	return m[fp].ID
}

func (c *client) findingPath(fp string) string {
	c.Helper()
	return fmt.Sprintf("/api/findings/%d", c.findingID(fp))
}

// wantOwner checks a finding in the list and on its own.
func (c *client) wantOwner(when, fp, want string) {
	c.Helper()
	var p page[ownedIssue]
	c.do("GET", "/api/findings?limit=200", nil, 200, &p)
	i := slices.IndexFunc(p.Items, func(i ownedIssue) bool { return i.Fingerprint == fp })
	if i < 0 {
		c.Fatalf("%s: finding %s is not in the list", when, fp)
	}
	var one ownedIssue
	c.do("GET", fmt.Sprintf("/api/findings/%d", p.Items[i].ID), nil, 200, &one)
	for where, got := range map[string]string{"list": p.Items[i].String(), "detail": one.String()} {
		if got != want {
			c.Errorf("%s: finding %s in the %s: %s, want %s", when, fp, where, got, want)
		}
	}
}

func ignoreAs(owner any) map[string]any {
	return map[string]any{"status": "ignored", "reason": "test code", "owner": owner}
}

const ignoreBlank = `{"status":"ignored","reason":"test code"}`

// triage changes a finding and checks the answer and what is read afterwards.
func (c *client) triage(fp string, body any, want string) {
	c.Helper()
	var out ownedIssue
	c.do("PATCH", c.findingPath(fp), body, 200, &out)
	if got := out.String(); got != want {
		c.Errorf("PATCH of %s: %s, want %s", fp, got, want)
	}
	c.wantOwner("after PATCH", fp, want)
}

func (c *client) wantError(method, path string, in any, code int, msg string) {
	c.Helper()
	var out struct{ Error string }
	c.do(method, path, in, code, &out)
	if out.Error != msg {
		c.Errorf("%s %s %v: error %q, want %q", method, path, in, out.Error, msg)
	}
}

// wantCode does not stop the test.
func (c *client) wantCode(who, method, path, body string, want int) {
	c.Helper()
	if got := c.status(method, path, body); got != want {
		c.Errorf("%s: %s %s %s: status %d, want %d", who, method, path, body, got, want)
	}
}

func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// wantNotes checks the last entry of the history and of the audit log.
func (c *client) wantNotes(fp, action, note string) {
	c.Helper()
	var one ownedIssue
	c.do("GET", c.findingPath(fp), nil, 200, &one)
	if len(one.History) == 0 || one.History[0].Action != action || one.History[0].Note != note {
		c.Errorf("history of %s: %+v, want first %s with note %q", fp, one.History, action, note)
	}
	if got := c.audits("finding." + action); len(got) == 0 || got[0] != note {
		c.Errorf("audit finding.%s: %q, want first %q", action, got, note)
	}
}

// wantStoredOwner reads the column without failing where it does not exist yet.
func (e *env) wantStoredOwner(when, fp, want string) {
	e.Helper()
	var got string
	e.value(&got, "SELECT coalesce(to_jsonb(f)->>'ignore_owner', 'none') FROM findings f WHERE fingerprint = $1", fp)
	if got != want {
		e.Errorf("%s: findings.ignore_owner of %s is %s, want %s", when, fp, got, want)
	}
}

func (e *env) expire(fps ...string) {
	e.Helper()
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE fingerprint = ANY($1)", fps)
}

func (c *client) grant(id int64, role string, project, env any) int64 {
	c.Helper()
	var g struct{ ID int64 }
	c.do("POST", "/api/grants", map[string]any{"subjectType": "user", "subjectId": id, "role": role, "project": project, "environment": env}, 201, &g)
	return g.ID
}

func (c *client) me() int64 {
	c.Helper()
	var me profile
	c.do("GET", "/api/me", nil, 200, &me)
	return me.ID
}

func reportOf(project string, fs ...model.Finding) *model.Report {
	r := testReport(fs...)
	r.Project = project
	return r
}

// order returns the findings of a list as the server sorted them.
func (c *client) order(query string) (string, int) {
	c.Helper()
	var p page[ownedIssue]
	c.do("GET", "/api/findings?"+query, nil, 200, &p)
	var fps []string
	for _, i := range p.Items {
		fps = append(fps, i.Fingerprint)
	}
	return strings.Join(fps, " "), p.Total
}

func (c *client) wantOrder(query, want string) {
	c.Helper()
	got, total := c.order(query)
	if got != want || total != len(strings.Fields(want)) {
		c.Errorf("findings %s: %q with total %d, want %q", query, got, total, want)
	}
}

// ignoreFor ignores a finding for some time; 0 means without an end.
func (c *client) ignoreFor(fp string, d time.Duration) {
	c.Helper()
	body := map[string]any{"status": "ignored", "reason": "later"}
	if d != 0 {
		body["until"] = time.Now().Add(d).UTC().Format(time.RFC3339Nano)
	}
	c.do("PATCH", c.findingPath(fp), body, 200, nil)
}

// ---- B: who answers for an ignored finding

func TestB1MemberNamesAnOwner(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	m, _ := c.addUser("m@example.com", "member")
	_, owner := c.addUser("owner@example.com", "viewer") // viewer is enough
	c.newToken().push(testReport(finding("1"), finding("2")))
	m.wantOwner("before", "1", openNoOwner)

	body := ignoreAs(owner)
	body["until"] = "2099-01-01"
	m.triage("1", body, ownedBy(owner, "owner@example.com", true))
	c.wantNotes("1", "ignored", "test code (owner: owner@example.com)")
	m.wantOwner("not touched", "2", openNoOwner)
	if i := c.issueOf("1"); i.IgnoreReason != "test code" || i.IgnoreUntil == nil {
		t.Errorf("reason %q until %v, want the reason without the owner, and the date", i.IgnoreReason, i.IgnoreUntil)
	}
}

func TestB2OwnerDefaultsToTheCaller(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	m, id := c.addUser("m@example.com", "member")
	c.newToken().push(testReport(finding("absent"), finding("null")))
	m.triage("absent", ignoreBlank, ownedBy(id, "m@example.com", true))
	c.wantNotes("absent", "ignored", "test code (owner: m@example.com)")
	m.triage("null", ignoreAs(nil), ownedBy(id, "m@example.com", true))
}

func TestB3OwnerWithoutAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	m, _ := c.addUser("m@example.com", "member")
	_, blind := c.addUser("blind@example.com", "none")
	_, elsewhere := c.addUser("elsewhere@example.com", "none")
	c.grant(elsewhere, "member", "other", nil)
	foreign := e.login("evil", "b@example.com", "admin").me()
	c.newToken().push(testReport(finding("1")))
	path := c.findingPath("1")
	for _, id := range []int64{blind, elsewhere, foreign, 999999} {
		m.wantError("PATCH", path, ignoreAs(id), 400, badOwner)
	}
	m.wantOwner("after refusals", "1", openNoOwner)
	if got := c.audits("finding.ignored"); len(got) != 0 {
		t.Errorf("audit %q, want none", got)
	}
	c.grant(blind, "viewer", "app", nil)
	m.triage("1", ignoreAs(blind), ownedBy(blind, "blind@example.com", true))
}

func TestB3bOwnersOfAProject(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	m, mid := c.addUser("m@example.com", "member")
	c.addUser("hidden@example.com", "none")
	p := c.newToken().push(testReport(finding("1"))).ProjectID
	path := fmt.Sprintf("/api/projects/%d/owners", p)

	var got []map[string]any
	m.do("GET", path, nil, 200, &got)
	want := []map[string]any{{"id": c.me(), "email": "a@example.com"}, {"id": mid, "email": "m@example.com"}}
	if jsonOf(got) != jsonOf(want) {
		t.Errorf("owners %s, want %s", jsonOf(got), jsonOf(want))
	}
	for role, want := range map[string]int{"viewer": 403, "developer": 403, "none": 404, "member": 200} {
		u, _ := c.addUser("role-"+role+"@example.com", role)
		u.wantCode(role, "GET", path, "", want)
	}
	e.login("evil", "b@example.com", "admin").wantCode("other organisation", "GET", path, "", 404)
	c.wantCode("unknown project", "GET", "/api/projects/999999/owners", "", 404)
	(&client{env: e}).wantCode("anonymous", "GET", path, "", 401)
	c.newToken().wantCode("token", "GET", path, "", 403)
}

func TestB3cOwnerLosesAccess(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	_, id := c.addUser("o@example.com", "none")
	app, other := c.grant(id, "viewer", "app", nil), c.grant(id, "viewer", "other", nil)
	tok := c.newToken()
	tok.push(testReport(finding("1")))
	tok.push(reportOf("other", finding("2")))
	for _, fp := range []string{"1", "2"} {
		c.triage(fp, ignoreAs(id), ownedBy(id, "o@example.com", true))
	}

	c.do("DELETE", fmt.Sprintf("/api/grants/%d", app), nil, 204, nil)
	c.wantOwner("grant deleted", "1", ownedBy(id, "o@example.com", false))
	c.wantOwner("grant on the other project left", "2", ownedBy(id, "o@example.com", true))
	tok.push(testReport(finding("1")))
	c.wantOwner("scanned again", "1", ownedBy(id, "o@example.com", false))
	c.do("DELETE", fmt.Sprintf("/api/grants/%d", other), nil, 204, nil)
	c.wantOwner("both grants deleted", "2", ownedBy(id, "o@example.com", false))
	c.do("PATCH", fmt.Sprintf("/api/users/%d", id), `{"role":"viewer"}`, 200, nil)
	c.wantOwner("access again", "1", ownedBy(id, "o@example.com", true))
}

// refusedAsOwner checks who may not ignore, then that a member may.
func refusedAsOwner(t *testing.T, code int, roles ...string) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	m, id := c.addUser("m@example.com", "member")
	c.newToken().push(testReport(finding("1")))
	path := c.findingPath("1")
	for _, role := range roles {
		u, _ := c.addUser(role+"@example.com", role)
		u.wantCode(role, "PATCH", path, jsonOf(ignoreAs(id)), code)
		u.wantCode(role+", unknown owner", "PATCH", path, jsonOf(ignoreAs(999999)), code)
	}
	if code == 404 {
		e.login("evil", "b@example.com", "admin").wantCode("other organisation", "PATCH", path, jsonOf(ignoreAs(id)), code)
	}
	c.wantStatus(c.issueOf("1").ProjectID, map[string]string{"1": "open"})
	m.triage("1", ignoreAs(id), ownedBy(id, "m@example.com", true))
}

func TestB4ViewersAndDevelopersMayNotIgnore(t *testing.T) {
	t.Parallel()
	refusedAsOwner(t, 403, "viewer", "developer")
}

func TestB5OutOfScope(t *testing.T) {
	t.Parallel()
	refusedAsOwner(t, 404, "none")
}

func TestB6ExpiringSoon(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	// "late" has the highest score, so the order by score differs.
	late := finding("late")
	late.Score = 900
	c.newToken().push(testReport(finding("soon"), late, finding("after"), finding("never"), finding("open")))
	c.ignoreFor("late", 30*day-time.Minute)
	c.ignoreFor("after", 30*day+time.Minute)
	c.ignoreFor("soon", time.Hour)
	c.ignoreFor("never", 0)
	v.wantOrder("status=ignored&expiring=30", "soon late")
	v.wantOrder("status=ignored&expiring=30&sort=expiry", "soon late")
	v.wantOrder("status=ignored&expiring=31", "soon late after")
	v.wantOrder("status=ignored&expiring=1", "soon")
	for _, q := range []string{"expiring=30", "expiring=30&status=open", "expiring=30&status=fixed", "expiring=never", "expiring=never&status=open"} {
		v.wantCode("viewer", "GET", "/api/findings?"+q, "", 400)
	}
	var p page[ownedIssue]
	v.do("GET", "/api/findings?status=ignored&expiring=30&limit=1&offset=1", nil, 200, &p)
	if p.Total != 2 || len(p.Items) != 1 || p.Items[0].Fingerprint != "late" {
		t.Errorf("second page: %v with total %d, want late with total 2", p.Items, p.Total)
	}
}

func TestB7NoEndDate(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	c.newToken().push(testReport(finding("never"), finding("dated"), finding("open")))
	c.ignoreFor("never", 0)
	c.ignoreFor("dated", 5*day)
	v.wantOrder("status=ignored&expiring=never", "never")
}

func TestB8OwnerIsDeleted(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	_, id := c.addUser("o@example.com", "viewer")
	tok := c.newToken()
	tok.push(testReport(finding("1")))
	c.triage("1", ignoreAs(id), ownedBy(id, "o@example.com", true))
	c.do("DELETE", fmt.Sprintf("/api/users/%d", id), nil, 204, nil)
	c.wantOwner("user deleted", "1", userNoOwner)
	tok.push(testReport(finding("1")))
	c.wantOwner("scanned again", "1", userNoOwner)
	e.wantCount(1, "pg_indexes WHERE tablename = 'findings' AND indexdef LIKE '%(ignore_owner%'")
}

// TestB8OwnerIsDeletedDuringIngest stops a report at finding b. The report has
// then written a, and will write c from what it read before the user was deleted.
func TestB8OwnerIsDeletedDuringIngest(t *testing.T) {
	t.Parallel()
	for _, owned := range []string{"a", "c", "a b c"} {
		t.Run(owned, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			c := e.login("acme", "a@example.com", "admin")
			_, id := c.addUser("o@example.com", "viewer")
			tok := c.newToken()
			tok.push(testReport(finding("a"), finding("b"), finding("c")))
			for _, fp := range strings.Fields(owned) {
				c.triage(fp, ignoreAs(id), ownedBy(id, "o@example.com", true))
			}
			body := jsonOf(testReport(finding("a"), finding("b"), finding("c")))
			pushed, deleted := make(chan int, 1), make(chan int, 1)
			e.hold("SELECT 1 FROM findings WHERE fingerprint = 'b' FOR UPDATE", func() {
				go func() { pushed <- tok.status("POST", "/api/ingest", body) }()
				time.Sleep(400 * time.Millisecond)
				go func() { deleted <- c.status("DELETE", fmt.Sprintf("/api/users/%d", id), "") }()
				time.Sleep(400 * time.Millisecond)
			})
			if code := <-pushed; code != 200 {
				t.Errorf("report: status %d, want 200", code)
			}
			if code := <-deleted; code != 204 {
				t.Errorf("deleting the user: status %d, want 204", code)
			}
			for _, fp := range strings.Fields(owned) {
				c.wantOwner("both done", fp, userNoOwner)
			}
			e.wantCount(0, "users WHERE id = $1", id)
			e.wantCount(2, "scans")
		})
	}
}

func TestB9PolicyFileIgnores(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	m, id := c.addUser("m@example.com", "member")
	later := timePtr(time.Now().Add(time.Hour).UTC())
	c.newToken().push(testReport(byPolicy("forever", nil), byPolicy("dated", later)))
	for _, on := range []bool{true, false} {
		c.turn(on, "riskOwner")
		for _, fp := range []string{"forever", "dated"} {
			m.wantOwner(fmt.Sprintf("riskOwner %t", on), fp, policyNoOwner)
			m.wantError("PATCH", m.findingPath(fp), ignoreBlank, 409, policyOwned)
			m.wantError("PATCH", m.findingPath(fp), `{"status":"open"}`, 409, policyOwned)
			m.wantOwner("after refusals", fp, policyNoOwner)
		}
	}
	c.turn(true, "riskOwner")
	m.wantError("PATCH", m.findingPath("dated"), ignoreAs(id), 409, policyOwned)
	m.expire("dated")
	m.wantOwner("expired", "dated", openNoOwner)
	m.triage("dated", ignoreAs(id), ownedBy(id, "m@example.com", true))
	if i := c.issueOf("forever"); i.IgnoreReason != "policy says so" {
		t.Errorf("reason %q, want that of the policy file", i.IgnoreReason)
	}
}

func TestB9PolicyIgnoreExpiredWhileOff(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.turn(false, "riskOwner")
	c.newToken().push(testReport(byPolicy("1", timePtr(time.Now().Add(time.Hour).UTC()))))
	c.expire("1")
	c.triage("1", ignoreBlank, userNoOwner)
}

func TestB9bOwnerEndsWithTheIgnore(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	_, id := c.addUser("o@example.com", "viewer")
	tok := c.newToken()
	all := []string{"reopened", "maintain", "rescan", "policy", "kept"}
	var fs []model.Finding
	for _, fp := range all {
		fs = append(fs, finding(fp))
	}
	tok.push(testReport(fs...))
	for _, fp := range all {
		body := ignoreAs(id)
		body["until"] = "2099-01-01"
		c.triage(fp, body, ownedBy(id, "o@example.com", true))
		e.wantStoredOwner("ignored", fp, fmt.Sprint(id))
	}

	c.triage("reopened", `{"status":"open"}`, openNoOwner)
	e.wantStoredOwner("Reopen", "reopened", "none")
	e.expire("maintain")
	c.wantOwner("expired, before maintain", "maintain", openNoOwner)
	e.s.maintain(t.Context())
	c.wantOwner("maintain", "maintain", openNoOwner)
	e.wantStoredOwner("maintain", "maintain", "none")
	e.expire("rescan", "policy")
	tok.push(testReport(finding("reopened"), finding("maintain"), finding("rescan"), byPolicy("policy", nil), byPolicy("kept", nil)))
	c.wantOwner("scanned again", "rescan", openNoOwner)
	e.wantStoredOwner("scanned again", "rescan", "none")
	c.wantOwner("policy file took over", "policy", policyNoOwner)
	e.wantStoredOwner("policy file took over", "policy", "none")
	c.wantOwner("still ignored by the user", "kept", ownedBy(id, "o@example.com", true))
}

func TestB9bOwnerStaysWhenFoundAgain(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	_, id := c.addUser("o@example.com", "viewer")
	tok := c.newToken()
	tok.push(testReport(finding("1"), finding("2")))
	c.triage("1", ignoreAs(id), ownedBy(id, "o@example.com", true))
	tok.push(testReport(finding("2")))
	c.wantOwner("fixed", "1", fixedNoOwner)
	tok.push(testReport(finding("1"), finding("2")))
	c.wantOwner("found again", "1", ownedBy(id, "o@example.com", true))
}

// TestB10Upgrade starts from a database as it was before the migration of this feature.
func TestB10Upgrade(t *testing.T) {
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
		if name < "migrations/008" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (name) VALUES ('acme')")
	exec("INSERT INTO projects (org_id, name) SELECT id, 'app' FROM orgs")
	until := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, by := range []string{"user", "policy"} {
		exec(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data,
				status, ignored_by, ignore_reason, ignore_until, closed_at)
			SELECT org_id, id, $1, 'sca', 'high', 1, 1, 'unknown', false, false, '', jsonb_build_object('fingerprint', $1::text),
				'ignored', $1, 'old reason', $2, now() FROM projects`, by, until)
	}

	c := startEnv(t, dsn, nil).login("acme", "a@example.com", "admin")
	c.wantOwner("upgraded", "user", userNoOwner)
	c.wantOwner("upgraded", "policy", policyNoOwner)
	if i := c.issueOf("user"); i.IgnoreReason != "old reason" || i.IgnoreUntil == nil || !i.IgnoreUntil.Equal(until) {
		t.Errorf("reason %q until %v, want them as before", i.IgnoreReason, i.IgnoreUntil)
	}
	c.triage("user", ignoreBlank, ownedBy(c.me(), "a@example.com", true))
}

// ---- F7, H1 to H4: the flag

func TestF7IgnoringWhileOff(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	m, id := c.addUser("m@example.com", "member")
	c.newToken().push(testReport(finding("1")))
	c.turn(false, "riskOwner")
	m.refused("PATCH", m.findingPath("1"), ignoreAs(id))
	m.wantOwner("refused", "1", openNoOwner)
	m.triage("1", ignoreBlank, userNoOwner)
	m.triage("1", `{"status":"open"}`, openNoOwner)
}

func TestH1FlagIsOnByDefault(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	want := func(when string, on bool) {
		t.Helper()
		var all map[string]any
		c.do("GET", "/api/features", nil, 200, &all)
		if all["riskOwner"] != on {
			t.Errorf("%s: riskOwner in /api/features is %v, want %t", when, all["riskOwner"], on)
		}
		for _, u := range []*client{c, v} {
			var me struct{ Features map[string]any }
			u.do("GET", "/api/me", nil, 200, &me)
			if me.Features["riskOwner"] != on {
				t.Errorf("%s: riskOwner in /api/me is %v, want %t", when, me.Features["riskOwner"], on)
			}
		}
	}
	want("installed", true)
	c.turn(false, "riskOwner")
	want("turned off", false)
	c.turn(true, "riskOwner")
	want("turned on", true)
	if got := c.audits("features.update"); !slices.Equal(got, []string{"riskOwner: false -> true", "riskOwner: true -> false"}) {
		t.Errorf("audit %q", got)
	}
}

func TestH1LocalDashboard(t *testing.T) {
	h := newLocalHandler(testReport(finding("1")), nil)
	get := func(path string, code int, out any) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != code {
			t.Errorf("GET %s: status %d, want %d: %s", path, rec.Code, code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Errorf("GET %s: %v", path, err)
		}
	}
	var me struct{ Features map[string]any }
	get("/api/me", 200, &me)
	if v, ok := me.Features["riskOwner"]; !ok || v != false {
		t.Errorf("riskOwner is %v (present: %t), want false", v, ok)
	}
	for _, q := range []string{"expiring=30", "expiring=never", "sort=expiry"} {
		var out struct{ Error string }
		get("/api/findings?status=ignored&"+q, 409, &out)
		if out.Error != turnedOff {
			t.Errorf("%s: error %q, want %q", q, out.Error, turnedOff)
		}
	}
	var p page[ownedIssue]
	get("/api/findings", 200, &p)
	if len(p.Items) != 1 || string(p.Items[0].Owner) != "null" {
		t.Errorf("list %v, want one finding with owner null", p.Items)
	}
	var one ownedIssue
	get("/api/findings/1", 200, &one)
	if string(one.Owner) != "null" {
		t.Errorf("detail: owner %q, want null", one.Owner)
	}
}

func TestH2IgnoringWithoutOwnerWhileOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.newToken().push(testReport(finding("absent"), finding("null")))
	c.turn(false, "riskOwner")
	c.triage("absent", ignoreBlank, userNoOwner)
	c.wantNotes("absent", "ignored", "test code")
	c.triage("null", ignoreAs(nil), userNoOwner)
	c.wantNotes("null", "ignored", "test code")
	c.turn(true, "riskOwner")
	for _, fp := range []string{"absent", "null"} {
		c.wantOwner("turned on", fp, userNoOwner)
		e.wantStoredOwner("turned on", fp, "none")
	}
}

func TestH3TurnedOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	m, id := c.addUser("m@example.com", "member")
	v, _ := c.addUser("v@example.com", "viewer")
	n, _ := c.addUser("n@example.com", "none")
	tok := c.newToken()
	p := tok.push(testReport(finding("1"), finding("2"))).ProjectID
	m.triage("2", ignoreAs(id), ownedBy(id, "m@example.com", true))

	c.turn(false, "riskOwner")
	m.wantOwner("turned off", "2", userNoOwner)
	path, body, owners := c.findingPath("1"), jsonOf(ignoreAs(id)), fmt.Sprintf("/api/projects/%d/owners", p)
	m.refused("PATCH", path, body)
	m.refused("PATCH", path, ignoreAs(999999)) // before the owner is looked at
	m.wantOwner("refused", "1", openNoOwner)
	m.refused("GET", owners, nil)
	lists := []string{"/api/findings?status=ignored&expiring=30", "/api/findings?status=ignored&expiring=never", "/api/findings?status=ignored&sort=expiry"}
	for _, l := range lists {
		v.refused("GET", l, nil)
		tok.wantCode("token", "GET", l, "", 403)
		(&client{env: e}).wantCode("anonymous", "GET", l, "", 401)
	}
	for _, r := range []struct{ method, path, body string }{{"PATCH", path, body}, {"GET", owners, ""}} {
		v.wantCode("viewer", r.method, r.path, r.body, 403)
		n.wantCode("no role", r.method, r.path, r.body, 404)
		tok.wantCode("token", r.method, r.path, r.body, 403)
		(&client{env: e}).wantCode("anonymous", r.method, r.path, r.body, 401)
	}
}

func TestH4TurnedOnAgain(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	_, id := c.addUser("o@example.com", "viewer")
	tok := c.newToken()
	tok.push(testReport(finding("1")))
	c.triage("1", ignoreAs(id), ownedBy(id, "o@example.com", true))
	c.turn(false, "riskOwner")
	c.wantOwner("turned off", "1", userNoOwner)
	tok.push(testReport(finding("1")))
	c.turn(true, "riskOwner")
	c.wantOwner("turned on again", "1", ownedBy(id, "o@example.com", true))
}

// ---- H5 to H7: the request

func TestH5IgnoredAgain(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	m, mid := c.addUser("m@example.com", "member")
	_, first := c.addUser("first@example.com", "viewer")
	_, second := c.addUser("second@example.com", "viewer")
	c.newToken().push(testReport(finding("1")))
	c.triage("1", ignoreAs(first), ownedBy(first, "first@example.com", true))
	m.triage("1", ignoreAs(second), ownedBy(second, "second@example.com", true))
	c.wantNotes("1", "ignored", "test code (owner: second@example.com)")
	m.triage("1", ignoreBlank, ownedBy(mid, "m@example.com", true))
	c.wantNotes("1", "ignored", "test code (owner: m@example.com)")
}

func TestH6ReopenWithOwner(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	m, id := c.addUser("m@example.com", "member")
	c.newToken().push(testReport(finding("1")))
	m.triage("1", ignoreBlank, ownedBy(id, "m@example.com", true))
	m.wantCode("member", "PATCH", m.findingPath("1"), fmt.Sprintf(`{"status":"open","owner":%d}`, id), 400)
	m.wantOwner("refused", "1", ownedBy(id, "m@example.com", true))
	m.triage("1", `{"status":"open"}`, openNoOwner)
	c.wantNotes("1", "reopened", "")
}

func TestH7BadOwner(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	m, id := c.addUser("m@example.com", "member")
	c.newToken().push(testReport(finding("open"), finding("ignored")))
	m.triage("ignored", ignoreAs(id), ownedBy(id, "m@example.com", true))
	for _, on := range []bool{true, false} {
		c.turn(on, "riskOwner")
		for _, fp := range []string{"open", "ignored"} {
			for _, owner := range []string{"0", "-1", `"x"`, fmt.Sprintf(`"%d"`, id), "1.5"} {
				m.wantCode(fmt.Sprintf("riskOwner %t, %s", on, fp), "PATCH", m.findingPath(fp), `{"status":"ignored","reason":"changed","owner":`+owner+`}`, 400)
			}
		}
	}
	c.turn(true, "riskOwner")
	m.wantOwner("refused", "open", openNoOwner)
	m.wantOwner("refused", "ignored", ownedBy(id, "m@example.com", true))
	c.wantNotes("ignored", "ignored", "test code (owner: m@example.com)")
	if got := c.audits("finding.ignored"); len(got) != 1 {
		t.Errorf("audit %q, want only the first ignore", got)
	}
	// 1 is the smallest valid number, and the id of the first user.
	if c.me() != 1 {
		t.Fatalf("the first user has id %d", c.me())
	}
	m.triage("open", ignoreAs(1), ownedBy(1, "a@example.com", true))
}

// TestH3OrderOfChecks: input, permission, flag, state of the finding, owner.
func TestH3OrderOfChecks(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	n, _ := c.addUser("n@example.com", "none")
	tok := c.newToken()
	tok.push(testReport(finding("fixed"), finding("policy")))
	tok.push(testReport(byPolicy("policy", nil)))
	fixed, policy := c.findingPath("fixed"), c.findingPath("policy")

	for who, u := range map[string]*client{"viewer": v, "no role": n} {
		u.wantCode(who, "PATCH", fixed, `{"status":"ignored","reason":"x","owner":0}`, 400)
	}
	v.wantCode("viewer", "PATCH", fixed, jsonOf(ignoreAs(999999)), 403)
	n.wantCode("no role", "PATCH", fixed, jsonOf(ignoreAs(999999)), 404)
	c.wantError("PATCH", fixed, ignoreAs(999999), 409, "this finding is already fixed")
	c.wantError("PATCH", policy, ignoreAs(999999), 409, policyOwned)
	c.turn(false, "riskOwner")
	c.refused("PATCH", fixed, ignoreAs(999999))
	c.refused("PATCH", policy, ignoreAs(999999))
}

// ---- H8 to H12: the lists

func TestH8ValuesOfExpiring(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.newToken().push(testReport(finding("day"), finding("year"), finding("longer")))
	c.ignoreFor("day", day-time.Minute)
	c.ignoreFor("year", 365*day-time.Minute)
	c.ignoreFor("longer", 365*day+time.Minute)
	for _, v := range []string{"0", "-1", "366", "soon", "NEVER"} {
		c.wantCode("admin", "GET", "/api/findings?status=ignored&expiring="+v, "", 400)
	}
	c.wantOrder("status=ignored&expiring=1", "day")
	c.wantOrder("status=ignored&expiring=365", "day year")
	c.wantOrder("status=ignored&expiring=never", "")
}

func TestH9SortByExpiryNeedsIgnored(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, q := range []string{"sort=expiry", "sort=expiry&status=open", "sort=expiry&status=fixed"} {
		c.wantCode("admin", "GET", "/api/findings?"+q, "", 400)
	}
	c.wantCode("admin", "GET", "/api/findings?sort=expiry&status=ignored", "", 200)
}

func TestH10ExpiringAndOrder(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	var fs []model.Finding
	for i, fp := range []string{"5", "expired", "none", "20", "60"} {
		f := finding(fp)
		f.Score = 100 * (i + 1) // 20 has a higher score than 5
		fs = append(fs, f)
	}
	c.newToken().push(testReport(fs...))
	for fp, days := range map[string]time.Duration{"5": 5, "20": 20, "60": 60, "none": 0, "expired": 1} {
		c.ignoreFor(fp, days*day)
	}
	c.expire("expired")
	c.wantOrder("status=ignored&expiring=30", "5 20")
	c.wantOrder("status=ignored&sort=expiry", "5 20 60 none")
	c.wantOrder("status=ignored&expiring=30&sort=score", "20 5")
	c.wantOrder("status=ignored&expiring=never", "none")
}

func TestH11ExpiringInScope(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	v, id := c.addUser("v@example.com", "none")
	c.grant(id, "viewer", "seen", nil)
	tok := c.newToken()
	tok.push(reportOf("seen", finding("s-dated"), finding("s-never")))
	tok.push(reportOf("hidden", finding("h-dated"), finding("h-never")))
	c.ignoreFor("h-dated", day)
	c.ignoreFor("s-dated", 2*day)
	c.ignoreFor("s-never", 0)
	c.ignoreFor("h-never", 0)
	v.wantOrder("status=ignored&expiring=30", "s-dated")
	v.wantOrder("status=ignored&expiring=never", "s-never")
	v.wantOrder("status=ignored&sort=expiry", "s-dated s-never")
	c.wantOrder("status=ignored&expiring=30", "h-dated s-dated")
}

func TestH12ExpiringOfUsersAndPolicy(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	until := timePtr(time.Now().Add(2 * day).UTC())
	never, user := byPolicy("policy-never", nil), finding("user-never")
	never.Score, user.Score = 100, 200
	c.newToken().push(testReport(byPolicy("policy", until), finding("user"), never, user))
	c.ignoreFor("user", 5*day)
	c.ignoreFor("user-never", 0)
	c.wantOrder("status=ignored&expiring=30", "policy user")
	c.wantList("&status=ignored&expiring=never", "policy-never user-never")
}

// ---- H13: who can see a project

func TestH13WhoCanBeOwner(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "zoe@example.com", "admin")
	r := reportOf("pay-api", finding("1"))
	r.Environment = "production"
	p := c.newToken().push(r).ProjectID
	c.newToken().push(reportOf("blog", finding("2")))

	ids := map[string]int64{"zoe": c.me()}
	// In an order of their own, so that ids do not sort like emails.
	add := func(name, role string) int64 {
		t.Helper()
		_, ids[name] = c.addUser(name+"@example.com", role)
		return ids[name]
	}
	group := func(name string, members ...int64) {
		t.Helper()
		var g struct{ ID int64 }
		c.do("POST", "/api/groups", map[string]any{"name": name, "externalName": "x-" + name, "memberIds": members}, 201, &g)
		c.do("POST", "/api/grants", map[string]any{"subjectType": "group", "subjectId": g.ID, "role": "viewer", "project": "pay-api"}, 201, nil)
	}
	add("viewer", "viewer")
	add("developer", "developer")
	add("member", "member")
	c.grant(add("prefix", "none"), "viewer", "pay-*", nil)
	c.grant(add("exact", "none"), "viewer", "pay-api", nil)
	c.grant(add("environment", "none"), "developer", nil, "production")
	c.grant(add("both", "none"), "member", "pay-api", "production")
	c.grant(ids["both"], "viewer", "pay-*", nil) // still listed once
	group("manual", add("grouped", "none"))
	group("sso")
	e.sql("INSERT INTO group_members (group_id, user_id, via) SELECT id, $1, 'sso' FROM groups WHERE name = 'sso'", add("corporate", "none"))

	hidden := []string{"nobody", "wrongproject", "wrongprefix", "wrongenvironment", "halfright", "wildcard"}
	for _, name := range hidden {
		add(name, "none")
	}
	c.grant(ids["wrongproject"], "member", "blog", nil)
	c.grant(ids["wrongprefix"], "member", "pay-w*", nil)
	c.grant(ids["wrongenvironment"], "member", nil, "staging")
	c.grant(ids["halfright"], "member", "pay-api", "staging")
	c.grant(ids["wildcard"], "member", "pay_api", nil)
	ids["foreign"] = e.login("evil", "foreign@example.com", "admin").me()
	hidden = append(hidden, "foreign")

	visible := []string{"both", "corporate", "developer", "environment", "exact", "grouped", "member", "prefix", "viewer", "zoe"}
	var want []map[string]any
	for _, name := range visible {
		want = append(want, map[string]any{"id": ids[name], "email": name + "@example.com"})
	}
	var got []map[string]any
	c.do("GET", fmt.Sprintf("/api/projects/%d/owners", p), nil, 200, &got)
	if jsonOf(got) != jsonOf(want) {
		t.Errorf("owners\n%s, want\n%s", jsonOf(got), jsonOf(want))
	}
	// The same people can be named, and count as having access.
	for _, name := range visible {
		c.triage("1", ignoreAs(ids[name]), ownedBy(ids[name], name+"@example.com", true))
	}
	for _, name := range hidden {
		c.wantError("PATCH", c.findingPath("1"), ignoreAs(ids[name]), 400, badOwner)
	}
}

package server

// Tests of docs/specs/triage-sla-export-tickets.md, MR 1. The code at the start
// of every name is that of the example in the specification.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	day         = 24 * time.Hour
	slackSecret = "T000/B000/s3cr3t-hook"
)

type switches struct {
	SLA             *bool `json:"sla"`
	SLASlack        *bool `json:"slaSlack"`
	SlackConfigured *bool `json:"slackConfigured"`
}

func (s switches) String() string {
	show := func(b *bool) string {
		if b == nil {
			return "missing"
		}
		return fmt.Sprint(*b)
	}
	return fmt.Sprintf("sla=%s slaSlack=%s", show(s.SLA), show(s.SLASlack))
}

// wantFeatures checks the switches in /api/me, which every user can read.
func (c *client) wantFeatures(sla, slack bool) {
	c.Helper()
	var me struct{ Features switches }
	c.do("GET", "/api/me", nil, 200, &me)
	if got, want := me.Features.String(), fmt.Sprintf("sla=%t slaSlack=%t", sla, slack); got != want {
		c.Errorf("features in /api/me: %s, want %s", got, want)
	}
}

func (c *client) setFeatures(body string) {
	c.Helper()
	c.do("PATCH", "/api/features", body, 200, nil)
}

func (c *client) wantSLA(critical, high, medium, low any) {
	c.Helper()
	var got map[string]any
	c.do("GET", "/api/sla", nil, 200, &got)
	want := map[string]any{"critical": critical, "high": high, "medium": medium, "low": low}
	for k, v := range want {
		if n, ok := v.(int); ok {
			want[k] = float64(n)
		}
	}
	if !reflect.DeepEqual(got, want) {
		c.Errorf("GET /api/sla: %v, want %v", got, want)
	}
}

// audits returns the details of all entries with an action.
func (c *client) audits(action string) (out []string) {
	c.Helper()
	var p page[auditEntry]
	c.do("GET", "/api/audit?limit=200", nil, 200, &p)
	for _, a := range p.Items {
		if a.Action == action {
			out = append(out, a.Detail)
		}
	}
	return out
}

func (c *client) addUser(email, role string) (*client, int64) {
	c.Helper()
	var u user
	c.do("POST", "/api/users", map[string]string{"email": email, "password": password, "role": role}, 201, &u)
	return c.session(email), u.ID
}

type dueIssue struct {
	ID          int64
	Fingerprint string
	Status      string
	DueAt       json.RawMessage // nil when the field is missing
	Overdue     *bool
}

func (c *client) dues(query string) (map[string]dueIssue, int) {
	c.Helper()
	var p page[dueIssue]
	c.do("GET", "/api/findings?limit=200"+query, nil, 200, &p)
	m := map[string]dueIssue{}
	for _, i := range p.Items {
		m[i.Fingerprint] = i
	}
	return m, p.Total
}

func (c *client) wantList(query, want string) {
	c.Helper()
	m, total := c.dues(query)
	var fps []string
	for fp := range m {
		fps = append(fps, fp)
	}
	slices.Sort(fps)
	if got := strings.Join(fps, " "); got != want || total != len(strings.Fields(want)) {
		c.Errorf("findings %s: %q with total %d, want %q", query, got, total, want)
	}
}

// wantDue checks a finding in the list and on its own.
func (c *client) wantDue(fp string, from, to time.Time, overdue bool) {
	c.Helper()
	m, _ := c.dues("")
	var one dueIssue
	c.do("GET", fmt.Sprintf("/api/findings/%d", m[fp].ID), nil, 200, &one)
	for where, i := range map[string]dueIssue{"list": m[fp], "detail": one} {
		var at *time.Time
		if err := json.Unmarshal(i.DueAt, &at); err != nil || at == nil {
			c.Errorf("%s: finding %s has dueAt %q, want a time", where, fp, string(i.DueAt))
		} else if at.Before(from) || at.After(to) {
			c.Errorf("%s: finding %s has dueAt %s, want %s to %s", where, fp, at, from, to)
		}
		if i.Overdue == nil || *i.Overdue != overdue {
			c.Errorf("%s: finding %s: overdue is wrong or missing, want %t", where, fp, overdue)
		}
	}
}

// wantDueAt expects a clock that started at a known time.
func (c *client) wantDueAt(fp string, start time.Time, days int, overdue bool) {
	c.Helper()
	at := start.Add(time.Duration(days) * day)
	c.wantDue(fp, at, at, overdue)
}

// wantRestarted expects a clock that started just now.
func (c *client) wantRestarted(fp string, since time.Time, days int) {
	c.Helper()
	d := time.Duration(days) * day
	c.wantDue(fp, since.Add(d-2*time.Second), time.Now().Add(d+2*time.Second), false)
}

func (c *client) wantNoDue(fps ...string) {
	c.Helper()
	m, _ := c.dues("")
	for _, fp := range fps {
		var one dueIssue
		c.do("GET", fmt.Sprintf("/api/findings/%d", m[fp].ID), nil, 200, &one)
		for where, i := range map[string]dueIssue{"list": m[fp], "detail": one} {
			if string(i.DueAt) != "null" || i.Overdue == nil || *i.Overdue {
				c.Errorf("%s: finding %s (%s) has dueAt %q, want null and overdue false", where, fp, i.Status, string(i.DueAt))
			}
		}
	}
}

func ago(d time.Duration) time.Time { return time.Now().UTC().Add(-d).Truncate(time.Microsecond) }

// since makes a finding look as if it was found at a time.
func (e *env) since(fp string, at time.Time) {
	e.Helper()
	e.sql("UPDATE findings SET first_seen = $2, sla_start = $2 WHERE fingerprint = $1", fp, at)
}

func (e *env) value(out any, q string, args ...any) {
	e.Helper()
	if err := e.s.db.conn(context.Background(), func(db *pgx.Conn) error {
		return db.QueryRow(context.Background(), q, args...).Scan(out)
	}); err != nil {
		e.Fatal(err)
	}
}

func (e *env) wantCount(want int, q string, args ...any) {
	e.Helper()
	var n int
	e.value(&n, "SELECT count(*) FROM "+q, args...)
	if n != want {
		e.Errorf("%d rows, want %d: %s", n, want, q)
	}
}

func withSeverity(fp string, s model.Severity) model.Finding {
	f := finding(fp)
	f.Severity = s
	return f
}

func byPolicy(fp string, until *time.Time) model.Finding {
	f := finding(fp)
	f.Ignored, f.IgnoreReason, f.IgnoreUntil = true, "policy says so", until
	return f
}

// ---- F: switches

func TestF1FeatureDefaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	c.wantFeatures(false, false)
	v.wantFeatures(false, false)
}

func TestF1LocalDashboardHasFeaturesOff(t *testing.T) {
	rec := httptest.NewRecorder()
	newLocalHandler(testReport(finding("1")), nil).ServeHTTP(rec, httptest.NewRequest("GET", "/api/me", nil))
	var me struct{ Features switches }
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || rec.Code != 200 {
		t.Fatal(rec.Code, err)
	}
	if got := me.Features.String(); got != "sla=false slaSlack=false" {
		t.Errorf("features in local /api/me: %s, want both false", got)
	}
}

// hasFeatures compares the keys in want. Later merge requests add other flags.
func hasFeatures(got, want map[string]any) bool {
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			return false
		}
	}
	return true
}

func TestF2AdminTurnsOnSLA(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	var out map[string]any
	c.do("PATCH", "/api/features", `{"sla":true}`, 200, &out)
	want := map[string]any{"sla": true, "slaSlack": false, "slackConfigured": false}
	if !hasFeatures(out, want) {
		t.Errorf("PATCH: %v, want %v", out, want)
	}
	out = nil
	c.do("GET", "/api/features", nil, 200, &out)
	if !hasFeatures(out, want) {
		t.Errorf("GET: %v, want %v", out, want)
	}
	c.wantFeatures(true, false)
	v.wantFeatures(true, false)
	if got := c.audits("features.update"); len(got) != 1 || !strings.Contains(got[0], "sla: false -> true") || strings.Contains(got[0], "slaSlack") {
		t.Errorf("audit %q, want one entry with only %q", got, "sla: false -> true")
	}
	c.setFeatures(`{"sla":true}`) // changes nothing
	if got := c.audits("features.update"); len(got) != 1 {
		t.Errorf("audit after a request without a change: %q", got)
	}
}

func TestF3OnlyAdminsChangeFeatures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	for _, role := range []string{"viewer", "developer", "member"} {
		u, _ := c.addUser(role+"@example.com", role)
		for _, method := range []string{"GET", "PATCH"} {
			if got := u.status(method, "/api/features", `{"sla":true}`); got != 403 {
				t.Errorf("%s: %s /api/features: status %d, want 403", role, method, got)
			}
		}
	}
	c.wantFeatures(false, false)
}

func TestF4BadFeatureRequests(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.SlackWebhook = "https://hooks.slack.com/services/x" })
	c := e.login("acme", "a@example.com", "admin")
	for _, body := range []string{
		`{}`, `{"nope":true}`, `{"sla":true,"nope":true}`,
		`{"riskOwner":true}`, `{"export":true}`, `{"tickets":true}`, // of later merge requests
		`{"sla":null}`, `{"sla":"true"}`, `{"sla":1}`, `{"sla":true,"slaSlack":null}`, `{"sla":true,"slaSlack":"yes"}`,
	} {
		if got := c.status("PATCH", "/api/features", body); got != 400 {
			t.Errorf("PATCH %s: status %d, want 400", body, got)
		}
	}
	c.wantFeatures(false, false)
	if got := c.audits("features.update"); len(got) != 0 {
		t.Errorf("audit %q, want none", got)
	}
}

func TestF5OverdueFilterWhileOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	tok := c.newToken()
	const path = "/api/findings?overdue=1"
	for _, u := range []*client{c, v} {
		var out struct{ Error string }
		u.do("GET", path, nil, 409, &out)
		if out.Error != "this feature is turned off" {
			t.Errorf("error %q, want %q", out.Error, "this feature is turned off")
		}
	}
	(&client{env: e}).do("GET", path, nil, 401, nil)
	tok.do("GET", path, nil, 403, nil)
	c.setFeatures(`{"sla":true}`)
	v.do("GET", path, nil, 200, nil)
	c.setFeatures(`{"sla":false}`)
	v.do("GET", path, nil, 409, nil)
}

func TestF6TurningOffKeepsData(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	c.setFeatures(`{"sla":true}`)
	c.do("PUT", "/api/sla", `{"critical":3,"high":10,"medium":null,"low":200}`, 200, nil)
	tok.push(testReport(finding("kept"), finding("back"), byPolicy("policy", nil)))
	old := ago(50 * day)
	for _, fp := range []string{"kept", "back", "policy"} {
		e.since(fp, old)
	}
	c.wantDueAt("kept", old, 10, true)

	c.setFeatures(`{"sla":false}`)
	c.wantNoDue("kept")
	c.wantSLA(3, 10, nil, 200)
	// The clock is kept up to date meanwhile.
	tok.push(testReport(finding("kept"), byPolicy("policy", nil)))
	begin := time.Now()
	tok.push(testReport(finding("kept"), finding("back"), finding("policy")))

	c.setFeatures(`{"sla":true}`)
	c.wantSLA(3, 10, nil, 200)
	c.wantDueAt("kept", old, 10, true)
	c.wantRestarted("back", begin, 10)
	c.wantRestarted("policy", begin, 10)
}

func TestF8SlackNeedsSLAAndWebhook(t *testing.T) {
	t.Parallel()
	const hook = "https://hooks.slack.com/services/" + slackSecret
	conflict := func(c *client, body string) string {
		c.Helper()
		var out struct{ Error string }
		c.do("PATCH", "/api/features", body, 409, &out)
		if out.Error == "" || strings.Contains(out.Error, slackSecret) {
			c.Errorf("PATCH %s: error %q", body, out.Error)
		}
		return out.Error
	}

	with := newEnv(t, func(c *Config) { c.SlackWebhook = hook }).login("acme", "a@example.com", "admin")
	noSLA := conflict(with, `{"slaSlack":true}`)
	conflict(with, `{"sla":false,"slaSlack":true}`)
	with.wantFeatures(false, false)
	if got := with.audits("features.update"); len(got) != 0 {
		t.Errorf("audit of refused changes: %q", got)
	}
	var out map[string]any
	with.do("PATCH", "/api/features", `{"sla":true,"slaSlack":true}`, 200, &out)
	if want := map[string]any{"sla": true, "slaSlack": true, "slackConfigured": true}; !hasFeatures(out, want) {
		t.Errorf("%v, want %v", out, want)
	}
	with.wantFeatures(true, true)
	conflict(with, `{"sla":false,"slaSlack":true}`)
	with.wantFeatures(true, true)

	// Turning off sla turns off slaSlack.
	before := len(with.audits("features.update"))
	with.setFeatures(`{"sla":false}`)
	with.wantFeatures(false, false)
	all := with.audits("features.update") // newest first
	last := strings.Join(all[:len(all)-before], "\n")
	if !strings.Contains(last, "sla: true -> false") || !strings.Contains(last, "slaSlack: true -> false") {
		t.Errorf("audit %q, want both switches", last)
	}
	// With sla on already, slaSlack can follow on its own.
	with.setFeatures(`{"sla":true}`)
	with.setFeatures(`{"slaSlack":true}`)
	with.wantFeatures(true, true)

	without := newEnv(t, nil).login("acme", "a@example.com", "admin")
	noHook := conflict(without, `{"sla":true,"slaSlack":true}`)
	without.wantFeatures(false, false)
	without.setFeatures(`{"sla":true}`)
	conflict(without, `{"slaSlack":true}`)
	without.wantFeatures(true, false)
	if noHook == noSLA {
		t.Errorf("the same error %q for a missing webhook and for sla being off", noHook)
	}
}

func TestF10OrganisationsAreIndependent(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	a, b := e.login("acme", "a@example.com", "admin"), e.login("beta", "b@example.com", "admin")
	a.newToken().push(testReport(finding("1")))
	b.newToken().push(testReport(finding("1")))
	a.setFeatures(`{"sla":true}`)
	a.do("PUT", "/api/sla", `{"critical":1,"high":2,"medium":3,"low":4}`, 200, nil)
	start := ago(8 * day)
	e.since("1", start)
	a.wantFeatures(true, false)
	a.wantDueAt("1", start, 2, true)
	b.wantFeatures(false, false)
	b.wantSLA(7, 30, 90, 180)
	b.wantNoDue("1")
	b.do("GET", "/api/findings?overdue=1", nil, 409, nil)
	if got := b.audits("features.update"); len(got) != 0 {
		t.Errorf("audit of the other organisation: %q", got)
	}
}

// ---- A: due dates

func TestA1DefaultDays(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.wantSLA(7, 30, 90, 180)
	c.do("PUT", "/api/sla", `{"critical":5,"high":30,"medium":90,"low":180}`, 200, nil) // still turned off
	c.wantSLA(5, 30, 90, 180)
	c.wantFeatures(false, false)
}

func TestA2AdminChangesDays(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	c.newToken().push(testReport(withSeverity("low", model.Low), withSeverity("medium", model.Medium)))
	start := ago(200 * day)
	e.since("low", start)
	e.since("medium", start)
	c.wantDueAt("low", start, 180, true)
	c.do("PUT", "/api/sla", `{"critical":7,"high":30,"medium":90,"low":null}`, 200, nil)
	c.wantSLA(7, 30, 90, nil)
	c.wantNoDue("low")
	c.wantDueAt("medium", start, 90, true)
	c.wantList("&overdue=1", "medium")
	if got := c.audits("sla.update"); len(got) != 1 {
		t.Errorf("audit %q, want one entry", got)
	}
}

func TestA3OnlyAdminsChangeDays(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	for _, role := range []string{"viewer", "developer", "member"} {
		u, _ := c.addUser(role+"@example.com", role)
		for _, method := range []string{"GET", "PUT"} {
			if got := u.status(method, "/api/sla", `{"critical":1,"high":1,"medium":1,"low":1}`); got != 403 {
				t.Errorf("%s: %s /api/sla: status %d, want 403", role, method, got)
			}
		}
	}
	c.wantSLA(7, 30, 90, 180)
}

func TestA4DaysOutOfRange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	for _, key := range []string{"critical", "high", "medium", "low"} {
		for _, v := range []string{"0", "-1", "3651", "1.5", `"7"`, "true"} {
			body := strings.Replace(`{"critical":1,"high":1,"medium":1,"low":1}`, `"`+key+`":1`, `"`+key+`":`+v, 1)
			if got := c.status("PUT", "/api/sla", body); got != 400 {
				t.Errorf("PUT %s: status %d, want 400", body, got)
			}
		}
	}
	for _, body := range []string{
		`{}`, `{"critical":1,"high":1,"medium":1}`, `{"critical":1,"high":1,"medium":1,"low":1,"unknown":1}`,
	} {
		if got := c.status("PUT", "/api/sla", body); got != 400 {
			t.Errorf("PUT %s: status %d, want 400", body, got)
		}
	}
	c.wantSLA(7, 30, 90, 180)
	if got := c.audits("sla.update"); len(got) != 0 {
		t.Errorf("audit of refused changes: %q", got)
	}
	c.do("PUT", "/api/sla", `{"critical":1,"high":3650,"medium":1,"low":3650}`, 200, nil)
	c.wantSLA(1, 3650, 1, 3650)
}

func TestA5DueDate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	c.newToken().push(testReport(withSeverity("late", model.Critical), withSeverity("just", model.Critical), withSeverity("almost", model.Critical),
		withSeverity("high", model.High), withSeverity("new", model.Medium)))
	late, just, almost := ago(8*day), ago(7*day), ago(7*day-time.Minute)
	e.since("late", late)
	e.since("just", just)
	e.since("almost", almost)
	e.since("high", late)
	c.wantDueAt("late", late, 7, true)
	c.wantDueAt("just", just, 7, true)
	c.wantDueAt("almost", almost, 7, false)
	c.wantDueAt("high", late, 30, false)
	c.wantDueAt("new", c.issueOf("new").FirstSeen, 90, false)
}

func (c *client) issueOf(fp string) (out issue) {
	c.Helper()
	var p page[issue]
	c.do("GET", "/api/findings?limit=200", nil, 200, &p)
	for _, i := range p.Items {
		if i.Fingerprint == fp {
			out = i
		}
	}
	return out
}

func TestA6OverdueFilterInScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, id := c.addUser("v@example.com", "none")
	c.do("POST", "/api/grants", map[string]any{"role": "viewer", "project": "seen", "subjectType": "user", "subjectId": id}, 201, nil)
	c.setFeatures(`{"sla":true}`)
	tok := c.newToken()
	seen := testReport(withSeverity("s1", model.Critical), withSeverity("s2", model.High), withSeverity("s3", model.Critical))
	seen.Project = "seen"
	tok.push(seen)
	hidden := testReport(withSeverity("h1", model.Critical))
	hidden.Project = "hidden"
	tok.push(hidden)
	e.since("s1", ago(8*day))
	e.since("s2", ago(31*day))
	e.since("h1", ago(8*day))

	v.wantList("&overdue=1", "s1 s2")
	c.wantList("&overdue=1", "h1 s1 s2")
	v.wantList("&overdue=1&severity=high", "s2")
	v.wantList("&overdue=1&status=open", "s1 s2")
	var p page[dueIssue]
	v.do("GET", "/api/findings?overdue=1&limit=1", nil, 200, &p)
	if p.Total != 2 || len(p.Items) != 1 {
		t.Errorf("total %d with %d items, want 2 with 1", p.Total, len(p.Items))
	}
}

func TestA7ClosedFindingsAreNotOverdue(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	tok := c.newToken()
	tok.push(testReport(finding("fixed"), finding("ignored"), finding("until"), finding("expired"), finding("open")))
	tok.push(testReport(finding("ignored"), finding("until"), finding("expired"), finding("open")))
	old := ago(100 * day)
	for _, fp := range []string{"fixed", "ignored", "until", "expired", "open"} {
		e.since(fp, old)
	}
	m, _ := c.dues("")
	c.do("PATCH", fmt.Sprintf("/api/findings/%d", m["ignored"].ID), `{"status":"ignored","reason":"x"}`, 200, nil)
	for _, fp := range []string{"until", "expired"} {
		c.do("PATCH", fmt.Sprintf("/api/findings/%d", m[fp].ID), `{"status":"ignored","reason":"x","until":"2099-01-01"}`, 200, nil)
	}
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE fingerprint = 'expired'")
	c.wantNoDue("fixed", "ignored", "until")
	c.wantDueAt("open", old, 30, true)
	c.wantDueAt("expired", old, 30, true) // open again, also before maintain has seen it
	c.wantList("&overdue=1", "expired open")
}

func TestA8NoDueDate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.newToken().push(testReport(withSeverity("unknown", model.Unknown), withSeverity("critical", model.Critical)))
	c.wantNoDue("unknown", "critical") // turned off
	c.setFeatures(`{"sla":true}`)
	start := ago(1000 * day)
	e.since("unknown", start)
	e.since("critical", start)
	c.wantNoDue("unknown")
	c.wantDueAt("critical", start, 7, true)
	c.wantList("&overdue=1", "critical")
	c.setFeatures(`{"sla":false}`)
	c.wantNoDue("unknown", "critical")
}

func TestA9FoundAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	tok := c.newToken()
	tok.push(testReport(finding("back"), finding("stays")))
	old := ago(100 * day)
	e.since("back", old)
	e.since("stays", old)
	e.sql("UPDATE findings SET overdue_notified_at = now()")
	tok.push(testReport(finding("stays")))
	begin := time.Now()
	tok.push(testReport(finding("back"), finding("stays")))
	c.wantRestarted("back", begin, 30)
	c.wantDueAt("stays", old, 30, true)
	e.wantCount(1, "findings WHERE fingerprint = 'back' AND overdue_notified_at IS NULL")
	e.wantCount(1, "findings WHERE fingerprint = 'stays' AND overdue_notified_at IS NOT NULL")
}

func TestA10PolicyStopsIgnoring(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	tok := c.newToken()
	until := timePtr(time.Now().Add(time.Hour).UTC())
	tok.push(testReport(byPolicy("removed", nil), byPolicy("maintain", until), byPolicy("rescan", until)))
	old := ago(100 * day)
	all := []string{"removed", "maintain", "rescan"}
	for _, fp := range all {
		e.since(fp, old)
	}
	e.sql("UPDATE findings SET overdue_notified_at = now()")

	begin := time.Now()
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE fingerprint = 'maintain'")
	e.s.maintain(t.Context())
	c.wantRestarted("maintain", begin, 30)
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE fingerprint = 'rescan'")
	tok.push(testReport(finding("removed"), finding("maintain"), finding("rescan")))
	for _, fp := range all {
		c.wantRestarted(fp, begin, 30)
	}
	e.wantCount(3, "findings WHERE overdue_notified_at IS NULL")
}

func TestA10bUserIgnoreKeepsTheClock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	tok := c.newToken()
	tok.push(testReport(finding("reopened"), finding("maintain"), finding("rescan")))
	old := ago(100 * day)
	m, _ := c.dues("")
	for fp, i := range m {
		e.since(fp, old)
		c.do("PATCH", fmt.Sprintf("/api/findings/%d", i.ID), `{"status":"ignored","reason":"x","until":"2099-01-01"}`, 200, nil)
	}
	c.wantNoDue("reopened", "maintain", "rescan")

	c.do("PATCH", fmt.Sprintf("/api/findings/%d", m["reopened"].ID), `{"status":"open"}`, 200, nil)
	c.wantDueAt("reopened", old, 30, true)
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE fingerprint = 'maintain'")
	e.s.maintain(t.Context())
	c.wantDueAt("maintain", old, 30, true)
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE fingerprint = 'rescan'")
	tok.push(testReport(finding("reopened"), finding("maintain"), finding("rescan")))
	for fp := range m {
		c.wantDueAt(fp, old, 30, true)
	}
}

func TestA10cSeverityChanges(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	tok := c.newToken()
	tok.push(testReport(withSeverity("up", model.High), withSeverity("down", model.Critical)))
	start := ago(8 * day)
	e.since("up", start)
	e.since("down", start)
	c.wantDueAt("up", start, 30, false)
	c.wantDueAt("down", start, 7, true)
	tok.push(testReport(withSeverity("up", model.Critical), withSeverity("down", model.High)))
	c.wantDueAt("up", start, 7, true)
	c.wantDueAt("down", start, 30, false)
}

// TestA10dUpgrade starts from a database as it was before the migration of this feature.
func TestA10dUpgrade(t *testing.T) {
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
		if name < "migrations/006" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (name) VALUES ('acme')")
	exec("INSERT INTO projects (org_id, name) SELECT id, 'app' FROM orgs")

	base := ago(0)
	at := func(days int) time.Time { return base.Add(-time.Duration(days) * day) }
	type ev struct {
		days          int
		actor, action string
	}
	cases := []struct {
		fp     string
		events []ev
		want   int // days ago; first_seen is 60 days ago
	}{
		{"no events", nil, 60},
		{"never closed", []ev{{60, "scan", "opened"}}, 60},
		{"found again twice", []ev{{60, "scan", "opened"}, {50, "scan", "fixed"}, {40, "scan", "reopened"}, {30, "scan", "fixed"}, {20, "scan", "reopened"}}, 20},
		{"policy", []ev{{60, "scan", "opened"}, {50, "policy", "ignored"}, {10, "policy", "reopened"}}, 10},
		{"scan then policy", []ev{{40, "scan", "reopened"}, {30, "policy", "ignored"}, {15, "policy", "reopened"}}, 15},
		{"policy then scan", []ev{{40, "policy", "reopened"}, {30, "scan", "fixed"}, {25, "scan", "reopened"}}, 25},
		{"user", []ev{{60, "scan", "opened"}, {20, "ann@example.com", "ignored"}, {10, "ann@example.com", "reopened"}}, 60},
		{"expired", []ev{{60, "scan", "opened"}, {20, "ann@example.com", "ignored"}, {10, "system", "reopened"}}, 60},
		{"scan then user", []ev{{45, "scan", "reopened"}, {20, "ann@example.com", "ignored"}, {10, "ann@example.com", "reopened"}}, 45},
	}
	for _, tc := range cases {
		exec(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status, first_seen)
			SELECT org_id, id, $1, 'sca', 'high', 1, 1, 'unknown', false, false, '', jsonb_build_object('fingerprint', $1::text), 'open', $2 FROM projects`, tc.fp, at(60))
		for _, v := range tc.events {
			exec("INSERT INTO finding_events (finding_id, at, actor, action) SELECT id, $2, $3, $4 FROM findings WHERE fingerprint = $1", tc.fp, at(v.days), v.actor, v.action)
		}
	}

	e := startEnv(t, dsn, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.wantFeatures(false, false) // F1: an upgrade turns nothing on
	c.wantSLA(7, 30, 90, 180)
	c.setFeatures(`{"sla":true}`)
	for _, tc := range cases {
		c.wantDueAt(tc.fp, at(tc.want), 30, tc.want >= 30)
	}
}

// ---- A11, A12: Slack

// slackFake records the messages about overdue findings. Messages about new findings go to the same webhook.
type slackFake struct {
	*httptest.Server
	hook   string
	code   atomic.Int32
	mu     sync.Mutex
	msgs   []string
	onPost func()
}

func newSlackFake(t *testing.T) *slackFake {
	f := &slackFake{}
	f.code.Store(200)
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Text string }
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &in); err != nil {
			t.Errorf("Slack got %s", b)
		}
		if strings.Contains(in.Text, "overdue=1") {
			f.mu.Lock()
			f.msgs = append(f.msgs, in.Text)
			f.mu.Unlock()
			if f.onPost != nil {
				f.onPost()
			}
		}
		w.WriteHeader(int(f.code.Load()))
	}))
	t.Cleanup(f.Close)
	f.hook = f.URL + "/services/" + slackSecret
	return f
}

// wantMessages checks how many messages there were so far and returns the last.
func (f *slackFake) wantMessages(e *env, n int, when string) string {
	e.Helper()
	e.s.notify.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.msgs) != n {
		e.Fatalf("%s: %d messages about overdue findings, want %d: %q", when, len(f.msgs), n, f.msgs)
	}
	if n == 0 {
		return ""
	}
	return f.msgs[n-1]
}

func (e *env) notifyOverdue() {
	e.Helper()
	if err := e.s.notifyOverdue(e.Context()); err != nil {
		e.Errorf("notifyOverdue: %v", err)
	}
}

// yesterday moves everything the server remembers about its messages back by one day.
func (e *env) yesterday() {
	e.Helper()
	e.sql(`UPDATE org_settings SET overdue_sent_at = overdue_sent_at - interval '1 day', overdue_day = overdue_day - 1,
		overdue_retry_at = overdue_retry_at - interval '1 day'`)
}

var (
	numbers = regexp.MustCompile(`\d+`)
	links   = regexp.MustCompile(`https?://\S+`)
)

// wantNumbers checks that a message has all these numbers outside its link.
func (e *env) wantNumbers(msg string, want ...string) {
	e.Helper()
	got := numbers.FindAllString(links.ReplaceAllString(msg, ""), -1)
	for _, n := range want {
		if !slices.Contains(got, n) {
			e.Errorf("message %q has the numbers %v, want %v", msg, got, want)
			return
		}
	}
}

func slaReport(fs ...model.Finding) *model.Report {
	r := testReport(fs...)
	r.Project = "zebra-service"
	for i := range r.Findings {
		r.Findings[i].Location.File = "hidden-dir/package.json"
	}
	return r
}

func TestA11DailyMessage(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	e := newEnv(t, func(c *Config) { c.SlackWebhook = slack.hook })
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true,"slaSlack":true}`)
	tok := c.newToken()
	fs := []model.Finding{withSeverity("c1", model.Critical), withSeverity("c2", model.Critical), withSeverity("c3", model.Critical),
		withSeverity("h1", model.High), withSeverity("h2", model.High), withSeverity("later", model.High), withSeverity("notdue", model.High)}
	tok.push(slaReport(fs...))
	e.notifyOverdue()
	slack.wantMessages(e, 0, "nothing is overdue")

	for _, fp := range []string{"c1", "c2", "c3", "h1", "h2"} {
		e.since(fp, ago(100*day))
	}
	e.notifyOverdue()
	msg := slack.wantMessages(e, 1, "first run")
	e.wantNumbers(msg, "5", "3", "2")
	low := strings.ToLower(msg)
	if !strings.Contains(low, "critical") || !strings.Contains(low, "high") || !strings.Contains(msg, "https://ward.example/issues?overdue=1") {
		t.Errorf("message %q, want counts by severity and the link", msg)
	}
	for _, secret := range []string{"zebra", "hidden-dir", "package.json", "Bug", "CVE-", "lodash"} {
		if strings.Contains(msg, secret) {
			t.Errorf("message %q contains %q", msg, secret)
		}
	}
	e.wantCount(5, "findings WHERE overdue_notified_at IS NOT NULL")
	e.wantCount(1, "org_settings WHERE overdue_sent_at > now() - interval '1 minute'")

	e.since("later", ago(100*day))
	e.notifyOverdue()
	slack.wantMessages(e, 1, "a second run on the same day")
	e.wantCount(1, "findings WHERE fingerprint = 'later' AND overdue_notified_at IS NULL")

	e.yesterday()
	e.notifyOverdue()
	slack.wantMessages(e, 2, "the next day, with a finding not reported yet")
	e.wantCount(6, "findings WHERE overdue_notified_at IS NOT NULL")

	e.yesterday()
	e.notifyOverdue()
	slack.wantMessages(e, 2, "the day after, with nothing new")

	// A finding whose clock started again is reported again.
	tok.push(slaReport(fs[1:]...))
	tok.push(slaReport(fs...))
	e.notifyOverdue()
	slack.wantMessages(e, 2, "found again, but not overdue")
	e.since("c1", ago(8*day))
	e.notifyOverdue()
	slack.wantMessages(e, 3, "found again and overdue again")
}

func TestA11ClosedFindingsAreNotReported(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	e := newEnv(t, func(c *Config) { c.SlackWebhook = slack.hook })
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true,"slaSlack":true}`)
	tok := c.newToken()
	tok.push(slaReport(finding("fixed"), finding("ignored"), withSeverity("unknown", model.Unknown)))
	tok.push(slaReport(finding("ignored"), withSeverity("unknown", model.Unknown)))
	m, _ := c.dues("")
	c.do("PATCH", fmt.Sprintf("/api/findings/%d", m["ignored"].ID), `{"status":"ignored","reason":"x"}`, 200, nil)
	for fp := range m {
		e.since(fp, ago(1000*day))
	}
	e.notifyOverdue()
	slack.wantMessages(e, 0, "only fixed, ignored and unknown findings")
}

func TestA11MaintainSendsTheMessage(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	e := newEnv(t, func(c *Config) { c.SlackWebhook = slack.hook })
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true,"slaSlack":true}`)
	c.newToken().push(slaReport(finding("1")))
	e.since("1", ago(31*day))
	e.s.maintain(t.Context())
	slack.wantMessages(e, 1, "maintain")
	e.s.maintain(t.Context())
	slack.wantMessages(e, 1, "maintain again")
}

func TestA11OneMessagePerOrganisation(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	e := newEnv(t, func(c *Config) { c.SlackWebhook = slack.hook })
	a, b := e.login("acme", "a@example.com", "admin"), e.login("beta", "b@example.com", "admin")
	a.setFeatures(`{"sla":true,"slaSlack":true}`)
	b.setFeatures(`{"sla":true}`)
	a.newToken().push(slaReport(finding("1"), finding("2"), finding("3"), finding("4")))
	b.newToken().push(slaReport(finding("5"), finding("6"), finding("7")))
	e.sql("UPDATE findings SET sla_start = now() - interval '100 days'")
	e.notifyOverdue()
	e.wantNumbers(slack.wantMessages(e, 1, "only acme wants messages"), "4")
	b.setFeatures(`{"slaSlack":true}`)
	e.notifyOverdue()
	e.wantNumbers(slack.wantMessages(e, 2, "both want messages"), "3")
}

func TestA11SeveralServersSendOnce(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	config := func(c *Config) { c.SlackWebhook = slack.hook }
	e := newEnv(t, config)
	other := startEnv(t, e.db, config)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true,"slaSlack":true}`)
	c.newToken().push(slaReport(finding("1")))
	e.since("1", ago(31*day))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() { []*env{e, other}[i%2].s.notifyOverdue(t.Context()) })
	}
	wg.Wait()
	other.s.notify.Wait()
	slack.wantMessages(e, 1, "eight runs at once on two servers")
}

func TestF8NoMessageWhileOff(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	e := newEnv(t, func(c *Config) { c.SlackWebhook = slack.hook })
	c := e.login("acme", "a@example.com", "admin")
	c.newToken().push(slaReport(finding("1")))
	c.setFeatures(`{"sla":true}`)
	e.since("1", ago(31*day))
	e.notifyOverdue()
	slack.wantMessages(e, 0, "slaSlack is off")
	c.setFeatures(`{"slaSlack":true}`)
	c.setFeatures(`{"sla":false}`)
	e.notifyOverdue()
	slack.wantMessages(e, 0, "sla is off")
	c.setFeatures(`{"sla":true,"slaSlack":true}`)
	e.notifyOverdue()
	slack.wantMessages(e, 1, "both are on")
}

func TestA12SlackFails(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	slack.code.Store(500)
	var log syncBuffer
	e := newEnv(t, func(c *Config) {
		c.SlackWebhook = slack.hook
		c.Logger = slog.New(slog.NewTextHandler(&log, nil))
	})
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true,"slaSlack":true}`)
	tok := c.newToken()
	tok.push(slaReport(finding("1"), finding("2")))
	e.since("1", ago(31*day))
	e.s.notify.Wait()

	// The next attempt is planned before the message goes out.
	slack.onPost = func() {
		var planned bool
		err := e.s.db.conn(context.Background(), func(db *pgx.Conn) error {
			return db.QueryRow(context.Background(), `SELECT coalesce(overdue_retry_at BETWEEN now() + interval '59 minutes' AND now() + interval '61 minutes', false)
				FROM org_settings`).Scan(&planned)
		})
		if err != nil || !planned {
			t.Errorf("while sending: overdue_retry_at is not in one hour (%v)", err)
		}
	}
	run := func() {
		t.Helper()
		if err := e.s.notifyOverdue(t.Context()); err != nil && strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("the error contains the webhook: %v", err)
		}
	}
	retry := func(in string) {
		t.Helper()
		e.sql("UPDATE org_settings SET overdue_retry_at = now() + $1::interval", in)
	}

	before := len(log.String())
	e.s.maintain(t.Context())
	slack.wantMessages(e, 1, "first attempt")
	if len(log.String()) == before {
		t.Error("the failure was not logged")
	}
	e.wantCount(0, "findings WHERE overdue_notified_at IS NOT NULL")
	e.wantCount(1, "org_settings WHERE overdue_sent_at IS NULL")
	if res := tok.push(slaReport(finding("1"), finding("2"), finding("3"))); res.New != 1 || res.Open != 3 {
		t.Errorf("report while Slack fails: %+v", res)
	}

	run()
	slack.wantMessages(e, 1, "right after a failure")
	retry("1 minute")
	run()
	slack.wantMessages(e, 1, "one minute before the next attempt")
	retry("-1 second")
	run()
	slack.wantMessages(e, 2, "second attempt")
	retry("-1 second")
	run()
	slack.wantMessages(e, 3, "third attempt")
	retry("-1 second")
	run()
	slack.wantMessages(e, 3, "no fourth attempt on one day")

	// The next day everything that was not reported is still due.
	slack.code.Store(200)
	e.since("2", ago(31*day))
	e.yesterday()
	run()
	e.wantNumbers(slack.wantMessages(e, 4, "the next day"), "2")
	e.wantCount(2, "findings WHERE overdue_notified_at IS NOT NULL")
	e.wantCount(1, "org_settings WHERE overdue_sent_at IS NOT NULL")
	if strings.Contains(log.String(), "s3cr3t") {
		t.Error("the log contains the webhook")
	}
}

func TestA12SlackUnreachable(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	slack.Close()
	var log syncBuffer
	e := newEnv(t, func(c *Config) {
		c.SlackWebhook = slack.hook
		c.Logger = slog.New(slog.NewTextHandler(&log, nil))
	})
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true,"slaSlack":true}`)
	c.newToken().push(slaReport(withSeverity("1", model.Low)))
	e.since("1", ago(181*day))
	before := len(log.String())
	e.s.maintain(t.Context())
	e.s.notify.Wait()
	if len(log.String()) == before {
		t.Error("the failure was not logged")
	}
	e.sql("UPDATE org_settings SET overdue_retry_at = now() - interval '1 second'")
	if err := e.s.notifyOverdue(t.Context()); err != nil && strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("the error contains the webhook: %v", err)
	}
	e.s.notify.Wait()
	if strings.Contains(log.String(), "s3cr3t") {
		t.Error("the log contains the webhook")
	}
	e.wantCount(1, "org_settings WHERE overdue_tries = 2 AND overdue_sent_at IS NULL")
}

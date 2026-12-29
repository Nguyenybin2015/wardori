package server

// Tests of docs/specs/tickets.md, and of part D of
// docs/specs/triage-sla-export-tickets.md: creating tickets. The code at the
// start of every name is that of the example in the specification.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	jiraOne   = testJiraSite + "/browse/ABC-1"
	jiraTwo   = testJiraSite + "/browse/ABC-2"
	githubOne = testRepo + "/issues/1"
)

var bothTargets = []string{"jira", "github"}

func askFor(target string) string { return `{"target":"` + target + `"}` }

// ---- D3 to D7, D9d, D11: creating a ticket

func TestD3CreateJiraTicket(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2")
	v, _ := x.admin.addUser("v@example.com", "viewer")
	x.m.wantTicket("before", "1", "null")
	begin := time.Now().Add(-time.Second)
	a := x.m.postTicket("1", askJira)
	a.want(t, "POST", 200)

	var fields map[string]any
	var got seenTicket
	json.Unmarshal([]byte(a.body), &fields)
	json.Unmarshal([]byte(a.body), &got)
	if len(fields) != 5 || got.Target != "jira" || got.Status != "done" || got.URL != jiraOne || got.CreatedBy != "m@example.com" ||
		got.CreatedAt.Before(begin) || got.CreatedAt.After(time.Now().Add(time.Second)) {
		t.Errorf("answer %s, want target, status, url, createdBy and createdAt of a new ticket", a.body)
	}
	for _, u := range []*client{x.m, x.admin, v} {
		u.wantTicket("created", "1", "jira done "+jiraOne+" by m@example.com")
		u.wantTicket("created", "2", "null")
		u.wantTargets("created", "1", "")
	}
	x.m.wantTargets("created", "2", "jira github")
	x.admin.wantRecorded("created", "1", "m@example.com "+jiraOne)

	calls := x.tr.wantCalls("created", "POST")
	if len(calls) != 1 {
		return
	}
	if calls[0].url != testJiraSite+"/rest/api/3/issue" {
		t.Errorf("request to %s", calls[0].url)
	}
	if h := calls[0].header; h.Get("Authorization") != "Basic "+basicOf(testJiraEmail, testJiraToken) || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
		t.Errorf("headers %v, want Basic with email and token, and JSON", h)
	}
	var raw struct{ Fields map[string]json.RawMessage }
	var in sentJira
	json.Unmarshal([]byte(calls[0].body), &raw)
	json.Unmarshal([]byte(calls[0].body), &in)
	var names []string
	for k := range raw.Fields {
		names = append(names, k)
	}
	slices.Sort(names)
	if strings.Join(names, " ") != "description issuetype project summary" || in.Fields.Project.Key != "ABC" || in.Fields.IssueType.Name != "Bug" ||
		in.Fields.Summary != "[High] Bug 1" || in.Fields.Description.Type != "doc" || in.Fields.Description.Version != 1 {
		t.Errorf("sent %s", calls[0].body)
	}
}

func TestD3Content(t *testing.T) {
	t.Parallel()
	x := newTickets(t)
	r := testReport()
	r.Environment = "production"
	for _, target := range bothTargets {
		dep, code := finding("dep-"+target), finding("code-"+target)
		dep.Severity, dep.Title, dep.Description, dep.Remediation = model.Critical, "Prototype pollution", "Merging objects is unsafe", "Upgrade the package"
		dep.Package.Name, dep.Package.FixedVersion = "leftpad", "4.17.21"
		dep.Location.File = "web/package.json"
		code.Kind, code.Package, code.Severity, code.RuleID = model.KindCode, nil, model.Low, "sqlinjection"
		code.Location = model.Location{File: "src/app.js", StartLine: 42, Snippet: "db.query(SNIPPETMARK)"}
		r.Findings = append(r.Findings, dep, code)
	}
	x.tok.push(r)
	x.sql("UPDATE projects SET repo_url = $1, repo_key = 'github.com/acme/app' WHERE environment = 'production'", testRepo)
	var id int64
	x.value(&id, "SELECT id FROM projects WHERE environment = 'production'")
	x.admin.prepare("PATCH", fmt.Sprintf("/api/projects/%d", id), `{"githubIssues":true}`)

	for _, target := range bothTargets {
		x.m.postTicket("dep-"+target, askFor(target)).want(t, target, 200)
		title, body := x.sentTicket(target+", dependency", x.m.findingID("dep-"+target))
		if title != "[Critical] Prototype pollution" {
			t.Errorf("%s: title %q", target, title)
		}
		wantWords(t, target, body, "app", "production", "CVE-2026-dep-"+target, "leftpad", "4.17.21", "web/package.json", "Merging objects is unsafe", "Upgrade the package")
		x.m.postTicket("code-"+target, askFor(target)).want(t, target, 200)
		title, body = x.sentTicket(target+", code", x.m.findingID("code-"+target))
		if title != "[Low] Bug code-"+target {
			t.Errorf("%s: title %q", target, title)
		}
		wantWords(t, target, body, "sqlinjection", "src/app.js:42")
		wantNoWords(t, target, title+body, "SNIPPETMARK", "@example.com")
	}
}

func TestD4OneTicketOnly(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	x.m.postTicket("1", askJira).want(t, "the first", 200)
	x.tr.take()
	for _, u := range []*client{x.m, x.admin} {
		u.postTicket("1", askJira).want(t, "again", 409, jiraOne)
	}
	x.tr.wantCalls("again", "")
	x.m.wantTicket("again", "1", "jira done "+jiraOne+" by m@example.com")
	x.admin.wantRecorded("again", "1", "m@example.com "+jiraOne)
}

// TestD4NoTransactionWhileWaiting has more requests under way than an organisation can have connections.
func TestD4NoTransactionWhileWaiting(t *testing.T) {
	t.Parallel()
	var fps []string
	for i := range orgPoolSize + 1 {
		fps = append(fps, fmt.Sprint(i))
	}
	x := newTickets(t, fps...)
	first := x.begin(x.m, "0", askJira, onCreate)
	done := make(chan httpAnswer, len(fps))
	for _, fp := range fps[1:] {
		path := x.m.findingPath(fp) + "/ticket"
		go func() { done <- x.m.ask("POST", path, askJira) }()
	}
	x.eventually("all requests are with Jira", 10*time.Second, func() bool {
		x.tr.mu.Lock()
		defer x.tr.mu.Unlock()
		return len(x.tr.calls) == len(fps)
	})
	within(t, 2*time.Second, "changing a finding whose ticket is being created", func() {
		x.m.wantTicket("being created", "0", "jira creating - by m@example.com")
		x.m.wantTargets("being created", "0", "")
		x.m.wantCode("member", "PATCH", x.m.findingPath("0"), ignoreBlank, 200)
	})
	first.wait().want(t, "the first", 200)
	for range fps[1:] {
		(<-done).want(t, "one of the others", 200)
	}
}

func TestD5WhoMayCreate(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "lost")
	x.unknown("lost", "jira")
	for role, want := range map[string]int{"viewer": 403, "developer": 403, "none": 404} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		for _, body := range []string{askJira, askGitHub} {
			u.wantCode(role, "POST", x.m.findingPath("1")+"/ticket", body, want)
		}
		u.wantCode(role, "PUT", x.m.findingPath("lost")+"/ticket", `{"url":"`+jiraOne+`"}`, want)
	}
	x.m.wantCode("unknown finding", "POST", "/api/findings/999999/ticket", askJira, 404)
	x.m.wantCode("unknown finding", "PUT", "/api/findings/999999/ticket", `{"url":"`+jiraOne+`"}`, 404)
	x.tr.wantCalls("refused", "")
	x.m.wantTicket("refused", "1", "null")
	x.m.wantTicket("refused", "lost", "jira unknown - by m@example.com")
	x.m.postTicket("1", askJira).want(t, "member", 200)
}

func TestD6CreateGitHubIssue(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2")
	x.m.postTicket("1", askGitHub).want(t, "POST", 200)
	x.m.wantTicket("created", "1", "github done "+githubOne+" by m@example.com")
	x.admin.wantRecorded("created", "1", "m@example.com "+githubOne)
	calls := x.tr.wantCalls("created", "GET POST")
	for i, c := range calls {
		if want := []string{"https://api.github.com/repos/acme/app", "https://api.github.com/repos/acme/app/issues"}[min(i, 1)]; c.url != want {
			t.Errorf("request to %s, want %s", c.url, want)
		}
		if auth := c.header.Get("Authorization"); !strings.Contains(auth, testIssuesPAT) || strings.Contains(fmt.Sprint(c.header), testClonePAT) {
			t.Errorf("Authorization %q, want WARDORI_ISSUES_TOKEN", auth)
		}
	}
	if len(calls) == 2 {
		var in map[string]any
		json.Unmarshal([]byte(calls[1].body), &in)
		if len(in) != 2 || in["title"] != "[High] Bug 1" || in["body"] == nil {
			t.Errorf("sent %s, want title and body", calls[1].body)
		}
	}
	// GitHub answers with its own spelling of the name.
	x.tr.on(onlyFor(onCreate, 201, `{"html_url":"https://github.com/ACME/App/issues/12"}`))
	x.m.postTicket("2", askGitHub).want(t, "another spelling", 200)
	if got := ticketText(x.m.detail("2").Ticket); !strings.EqualFold(got, "github done https://github.com/acme/app/issues/12 by m@example.com") {
		t.Errorf("another spelling: ticket %s", got)
	}
}

func TestD7PublicRepository(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	x.tr.on(onlyFor(onRead, 200, `{"private":false}`))
	x.m.postTicket("1", askGitHub).want(t, "public", 409)
	x.tr.wantCalls("public", "GET")
	x.m.wantTicket("public", "1", "null")
	x.admin.wantRecorded("public", "1")
	x.tr.on(nil)
	x.m.postTicket("1", askGitHub).want(t, "private again", 200)
	x.tr.wantCalls("private again", "GET POST")
}

func TestD9TrackerFails(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "refused", "lost")
	x.tr.on(onlyFor(onCreate, 401, `{"errorMessages":["bad token `+testJiraToken+`"]}`))
	x.m.postTicket("refused", askJira).want(t, "refused", 502)
	x.m.wantTicket("refused", "refused", "null")
	x.m.wantTargets("refused", "refused", "jira github")
	x.tr.on(failFor(onCreate))
	x.m.postTicket("lost", askJira).want(t, "lost", 502)
	x.m.wantTicket("lost", "lost", "jira unknown - by m@example.com")
	x.m.wantTargets("lost", "lost", "jira github")
	x.admin.wantRecorded("refused", "refused")
	x.admin.wantRecorded("lost", "lost")
}

func TestD9bCreatingForTooLong(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "old", "young", "done")
	x.store("old", "jira", "creating", "", 5*time.Minute+10*time.Second)
	x.store("young", "github", "creating", "", 5*time.Minute-30*time.Second)
	x.store("done", "jira", "done", jiraOne, time.Hour)
	x.m.wantTicket("before", "old", "jira creating - by old@example.com")
	x.s.maintain(t.Context())
	x.m.wantTicket("maintain", "old", "jira unknown - by old@example.com")
	x.m.wantTicket("maintain", "young", "github creating - by old@example.com")
	x.m.wantTicket("maintain", "done", "jira done "+jiraOne+" by old@example.com")
	x.m.wantTargets("maintain", "old", "jira github")
	x.m.wantTargets("maintain", "young", "")
}

func TestD9cPasteLink(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "jira", "github", "jira-host", "github-case")
	for _, target := range bothTargets {
		x.unknown(target, target)
	}
	x.unknown("jira-host", "jira")
	x.unknown("github-case", "github")
	for target, bad := range map[string][]string{
		"jira": {"", "ABC-1", "http://acme.atlassian.net/browse/ABC-1", "https://evil.atlassian.net/browse/ABC-1", "https://acme.atlassian.net.evil.example/browse/ABC-1",
			"https://acme.atlassian.net/browse/", "https://acme.atlassian.net/browse/ABC", "https://acme.atlassian.net/browse/ABC-", "https://acme.atlassian.net/browse/ABC-1/x",
			"https://acme.atlassian.net/browse/ABC-1?x=1", "https://acme.atlassian.net/browse/ABC-1#x", "https://acme.atlassian.net/other/ABC-1",
			"https://x@acme.atlassian.net/browse/ABC-1", "https://acme.atlassian.net/browse/../ABC-1", "javascript:alert(1)", githubOne},
		"github": {"http://github.com/acme/app/issues/1", "https://github.com/acme/other/issues/1", "https://evil.example/acme/app/issues/1", "https://github.com/acme/app/pull/1",
			"https://github.com/acme/app/issues/", "https://github.com/acme/app/issues/x", "https://github.com/acme/app/issues/-1", "https://github.com/acme/app/issues/1/x", "https://github.com/acme/app/issues/1?x=1", jiraOne},
	} {
		for _, link := range bad {
			x.m.putTicket(target, link).want(t, fmt.Sprintf("%s: PUT %q", target, link), 400)
		}
		for _, body := range []string{`{}`, `{"url":null}`, `{"url":1}`, `{`} {
			x.m.ask("PUT", x.m.findingPath(target)+"/ticket", body).want(t, target+": PUT "+body, 400)
		}
		x.m.wantTicket("refused", target, target+" unknown - by m@example.com")
		x.admin.wantRecorded("refused", target)
	}
	for fp, link := range map[string]string{
		"jira": testJiraSite + "/browse/ABC-77", "github": testRepo + "/issues/77",
		"jira-host": "https://ACME.atlassian.net/browse/ABC-78", "github-case": "https://GitHub.com/Acme/App/issues/78",
	} {
		x.admin.putTicket(fp, link).want(t, fp+": PUT "+link, 200)
		got := x.m.detail(fp)
		if s := ticketText(got.Ticket); !strings.Contains(strings.ToLower(s), " done "+strings.ToLower(link)+" by") {
			t.Errorf("%s: ticket %s, want done with %s", fp, s, link)
		}
		x.m.wantTargets("pasted", fp, "")
		for where, all := range map[string][]string{"history": x.m.ticketNotes(fp), "audit": x.admin.ticketAudits(fp)} {
			if len(all) != 1 || !strings.EqualFold(all[0], "a@example.com "+link) {
				t.Errorf("%s: %s %q, want one entry with the link", fp, where, all)
			}
		}
	}
	x.tr.wantCalls("pasted", "")
}

func TestD9dOneTargetOnly(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2")
	x.m.postTicket("1", askJira).want(t, "Jira", 200)
	x.m.postTicket("2", askGitHub).want(t, "GitHub", 200)
	x.tr.take()
	x.m.postTicket("1", askGitHub).want(t, "GitHub after Jira", 409, jiraOne)
	x.m.postTicket("2", askJira).want(t, "Jira after GitHub", 409, testRepo+"/issues/2")
	x.tr.wantCalls("refused", "")
}

func TestD11FixedFindingKeepsItsTicket(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2")
	x.m.postTicket("1", askJira).want(t, "POST", 200)
	x.tr.take()
	x.tok.push(testReport(finding("2")))
	x.m.wantStatus(x.project, map[string]string{"1": "fixed", "2": "open"})
	x.m.wantTicket("fixed", "1", "jira done "+jiraOne+" by m@example.com")
	x.tok.push(testReport(finding("1"), finding("2")))
	x.m.wantTicket("found again", "1", "jira done "+jiraOne+" by m@example.com")
	x.tr.wantCalls("scans", "")
}

// ---- T8 to T10: what is refused

func TestT8OnlyOpenFindings(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "fixed", "ignored", "until", "expired", "open")
	x.tok.push(testReport(finding("ignored"), finding("until"), finding("expired"), finding("open"), byPolicy("policy", nil)))
	x.m.ignoreFor("ignored", 0)
	for _, fp := range []string{"until", "expired"} {
		x.m.prepare("PATCH", x.m.findingPath(fp), `{"status":"ignored","reason":"REASONMARK","until":"2099-01-01"}`)
	}
	x.expire("expired")
	for _, fp := range []string{"fixed", "ignored", "until", "policy"} {
		for _, target := range bothTargets {
			x.m.postTicket(fp, askFor(target)).want(t, fp+", "+target, 409)
		}
		x.m.wantTargets("closed", fp, "")
		x.m.wantTicket("closed", fp, "null")
	}
	x.tr.wantCalls("closed", "")
	for _, fp := range []string{"expired", "open"} {
		x.m.wantTargets("open", fp, "jira github")
		x.m.postTicket(fp, askJira).want(t, fp, 200)
		_, body := x.sentTicket(fp, x.m.findingID(fp))
		wantNoWords(t, fp, body, "REASONMARK", "@example.com")
	}
}

func TestT9BadTarget(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	for _, body := range []string{`{}`, `{"target":null}`, `{"target":""}`, `{"target":"linear"}`, `{"target":"Jira"}`, `{"target":1}`, `{"target":["jira"]}`,
		`{"retry":true}`, `{"target":"jira","retry":"yes"}`, `{`, `[]`} {
		x.m.postTicket("1", body).want(t, "POST "+body, 400)
	}
	x.tr.wantCalls("bad requests", "")
	x.m.wantTicket("bad requests", "1", "null")
}

func TestT10TwoAtOnce(t *testing.T) {
	t.Parallel()
	fps := []string{"0", "1", "2", "3", "4"}
	x := newTickets(t, append(fps, "slow")...)
	for i, fp := range fps {
		path, done := x.m.findingPath(fp)+"/ticket", make(chan httpAnswer, 2)
		for _, u := range []*client{x.m, x.admin} {
			go func() { done <- u.ask("POST", path, askFor(bothTargets[i%2])) }()
		}
		codes := []int{(<-done).code, (<-done).code}
		if slices.Sort(codes); !slices.Equal(codes, []int{200, 409}) {
			t.Errorf("finding %s: status %v, want one 200 and one 409", fp, codes)
		}
		x.tr.wantCalls("two at once", []string{"POST", "GET POST"}[i%2])
		if got := x.admin.ticketNotes(fp); len(got) != 1 {
			t.Errorf("finding %s: history %q, want one entry", fp, got)
		}
	}
	p := x.begin(x.m, "slow", askJira, onCreate)
	x.admin.postTicket("slow", askJira).want(t, "while Jira works on the first", 409)
	x.admin.postTicket("slow", askGitHub).want(t, "another target while Jira works on the first", 409)
	p.wait().want(t, "the first", 200)
	x.tr.wantCalls("while Jira worked", "POST")
}

// ---- T11 to T14, T24: what Jira and GitHub answer

func TestT11Refused(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "jira", "github")
	for _, target := range bothTargets {
		for _, code := range []int{400, 401, 403, 404, 409, 410, 422, 429} {
			when := fmt.Sprintf("%s answers %d", target, code)
			x.tr.on(onlyFor(onCreate, code, `{"message":"no: `+testJiraToken+" "+testIssuesPAT+`"}`))
			x.m.postTicket(target, askFor(target)).want(t, when, 502, fmt.Sprint(code))
			x.m.wantTicket(when, target, "null")
			x.m.wantTargets(when, target, "jira github")
		}
		x.admin.wantRecorded("refused", target)
		x.tr.on(nil)
		x.m.postTicket(target, askFor(target)).want(t, target+" is well again", 200)
	}
}

func TestT11LogHasNoToken(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := bareTickets(t, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}, "1", "2", "3", "4")
	x.setUp()
	echo := `{"message":"` + testJiraToken + " " + testIssuesPAT + `"}`
	x.tr.on(onlyFor(onCreate, 401, echo))
	x.m.postTicket("1", askJira).want(t, "Jira 401", 502)
	x.m.postTicket("1", askGitHub).want(t, "GitHub 401", 502)
	x.tr.on(onlyFor(onRead, 401, echo))
	x.m.postTicket("1", askGitHub).want(t, "GitHub 401 for the repository", 502)
	x.tr.on(onlyFor(onCreate, 500, echo))
	x.m.postTicket("2", askJira).want(t, "Jira 500", 502)
	x.tr.on(onlyFor(onCreate, 201, echo))
	x.m.postTicket("3", askJira).want(t, "Jira without a key", 502)
	x.tr.on(failFor(onCreate))
	x.m.postTicket("4", askGitHub).want(t, "GitHub lost", 502)
	wantNoToken(t, "the log", log.String())
}

type brokenBody struct{ io.Reader }

func (brokenBody) Read([]byte) (int, error) { return 0, errors.New("unexpected EOF") }
func (brokenBody) Close() error             { return nil }

func TestT12NobodyKnows(t *testing.T) {
	t.Parallel()
	large := `{"pad":"` + strings.Repeat("x", 3<<19) + `",`
	replies := map[string]map[string]func(*http.Request) (*http.Response, error){}
	for target, bodies := range map[string][]string{
		"jira": {"", "<html>", "{}", `{"key":""}`, `{"key":7}`, `{"key":"abc-1"}`, `{"key":"ABC"}`, `{"key":"ABC-1/x"}`, `{"key":"ABC-1?x"}`, large + `"key":"ABC-1"}`},
		"github": {"", "{}", `{"html_url":""}`, `{"html_url":"http://github.com/acme/app/issues/1"}`, `{"html_url":"https://github.com/acme/other/issues/1"}`,
			`{"html_url":"https://evil.example/acme/app/issues/1"}`, `{"html_url":"https://github.com/acme/app/pull/1"}`, `{"html_url":"https://github.com/acme/app/issues/"}`,
			`{"html_url":"https://github.com/acme/app/issues/1?x=1"}`, `{"html_url":"javascript:alert(1)"}`, large + `"html_url":"` + githubOne + `"}`},
	} {
		m := map[string]func(*http.Request) (*http.Response, error){"connection lost": failFor(onCreate)}
		for _, code := range []int{500, 502, 503, 504} {
			m[fmt.Sprint(code)] = onlyFor(onCreate, code, "{}")
		}
		for _, b := range bodies {
			m[fmt.Sprintf("201 with %.70s", b)] = onlyFor(onCreate, 201, b)
		}
		m["201 that breaks off"] = func(r *http.Request) (*http.Response, error) {
			if !onCreate(r) {
				return nil, nil
			}
			resp := answerWith(201, "")
			resp.Body, resp.ContentLength = brokenBody{}, -1
			return resp, nil
		}
		replies[target] = m
	}
	x := newTickets(t, "jira", "github")
	for target, m := range replies {
		for name, reply := range m {
			when := target + ": " + name
			x.tr.on(reply)
			x.m.postTicket(target, askFor(target)).want(t, when, 502)
			x.m.wantTicket(when, target, target+" unknown - by m@example.com")
			x.m.wantTargets(when, target, "jira github")
			x.tr.on(nil)
			x.tr.take()
			x.m.postTicket(target, askFor(target)).want(t, when+", then an ordinary POST", 409)
			x.m.postTicket(target, `{"target":"`+target+`","retry":false}`).want(t, when+", then a POST with retry false", 409)
			x.tr.wantCalls(when+", then an ordinary POST", "")
			x.try("DELETE FROM tickets")
		}
		x.admin.wantRecorded("nobody knows", target)
	}
}

// TestT12Timeout waits for the real limit of 20 seconds.
func TestT12Timeout(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "jira", "github", "read")
	paths := map[string]string{}
	for _, fp := range []string{"jira", "github", "read"} {
		paths[fp] = x.m.findingPath(fp) + "/ticket"
	}
	hang := func(match func(*http.Request) bool) {
		x.tr.on(func(r *http.Request) (*http.Response, error) {
			if !match(r) {
				return nil, nil
			}
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(40 * time.Second):
				return nil, errors.New("the client did not give up")
			}
		})
	}
	run := func(want map[string]string, body func(string) string) {
		t.Helper()
		start, done := time.Now(), make(chan httpAnswer, len(want))
		for fp := range want {
			go func() { done <- x.m.ask("POST", paths[fp], body(fp)) }()
		}
		for range want {
			(<-done).want(t, "timeout", 502)
			if d := time.Since(start); d < 15*time.Second || d > 30*time.Second {
				t.Errorf("answered after %s, want about 20 seconds", d)
			}
		}
		for fp, ticket := range want {
			x.m.wantTicket("timeout", fp, ticket)
		}
	}
	hang(onCreate)
	run(map[string]string{"jira": "jira unknown - by m@example.com", "github": "github unknown - by m@example.com"}, askFor)
	hang(onRead) // T24: before anything was created
	run(map[string]string{"read": "null"}, func(string) string { return askGitHub })
}

// TestT13NothingWasSent uses the fake; tickets_dial_spec_test.go has the real client.
func TestT13NothingWasSent(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	for _, tc := range []struct {
		when, body, calls string
		match             func(*http.Request) bool
	}{
		{"no connection to Jira", askJira, "POST", onCreate},
		{"no connection to GitHub", askGitHub, "GET", onRead},
		// The repository was read over a connection, which says nothing about the next request.
		{"no connection for creating the issue", askGitHub, "GET POST", onCreate},
	} {
		x.tr.noConnection(tc.match)
		x.m.postTicket("1", tc.body).want(t, tc.when, 502)
		x.tr.wantCalls(tc.when, tc.calls)
		x.m.wantTicket(tc.when, "1", "null")
		x.m.wantTargets(tc.when, "1", "jira github")
	}
	x.admin.wantRecorded("nothing was sent", "1")
	x.tr.on(nil)
	x.m.postTicket("1", askJira).want(t, "connected again", 200)
}

func TestT14Redirects(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	for _, tc := range []struct {
		body, calls string
		match       func(*http.Request) bool
	}{{askJira, "POST", onCreate}, {askGitHub, "GET", onRead}, {askGitHub, "GET POST", onCreate}} {
		for _, code := range []int{301, 302, 303, 307, 308} {
			when := fmt.Sprintf("%s, %s, redirect %d", tc.body, tc.calls, code)
			x.tr.on(func(r *http.Request) (*http.Response, error) {
				if !tc.match(r) {
					return nil, nil
				}
				resp := answerWith(code, "{}")
				resp.Header.Set("Location", "https://"+r.URL.Host+"/rest/api/3/issue")
				return resp, nil
			})
			x.m.postTicket("1", tc.body).want(t, when, 502)
			x.tr.wantCalls(when, tc.calls)
			x.m.wantTicket(when, "1", "null")
		}
	}
	x.tr.on(nil)
	x.m.postTicket("1", askJira).want(t, "after the redirects", 200)
}

func TestT24RepositoryCannotBeRead(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	replies := map[string]func(*http.Request) (*http.Response, error){"connection lost": failFor(onRead)}
	for _, code := range []int{401, 403, 404, 500, 503} {
		replies[fmt.Sprint(code)] = onlyFor(onRead, code, `{"private":true}`)
	}
	for _, body := range []string{"", "<html>", "{}", "[]", "null", `{"private":null}`, `{"private":"true"}`, `{"private":1}`, `{"visibility":"private"}`} {
		replies["200 with "+body] = onlyFor(onRead, 200, body)
	}
	for when, reply := range replies {
		x.tr.on(reply)
		x.m.postTicket("1", askGitHub).want(t, when, 502)
		x.tr.wantCalls(when, "GET")
		x.m.wantTicket(when, "1", "null")
	}
	x.admin.wantRecorded("never created", "1")
	x.tr.on(nil)
	x.m.postTicket("1", askGitHub).want(t, "readable again", 200)
}

// ---- T15, T16, T27, T30, T31: after an unknown result

func TestT15CreateAgain(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "same", "other", "done", "creating")
	x.unknown("same", "jira")
	x.unknown("other", "jira")
	for fp, body := range map[string]string{"same": `{"target":"jira","retry":true}`, "other": `{"target":"github","retry":true}`} {
		a := x.admin.postTicket(fp, body)
		a.want(t, "retry of "+fp, 200)
		var got seenTicket
		json.Unmarshal([]byte(a.body), &got)
		x.admin.wantTicket("retry", fp, fmt.Sprintf("%s done %s by a@example.com", got.Target, got.URL))
		if want := map[string]string{"same": "jira", "other": "github"}[fp]; got.Target != want || got.URL == "" {
			t.Errorf("retry of %s: %s, want a ticket of %s", fp, a.body, want)
		}
		if notes := x.admin.ticketNotes(fp); !slices.Equal(notes, []string{"a@example.com " + got.URL}) {
			t.Errorf("retry of %s: history %q, want the link", fp, notes)
		}
		if audits := x.admin.ticketAudits(fp); len(audits) != 1 || !strings.Contains(audits[0], got.URL) || !strings.Contains(audits[0], "retry") {
			t.Errorf("retry of %s: audit %q, want one entry with the link and the word retry", fp, audits)
		}
	}
	x.m.postTicket("done", askJira).want(t, "POST", 200)
	p := x.begin(x.m, "creating", askJira, onCreate)
	x.tr.take()
	for _, fp := range []string{"done", "creating"} {
		for _, target := range bothTargets {
			x.m.postTicket(fp, `{"target":"`+target+`","retry":true}`).want(t, "retry while "+fp, 409)
		}
	}
	x.tr.wantCalls("refused", "")
	p.wait().want(t, "the first", 200)
}

func TestT16PasteOnlyWhenUnknown(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "none", "done", "creating", "unknown")
	x.m.postTicket("done", askJira).want(t, "POST", 200)
	x.unknown("unknown", "jira")
	p := x.begin(x.m, "creating", askJira, onCreate)
	for _, fp := range []string{"none", "done", "creating"} {
		x.m.putTicket(fp, testJiraSite+"/browse/ABC-99").want(t, "PUT while "+fp, 409)
	}
	x.m.wantTicket("refused", "none", "null")
	x.m.wantTicket("refused", "done", "jira done "+jiraOne+" by m@example.com")
	x.m.wantTicket("refused", "creating", "jira creating - by m@example.com")
	a := x.m.putTicket("unknown", testJiraSite+"/browse/ABC-99")
	a.want(t, "PUT while unknown", 200)
	if got := ticketText(json.RawMessage(a.body)); got != "jira done "+testJiraSite+"/browse/ABC-99 by m@example.com" {
		t.Errorf("PUT: %s", got)
	}
	x.m.putTicket("unknown", testJiraSite+"/browse/ABC-98").want(t, "PUT again", 409)
	p.wait().want(t, "the one that was being created", 200)
}

func TestT27MaintainDuringRetry(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	x.store("1", "jira", "unknown", "", 10*time.Minute)
	p := x.begin(x.admin, "1", `{"target":"jira","retry":true}`, onCreate)
	x.s.maintain(t.Context())
	x.m.wantTicket("maintain", "1", "jira creating - by a@example.com")
	var got seenTicket
	json.Unmarshal(x.m.detail("1").Ticket, &got)
	if d := time.Since(got.CreatedAt); d > time.Minute {
		t.Errorf("createdAt is %s ago, want the time of the retry", d)
	}
	p.wait().want(t, "retry", 200)
	x.m.wantTicket("retry", "1", "jira done "+jiraOne+" by a@example.com")
}

// TestT27LateAnswer lets the first attempt end after the second.
func TestT27LateAnswer(t *testing.T) {
	t.Parallel()
	for name, late := range map[string]*http.Response{
		"created": answerWith(201, `{"key":"LATE-1"}`), "refused": answerWith(400, "{}"), "failed": answerWith(500, "{}"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newTickets(t, "1")
			arrived, gate := make(chan struct{}, 1), make(chan struct{})
			first := true // the requests come one after the other
			x.tr.on(func(r *http.Request) (*http.Response, error) {
				if !first {
					return nil, nil
				}
				first = false
				arrived <- struct{}{}
				<-gate
				return late, nil
			})
			path, done := x.m.findingPath("1")+"/ticket", make(chan httpAnswer, 1)
			go func() { done <- x.m.ask("POST", path, askJira) }()
			select {
			case <-arrived:
			case a := <-done:
				t.Fatalf("POST: status %d before any request to Jira: %s", a.code, a.body)
			}
			x.try("UPDATE tickets SET created_at = now() - interval '6 minutes'")
			x.s.maintain(t.Context())
			x.m.wantTicket("maintain", "1", "jira unknown - by m@example.com")
			x.admin.postTicket("1", `{"target":"jira","retry":true}`).want(t, "retry", 200)
			x.m.wantTicket("retry", "1", "jira done "+jiraOne+" by a@example.com")
			close(gate)
			if a := <-done; a.code == 500 || a.code == 0 {
				t.Errorf("the late request: status %d %s", a.code, a.body)
			}
			x.m.wantTicket("late answer", "1", "jira done "+jiraOne+" by a@example.com")
		})
	}
}

func TestT30SiteChangedMeanwhile(t *testing.T) {
	t.Parallel()
	const moved = "https://moved.atlassian.net"
	for name, change := range map[string]func(*ticketTest) httpAnswer{
		"another site": func(x *ticketTest) httpAnswer {
			return x.admin.ask("PUT", "/api/jira", specJira("site", moved))
		},
		"deleted": func(x *ticketTest) httpAnswer { return x.admin.ask("DELETE", "/api/jira", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newTickets(t, "1")
			x.unknown("1", "jira")
			if a := change(x); a.code/100 != 2 {
				t.Errorf("%s: status %d", name, a.code)
			}
			x.m.putTicket("1", moved+"/browse/ABC-5").want(t, "a link of the new site", 400)
			x.m.putTicket("1", testJiraSite+"/browse/ABC-5").want(t, "a link of the old site", 200)
			x.m.wantTicket("pasted", "1", "jira done "+testJiraSite+"/browse/ABC-5 by m@example.com")
		})
	}
}

func TestT31ClosedMeanwhile(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "fixed", "ignored", "open")
	x.unknown("fixed", "jira")
	x.unknown("ignored", "jira")
	x.tok.push(testReport(finding("ignored"), finding("open")))
	x.m.ignoreFor("ignored", 0)
	for i, fp := range []string{"fixed", "ignored"} {
		x.m.wantTargets(fp, fp, "")
		x.m.postTicket(fp, `{"target":"jira","retry":true}`).want(t, "retry of "+fp, 409)
		x.m.wantTicket("refused", fp, "jira unknown - by m@example.com")
		link := fmt.Sprintf("%s/browse/ABC-%d", testJiraSite, i+50)
		x.m.putTicket(fp, link).want(t, "PUT of "+fp, 200)
		x.m.wantTicket("pasted", fp, "jira done "+link+" by m@example.com")
	}
	x.tr.wantCalls("closed", "")
}

// ---- T17, T21, T25, T26: what happens while the tracker works

func TestT17CallerGoesAway(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body, want string
		match            func(*http.Request) bool
	}{
		{"Jira", askJira, "jira done " + jiraOne, onCreate},
		{"GitHub", askGitHub, "github done " + githubOne, onCreate},
		{"GitHub, reading the repository", askGitHub, "github done " + githubOne, onRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := newTickets(t, "1")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			arrived, stopped, gate := make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{})
			x.tr.on(func(r *http.Request) (*http.Response, error) {
				if !tc.match(r) {
					return nil, nil
				}
				arrived <- struct{}{}
				select {
				case <-gate:
					return nil, nil
				case <-r.Context().Done():
					stopped <- struct{}{}
					return nil, r.Context().Err()
				}
			})
			req, _ := http.NewRequestWithContext(ctx, "POST", x.ts.URL+x.m.findingPath("1")+"/ticket", strings.NewReader(tc.body))
			req.Header.Set("X-Wardori", "1")
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: x.m.cookie})
			gone := make(chan string, 1)
			go func() {
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					gone <- err.Error()
					return
				}
				resp.Body.Close()
				gone <- resp.Status
			}()
			select {
			case <-arrived:
			case s := <-gone:
				t.Fatalf("POST ended with %s before any request to the tracker", s)
			}
			cancel()
			<-gone
			select {
			case <-stopped:
				t.Error("the request to the tracker was cancelled together with that of the caller")
			case <-time.After(300 * time.Millisecond):
			}
			close(gate)
			x.eventually("the ticket is stored", 5*time.Second, func() bool {
				return ticketText(x.m.detail("1").Ticket) == tc.want+" by m@example.com" && len(x.m.ticketNotes("1")) == 1 && len(x.admin.ticketAudits("1")) == 1
			})
		})
	}
}

func TestT21ProjectDeletedMeanwhile(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	p := x.begin(x.m, "1", askJira, onCreate)
	within(t, 2*time.Second, "deleting the project", func() {
		x.admin.ask("DELETE", fmt.Sprintf("/api/projects/%d", x.project), nil).want(t, "deleting the project", 204)
	})
	p.wait().want(t, "the request that was on its way", 404)
	x.wantCount(0, "findings")
	x.wantCount(0, "tickets")
}

func TestT25FindingsAreLocked(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	p := x.begin(x.m, "1", askJira, onCreate)
	x.hold("SELECT 1 FROM findings FOR UPDATE", func() {
		p.release()
		x.eventually("the link is stored while the findings are locked", 2*time.Second, func() bool {
			var n int
			x.value(&n, "SELECT count(*) FROM tickets WHERE status = 'done' AND url = $1", jiraOne)
			return n == 1
		})
		time.Sleep(3500 * time.Millisecond) // lock_timeout is 3 seconds
	})
	p.wait().want(t, "POST", 200)
	x.m.wantTicket("unlocked", "1", "jira done "+jiraOne+" by m@example.com")
	x.admin.wantRecorded("unlocked", "1", "m@example.com "+jiraOne)
}

func TestT25HistoryCannotBeWritten(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := bareTickets(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&log, nil)) }, "1")
	x.setUp()
	x.sql(`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no history today'; END $$`)
	x.sql("CREATE TRIGGER refuse BEFORE INSERT ON finding_events FOR EACH ROW EXECUTE FUNCTION refuse()")
	x.m.postTicket("1", askJira).want(t, "POST", 200)
	x.m.wantTicket("without history", "1", "jira done "+jiraOne+" by m@example.com")
	if !strings.Contains(log.String(), "no history today") {
		t.Error("the failure was not logged")
	}
}

func TestT26RightsLostMeanwhile(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "logout", "viewer", "deleted")
	for _, tc := range []struct {
		name string
		lose func(*client, int64) httpAnswer
	}{
		{"logout", func(u *client, _ int64) httpAnswer { return u.ask("POST", "/api/logout", nil) }},
		{"viewer", func(_ *client, id int64) httpAnswer {
			return x.admin.ask("PATCH", fmt.Sprintf("/api/users/%d", id), `{"role":"viewer"}`)
		}},
		{"deleted", func(_ *client, id int64) httpAnswer {
			return x.admin.ask("DELETE", fmt.Sprintf("/api/users/%d", id), nil)
		}},
	} {
		u, id := x.admin.addUser(tc.name+"@example.com", "member")
		x.tr.take()
		p := x.begin(u, tc.name, askJira, onCreate)
		if a := tc.lose(u, id); a.code/100 != 2 {
			t.Errorf("%s: status %d %s", tc.name, a.code, a.body)
		}
		p.wait().want(t, tc.name, 200)
		link := fmt.Sprintf("%s/browse/ABC-%d", testJiraSite, x.tr.created)
		x.admin.wantTicket(tc.name, tc.name, "jira done "+link+" by "+tc.name+"@example.com")
		x.admin.wantRecorded(tc.name, tc.name, tc.name+"@example.com "+link)
	}
}

// ---- D10, T18, T19, T32: what is sent

func TestT18TextStaysText(t *testing.T) {
	t.Parallel()
	const evil = "Hi @someone, see #12, GH-56 and other/repo#34\n" +
		"![x](http://evil.example/a.png) <img src=http://evil.example/b> [click](http://evil.example/c) www.evil.example\n" +
		"```\n@someone\n```\n~~~~\n#12\n`````\n@someone #12 ` @someone `` #12 ``` @someone\n\n" +
		"<!--\n</details>\n\n@someone \\@someone \\` @someone\r\n@someone\rhttps://evil.example/d\n[ref]: http://evil.example/e\n" +
		"h1. {color:red}[x|http://evil.example]!http://evil.example/x.png! [~someone] {code}\n"
	x := bareTickets(t, nil)
	p := x.admin.newProject("@someone/app #12", testRepo)
	x.setUp()
	x.admin.prepare("PATCH", fmt.Sprintf("/api/projects/%d", p), `{"githubIssues":true}`)
	var fs []model.Finding
	for _, target := range bothTargets {
		f := finding(target)
		f.Title, f.Description, f.Remediation = "Bug by @someone ![x](http://evil.example) <img>", evil, evil
		f.RuleID = "rule ` @someone #12"
		f.Package.Name, f.Package.Version, f.Package.FixedVersion = "@someone/pkg", "1 #12", "2 `` @someone"
		f.Location.File = "src/@someone/```/#12\n\n@someone.js"
		fs = append(fs, f)
	}
	x.tok.push(reportOf("@someone/app #12", fs...))

	for _, target := range bothTargets {
		x.m.postTicket(target, askFor(target)).want(t, target, 200)
		title, body := x.sentTicket(target, x.m.findingID(target))
		wantTitle(t, target, title)
		wantWords(t, target, body, "someone", "#12", "evil.example")
		if target == "jira" {
			// Text nodes are shown as they are; sentTicket has checked that there is nothing else.
			for _, w := range []string{"@someone", "![x](http://evil.example/a.png)", "{color:red}[x|http://evil.example]", "<img src=http://evil.example/b>"} {
				if !strings.Contains(body, w) {
					t.Errorf("jira: %q is missing in %q", w, body)
				}
			}
			continue
		}
		link := fmt.Sprintf("https://ward.example/issues/%d", x.m.findingID(target))
		md := strings.ReplaceAll(outsideCode(body), link, "WARDORI")
		for what, re := range map[string]*regexp.Regexp{
			"a mention":   regexp.MustCompile(`@[A-Za-z0-9]`),
			"a reference": regexp.MustCompile(`#[0-9]|(?i:\bgh-[0-9])`),
		} {
			if got := re.FindString(readable(strings.NewReplacer("\u200b", " ", "\u200c", " ", "\u200d", " ", "\u2060", " ", "\ufeff", " ").Replace(md))); got != "" {
				t.Errorf("github: %s %q outside of code in %q", what, got, md)
			}
		}
		md = regexp.MustCompile(`\\[!\[\]()<]`).ReplaceAllString(md, "") // escaped, so text
		for what, re := range map[string]*regexp.Regexp{
			"an image": regexp.MustCompile(`!\[`),
			"HTML":     regexp.MustCompile(`<[A-Za-z/!?]`),
			"a link":   regexp.MustCompile(`(?i)https?://|\bwww\.|\]\([^W)]|\]:`),
		} {
			if got := re.FindString(md); got != "" {
				t.Errorf("github: %s %q outside of code in %q", what, got, md)
			}
		}
	}
}

func TestT19LongText(t *testing.T) {
	t.Parallel()
	exact, over := strings.Repeat("x", 250-len("[High] ")), strings.Repeat("y", 251-len("[High] "))
	titles := map[string]string{
		"exact": exact, "over": over, "long": strings.Repeat("ế ", 400), "lines": "one\r\ntwo\nthree\rfour\u2028five",
	}
	x := newTickets(t)
	var fs []model.Finding
	for _, target := range bothTargets {
		for name, title := range titles {
			f := finding(name + "-" + target)
			f.Title = title
			f.Description, f.Remediation = strings.Repeat("ế @someone\n", 4000), strings.Repeat("```\n@someone\n", 4000)
			fs = append(fs, f)
		}
	}
	x.tok.push(testReport(fs...))
	for _, target := range bothTargets {
		for name := range titles {
			fp := name + "-" + target
			x.m.postTicket(fp, askFor(target)).want(t, fp, 200)
			title, body := x.sentTicket(fp, x.m.findingID(fp))
			wantTitle(t, fp, title)
			if !strings.HasPrefix(title, "[High] ") {
				t.Errorf("%s: title %q", fp, title)
			}
			if n := utf8.RuneCountInString(body); n > 20_000 || n < 1000 || !utf8.ValidString(body) {
				t.Errorf("%s: a body of %d characters, want 1000 to 20000", fp, n)
			}
			if target == "github" && strings.Contains(outsideCode(body), "@someone") {
				t.Errorf("%s: cutting the text let a mention out of its code block", fp)
			}
			switch name {
			case "exact":
				if title != "[High] "+exact {
					t.Errorf("%s: a title of exactly 250 characters was changed to %q", fp, title)
				}
			case "lines":
				wantWords(t, fp, title, "one", "two", "three", "four", "five")
			}
		}
	}
}

// TestD10Secrets is T32 too: reports of old clients have the secret everywhere.
func TestD10Secrets(t *testing.T) {
	t.Parallel()
	const secret = "hunter2-SECRETMARK"
	x := newTickets(t)
	var fs []model.Finding
	for _, target := range bothTargets {
		f := secretFinding(target, "generic-api-key", "Found "+secret)
		f.Severity = model.High
		f.Description, f.Remediation = "The value is "+secret, "Rotate "+secret
		f.Location = model.Location{File: "config/settings.py", StartLine: 7, Snippet: "KEY = '" + secret + "'"}
		fs = append(fs, f)
	}
	r := testReport(fs...)
	r.Scanners[0].Kinds = append(r.Scanners[0].Kinds, model.KindSecret)
	x.tok.push(r)
	for _, target := range bothTargets {
		x.m.postTicket(target, askFor(target)).want(t, target, 200)
		for _, c := range x.tr.calls {
			if s, _ := url.QueryUnescape(c.url); strings.Contains(c.body+s, "SECRETMARK") || strings.Contains(c.body, "Rotate") || strings.Contains(c.body, "The value is") {
				t.Errorf("%s: text of the report was sent: %s", target, c.body)
			}
		}
		title, body := x.sentTicket(target, x.m.findingID(target))
		if title != "[High] Hard-coded secret: generic api key" {
			t.Errorf("%s: title %q", target, title)
		}
		wantWords(t, target, body, "config/settings.py:7", "generic-api-key")
	}
}

func TestT32SecretsOfOldClients(t *testing.T) {
	t.Parallel()
	const secret = "AKIASECRETMARK"
	x := newTickets(t)
	var fs []model.Finding
	for _, target := range bothTargets {
		for field, set := range map[string]func(*model.Finding){
			"title": func(f *model.Finding) { f.Title = secret }, "description": func(f *model.Finding) { f.Description = secret },
			"remediation": func(f *model.Finding) { f.Remediation = secret }, "snippet": func(f *model.Finding) { f.Location.Snippet = secret },
		} {
			f := secretFinding(field+"-"+target, "aws-access-token", "Hard-coded secret")
			set(&f)
			fs = append(fs, f)
		}
	}
	x.tok.push(testReport(fs...))
	for _, f := range fs {
		_, target, _ := strings.Cut(f.Fingerprint, "-")
		x.m.postTicket(f.Fingerprint, askFor(target)).want(t, f.Fingerprint, 200)
		title, body := x.sentTicket(f.Fingerprint, x.m.findingID(f.Fingerprint))
		wantNoWords(t, f.Fingerprint, title+body, secret)
		if !strings.HasSuffix(title, "] Hard-coded secret: aws access token") {
			t.Errorf("%s: title %q", f.Fingerprint, title)
		}
	}
}

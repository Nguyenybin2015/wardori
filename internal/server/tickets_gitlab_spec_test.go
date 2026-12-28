package server

// Tests of tickets in GitLab. The code at the start of every name is that of
// the example in the specification. Nothing here reaches the internet:
// gitlabFake takes the place of GitLab.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	gitlabPath    = "/api/trackers/gitlab"
	gitlabSite    = "https://gitlab.com"
	gitlabProject = "acme/team/security"
	gitlabBase    = gitlabSite + "/" + gitlabProject + "/"
	gitlabAPI     = gitlabSite + "/api/v4/projects/acme%2Fteam%2Fsecurity"
	// It contains the token of Jira, so every check that no answer has a token covers it too.
	gitlabToken = "glpat-" + testJiraToken

	askGitLab   = `{"target":"gitlab"}`
	retryGitLab = `{"target":"gitlab","retry":true}`
)

func gitlabIssue(n int) string { return fmt.Sprintf("%s-/issues/%d", gitlabBase, n) }

// ---- helpers

// gitlabFake answers for GitLab, and leaves everything else to the fake Jira
// and GitHub. Unless told otherwise the project is private and every issue is created.
type gitlabFake struct{ *fakeTracker }

func (f gitlabFake) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.Contains(r.URL.Path, "/api/v4/") {
		return f.fakeTracker.RoundTrip(r)
	}
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body.Close()
	}
	f.mu.Lock()
	f.calls = append(f.calls, trackerCall{r.Method, r.URL.String(), string(body), r.Header.Clone()})
	reply, unsent := f.reply, f.unsent
	f.mu.Unlock()
	if unsent != nil && unsent(r) {
		return nil, errors.New("dial tcp: connection refused")
	}
	if tr := httptrace.ContextClientTrace(r.Context()); tr != nil && tr.GotConn != nil {
		tr.GotConn(httptrace.GotConnInfo{})
	}
	if reply != nil {
		if resp, err := reply(r); resp != nil || err != nil {
			return resp, err
		}
	}
	if r.Method == "GET" {
		return answerWith(200, `{"id":7,"visibility":"private"}`), nil
	}
	n := f.next()
	// GitLab may know itself under another address.
	return answerWith(201, fmt.Sprintf(`{"id":%d,"iid":%d,"confidential":true,"web_url":"http://gitlab.internal/x/-/issues/%d"}`, n+1000, n, n)), nil
}

func gitlabSettings(more ...any) map[string]any {
	in := map[string]any{"site": gitlabSite, "project": gitlabProject, "token": gitlabToken}
	for i := 0; i < len(more); i += 2 {
		if in[more[i].(string)] = more[i+1]; more[i+1] == nil {
			delete(in, more[i].(string))
		}
	}
	return in
}

// bareGitLab starts a server without tickets or trackers, but with the fake GitLab.
func bareGitLab(t *testing.T, change func(*Config), fps ...string) *ticketTest {
	t.Helper()
	x := bareTickets(t, change, fps...)
	x.s.trackers.Transport = gitlabFake{x.tr}
	return x
}

// newGitLab also turns tickets on and sets up GitLab, and nothing else.
func newGitLab(t *testing.T, fps ...string) *ticketTest {
	t.Helper()
	x := bareGitLab(t, nil, fps...)
	x.setUpGitLab()
	return x
}

func (x *ticketTest) setUpGitLab(more ...any) {
	x.Helper()
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.admin.prepare("PUT", gitlabPath, gitlabSettings(more...))
}

func (x *ticketTest) againGitLab(change func(*Config)) *ticketTest {
	x.Helper()
	y := x.again(change)
	y.s.trackers.Transport = gitlabFake{y.tr}
	return y
}

func gitlabState(configured, available bool, more ...any) map[string]any {
	out := map[string]any{"configured": configured, "available": available, "tokenSet": configured, "site": "", "project": ""}
	if configured {
		in := gitlabSettings(more...)
		out["site"], out["project"] = in["site"], in["project"]
	}
	return out
}

func (c *client) wantGitLab(when string, want map[string]any) {
	c.Helper()
	a := c.ask("GET", gitlabPath, nil)
	a.want(c.T, when+": GET "+gitlabPath, 200)
	c.wantGitLabIn(when, a, want)
}

// wantGitLabIn checks that an answer has exactly these fields.
func (c *client) wantGitLabIn(when string, a httpAnswer, want map[string]any) {
	c.Helper()
	if a.code != 200 {
		return // reported by the caller
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(a.body), &got); err != nil {
		c.Errorf("%s: %v: %s", when, err, a.body)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) { // maps are printed in order
		c.Errorf("%s: GitLab is %v, want %v", when, got, want)
	}
}

func (c *client) trackerAudits(action string) (out []auditEntry) {
	c.Helper()
	var p page[auditEntry]
	c.do("GET", "/api/audit?limit=200", nil, 200, &p)
	for _, a := range p.Items {
		if a.Action == action {
			out = append(out, a)
		}
	}
	return out
}

// wantGitLabURLs checks where the requests went, and with which token.
func wantGitLabURLs(t *testing.T, when string, calls []trackerCall, token string, want ...string) {
	t.Helper()
	var got []string
	for _, c := range calls {
		got = append(got, c.method+" "+c.url)
		if auth := c.header.Get("Authorization"); auth != "Bearer "+token {
			t.Errorf("%s: %s with Authorization %.60q, want the token of GitLab as Bearer", when, c.method, auth)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: requests %q, want %q", when, got, want)
	}
}

// sentGitLab returns the title and the description of the only issue that was created since the last look.
func (x *ticketTest) sentGitLab(when string) (title, description string) {
	x.Helper()
	calls := slices.DeleteFunc(x.tr.take(), func(c trackerCall) bool { return !c.creates() })
	if len(calls) != 1 {
		x.Errorf("%s: %d issues created, want 1", when, len(calls))
		return "", ""
	}
	var in struct{ Title, Description string }
	if err := json.Unmarshal([]byte(calls[0].body), &in); err != nil {
		x.Errorf("%s: GitLab got %q: %v", when, calls[0].body, err)
	}
	return in.Title, in.Description
}

func redirectFor(match func(*http.Request) bool, code int) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		if !match(r) {
			return nil, nil
		}
		resp := answerWith(code, `{"visibility":"private","iid":14}`)
		resp.Header.Set("Location", r.URL.String())
		return resp, nil
	}
}

// ---- G1 to G9: the settings

func TestG1Settings(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := bareGitLab(t, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}, "1")
	a := x.admin.ask("PUT", gitlabPath, gitlabSettings("site", "https://GitLab.com/"))
	a.want(t, "PUT", 200)
	x.admin.wantGitLabIn("PUT", a, gitlabState(true, true))
	x.admin.wantGitLab("stored", gitlabState(true, true))
	if a.code == 200 {
		x.wantCount(1, "tracker_config WHERE target = 'gitlab' AND site = $1 AND project = $2", gitlabSite, gitlabProject)
		x.wantCount(0, "tracker_config WHERE position(convert_to($1, 'UTF8') IN token) > 0", gitlabToken)
	}
	got := x.admin.trackerAudits("tracker.update")
	if len(got) != 1 {
		t.Errorf("audit tracker.update %+v, want one entry", got)
	}
	for _, e := range got {
		if e.Target != "gitlab" || e.Actor != "a@example.com" {
			t.Errorf("audit %+v, want the target gitlab by a@example.com", e)
		}
		for _, w := range []string{gitlabSite, gitlabProject, "token changed true"} {
			if !strings.Contains(e.Detail, w) {
				t.Errorf("audit %q lacks %q", e.Detail, w)
			}
		}
		wantNoToken(t, "the audit log", e.Detail)
	}

	// Neither do failures show the token, even when GitLab quotes it.
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	echo := `{"message":"bad token ` + gitlabToken + `"}`
	for _, reply := range []func(*http.Request) (*http.Response, error){
		onlyFor(onRead, 401, echo), onlyFor(onRead, 200, echo), onlyFor(onCreate, 401, echo), failFor(onRead), onlyFor(onCreate, 201, echo),
	} {
		x.tr.on(reply)
		x.m.postTicket("1", askGitLab).want(t, "GitLab fails", 502)
	}
	wantNoToken(t, "the log", log.String())
}

func TestG2NotSetUp(t *testing.T) {
	t.Parallel()
	x := bareGitLab(t, nil, "1")
	x.admin.wantGitLab("not set up", gitlabState(false, true))
}

func TestG3OtherTargets(t *testing.T) {
	t.Parallel()
	x := bareGitLab(t, nil, "1")
	for _, target := range []string{"abc", "jira", "github"} {
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			x.admin.wantCode("admin", method, "/api/trackers/"+target, jsonOf(gitlabSettings()), 404)
		}
	}
	x.admin.wantGitLab("the only target there is", gitlabState(false, true))
}

func TestG4OnlyAdmins(t *testing.T) {
	t.Parallel()
	x := bareGitLab(t, nil, "1")
	x.admin.prepare("PUT", gitlabPath, gitlabSettings())
	for _, role := range []string{"member", "developer", "viewer"} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			u.wantCode(role, method, gitlabPath, jsonOf(gitlabSettings("project", "evil/project")), 403)
		}
	}
	x.admin.wantGitLab("refused", gitlabState(true, true))
}

func TestG5BadSettings(t *testing.T) {
	t.Parallel()
	x := bareGitLab(t, nil, "1", "2")
	bad := []map[string]any{{}, gitlabSettings("site", nil), gitlabSettings("project", nil)}
	for _, site := range []any{
		"", 1, "gitlab.com", "http://gitlab.com", "ftp://gitlab.com", "https://", "javascript:alert(1)",
		"https://bot:pw@gitlab.com", "https://bot@gitlab.com", "https://gitlab.com?x=1", "https://gitlab.com/?x=1", "https://gitlab.com#x", "https://gitlab.com/#x",
		"https://gitlab.com/#", "https://gitlab.com/?", "https://gitlab.com#", "https://gitlab.com?",
		"https://gitlab.com/a%2Fb", "https://gitlab.com/a%20b", "https://gitlab.com/%61", "https://gitlab.com/a//b", "https://gitlab.com//a", "https://gitlab.com/a//",
		`https://gitlab.com\a`, `https://gitlab.com/a\b`, "https://gitlab.com/.", "https://gitlab.com/..", "https://gitlab.com/./a", "https://gitlab.com/a/../b", "https://gitlab.com/a/..",
		"https://gitlab.com/a b", "https://gitlab.com/a@b", "https://gitlab.com/a:b", "https://gitlab.com/a;b", "https://gitlab.com/a+b", "https://gitlab.com/é", "https://gitlab.com/a\nb",
		"https://gitlab.com:99999", "https://git lab.com",
		"https://localhost", "https://127.0.0.1", "https://10.0.0.1", "https://192.168.1.1", "https://169.254.169.254", "https://[::1]", "https://2130706433", "https://10.0.0.1/gitlab",
	} {
		bad = append(bad, gitlabSettings("site", site))
	}
	long := func(n int) string { return "acme/" + strings.Repeat("p", n-len("acme/")) }
	for _, project := range []any{
		"", " ", 1, "acme", "acme/", "/acme", "/acme/app", "acme/app/", "acme//app", "..", "../app", "acme/..", "acme/../app", "acme/a..b", "a..b/app", "acme/app..",
		"acme/.", "./app", "acme/.app", "acme/-app", "-acme/app", "acme/my app", "acme /app", "acme/a\tb", "acme/a\nb", "acme/app?x=1", "acme/app?", "acme%2Fapp", "acme/a%20b",
		"acme/app#1", `acme\app`, "acme/a@b", "acme/é", "https://gitlab.com/acme/app", long(501),
	} {
		bad = append(bad, gitlabSettings("project", project))
	}
	for _, token := range []any{
		5, strings.Repeat("t", 2001), "glpat abc", "glpat\nabc", "glpat\r\nabc", "glpat\tabc", "glpat\x00abc", "glpat\x1fabc", "glpat\x7fabc", "glpaté", "glpat\u00a0abc", "glpat\u200babc",
	} {
		bad = append(bad, gitlabSettings("token", token))
	}
	refuse := func(when string, state map[string]any, audits int) {
		t.Helper()
		for _, in := range bad {
			x.admin.ask("PUT", gitlabPath, in).want(t, fmt.Sprintf("%s, PUT %.200s", when, jsonOf(in)), 400)
		}
		x.admin.ask("PUT", gitlabPath, "{").want(t, when+", broken JSON", 400)
		x.admin.wantGitLab(when, state)
		if got := x.admin.trackerAudits("tracker.update"); len(got) != audits {
			t.Errorf("%s: audit %+v, want %d entries", when, got, audits)
		}
	}
	refuse("nothing stored", gitlabState(false, true), 0)
	for _, token := range []any{nil, "", "  "} {
		x.admin.ask("PUT", gitlabPath, gitlabSettings("token", token)).want(t, fmt.Sprintf("the first time with the token %v", token), 400)
	}
	x.admin.wantGitLab("the first time without a token", gitlabState(false, true))
	x.setUpGitLab()
	refuse("stored before", gitlabState(true, true), 1)
	x.m.postTicket("1", askGitLab).want(t, "with what was stored before", 200)
	wantGitLabURLs(t, "with what was stored before", x.tr.take(), gitlabToken, "GET "+gitlabAPI, "POST "+gitlabAPI+"/issues")

	for _, tc := range []struct{ field, in, want string }{
		{"site", "https://gitlab.example.com:8443", "https://gitlab.example.com:8443"},
		{"site", "https://Example.com/Git_Lab.1/~a-b/", "https://example.com/Git_Lab.1/~a-b"},
		{"project", "acme/app", "acme/app"},
		{"project", "_a/B-1/c.d_e", "_a/B-1/c.d_e"},
		{"project", " \tacme/app\n", "acme/app"},
		{"project", long(500), long(500)},
	} {
		when := fmt.Sprintf("%s %.60q", tc.field, tc.in)
		x.admin.ask("PUT", gitlabPath, gitlabSettings(tc.field, tc.in)).want(t, when, 200)
		x.admin.wantGitLab(when, gitlabState(true, true, tc.field, tc.want))
	}
	x.admin.ask("PUT", gitlabPath, gitlabSettings("token", "!~"+strings.Repeat("t", 1998))).want(t, "a token of 2000 characters", 200)
	token := gitlabToken + strings.Repeat("t", 2000-len(gitlabToken))
	x.admin.ask("PUT", gitlabPath, gitlabSettings("token", " \t"+token+"\r\n")).want(t, "space around a token of 2000 characters", 200)
	x.m.postTicket("2", askGitLab).want(t, "with the trimmed token", 200)
	wantGitLabURLs(t, "with the trimmed token", x.tr.take(), token, "GET "+gitlabAPI, "POST "+gitlabAPI+"/issues")
}

func TestG6SiteWithPath(t *testing.T) {
	t.Parallel()
	x := bareGitLab(t, nil, "1", "2")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	const site = "https://example.com/gitlab"
	a := x.admin.ask("PUT", gitlabPath, gitlabSettings("site", site+"/"))
	a.want(t, "PUT", 200)
	x.admin.wantGitLabIn("PUT", a, gitlabState(true, true, "site", site))
	x.m.postTicket("1", askGitLab).want(t, "POST", 200)
	const api = site + "/api/v4/projects/acme%2Fteam%2Fsecurity"
	wantGitLabURLs(t, "POST", x.tr.take(), gitlabToken, "GET "+api, "POST "+api+"/issues")
	x.m.wantTicket("created", "1", "gitlab done "+site+"/"+gitlabProject+"/-/issues/1 by m@example.com")
	x.unknown("2", "gitlab")
	x.m.putTicket("2", gitlabIssue(5)).want(t, "a link without the path", 400)
	x.m.putTicket("2", "https://EXAMPLE.com/GitLab/"+gitlabProject+"/-/issues/5").want(t, "a link in another spelling", 200)
	x.m.wantTicket("pasted", "2", "gitlab done "+site+"/"+gitlabProject+"/-/issues/5 by m@example.com")
}

// TestG6RealConnection uses the client of the server: only that one shows how the path is written on the wire.
func TestG6RealConnection(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	l := newLocalTracker(t)
	uris := make(chan string, 10)
	l.handle = func(w http.ResponseWriter, r *http.Request) {
		uris <- r.Method + " " + r.RequestURI
		if r.Method == "GET" {
			io.WriteString(w, `{"visibility":"private"}`)
			return
		}
		w.WriteHeader(201)
		io.WriteString(w, `{"iid":14,"confidential":true}`)
	}
	x := bareGitLab(t, nil, "1", "2")
	x.setUpGitLab("site", l.URL+"/gitlab")
	x = x.dial()
	x.m.postTicket("1", askGitLab).want(t, "POST", 200)
	x.m.wantTicket("created", "1", "gitlab done "+l.URL+"/gitlab/"+gitlabProject+"/-/issues/14 by m@example.com")
	close(uris)
	var got []string
	for u := range uris {
		got = append(got, u)
	}
	const api = "/gitlab/api/v4/projects/acme%2Fteam%2Fsecurity"
	if want := []string{"GET " + api, "POST " + api + "/issues"}; !slices.Equal(got, want) {
		t.Errorf("requests %q, want %q", got, want)
	}

	// G14: GitLab got the request, and then hung up.
	l.handle = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			io.WriteString(w, `{"visibility":"private"}`)
		} else if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}
	x.m.postTicket("2", askGitLab).want(t, "GitLab hangs up", 502)
	x.m.wantTicket("GitLab hangs up", "2", "gitlab unknown - by m@example.com")
}

// TestG5AddressIsCheckedWhenDialling has a name that looks public, but leads to this machine.
func TestG5AddressIsCheckedWhenDialling(t *testing.T) {
	l := newLocalTracker(t)
	loopbackDNS(t)
	x := bareGitLab(t, nil, "1")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.admin.ask("PUT", gitlabPath, gitlabSettings("site", "https://gitlab.example.com:"+port(l))).want(t, "PUT", 200)
	x = x.dial()
	x.m.postTicket("1", askGitLab).want(t, "a name that leads to this machine", 502, "GitLab")
	x.m.wantTicket("a name that leads to this machine", "1", "null")
	if n := l.conns.Load(); n != 0 {
		t.Errorf("%d connections to a private address", n)
	}
}

func TestG7TokenIsKept(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "1")
	x.admin.ask("PUT", gitlabPath, gitlabSettings("token", nil, "project", "acme/other")).want(t, "another project without the token", 200)
	x.admin.wantGitLab("another project", gitlabState(true, true, "project", "acme/other"))
	x.admin.ask("PUT", gitlabPath, gitlabSettings("token", nil, "project", "acme/other", "site", "https://GitLab.com/")).want(t, "the same site in another spelling", 200)
	x.m.postTicket("1", askGitLab).want(t, "a ticket with the old token", 200)
	const api = gitlabSite + "/api/v4/projects/acme%2Fother"
	wantGitLabURLs(t, "a ticket with the old token", x.tr.take(), gitlabToken, "GET "+api, "POST "+api+"/issues")
	got := x.admin.trackerAudits("tracker.update")
	if len(got) != 3 || !strings.Contains(got[0].Detail, "token changed false") || !strings.Contains(got[1].Detail, "token changed false") || !strings.Contains(got[2].Detail, "token changed true") {
		t.Errorf("audit %+v, want three entries, the last two with %q", got, "token changed false")
	}

	// Otherwise the token could be sent to a server of somebody's choice.
	for _, site := range []string{"https://gitlab.example.com", gitlabSite + "/sub", gitlabSite + ":8443"} {
		x.admin.ask("PUT", gitlabPath, gitlabSettings("token", nil, "site", site)).want(t, "without the token: "+site, 400, "token")
	}
	x.admin.wantGitLab("refused", gitlabState(true, true, "project", "acme/other"))
	if n := len(x.admin.trackerAudits("tracker.update")); n != 3 {
		t.Errorf("%d entries in the audit log after the refusals, want 3", n)
	}
	x.admin.ask("PUT", gitlabPath, gitlabSettings("site", "https://gitlab.example.com")).want(t, "another site with the token", 200)
	x.admin.wantGitLab("moved", gitlabState(true, true, "site", "https://gitlab.example.com"))
}

func TestG7bAnotherSecretKey(t *testing.T) {
	t.Parallel()
	first := newGitLab(t, "1", "2")
	x := first.againGitLab(func(c *Config) { c.SecretKey = otherKey })
	for _, project := range []string{gitlabProject, "acme/other"} {
		x.admin.ask("PUT", gitlabPath, gitlabSettings("token", nil, "project", project)).want(t, "without the token, project "+project, 400, "token")
	}
	x.admin.wantGitLab("refused", gitlabState(true, true))
	if n := len(x.admin.trackerAudits("tracker.update")); n != 1 {
		t.Errorf("%d entries in the audit log, want only the first", n)
	}
	first.m.postTicket("1", askGitLab).want(t, "with the first key: the stored token was not touched", 200)
	x.admin.ask("PUT", gitlabPath, gitlabSettings()).want(t, "entering the token again", 200)
	x.m.postTicket("2", askGitLab).want(t, "after entering the token again", 200)
}

func TestG8Deleting(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1", "2")
	x.s.trackers.Transport = gitlabFake{x.tr}
	x.setUpGitLab()
	x.m.postTicket("1", askGitLab).want(t, "creating a ticket", 200)
	x.m.wantTargets("before", "2", "jira github gitlab")
	x.tr.take()
	x.admin.ask("DELETE", gitlabPath, nil).want(t, "DELETE", 204)
	x.admin.wantGitLab("deleted", gitlabState(false, true))
	x.m.wantTicket("deleted", "1", "gitlab done "+gitlabIssue(1)+" by m@example.com")
	x.m.wantTargets("deleted", "2", "jira github")
	x.m.postTicket("2", askGitLab).want(t, "GitLab is gone", 409)
	x.m.wantTicket("GitLab is gone", "2", "null")
	x.tr.wantCalls("GitLab is gone", "")
	x.admin.ask("DELETE", gitlabPath, nil).want(t, "deleting it twice", 404)
	got := x.admin.trackerAudits("tracker.delete")
	if len(got) != 1 || got[0].Target != "gitlab" || !strings.Contains(got[0].Detail, gitlabSite) || !strings.Contains(got[0].Detail, gitlabProject) {
		t.Errorf("audit tracker.delete %+v, want one entry for gitlab with site and project", got)
	}
	x.admin.wantJira("not touched", jiraState(true, true))
}

func TestG9TurnedOff(t *testing.T) {
	t.Parallel()
	x := bareGitLab(t, nil, "1")
	x.admin.ask("PUT", gitlabPath, gitlabSettings()).want(t, "PUT while turned off", 200)
	x.admin.wantGitLab("turned off", gitlabState(true, true))
	x.m.postTicket("1", askGitLab).want(t, "POST while turned off", 409, turnedOff)
	x.m.wantTargets("turned off", "1", "")
	x.tr.wantCalls("turned off", "")
	x.admin.ask("DELETE", gitlabPath, nil).want(t, "DELETE while turned off", 204)
	x.admin.wantTicketsFlag("still", false)
}

// ---- G10 to G14: creating an issue

func TestG10CreateIssue(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "private", "internal", "none")
	for _, visibility := range []string{"private", "internal"} {
		x.tr.on(func(r *http.Request) (*http.Response, error) {
			if onRead(r) {
				return answerWith(200, `{"id":7,"visibility":"`+visibility+`"}`), nil
			}
			return answerWith(201, `{"id":9000,"iid":14,"confidential":true,"web_url":"http://gitlab.internal/x/-/issues/99"}`), nil
		})
		a := x.m.postTicket(visibility, askGitLab)
		a.want(t, visibility, 200)
		if got, want := ticketText(json.RawMessage(a.body)), "gitlab done "+gitlabIssue(14)+" by m@example.com"; a.code == 200 && got != want {
			t.Errorf("%s: answer %s, want %s", visibility, got, want)
		}
		x.m.wantTicket("created", visibility, "gitlab done "+gitlabIssue(14)+" by m@example.com")
		x.m.wantTargets("created", visibility, "")
		x.admin.wantRecorded("created", visibility, "m@example.com "+gitlabIssue(14))
		x.wantCount(1, "tickets t JOIN findings f ON f.id = t.finding_id WHERE f.fingerprint = $1 AND t.target = 'gitlab' AND t.base = $2", visibility, gitlabBase)

		calls := x.tr.take()
		wantGitLabURLs(t, visibility, calls, gitlabToken, "GET "+gitlabAPI, "POST "+gitlabAPI+"/issues")
		if len(calls) != 2 {
			continue
		}
		var in map[string]any
		json.Unmarshal([]byte(calls[1].body), &in)
		link := fmt.Sprintf("https://ward.example/issues/%d", x.m.findingID(visibility))
		description, _ := in["description"].(string)
		if len(in) != 3 || in["title"] != "[High] Bug "+visibility || in["confidential"] != true || !strings.Contains(outsideCode(description), link) {
			t.Errorf("%s: sent %s, want title, description with %s and confidential", visibility, calls[1].body, link)
		}
		wantWords(t, visibility, description, "app", "CVE-2026-"+visibility, "lodash", "1.0.1", "package.json")
		if h := calls[1].header.Get("Content-Type"); !strings.HasPrefix(h, "application/json") {
			t.Errorf("%s: Content-Type %q", visibility, h)
		}
	}
	x.m.postTicket("private", askGitLab).want(t, "a second ticket", 409, gitlabIssue(14))
	x.tr.wantCalls("a second ticket", "")

	x.tr.on(nil)
	for role, want := range map[string]int{"viewer": 403, "developer": 403, "none": 404} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		u.wantCode(role, "POST", x.m.findingPath("none")+"/ticket", askGitLab, want)
	}
	x.tr.wantCalls("refused", "")
	x.m.wantTicket("refused", "none", "null")
}

func TestG10TwoAtOnce(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "1")
	p := x.begin(x.m, "1", askGitLab, onCreate)
	x.m.wantTicket("being created", "1", "gitlab creating - by m@example.com")
	x.m.wantTargets("being created", "1", "")
	x.admin.postTicket("1", askGitLab).want(t, "while GitLab works on the first", 409)
	x.admin.postTicket("1", retryGitLab).want(t, "retry while GitLab works on the first", 409)
	p.wait().want(t, "the first", 200)
	x.tr.wantCalls("both", "GET POST")
}

func TestG11PublicProject(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "1")
	x.tr.on(onlyFor(onRead, 200, `{"visibility":"public"}`))
	x.m.postTicket("1", askGitLab).want(t, "public", 409, "GitLab", "public")
	x.tr.wantCalls("public", "GET")
	x.m.wantTicket("public", "1", "null")
	x.m.wantTargets("public", "1", "gitlab")
	x.admin.wantRecorded("public", "1")
	x.tr.on(nil)
	x.m.postTicket("1", askGitLab).want(t, "private again", 200)
	x.tr.wantCalls("private again", "GET POST")
}

func TestG12ProjectCannotBeRead(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "1")
	refuse := func(when string, reply func(*http.Request) (*http.Response, error), words ...string) {
		t.Helper()
		x.tr.on(reply)
		x.m.postTicket("1", askGitLab).want(t, when, 502, append(words, "GitLab")...)
		x.tr.wantCalls(when, "GET")
		x.m.wantTicket(when, "1", "null")
	}
	for _, code := range []int{401, 403, 404} {
		refuse(fmt.Sprint(code), onlyFor(onRead, code, `{"visibility":"private"}`), "token", "project")
	}
	for _, code := range []int{500, 502, 503} {
		refuse(fmt.Sprint(code), onlyFor(onRead, code, `{"visibility":"private"}`))
	}
	for _, code := range []int{301, 302, 303, 307, 308} {
		refuse(fmt.Sprintf("redirect %d", code), redirectFor(onRead, code))
	}
	for _, body := range []string{"", "<html>", "[]", "null", "{}", `{"private":true}`, `{"visibility":null}`, `{"visibility":""}`, `{"visibility":"Private"}`, `{"visibility":" private"}`,
		`{"visibility":"secret"}`, `{"visibility":1}`, `{"visibility":true}`, `{"visibility":["private"]}`, `{"visibility":"private"`,
		`{"pad":"` + strings.Repeat("x", 3<<19) + `","visibility":"private"}`} {
		refuse(fmt.Sprintf("200 with %.60q", body), onlyFor(onRead, 200, body))
	}
	refuse("connection lost", failFor(onRead))
	x.tr.noConnection(onRead)
	x.m.postTicket("1", askGitLab).want(t, "no connection", 502, "GitLab")
	x.tr.wantCalls("no connection", "GET")
	x.m.wantTicket("no connection", "1", "null")
	x.admin.wantRecorded("never created", "1")
	x.tr.on(nil)
	x.m.postTicket("1", askGitLab).want(t, "readable again", 200)
}

// TestG12Timeout waits for the real limit of 20 seconds. It is G14 too.
func TestG12Timeout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, ticket, calls string
		match               func(*http.Request) bool
	}{{"reading the project", "null", "GET", onRead}, {"creating the issue", "gitlab unknown - by m@example.com", "GET POST", onCreate}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := newGitLab(t, "1")
			x.tr.on(func(r *http.Request) (*http.Response, error) {
				if !tc.match(r) {
					return nil, nil
				}
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-time.After(40 * time.Second):
					return nil, errors.New("the client did not give up")
				}
			})
			start := time.Now()
			x.m.postTicket("1", askGitLab).want(t, "timeout", 502, "GitLab")
			if d := time.Since(start); d < 15*time.Second || d > 30*time.Second {
				t.Errorf("answered after %s, want about 20 seconds", d)
			}
			x.tr.wantCalls("timeout", tc.calls)
			x.m.wantTicket("timeout", "1", tc.ticket)
		})
	}
}

func TestG13Refused(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "1")
	refuse := func(code int, reply func(*http.Request) (*http.Response, error), words ...string) {
		t.Helper()
		when := fmt.Sprintf("GitLab answers %d", code)
		x.tr.on(reply)
		x.m.postTicket("1", askGitLab).want(t, when, 502, append(words, "GitLab", fmt.Sprint(code))...)
		x.tr.wantCalls(when, "GET POST")
		x.m.wantTicket(when, "1", "null")
		x.m.wantTargets(when, "1", "gitlab")
	}
	for _, code := range []int{400, 401, 403, 404, 405, 409, 422, 429} {
		refuse(code, onlyFor(onCreate, code, `{"iid":14,"message":"no: `+gitlabToken+`"}`), "token", "project")
	}
	for _, code := range []int{301, 302, 303, 307, 308} {
		refuse(code, redirectFor(onCreate, code))
	}
	x.tr.noConnection(onCreate)
	x.m.postTicket("1", askGitLab).want(t, "no connection for creating the issue", 502, "GitLab")
	x.m.wantTicket("no connection for creating the issue", "1", "null")
	x.admin.wantRecorded("refused", "1")
	x.tr.on(nil)
	x.m.postTicket("1", askGitLab).want(t, "GitLab is well again", 200)
}

func TestG14NobodyKnows(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "1")
	replies := map[string]func(*http.Request) (*http.Response, error){"connection lost": failFor(onCreate)}
	for _, code := range []int{500, 502, 503, 504} {
		replies[fmt.Sprint(code)] = onlyFor(onCreate, code, `{"iid":14,"confidential":true}`)
	}
	for _, body := range []string{"", "<html>", "[]", "{}", `{"id":14,"web_url":"` + gitlabIssue(14) + `"}`, `{"iid":null}`, `{"iid":0}`, `{"iid":-1}`, `{"iid":1.5}`, `{"iid":"14"}`, `{"iid":"x"}`,
		`{"iid":true}`, `{"iid":[14]}`, `{"iid":14`, `{"pad":"` + strings.Repeat("x", 3<<19) + `","iid":14}`} {
		replies[fmt.Sprintf("201 with %.60q", body)] = onlyFor(onCreate, 201, body)
	}
	replies["200 without iid"] = onlyFor(onCreate, 200, "{}")
	replies["201 that breaks off"] = func(r *http.Request) (*http.Response, error) {
		if !onCreate(r) {
			return nil, nil
		}
		resp := answerWith(201, "")
		resp.Body, resp.ContentLength = brokenBody{}, -1
		return resp, nil
	}
	for when, reply := range replies {
		x.tr.on(reply)
		x.m.postTicket("1", askGitLab).want(t, when, 502, "GitLab")
		x.m.wantTicket(when, "1", "gitlab unknown - by m@example.com")
		x.m.wantTargets(when, "1", "gitlab")
		x.tr.on(nil)
		x.tr.take()
		x.m.postTicket("1", askGitLab).want(t, when+", then an ordinary POST", 409)
		x.tr.wantCalls(when+", then an ordinary POST", "")
		x.try("DELETE FROM tickets")
	}
	x.admin.wantRecorded("nobody knows", "1")

	x.unknown("1", "gitlab")
	x.admin.postTicket("1", retryGitLab).want(t, "retry", 200)
	link := gitlabIssue(x.tr.created)
	x.m.wantTicket("retry", "1", "gitlab done "+link+" by a@example.com")
	if got := x.admin.ticketAudits("1"); len(got) != 1 || !strings.Contains(got[0], link) || !strings.Contains(got[0], "retry") {
		t.Errorf("retry: audit %q, want one entry with the link and the word retry", got)
	}
}

// ---- G15, G16, G22: pasting the link

func TestG15PasteLink(t *testing.T) {
	t.Parallel()
	links := []string{
		gitlabBase + "-/issues/14", gitlabBase + "issues/14", gitlabBase + "-/work_items/14",
		"https://GitLab.COM/Acme/TEAM/Security/-/issues/14", "https://GITLAB.com/ACME/team/security/issues/14", "https://gitlab.com/acme/Team/security/-/work_items/14",
	}
	var fps []string
	for i := range links {
		fps = append(fps, fmt.Sprint(i))
	}
	x := newGitLab(t, fps...)
	for i, link := range links {
		x.unknown(fps[i], "gitlab")
		x.admin.putTicket(fps[i], link).want(t, "PUT "+link, 200)
		x.m.wantTicket("PUT "+link, fps[i], "gitlab done "+gitlabIssue(14)+" by m@example.com")
		x.m.wantTargets("PUT "+link, fps[i], "")
		x.admin.wantRecorded("PUT "+link, fps[i], "a@example.com "+gitlabIssue(14))
	}
	x.m.putTicket("0", gitlabIssue(15)).want(t, "PUT again", 409)
	x.tr.wantCalls("pasted", "")
}

func TestG16BadLink(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "1")
	x.unknown("1", "gitlab")
	for _, link := range []string{
		"", "14", gitlabSite + "/acme/other/-/issues/14", gitlabSite + "/acme/team/security2/-/issues/14", gitlabBase + "sub/-/issues/14", gitlabSite + "/acme/team/-/issues/14",
		gitlabBase + "-/issues/0", gitlabBase + "issues/0", gitlabBase + "-/work_items/0", gitlabBase + "-/issues/-1", gitlabBase + "-/issues/", gitlabBase + "-/issues/x", gitlabBase + "-/issues/1.5",
		gitlabBase + "-/issues/14/edit", gitlabBase + "-/issues/14?x=1", gitlabBase + "-/issues/14#x", gitlabBase + "-/merge_requests/14", gitlabBase + "merge_requests/14",
		"http://gitlab.com/acme/team/security/-/issues/14", "https://evil.example/acme/team/security/-/issues/14", "https://x@gitlab.com/acme/team/security/-/issues/14",
		"https://gitlab.com.evil.example/acme/team/security/-/issues/14", "javascript:alert(1)", jiraOne, githubOne,
	} {
		x.m.putTicket("1", link).want(t, fmt.Sprintf("PUT %q", link), 400)
	}
	x.m.wantTicket("refused", "1", "gitlab unknown - by m@example.com")
	x.admin.wantRecorded("refused", "1")
}

func TestG22SettingsChangedMeanwhile(t *testing.T) {
	t.Parallel()
	const moved = "https://gitlab.example.com"
	for _, tc := range []struct{ name, method, newBase, site, project string }{
		{"another site", "PUT", moved + "/" + gitlabProject + "/", moved, gitlabProject},
		{"another project", "PUT", gitlabSite + "/acme/other/", gitlabSite, "acme/other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := newGitLab(t, "1")
			x.unknown("1", "gitlab")
			x.admin.ask("PUT", gitlabPath, gitlabSettings("site", tc.site, "project", tc.project)).want(t, tc.name, 200)
			x.m.putTicket("1", tc.newBase+"-/issues/5").want(t, "a link of the new place", 400)
			x.m.putTicket("1", gitlabIssue(5)).want(t, "a link of the old place", 200)
			x.m.wantTicket("pasted", "1", "gitlab done "+gitlabIssue(5)+" by m@example.com")
		})
	}
}

// ---- G17: what is sent

func TestG17TextStaysText(t *testing.T) {
	t.Parallel()
	evil := "/close\n/assign @a\n@all\n#1 and !1\n![x](http://evil.example/a.png)\n<img src=http://evil.example/b>\n<!--\n</details>\n\n/close\r/label ~x\r\n/close\n" +
		"\t/close\n   /close\n```\n/close\n```\n\n\n/close\n" + strings.Repeat("x", 99) + " /close\n" + strings.Repeat("x", 100) + " /close\n" + strings.Repeat("x", 101) + " /close /close\n[r]: http://evil.example/e"
	x := newGitLab(t)
	f, long := finding("short"), finding("long")
	f.Description, f.Remediation = evil, evil
	f.RuleID, f.Package.Name, f.Package.FixedVersion, f.Location.File = "\n/close @all", "\n/close @all", "\n/close #1", "src/\n\n/close !1"
	long.Description, long.Remediation = strings.Repeat(evil+"\n", 200), strings.Repeat("/close @all\n", 5000)
	x.tok.push(testReport(f, long))
	markup := regexp.MustCompile("[/@#!<`~\\[]")
	for _, fp := range []string{"short", "long"} {
		x.m.postTicket(fp, askGitLab).want(t, fp, 200)
		_, body := x.sentGitLab(fp)
		link := fmt.Sprintf("https://ward.example/issues/%d", x.m.findingID(fp))
		if !strings.Contains(outsideCode(body), link) {
			t.Errorf("%s: no link %s outside of code in %.300q", fp, link, body)
		}
		wantWords(t, fp, body, "/close", "/assign @a", "@all", "#1 and !1", "![x](http://evil.example/a.png)", "<img src=http://evil.example/b>")
		for _, line := range strings.FieldsFunc(body, func(r rune) bool { return r == '\n' || r == '\r' }) {
			if !strings.HasPrefix(line, "    ") && markup.MatchString(strings.ReplaceAll(line, link, "")) {
				t.Errorf("%s: the line %q does not start with 4 spaces", fp, line)
			}
		}
		// Four spaces make no code block in the middle of a paragraph.
		if got := markup.FindString(strings.ReplaceAll(outsideCode(body), link, "")); got != "" {
			t.Errorf("%s: %q outside of code in %.2000q", fp, got, outsideCode(body))
		}
		if n := utf8.RuneCountInString(body); n > 20_000 {
			t.Errorf("%s: a description of %d characters, want at most 20000", fp, n)
		}
	}
}

func TestG17bTitle(t *testing.T) {
	t.Parallel()
	const z = "\u200b"
	pad := func(n int) string { return strings.Repeat("x", n-len("[High] ")) }
	titles := []struct{ in, want string }{ // at most 250 characters as they are; want is empty where U+200B makes them longer
		{"@all fix @babel/traverse, see #1 and !1", "@" + z + "all fix @" + z + "babel/traverse, see #" + z + "1 and !" + z + "1"},
		{"@@all ##1 !#@", "@" + z + "@" + z + "all #" + z + "#" + z + "1 !" + z + "#" + z + "@" + z},
		{"Nothing special", "Nothing special"},
		{pad(248) + "@", pad(248) + "@" + z}, // 250 with the space
		{pad(249) + "@", ""},                 // 251
		{pad(247) + "@a", pad(247) + "@" + z + "a"},
		{pad(248) + "@a", ""},
		{pad(246) + "@aaa", ""},
		{pad(247) + "@aa", ""},
		{strings.Repeat("@", 240), ""},
		{"x" + strings.Repeat("#", 240), ""},
	}
	x := newTickets(t)
	x.s.trackers.Transport = gitlabFake{x.tr}
	x.setUpGitLab()
	var fs []model.Finding
	for i, title := range titles {
		for _, target := range []string{"gitlab", "github", "jira"} {
			f := finding(fmt.Sprintf("%s-%d", target, i))
			f.Title = title.in
			fs = append(fs, f)
		}
	}
	x.tok.push(testReport(fs...))
	bare := regexp.MustCompile(`[@#!]([^\x{200B}]|$)`)
	for i, title := range titles {
		fp := fmt.Sprintf("gitlab-%d", i)
		x.m.postTicket(fp, askGitLab).want(t, fp, 200)
		got, _ := x.sentGitLab(fp)
		wantTitle(t, fp, got)
		if !strings.HasPrefix(got, "[High] ") || title.want != "" && got != "[High] "+title.want {
			t.Errorf("%s: title %q, want %q", fp, got, "[High] "+title.want)
		}
		if s := bare.FindString(got); s != "" {
			t.Errorf("%s: %q without U+200B in the title %q", fp, s, got)
		}
		for _, target := range bothTargets {
			fp := fmt.Sprintf("%s-%d", target, i)
			x.m.postTicket(fp, askFor(target)).want(t, fp, 200)
			if got, _ := x.sentTicket(fp, x.m.findingID(fp)); got != "[High] "+title.in {
				t.Errorf("%s: title %q, want it unchanged", fp, got)
			}
		}
	}
}

func TestG17cNotConfidential(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := bareGitLab(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&log, nil)) }, "1", "2", "3", "4", "5")
	x.setUpGitLab()
	for i, tc := range []struct {
		field string
		warns bool
	}{{`,"confidential":false`, true}, {"", true}, {`,"confidential":null`, true}, {`,"confidential":"true"`, true}, {`,"confidential":true`, false}} {
		fp, link := fmt.Sprint(i+1), gitlabIssue(i+101)
		when := "answer with " + tc.field
		x.tr.on(onlyFor(onCreate, 201, fmt.Sprintf(`{"iid":%d%s}`, i+101, tc.field)))
		x.m.postTicket(fp, askGitLab).want(t, when, 200)
		x.m.wantTicket(when, fp, "gitlab done "+link+" by m@example.com")
		warned := slices.ContainsFunc(strings.Split(log.String(), "\n"), func(l string) bool {
			return strings.Contains(l, "level=WARN") && strings.Contains(l, link)
		})
		if warned != tc.warns {
			t.Errorf("%s: a warning with the link in the log: %t, want %t", when, warned, tc.warns)
		}
	}
	wantNoToken(t, "the log", log.String())
}

// ---- G18 to G21: who can use it

func TestG18NotUsable(t *testing.T) {
	t.Parallel()
	x := bareGitLab(t, nil, "1")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	refused := func(when string, x *ticketTest, words ...string) {
		t.Helper()
		x.m.postTicket("1", askGitLab).want(t, when, 409, words...)
		x.m.wantTicket(when, "1", "null")
		x.tr.wantCalls(when, "")
	}
	noKey := func(c *Config) { c.SecretKey = "" }
	refused("not set up", x)
	x.m.wantTargets("not set up", "1", "")

	y := x.againGitLab(noKey)
	y.admin.wantGitLab("not set up, without a key", gitlabState(false, false))
	y.admin.ask("PUT", gitlabPath, gitlabSettings()).want(t, "PUT without a key", 409, "WARDORI_SECRET_KEY")
	y.admin.wantGitLab("refused", gitlabState(false, false))

	x.setUpGitLab()
	y = x.againGitLab(noKey)
	y.admin.wantGitLab("the key was removed", gitlabState(true, false))
	y.m.wantTargets("the key was removed", "1", "")
	refused("the key was removed", y, "WARDORI_SECRET_KEY")
	refused("the key was changed", x.againGitLab(func(c *Config) { c.SecretKey = otherKey }), "token")
	x.m.postTicket("1", askGitLab).want(t, "with the right key", 200)
}

func TestG19Organisations(t *testing.T) {
	t.Parallel()
	x := newGitLab(t, "1", "2")
	b := x.login("beta", "b@example.com", "admin")
	b.prepare("PATCH", "/api/features", `{"tickets":true}`)
	b.newProject("theirs", testRepo)
	b.newToken().push(reportOf("theirs", finding("b1")))

	b.wantGitLab("set up by another organisation", gitlabState(false, true))
	b.wantTargets("other organisation", "b1", "")
	b.postTicket("b1", askGitLab).want(t, "GitLab of another organisation", 409)
	b.wantTicket("refused", "b1", "null")
	b.ask("POST", x.admin.findingPath("1")+"/ticket", askGitLab).want(t, "a finding of another organisation", 404)
	b.ask("DELETE", gitlabPath, nil).want(t, "deleting what is not there", 404)
	x.admin.wantGitLab("not changed", gitlabState(true, true))

	// A row copied to another organisation is of no use there.
	x.try("INSERT INTO tracker_config (org_id, target, site, project, token) SELECT $1, target, site, project, token FROM tracker_config", orgID(x.env, "beta"))
	b.postTicket("b1", askGitLab).want(t, "with the copied token of another organisation", 409)
	x.tr.wantCalls("other organisation", "")
	x.m.postTicket("1", askGitLab).want(t, "the organisation that set it up", 200)
	x.tr.take()

	// The token belongs to its site.
	x.try("UPDATE tracker_config SET site = 'https://evil.example.com'")
	x.m.postTicket("2", askGitLab).want(t, "after the site was changed in the database", 409)
	x.tr.wantCalls("after the site was changed in the database", "")
}

func TestG20AllTargets(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	x.s.trackers.Transport = gitlabFake{x.tr}
	v, _ := x.admin.addUser("v@example.com", "viewer")
	x.m.wantTargets("without GitLab", "1", "jira github")
	x.setUpGitLab()
	x.m.wantTargets("all", "1", "jira github gitlab")
	v.wantTargets("viewer", "1", "")
	x.confirm(false)
	x.m.wantTargets("repository not confirmed", "1", "jira gitlab")
	x.admin.prepare("DELETE", "/api/jira", nil)
	x.m.wantTargets("only GitLab", "1", "gitlab")
	x.tr.wantCalls("no ticket was asked for", "")
}

func TestG21Upgrade(t *testing.T) {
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
		if name < "migrations/010" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (name) VALUES ('acme')")
	exec(`INSERT INTO org_settings (org_id, flags) SELECT id, '{"tickets":true}' FROM orgs`)
	exec("INSERT INTO projects (org_id, name, repo_url, repo_key) SELECT id, 'app', $1, 'github.com/acme/app' FROM orgs", testRepo)
	exec(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status)
		SELECT org_id, id, fp, 'sca', 'high', 1, 1, 'unknown', false, false, '', jsonb_build_object('fingerprint', fp, 'title', 'Bug', 'severity', 'high'), 'open'
		FROM projects, unnest(ARRAY['jira', 'github', 'lost', 'new']) fp`)
	for _, row := range [][]string{{"jira", "jira", "done", testJiraSite + "/browse/", jiraOne}, {"github", "github", "done", testRepo + "/issues/", githubOne}, {"lost", "jira", "unknown", testJiraSite + "/browse/", ""}} {
		exec(`INSERT INTO tickets (finding_id, org_id, target, status, base, url, created_by, created_at)
			SELECT id, org_id, $2, $3, $4, $5, 'old@example.com', '2026-01-02T03:04:05Z' FROM findings WHERE fingerprint = $1`, row[0], row[1], row[2], row[3], row[4])
	}
	stored := func() (out string) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT string_agg(concat_ws(' ', id, finding_id, org_id, target, status, base, url, created_by, created_at), E'\n' ORDER BY id) FROM tickets`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := stored()

	e := startEnv(t, dsn, ticketConfig)
	tr := &fakeTracker{t: t}
	e.s.trackers.Transport = gitlabFake{tr}
	c := e.login("acme", "a@example.com", "admin")
	if after := stored(); after != before {
		t.Errorf("tickets after the upgrade:\n%s\nwant:\n%s", after, before)
	}
	c.wantTicket("upgraded", "jira", "jira done "+jiraOne+" by old@example.com")
	c.wantTicket("upgraded", "github", "github done "+githubOne+" by old@example.com")
	c.wantTicket("upgraded", "lost", "jira unknown - by old@example.com")
	c.wantGitLab("upgraded", gitlabState(false, true))
	c.prepare("PUT", gitlabPath, gitlabSettings())
	c.postTicket("new", askGitLab).want(t, "a ticket in GitLab after the upgrade", 200)
	c.putTicket("lost", jiraTwo).want(t, "pasting the link of an old ticket", 200)
}

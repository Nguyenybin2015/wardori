package server

// Tests of tickets in Redmine. The number at the start of every name is that
// of the example in the specification. Nothing here reaches the internet:
// redmineTestFake takes the place of Redmine.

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
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	redmineTestPath    = "/api/trackers/redmine"
	redmineTestSite    = "https://example.com/redmine"
	redmineTestProject = "security-team"
	redmineTestRead    = "GET " + redmineTestSite + "/projects/" + redmineTestProject + ".json"
	redmineTestCreate  = "POST " + redmineTestSite + "/projects/" + redmineTestProject + "/issues.json"
	redmineTestToken   = "redmineS3cr3tKey0123456789"

	redmineTestAsk   = `{"target":"redmine"}`
	redmineTestRetry = `{"target":"redmine","retry":true}`

	redmineTestZ = "\u200b" // what keeps Redmine from seeing markup
)

func redmineTestIssue(n int) string { return fmt.Sprintf("%s/issues/%d", redmineTestSite, n) }

// ---- helpers

// redmineTestFake answers for Redmine, and leaves everything else to the other
// fakes. Unless told otherwise the project is not public and every issue is created.
type redmineTestFake struct{ gitlabFake }

func (f redmineTestFake) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.Contains(r.URL.Path, "/projects/") || !strings.HasSuffix(r.URL.Path, ".json") {
		return f.gitlabFake.RoundTrip(r)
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
		return answerWith(200, redmineTestPublic("false")), nil
	}
	return answerWith(201, fmt.Sprintf(`{"issue":{"id":%d,"is_private":true}}`, f.next())), nil
}

// redmineTestPublic is what Redmine says about the project.
func redmineTestPublic(value string) string {
	return `{"project":{"id":3,"name":"Security","identifier":"security-team","status":1,"is_public":` + value + `}}`
}

func redmineTestSettings(more ...any) map[string]any {
	in := map[string]any{"site": redmineTestSite, "project": redmineTestProject, "token": redmineTestToken}
	for i := 0; i < len(more); i += 2 {
		if in[more[i].(string)] = more[i+1]; more[i+1] == nil {
			delete(in, more[i].(string))
		}
	}
	return in
}

// redmineTestBare starts a server without tickets or trackers, but with the fake Redmine.
func redmineTestBare(t *testing.T, change func(*Config), fps ...string) *ticketTest {
	t.Helper()
	x := bareTickets(t, change, fps...)
	x.s.trackers.Transport = redmineTestFake{gitlabFake{x.tr}}
	return x
}

// redmineTestNew also turns tickets on and sets up Redmine, and nothing else.
func redmineTestNew(t *testing.T, fps ...string) *ticketTest {
	t.Helper()
	x := redmineTestBare(t, nil, fps...)
	redmineTestSetUp(x)
	return x
}

func redmineTestSetUp(x *ticketTest, more ...any) {
	x.Helper()
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.admin.prepare("PUT", redmineTestPath, redmineTestSettings(more...))
}

func redmineTestAgain(x *ticketTest, change func(*Config)) *ticketTest {
	x.Helper()
	y := x.again(change)
	y.s.trackers.Transport = redmineTestFake{gitlabFake{y.tr}}
	return y
}

func redmineTestNoToken(t *testing.T, where, s string) {
	t.Helper()
	wantNoToken(t, where, s)
	if strings.Contains(s, redmineTestToken) {
		t.Errorf("%s contains the token of Redmine: %.300s", where, s)
	}
}

// redmineTestWant checks an answer like want, and that it has no token of Redmine.
func redmineTestWant(t *testing.T, when string, a httpAnswer, code int, words ...string) {
	t.Helper()
	a.want(t, when, code, words...)
	redmineTestNoToken(t, when, a.body)
}

func redmineTestState(configured, available bool, more ...any) map[string]any {
	out := map[string]any{"configured": configured, "available": available, "tokenSet": configured, "site": "", "project": ""}
	if configured {
		in := redmineTestSettings(more...)
		out["site"], out["project"] = in["site"], in["project"]
	}
	return out
}

// redmineTestWantIn checks that an answer has exactly these fields.
func redmineTestWantIn(t *testing.T, when string, a httpAnswer, want map[string]any) {
	t.Helper()
	redmineTestWant(t, when, a, 200)
	if a.code != 200 {
		return
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(a.body), &got); err != nil {
		t.Errorf("%s: %v: %s", when, err, a.body)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) { // maps are printed in order
		t.Errorf("%s: Redmine is %v, want %v", when, got, want)
	}
}

func redmineTestWantStored(c *client, when string, want map[string]any) {
	c.Helper()
	redmineTestWantIn(c.T, when+": GET "+redmineTestPath, c.ask("GET", redmineTestPath, nil), want)
}

func redmineTestAudits(c *client, action string) []auditEntry {
	c.Helper()
	return slices.DeleteFunc(c.trackerAudits(action), func(a auditEntry) bool { return a.Target != "redmine" })
}

// redmineTestURLs checks where the requests went, and with which key.
func redmineTestURLs(t *testing.T, when string, calls []trackerCall, token string, want ...string) {
	t.Helper()
	var got []string
	for _, c := range calls {
		got = append(got, c.method+" "+c.url)
		if key := c.header.Values("X-Redmine-API-Key"); !slices.Equal(key, []string{token}) {
			t.Errorf("%s: %s with X-Redmine-API-Key %.60q, want the token", when, c.method, key)
		}
		if auth, ok := c.header["Authorization"]; ok {
			t.Errorf("%s: %s with Authorization %.60q, want none", when, c.method, auth)
		}
		redmineTestNoToken(t, when+": what is sent apart from the header", strings.ReplaceAll(c.url+c.body, "\\", ""))
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: requests %q, want %q", when, got, want)
	}
}

// redmineTestSent returns the subject and the blocks of the description of the
// only issue that was created since the last look. The facts are the block "".
func redmineTestSent(x *ticketTest, when, fp string) (subject string, blocks map[string]string) {
	x.Helper()
	calls := slices.DeleteFunc(x.tr.take(), func(c trackerCall) bool { return !c.creates() })
	if len(calls) != 1 {
		x.Errorf("%s: %d issues created, want 1", when, len(calls))
		return "", nil
	}
	var in struct {
		Issue struct{ Subject, Description string }
	}
	if err := json.Unmarshal([]byte(calls[0].body), &in); err != nil {
		x.Errorf("%s: Redmine got %q: %v", when, calls[0].body, err)
	}
	link := fmt.Sprintf("https://ward.example/issues/%d", x.m.findingID(fp))
	return in.Issue.Subject, redmineTestBlocks(x.T, when, in.Issue.Description, link)
}

// What Textile or CommonMark could take for a tag, a mention, a macro, a link or an entity.
var redmineTestMarkup = regexp.MustCompile(`<([^\x{200b}]|$)|(^|[^A-Za-z0-9_])@([^\x{200b}]|$)|\{\{|\][(\[:]|&(#|[A-Za-z0-9]+;)`)

// redmineTestBlocks takes a description apart. Everything but the link to
// Wardori and the names of the sections has to be in blocks.
func redmineTestBlocks(t *testing.T, when, text, link string) map[string]string {
	t.Helper()
	blocks := map[string]string{}
	lines := strings.Split(text, "\n")
	if want := "Found by Wardori: " + link; lines[0] != want {
		t.Errorf("%s: the first line is %q, want %q", when, lines[0], want)
	}
	name := ""
	for i := 1; i < len(lines); i++ {
		switch line := lines[i]; {
		case line == "":
		case line == "Description:" || line == "How to fix:":
			name = line
		case strings.HasPrefix(line, "<pre>"):
			if lines[i-1] != "" {
				t.Errorf("%s: no empty line before the block of %q", when, name)
			}
			var in []string
			if first := strings.TrimPrefix(line, "<pre>"); first != "" {
				in = append(in, first)
			}
			for i++; i < len(lines) && lines[i] != "</pre>"; i++ {
				in = append(in, lines[i])
			}
			if i == len(lines) {
				t.Errorf("%s: the block of %q has no </pre> on a line of its own", when, name)
			}
			if _, twice := blocks[name]; twice {
				t.Errorf("%s: a second block of %q", when, name)
			}
			blocks[name] = strings.Join(in, "\n")
			if m := redmineTestMarkup.FindString(blocks[name]); m != "" {
				t.Errorf("%s: %q without U+200B in the block of %q", when, m, name)
			}
		default:
			t.Errorf("%s: the line %.200q is outside of the blocks", when, line)
		}
	}
	if blocks[""] == "" {
		t.Errorf("%s: no block with the facts in %.500q", when, text)
	}
	return blocks
}

// ---- 1 to 4: the settings

func TestRm1Settings(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := redmineTestBare(t, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}, "1")
	redmineTestWantStored(x.admin, "not set up", redmineTestState(false, true))
	a := x.admin.ask("PUT", redmineTestPath, `{"site":"https://Example.com/redmine/","project":"security-team","token":"abc123"}`)
	redmineTestWantIn(t, "PUT", a, redmineTestState(true, true))
	redmineTestWantStored(x.admin, "stored", redmineTestState(true, true))
	x.wantCount(1, "tracker_config WHERE target = 'redmine' AND site = $1 AND project = $2", redmineTestSite, redmineTestProject)
	x.wantCount(0, "tracker_config WHERE position(convert_to('abc123', 'UTF8') IN token) > 0")
	got := redmineTestAudits(x.admin, "tracker.update")
	if len(got) != 1 {
		t.Errorf("audit tracker.update %+v, want one entry for redmine", got)
	}
	for _, e := range got {
		for _, w := range []string{redmineTestSite, redmineTestProject, "token changed true"} {
			if !strings.Contains(e.Detail, w) {
				t.Errorf("audit %q lacks %q", e.Detail, w)
			}
		}
		if e.Actor != "a@example.com" || strings.Contains(e.Detail, "abc123") {
			t.Errorf("audit %+v, want it by a@example.com and without the token", e)
		}
	}
	if strings.Contains(a.body+log.String(), "abc123") {
		t.Error("the answer or the log contains the token")
	}

	// Neither do failures show the token, even when Redmine quotes it.
	redmineTestSetUp(x)
	echo := `{"errors":["bad key ` + redmineTestToken + `"]}`
	for _, reply := range []func(*http.Request) (*http.Response, error){
		onlyFor(onRead, 401, echo), onlyFor(onRead, 200, echo), onlyFor(onCreate, 401, echo), onlyFor(onCreate, 422, echo), failFor(onRead), onlyFor(onCreate, 201, echo),
	} {
		x.tr.on(reply)
		redmineTestWant(t, "Redmine fails", x.m.postTicket("1", redmineTestAsk), 502)
	}
	for _, e := range redmineTestAudits(x.admin, "tracker.update") {
		redmineTestNoToken(t, "the audit log", e.Detail)
	}
	redmineTestNoToken(t, "the log", log.String())
}

func TestRm1TokenIsKept(t *testing.T) {
	t.Parallel()
	x := redmineTestNew(t, "1")
	redmineTestWant(t, "another project without the token", x.admin.ask("PUT", redmineTestPath, redmineTestSettings("token", nil, "project", "other")), 200)
	redmineTestWantStored(x.admin, "another project", redmineTestState(true, true, "project", "other"))
	redmineTestWant(t, "a ticket with the old token", x.m.postTicket("1", redmineTestAsk), 200)
	redmineTestURLs(t, "a ticket with the old token", x.tr.take(), redmineTestToken,
		"GET "+redmineTestSite+"/projects/other.json", "POST "+redmineTestSite+"/projects/other/issues.json")
	redmineTestWant(t, "another site without the token", x.admin.ask("PUT", redmineTestPath, redmineTestSettings("token", nil, "site", "https://example.com/other")), 400, "token")
	redmineTestWantStored(x.admin, "refused", redmineTestState(true, true, "project", "other"))
}

func TestRm2OnlyAdmins(t *testing.T) {
	t.Parallel()
	x := redmineTestBare(t, nil, "1")
	x.admin.prepare("PUT", redmineTestPath, redmineTestSettings())
	for _, role := range []string{"member", "developer", "viewer"} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			u.wantCode(role, method, redmineTestPath, jsonOf(redmineTestSettings("project", "evil")), 403)
		}
	}
	redmineTestWantStored(x.admin, "refused", redmineTestState(true, true))
}

func TestRm3BadSettings(t *testing.T) {
	t.Parallel()
	x := redmineTestBare(t, nil, "1", "2")
	bad := []map[string]any{{}, redmineTestSettings("site", nil), redmineTestSettings("project", nil)}
	for _, site := range []any{
		"", 1, "example.com", "http://example.com", "ftp://example.com", "https://", "javascript:alert(1)",
		"https://bot:pw@example.com", "https://bot@example.com", "https://example.com?x=1", "https://example.com/?x=1", "https://example.com#x", "https://example.com/#x",
		"https://example.com/#", "https://example.com/?", "https://example.com#", "https://example.com?",
		"https://example.com/a%2Fb", "https://example.com/a%20b", "https://example.com/%61", "https://example.com/a//b", "https://example.com//a", "https://example.com/a//",
		`https://example.com\a`, `https://example.com/a\b`, "https://example.com/.", "https://example.com/..", "https://example.com/./a", "https://example.com/a/../b", "https://example.com/a/..",
		"https://example.com/a b", "https://example.com/a@b", "https://example.com/a:b", "https://example.com/a;b", "https://example.com/é", "https://example.com/a\nb",
		"https://localhost", "https://127.0.0.1", "https://10.0.0.1", "https://192.168.1.1", "https://169.254.169.254", "https://[::1]", "https://10.0.0.1/redmine",
	} {
		bad = append(bad, redmineTestSettings("site", site))
	}
	for _, project := range []any{
		"", " ", 1, "0", "123", strings.Repeat("7", 100), "Security", "securitY", "a/b", "/a", "a/", "group/project", "a.b", ".", "..", "a b", "a\tb", "a\nb", "a%20b", "a%", "a?b", "a#b", `a\b`, "a@b", "a+b", "é",
		strings.Repeat("a", 101),
	} {
		bad = append(bad, redmineTestSettings("project", project))
	}
	for _, token := range []any{
		5, "a-b", "a_b", "a.b", "a+b", "a/b", "a=", "a:b", "a b", "a\nb", "a\r\nb", "a\tb", "a\x00b", "a\x7fb", "aéb", "a\u00a0b", "a\u200bb", strings.Repeat("t", 2001),
	} {
		bad = append(bad, redmineTestSettings("token", token))
	}
	refuse := func(when string, state map[string]any, audits int) {
		t.Helper()
		for _, in := range bad {
			a := x.admin.ask("PUT", redmineTestPath, in)
			what := fmt.Sprintf("%s, PUT %.200s", when, jsonOf(in))
			redmineTestWant(t, what, a, 400)
			if strings.Contains(a.message(), "GitLab") {
				t.Errorf("%s: error %q is about another tracker", what, a.message())
			}
		}
		redmineTestWant(t, when+", broken JSON", x.admin.ask("PUT", redmineTestPath, "{"), 400)
		redmineTestWantStored(x.admin, when, state)
		if got := redmineTestAudits(x.admin, "tracker.update"); len(got) != audits {
			t.Errorf("%s: audit %+v, want %d entries", when, got, audits)
		}
	}
	refuse("nothing stored", redmineTestState(false, true), 0)
	for _, token := range []any{nil, "", "  "} {
		redmineTestWant(t, fmt.Sprintf("the first time with the token %v", token), x.admin.ask("PUT", redmineTestPath, redmineTestSettings("token", token)), 400)
	}
	redmineTestWantStored(x.admin, "the first time without a token", redmineTestState(false, true))
	redmineTestSetUp(x)
	refuse("stored before", redmineTestState(true, true), 1)
	redmineTestWant(t, "with what was stored before", x.m.postTicket("1", redmineTestAsk), 200)
	redmineTestURLs(t, "with what was stored before", x.tr.take(), redmineTestToken, redmineTestRead, redmineTestCreate)

	for _, tc := range []struct{ field, in, want string }{
		{"site", "https://redmine.example.com:8443", "https://redmine.example.com:8443"},
		{"site", "https://Example.com/Red_Mine.1/~a-b/", "https://example.com/Red_Mine.1/~a-b"},
		{"project", "a", "a"},
		{"project", "1a", "1a"},
		{"project", "a-1_b", "a-1_b"},
		{"project", strings.Repeat("a", 100), strings.Repeat("a", 100)},
	} {
		when := fmt.Sprintf("%s %.60q", tc.field, tc.in)
		redmineTestWant(t, when, x.admin.ask("PUT", redmineTestPath, redmineTestSettings(tc.field, tc.in)), 200)
		redmineTestWantStored(x.admin, when, redmineTestState(true, true, tc.field, tc.want))
	}
	token := redmineTestToken + strings.Repeat("Z", 2000-len(redmineTestToken))
	redmineTestWant(t, "a token of 2000 characters", x.admin.ask("PUT", redmineTestPath, redmineTestSettings("token", token)), 200)
	redmineTestWant(t, "with the token of 2000 characters", x.m.postTicket("2", redmineTestAsk), 200)
	redmineTestURLs(t, "with the token of 2000 characters", x.tr.take(), token, redmineTestRead, redmineTestCreate)
}

func TestRm4BesideGitLab(t *testing.T) {
	t.Parallel()
	x := redmineTestBare(t, nil, "1", "2", "3", "4")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	redmineTestWant(t, "Redmine is not set up", x.m.postTicket("1", redmineTestAsk), 409, "Redmine")
	x.m.postTicket("1", askGitLab).want(t, "GitLab is not set up", 409, "GitLab")
	x.setUpGitLab()
	redmineTestSetUp(x)
	x.admin.wantGitLab("both set up", gitlabState(true, true))
	redmineTestWantStored(x.admin, "both set up", redmineTestState(true, true))

	redmineTestWant(t, "a bad site of Redmine", x.admin.ask("PUT", redmineTestPath, redmineTestSettings("site", "http://example.com")), 400, "Redmine")
	a := x.admin.ask("PUT", gitlabPath, gitlabSettings("site", "http://example.com"))
	a.want(t, "a bad site of GitLab", 400, "GitLab")
	if strings.Contains(a.message(), "Redmine") {
		t.Errorf("a bad site of GitLab: error %q is about another tracker", a.message())
	}

	redmineTestWant(t, "changing Redmine", x.admin.ask("PUT", redmineTestPath, redmineTestSettings("token", nil, "project", "other")), 200)
	x.admin.wantGitLab("Redmine changed", gitlabState(true, true))
	x.m.postTicket("1", askGitLab).want(t, "GitLab after Redmine changed", 200)
	calls := x.tr.take()
	wantGitLabURLs(t, "GitLab after Redmine changed", calls, gitlabToken, "GET "+gitlabAPI, "POST "+gitlabAPI+"/issues")
	for _, c := range calls {
		if key, ok := c.header["X-Redmine-Api-Key"]; ok {
			t.Errorf("GitLab got X-Redmine-API-Key %.60q", key)
		}
	}
	x.admin.ask("PUT", gitlabPath, gitlabSettings("project", "acme/other")).want(t, "changing GitLab", 200)
	redmineTestWantStored(x.admin, "GitLab changed", redmineTestState(true, true, "project", "other"))

	x.admin.ask("DELETE", gitlabPath, nil).want(t, "deleting GitLab", 204)
	x.admin.wantGitLab("GitLab deleted", gitlabState(false, true))
	redmineTestWantStored(x.admin, "GitLab deleted", redmineTestState(true, true, "project", "other"))
	redmineTestWant(t, "Redmine after GitLab was deleted", x.m.postTicket("2", redmineTestAsk), 200)
	x.m.wantTicket("created", "2", "redmine done "+redmineTestIssue(x.tr.created)+" by m@example.com")
	link := redmineTestIssue(x.tr.created)

	x.setUpGitLab()
	redmineTestWant(t, "deleting Redmine", x.admin.ask("DELETE", redmineTestPath, nil), 204)
	redmineTestWantStored(x.admin, "Redmine deleted", redmineTestState(false, true))
	x.admin.wantGitLab("Redmine deleted", gitlabState(true, true))
	x.m.wantTicket("Redmine deleted", "2", "redmine done "+link+" by m@example.com")
	x.m.wantTargets("Redmine deleted", "3", "gitlab")
	redmineTestWant(t, "deleting Redmine twice", x.admin.ask("DELETE", redmineTestPath, nil), 404)
	if got := redmineTestAudits(x.admin, "tracker.delete"); len(got) != 1 || !strings.Contains(got[0].Detail, redmineTestSite) || !strings.Contains(got[0].Detail, "other") {
		t.Errorf("audit tracker.delete %+v, want one entry for redmine with site and project", got)
	}
	x.tr.take()

	// The token belongs to its tracker.
	x.try("INSERT INTO tracker_config (org_id, target, site, project, token) SELECT org_id, 'redmine', site, 'security-team', token FROM tracker_config WHERE target = 'gitlab'")
	redmineTestWant(t, "with the token of GitLab", x.m.postTicket("4", redmineTestAsk), 409, "Redmine", "token")
	x.tr.wantCalls("with the token of GitLab", "")
}

// ---- 5 to 9: creating an issue

func TestRm5CreateIssue(t *testing.T) {
	t.Parallel()
	x := redmineTestNew(t, "1", "2")
	x.tr.on(onlyFor(onCreate, 201, `{"issue":{"id":7,"is_private":true,"subject":"x"}}`))
	a := x.m.postTicket("1", redmineTestAsk)
	redmineTestWant(t, "POST", a, 200)
	want := "redmine done " + redmineTestIssue(7) + " by m@example.com"
	if got := ticketText(json.RawMessage(a.body)); a.code == 200 && got != want {
		t.Errorf("answer %s, want %s", got, want)
	}
	x.m.wantTicket("created", "1", want)
	x.m.wantTargets("created", "1", "")
	x.admin.wantRecorded("created", "1", "m@example.com "+redmineTestIssue(7))
	x.wantCount(1, "tickets WHERE target = 'redmine' AND base = $1", redmineTestSite+"/issues/")

	calls := x.tr.take()
	redmineTestURLs(t, "POST", calls, redmineTestToken, redmineTestRead, redmineTestCreate)
	if len(calls) == 2 {
		var in map[string]map[string]any
		if err := json.Unmarshal([]byte(calls[1].body), &in); err != nil {
			t.Errorf("sent %s: %v", calls[1].body, err)
		}
		issue := in["issue"]
		if len(in) != 1 || len(issue) != 3 || issue["subject"] != "[High] Bug 1" || issue["is_private"] != true {
			t.Errorf("sent %s, want an issue with only subject, description and is_private", calls[1].body)
		}
		description, _ := issue["description"].(string)
		blocks := redmineTestBlocks(t, "POST", description, fmt.Sprintf("https://ward.example/issues/%d", x.m.findingID("1")))
		wantWords(t, "facts", blocks[""], "app", "CVE-2026-1", "lodash", "1.0.1", "package.json")
		wantNoWords(t, "description", description, "@example.com")
		if h := calls[1].header.Get("Content-Type"); !strings.HasPrefix(h, "application/json") {
			t.Errorf("Content-Type %q", h)
		}
	}
	redmineTestWant(t, "a second ticket", x.m.postTicket("1", redmineTestAsk), 409, redmineTestIssue(7))

	for role, want := range map[string]int{"viewer": 403, "developer": 403, "none": 404} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		u.wantCode(role, "POST", x.m.findingPath("2")+"/ticket", redmineTestAsk, want)
	}
	x.tr.wantCalls("refused", "")
	x.m.wantTicket("refused", "2", "null")
}

// TestRm5RealConnection uses the client of the server, to see what is on the wire.
func TestRm5RealConnection(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	l := newLocalTracker(t)
	got := make(chan string, 10)
	l.handle = func(w http.ResponseWriter, r *http.Request) {
		got <- fmt.Sprintf("%s %s key=%s auth=%q", r.Method, r.RequestURI, r.Header.Get("X-Redmine-API-Key"), r.Header.Get("Authorization"))
		if r.Method == "GET" {
			io.WriteString(w, redmineTestPublic("false"))
			return
		}
		w.WriteHeader(201)
		io.WriteString(w, `{"issue":{"id":7,"is_private":true}}`)
	}
	x := redmineTestBare(t, nil, "1", "2")
	redmineTestSetUp(x, "site", l.URL+"/redmine")
	x = x.dial()
	redmineTestWant(t, "POST", x.m.postTicket("1", redmineTestAsk), 200)
	x.m.wantTicket("created", "1", "redmine done "+l.URL+"/redmine/issues/7 by m@example.com")
	close(got)
	var requests []string
	for r := range got {
		requests = append(requests, r)
	}
	const with = " key=" + redmineTestToken + ` auth=""`
	if want := []string{"GET /redmine/projects/security-team.json" + with, "POST /redmine/projects/security-team/issues.json" + with}; !slices.Equal(requests, want) {
		t.Errorf("requests %q, want %q", requests, want)
	}

	// Example 9: Redmine got the request, and then hung up.
	l.handle = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			io.WriteString(w, redmineTestPublic("false"))
		} else if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}
	redmineTestWant(t, "Redmine hangs up", x.m.postTicket("2", redmineTestAsk), 502, "Redmine")
	x.m.wantTicket("Redmine hangs up", "2", "redmine unknown - by m@example.com")
}

func TestRm6PublicProject(t *testing.T) {
	t.Parallel()
	x := redmineTestNew(t, "1")
	x.tr.on(onlyFor(onRead, 200, redmineTestPublic("true")))
	redmineTestWant(t, "public", x.m.postTicket("1", redmineTestAsk), 409, "Redmine")
	x.tr.wantCalls("public", "GET")
	x.m.wantTicket("public", "1", "null")
	x.m.wantTargets("public", "1", "redmine")
	x.admin.wantRecorded("public", "1")
	x.tr.on(nil)
	redmineTestWant(t, "no longer public", x.m.postTicket("1", redmineTestAsk), 200)
	x.tr.wantCalls("no longer public", "GET POST")
}

func TestRm7ProjectCannotBeRead(t *testing.T) {
	t.Parallel()
	x := redmineTestNew(t, "1")
	refuse := func(when string) {
		t.Helper()
		redmineTestWant(t, when, x.m.postTicket("1", redmineTestAsk), 502, "Redmine")
		x.tr.wantCalls(when, "GET")
		x.m.wantTicket(when, "1", "null")
	}
	for _, code := range []int{401, 403, 404, 500, 502, 503} {
		x.tr.on(onlyFor(onRead, code, redmineTestPublic("false")))
		refuse(fmt.Sprint(code))
	}
	for _, code := range []int{301, 302, 303, 307, 308} {
		x.tr.on(func(r *http.Request) (*http.Response, error) {
			resp := answerWith(code, redmineTestPublic("false"))
			resp.Header.Set("Location", r.URL.String())
			return resp, nil
		})
		refuse(fmt.Sprintf("redirect %d", code))
	}
	for _, body := range []string{
		"", "<html>", "[]", "null", "{}", `{"project":null}`, `{"project":[]}`, `{"project":"x"}`, `{"project":{}}`, `{"project":{"id":3,"identifier":"security-team"}}`,
		redmineTestPublic("null"), redmineTestPublic(`"false"`), redmineTestPublic(`""`), redmineTestPublic("0"), redmineTestPublic("1"), redmineTestPublic("[false]"), redmineTestPublic("{}"),
		strings.TrimSuffix(redmineTestPublic("false"), "}"),
		`{"pad":"` + strings.Repeat("x", 3<<19) + `",` + strings.TrimPrefix(redmineTestPublic("false"), "{"),
	} {
		x.tr.on(onlyFor(onRead, 200, body))
		refuse(fmt.Sprintf("200 with %.120q", body))
	}
	x.tr.on(failFor(onRead))
	refuse("connection lost")
	x.tr.noConnection(onRead)
	refuse("no connection")
	x.admin.wantRecorded("never created", "1")
	x.tr.on(nil)
	redmineTestWant(t, "readable again", x.m.postTicket("1", redmineTestAsk), 200)
}

func TestRm8Refused(t *testing.T) {
	t.Parallel()
	x := redmineTestNew(t, "1")
	const quote = "Severity level cannot be blank"
	for _, code := range []int{301, 302, 303, 307, 308, 400, 401, 403, 404, 409, 422, 429} {
		when := fmt.Sprintf("Redmine answers %d", code)
		x.tr.on(func(r *http.Request) (*http.Response, error) {
			if !onCreate(r) {
				return nil, nil
			}
			resp := answerWith(code, `{"errors":["`+quote+`"],"issue":{"id":7,"is_private":true}}`)
			if code/100 == 3 {
				resp.Header.Set("Location", r.URL.String())
			}
			return resp, nil
		})
		words := []string{"Redmine", fmt.Sprint(code)}
		if code == 422 {
			words = append(words, "required fields", "default priority")
		}
		a := x.m.postTicket("1", redmineTestAsk)
		redmineTestWant(t, when, a, 502, words...)
		if strings.Contains(a.body, "Severity") || strings.Contains(a.body, "cannot be blank") {
			t.Errorf("%s: the answer quotes Redmine: %s", when, a.body)
		}
		x.tr.wantCalls(when, "GET POST")
		x.m.wantTicket(when, "1", "null")
		x.m.wantTargets(when, "1", "redmine")
	}
	x.tr.noConnection(onCreate)
	redmineTestWant(t, "no connection for creating the issue", x.m.postTicket("1", redmineTestAsk), 502, "Redmine")
	x.m.wantTicket("no connection for creating the issue", "1", "null")
	x.admin.wantRecorded("refused", "1")
	x.tr.on(nil)
	redmineTestWant(t, "Redmine is well again", x.m.postTicket("1", redmineTestAsk), 200)
}

func TestRm9NobodyKnows(t *testing.T) {
	t.Parallel()
	x := redmineTestNew(t, "1")
	replies := map[string]func(*http.Request) (*http.Response, error){"connection lost": failFor(onCreate)}
	for _, code := range []int{500, 502, 503, 504} {
		replies[fmt.Sprint(code)] = onlyFor(onCreate, code, `{"issue":{"id":7,"is_private":true}}`)
	}
	for _, body := range []string{
		"", "<html>", "[]", "null", "{}", `{"id":7}`, `{"issue":null}`, `{"issue":[]}`, `{"issue":7}`, `{"issue":{"is_private":true}}`, `{"issue":{"id":null}}`, `{"issue":{"id":0}}`, `{"issue":{"id":-7}}`,
		`{"issue":{"id":"7"}}`, `{"issue":{"id":"x"}}`, `{"issue":{"id":7.5}}`, `{"issue":{"id":true}}`, `{"issue":{"id":[7]}}`, `{"issue":{"id":7}`,
		`{"pad":"` + strings.Repeat("x", 3<<19) + `","issue":{"id":7,"is_private":true}}`,
	} {
		replies[fmt.Sprintf("201 with %.60q", body)] = onlyFor(onCreate, 201, body)
	}
	replies["200 without id"] = onlyFor(onCreate, 200, `{"issue":{}}`)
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
		redmineTestWant(t, when, x.m.postTicket("1", redmineTestAsk), 502, "Redmine")
		x.m.wantTicket(when, "1", "redmine unknown - by m@example.com")
		x.m.wantTargets(when, "1", "redmine")
		x.tr.on(nil)
		x.tr.take()
		redmineTestWant(t, when+", then an ordinary POST", x.m.postTicket("1", redmineTestAsk), 409)
		x.tr.wantCalls(when+", then an ordinary POST", "")
		x.try("DELETE FROM tickets")
	}
	x.admin.wantRecorded("nobody knows", "1")

	x.unknown("1", "redmine")
	redmineTestWant(t, "retry", x.admin.postTicket("1", redmineTestRetry), 200)
	x.m.wantTicket("retry", "1", "redmine done "+redmineTestIssue(x.tr.created)+" by a@example.com")
}

// ---- 10, 11: pasting the link

func TestRm10PasteLink(t *testing.T) {
	t.Parallel()
	links := []string{redmineTestIssue(7), "https://Example.COM/redmine/issues/7", "https://example.com/RedMine/issues/7"}
	x := redmineTestNew(t, "0", "1", "2", "moved")
	for i, link := range links {
		fp := fmt.Sprint(i)
		x.unknown(fp, "redmine")
		redmineTestWant(t, "PUT "+link, x.admin.putTicket(fp, link), 200)
		x.m.wantTicket("PUT "+link, fp, "redmine done "+redmineTestIssue(7)+" by m@example.com")
		x.m.wantTargets("PUT "+link, fp, "")
		x.admin.wantRecorded("PUT "+link, fp, "a@example.com "+redmineTestIssue(7))
	}
	redmineTestWant(t, "PUT again", x.m.putTicket("0", redmineTestIssue(8)), 409)

	// What counts is where the attempt was sent, not the settings of today.
	x.unknown("moved", "redmine")
	redmineTestWant(t, "another site", x.admin.ask("PUT", redmineTestPath, redmineTestSettings("site", "https://redmine.example.com")), 200)
	redmineTestWant(t, "a link of the new site", x.m.putTicket("moved", "https://redmine.example.com/issues/7"), 400)
	redmineTestWant(t, "a link of the old site", x.m.putTicket("moved", redmineTestIssue(7)), 200)
	x.tr.wantCalls("pasted", "")
}

func TestRm11BadLink(t *testing.T) {
	t.Parallel()
	x := redmineTestNew(t, "1")
	x.unknown("1", "redmine")
	const site = redmineTestSite
	for _, link := range []string{
		"", "7", "https://other.example.com/redmine/issues/7", "https://example.com/issues/7", "https://example.com/redmine2/issues/7", "https://example.com/redmine/sub/issues/7",
		"http://example.com/redmine/issues/7", "https://x@example.com/redmine/issues/7", "https://example.com.evil.example/redmine/issues/7", "javascript:alert(1)",
		site + "/issues/0", site + "/issues/-7", site + "/issues/", site + "/issues/x", site + "/issues/7.5", site + "/issues/7/edit", site + "/issues/7?x", site + "/issues/7#x", site + "/issues/7.json",
		site + "/projects/a/issues/7", site + "/projects/security-team/issues/7", site + "/-/issues/7", jiraOne, githubOne, gitlabIssue(7),
	} {
		redmineTestWant(t, fmt.Sprintf("PUT %q", link), x.m.putTicket("1", link), 400)
	}
	x.m.wantTicket("refused", "1", "redmine unknown - by m@example.com")
	x.admin.wantRecorded("refused", "1")
}

func TestRm12NotPrivate(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := redmineTestBare(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&log, nil)) }, "1", "2", "3", "4", "5")
	redmineTestSetUp(x)
	for i, tc := range []struct {
		field string
		warns bool
	}{{`,"is_private":false`, true}, {"", true}, {`,"is_private":null`, true}, {`,"is_private":"true"`, true}, {`,"is_private":true`, false}} {
		fp, link := fmt.Sprint(i+1), redmineTestIssue(i+101)
		when := "answer with " + tc.field
		x.tr.on(onlyFor(onCreate, 201, fmt.Sprintf(`{"issue":{"id":%d%s}}`, i+101, tc.field)))
		redmineTestWant(t, when, x.m.postTicket(fp, redmineTestAsk), 200)
		x.m.wantTicket(when, fp, "redmine done "+link+" by m@example.com")
		warned := slices.ContainsFunc(strings.Split(log.String(), "\n"), func(l string) bool {
			return strings.Contains(l, "level=WARN") && strings.Contains(l, link)
		})
		if warned != tc.warns {
			t.Errorf("%s: a warning with the link in the log: %t, want %t", when, warned, tc.warns)
		}
	}
	redmineTestNoToken(t, "the log", log.String())
}

// ---- 13, 14: what is sent

func TestRm13TextStaysText(t *testing.T) {
	t.Parallel()
	const z = redmineTestZ
	texts := []struct{ in, want string }{
		{"</pre>", "<" + z + "/pre>"},
		{"<code>x</code> !http://e/i.png!", "<" + z + "code>x<" + z + "/code> !http://e/i.png!"},
		{"<img src=http://e>", "<" + z + "img src=http://e>"},
		{"a < b << c <", "a <" + z + " b <" + z + "<" + z + " c <" + z},
		{"@admin", "@" + z + "admin"},
		{"ask @admin (@bob) -@c .@d é@e @", "ask @" + z + "admin (@" + z + "bob) -@" + z + "c .@" + z + "d é@" + z + "e @" + z},
		{"@@admin", "@" + z + "@" + z + "admin"},
		{"@babel/core", "@" + z + "babel/core"},
		{"lodash@4.17.21 a@b Z@b 9@b _@b", "lodash@4.17.21 a@b Z@b 9@b _@b"},
		{"first\n@admin\nlast@\n@", "first\n@" + z + "admin\nlast@\n@" + z},
		{"#1", "#1"},
		{"{{include(X)}}", "{" + z + "{include(X)}}"},
		{"{{{x}}}", "{" + z + "{" + z + "{x}}}"},
		{"{a} { { {% x %} {", "{a} { { {% x %} {"},
		{"[[Wiki]]", "[[Wiki]]"},
		{"[x](http://e)", "[x]" + z + "(http://e)"},
		{"[a][b]", "[a]" + z + "[b]"},
		{"[r]: http://e", "[r]" + z + ": http://e"},
		{"a[0] [x] (y) ] : ]", "a[0] [x] (y) ] : ]"},
		{"```", "```"},
		{"&lt;", "&" + z + "lt;"},
		{"&#60; &#x3c; &# &amp;lt; &frac12;", "&" + z + "#60; &" + z + "#x3c; &" + z + "# &" + z + "amp;lt; &" + z + "frac12;"},
		{"a & b && c &amp &; & lt; ?a=1&b=2", "a & b && c &amp &; & lt; ?a=1&b=2"},
		{"www.e.com http://e.com", "www.e.com http://e.com"},
		{"<{{@a&#1;](x", "<" + z + "{" + z + "{@" + z + "a&" + z + "#1;]" + z + "(x"},
		{"one\n\n</pre>\n\n@two {{x}}", "one\n\n<" + z + "/pre>\n\n@" + z + "two {" + z + "{x}}"},
	}
	x := redmineTestNew(t)
	var all []string
	var fs []model.Finding
	for i, tc := range texts {
		f := finding(fmt.Sprint(i))
		f.Description, f.Remediation = tc.in, tc.in
		fs = append(fs, f)
		all = append(all, tc.in)
	}
	facts, long := finding("facts"), finding("long")
	facts.RuleID, facts.Package.Name, facts.Location.File = "</pre> @all {{x}}", "@babel/core", "src/[a](b)&lt;.js"
	evil := strings.Join(all, "\n") + "\n"
	long.Description, long.Remediation = strings.Repeat(evil, 200), strings.Repeat("<@{{", 10_000)
	x.tok.push(testReport(append(fs, facts, long)...))

	for i, tc := range texts {
		fp := fmt.Sprint(i)
		when := fmt.Sprintf("text %q", tc.in)
		redmineTestWant(t, when, x.m.postTicket(fp, redmineTestAsk), 200)
		_, blocks := redmineTestSent(x, when, fp)
		for _, name := range []string{"Description:", "How to fix:"} {
			if blocks[name] != tc.want {
				t.Errorf("%s: block of %q is %+q, want %+q", when, name, blocks[name], tc.want)
			}
		}
	}

	redmineTestWant(t, "facts", x.m.postTicket("facts", redmineTestAsk), 200)
	_, blocks := redmineTestSent(x, "facts", "facts")
	for _, want := range []string{"<" + z + "/pre> @" + z + "all {" + z + "{x}}", "@" + z + "babel/core", "src/[a]" + z + "(b)&" + z + "lt;.js"} {
		if !strings.Contains(blocks[""], want) {
			t.Errorf("facts: %+q is missing in %+q", want, blocks[""])
		}
	}

	redmineTestWant(t, "long", x.m.postTicket("long", redmineTestAsk), 200)
	calls := x.tr.take()
	if len(calls) != 2 {
		t.Fatalf("long: %d requests, want 2", len(calls))
	}
	var in struct{ Issue struct{ Description string } }
	json.Unmarshal([]byte(calls[1].body), &in)
	redmineTestBlocks(t, "long", in.Issue.Description, fmt.Sprintf("https://ward.example/issues/%d", x.m.findingID("long")))
	if n := utf8.RuneCountInString(strings.ReplaceAll(in.Issue.Description, z, "")); n > 20_000 {
		t.Errorf("long: a description of %d characters without U+200B, want at most 20000", n)
	}
}

func TestRm13SecretIsNotSent(t *testing.T) {
	t.Parallel()
	const secret = "hunter2-SECRETMARK"
	x := redmineTestNew(t)
	f := secretFinding("1", "generic-api-key", "Found "+secret)
	f.Severity = model.High
	f.Description, f.Remediation = "The value is "+secret, "Rotate "+secret
	f.Location = model.Location{File: "config/settings.py", StartLine: 7, Snippet: "KEY = '" + secret + "'"}
	code := finding("2")
	code.Location.Snippet = "SNIPPETMARK"
	r := testReport(f, code)
	r.Scanners[0].Kinds = append(r.Scanners[0].Kinds, model.KindSecret)
	x.tok.push(r)
	for _, fp := range []string{"1", "2"} {
		redmineTestWant(t, fp, x.m.postTicket(fp, redmineTestAsk), 200)
		x.tr.mu.Lock()
		for _, c := range x.tr.calls {
			for _, w := range []string{"SECRETMARK", "SNIPPETMARK", "Rotate", "The value is"} {
				if strings.Contains(c.url+c.body, w) {
					t.Errorf("%s: %q was sent: %s", fp, w, c.body)
				}
			}
		}
		x.tr.mu.Unlock()
		subject, blocks := redmineTestSent(x, fp, fp)
		if fp == "1" {
			if subject != "[High] Hard-coded secret: generic api key" {
				t.Errorf("subject %q", subject)
			}
			wantWords(t, "facts", blocks[""], "config/settings.py:7", "generic-api-key")
		}
	}
}

func TestRm13bCommandIsKept(t *testing.T) {
	t.Parallel()
	const command = "npm install lodash@4.17.21 && npm test"
	x := redmineTestNew(t)
	f := finding("1")
	f.Remediation = command
	x.tok.push(testReport(f))
	redmineTestWant(t, "POST", x.m.postTicket("1", redmineTestAsk), 200)
	_, blocks := redmineTestSent(x, "POST", "1")
	if got := blocks["How to fix:"]; got != command {
		t.Errorf("how to fix: %+q, want %+q", got, command)
	}
}

func TestRm14Title(t *testing.T) {
	t.Parallel()
	fits := strings.Repeat("x", 250-len("[High] "))
	titles := []struct{ in, want string }{ // want is empty where the title has to be cut
		{"Nothing special", "Nothing special"},
		{"@admin <b> #1 {{x}} [x](http://e) &lt;", "@admin <b> #1 {{x}} [x](http://e) &lt;"}, // Redmine looks for nothing in titles
		{fits, fits},
		{fits + "x", ""},
		{strings.Repeat("é", 400), ""},
		{"first\nsecond\r\nthird", ""},
		{strings.Repeat("line\n", 100), ""},
	}
	x := redmineTestNew(t)
	var fs []model.Finding
	for i, title := range titles {
		f := finding(fmt.Sprint(i))
		f.Title = title.in
		fs = append(fs, f)
	}
	x.tok.push(testReport(fs...))
	for i, title := range titles {
		fp := fmt.Sprint(i)
		when := fmt.Sprintf("title %.60q", title.in)
		redmineTestWant(t, when, x.m.postTicket(fp, redmineTestAsk), 200)
		got, _ := redmineTestSent(x, when, fp)
		wantTitle(t, when, got)
		if !strings.HasPrefix(got, "[High] "+title.in[:2]) || title.want != "" && got != "[High] "+title.want {
			t.Errorf("%s: subject %q, want %q", when, got, "[High] "+title.want)
		}
	}
}

// ---- 15 to 17: who can use it

func TestRm15AllTargets(t *testing.T) {
	t.Parallel()
	x := newTickets(t, "1")
	x.s.trackers.Transport = redmineTestFake{gitlabFake{x.tr}}
	v, _ := x.admin.addUser("v@example.com", "viewer")
	x.setUpGitLab()
	x.m.wantTargets("without Redmine", "1", "jira github gitlab")
	redmineTestSetUp(x)
	x.m.wantTargets("all", "1", "jira github gitlab redmine")
	v.wantTargets("viewer", "1", "")
	x.admin.prepare("DELETE", gitlabPath, nil)
	x.m.wantTargets("without GitLab", "1", "jira github redmine")
	x.tr.wantCalls("no ticket was asked for", "")
}

func TestRm16Upgrade(t *testing.T) {
	t.Parallel()
	// The settings of GitLab as a server with the same key stored them.
	old := newGitLab(t, "1")
	org := orgID(old.env, "acme")
	var token []byte
	old.value(&token, "SELECT token FROM tracker_config WHERE target = 'gitlab'")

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
		if name < "migrations/011" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (id, name) OVERRIDING SYSTEM VALUE VALUES ($1, 'acme')", org)
	exec(`INSERT INTO org_settings (org_id, flags) SELECT id, '{"tickets":true}' FROM orgs`)
	exec("INSERT INTO tracker_config (org_id, target, site, project, token) VALUES ($1, 'gitlab', $2, $3, $4)", org, gitlabSite, gitlabProject, token)
	exec("INSERT INTO projects (org_id, name, repo_url, repo_key) SELECT id, 'app', $1, 'github.com/acme/app' FROM orgs", testRepo)
	exec(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status)
		SELECT org_id, id, fp, 'sca', 'high', 1, 1, 'unknown', false, false, '', jsonb_build_object('fingerprint', fp, 'title', 'Bug', 'severity', 'high'), 'open'
		FROM projects, unnest(ARRAY['jira', 'github', 'gitlab', 'lost', 'new', 'newer']) fp`)
	for _, row := range [][]string{
		{"jira", "jira", "done", testJiraSite + "/browse/", jiraOne}, {"github", "github", "done", testRepo + "/issues/", githubOne},
		{"gitlab", "gitlab", "done", gitlabBase, gitlabIssue(1)}, {"lost", "gitlab", "unknown", gitlabBase, ""},
	} {
		exec(`INSERT INTO tickets (finding_id, org_id, target, status, base, url, created_by, created_at)
			SELECT id, org_id, $2, $3, $4, $5, 'old@example.com', '2026-01-02T03:04:05Z' FROM findings WHERE fingerprint = $1`, row[0], row[1], row[2], row[3], row[4])
	}
	stored := func() (out string) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT (SELECT string_agg(concat_ws(' ', id, finding_id, org_id, target, status, base, url, created_by, created_at), E'\n' ORDER BY id) FROM tickets)
			|| E'\n' || (SELECT string_agg(concat_ws(' ', org_id, target, site, project, token), E'\n') FROM tracker_config)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := stored()

	e := startEnv(t, dsn, ticketConfig)
	e.s.trackers.Transport = redmineTestFake{gitlabFake{&fakeTracker{t: t}}}
	c := e.login("acme", "a@example.com", "admin")
	if after := stored(); after != before {
		t.Errorf("after the upgrade:\n%s\nwant:\n%s", after, before)
	}
	c.wantTicket("upgraded", "jira", "jira done "+jiraOne+" by old@example.com")
	c.wantTicket("upgraded", "github", "github done "+githubOne+" by old@example.com")
	c.wantTicket("upgraded", "gitlab", "gitlab done "+gitlabIssue(1)+" by old@example.com")
	c.wantTicket("upgraded", "lost", "gitlab unknown - by old@example.com")
	c.wantGitLab("upgraded", gitlabState(true, true))
	c.postTicket("new", askGitLab).want(t, "GitLab with the settings from before", 200)
	c.putTicket("lost", gitlabIssue(9)).want(t, "pasting the link of an old ticket", 200)
	redmineTestWantStored(c, "upgraded", redmineTestState(false, true))
	redmineTestWant(t, "setting up Redmine after the upgrade", c.ask("PUT", redmineTestPath, redmineTestSettings()), 200)
	redmineTestWant(t, "a ticket in Redmine after the upgrade", c.postTicket("newer", redmineTestAsk), 200)
}

func TestRm17TurnedOff(t *testing.T) {
	t.Parallel()
	x := redmineTestBare(t, nil, "1")
	redmineTestWant(t, "PUT while turned off", x.admin.ask("PUT", redmineTestPath, redmineTestSettings()), 200)
	redmineTestWantStored(x.admin, "turned off", redmineTestState(true, true))
	redmineTestWant(t, "POST while turned off", x.m.postTicket("1", redmineTestAsk), 409, turnedOff)
	x.m.wantTargets("turned off", "1", "")
	x.tr.wantCalls("turned off", "")
	redmineTestWant(t, "DELETE while turned off", x.admin.ask("DELETE", redmineTestPath, nil), 204)
}

func TestRm17NotUsable(t *testing.T) {
	t.Parallel()
	x := redmineTestBare(t, nil, "1")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	refused := func(when string, x *ticketTest, words ...string) {
		t.Helper()
		redmineTestWant(t, when, x.m.postTicket("1", redmineTestAsk), 409, words...)
		x.m.wantTicket(when, "1", "null")
		x.tr.wantCalls(when, "")
	}
	noKey := func(c *Config) { c.SecretKey = "" }
	refused("not set up", x, "Redmine")
	x.m.wantTargets("not set up", "1", "")

	y := redmineTestAgain(x, noKey)
	redmineTestWantStored(y.admin, "not set up, without a key", redmineTestState(false, false))
	redmineTestWant(t, "PUT without a key", y.admin.ask("PUT", redmineTestPath, redmineTestSettings()), 409, "WARDORI_SECRET_KEY")
	redmineTestWantStored(y.admin, "refused", redmineTestState(false, false))

	redmineTestSetUp(x)
	y = redmineTestAgain(x, noKey)
	redmineTestWantStored(y.admin, "the key was removed", redmineTestState(true, false))
	y.m.wantTargets("the key was removed", "1", "")
	refused("the key was removed", y, "WARDORI_SECRET_KEY")

	y = redmineTestAgain(x, func(c *Config) { c.SecretKey = otherKey })
	refused("the key was changed", y, "token")
	redmineTestWant(t, "PUT without the token after the key was changed", y.admin.ask("PUT", redmineTestPath, redmineTestSettings("token", nil, "project", "other")), 400, "token")
	redmineTestWantStored(x.admin, "refused", redmineTestState(true, true))
	redmineTestWant(t, "with the right key", x.m.postTicket("1", redmineTestAsk), 200)
}

func TestRm17Organisations(t *testing.T) {
	t.Parallel()
	x := redmineTestNew(t, "1", "2")
	b := x.login("beta", "b@example.com", "admin")
	b.prepare("PATCH", "/api/features", `{"tickets":true}`)
	b.newProject("theirs", testRepo)
	b.newToken().push(reportOf("theirs", finding("b1")))

	redmineTestWantStored(b, "set up by another organisation", redmineTestState(false, true))
	b.wantTargets("other organisation", "b1", "")
	redmineTestWant(t, "Redmine of another organisation", b.postTicket("b1", redmineTestAsk), 409)
	b.wantTicket("refused", "b1", "null")
	redmineTestWant(t, "a finding of another organisation", b.ask("POST", x.admin.findingPath("1")+"/ticket", redmineTestAsk), 404)
	redmineTestWant(t, "deleting what is not there", b.ask("DELETE", redmineTestPath, nil), 404)
	redmineTestWantStored(x.admin, "not changed", redmineTestState(true, true))

	// A row copied to another organisation is of no use there.
	x.try("INSERT INTO tracker_config (org_id, target, site, project, token) SELECT $1, target, site, project, token FROM tracker_config", orgID(x.env, "beta"))
	redmineTestWant(t, "with the copied token of another organisation", b.postTicket("b1", redmineTestAsk), 409)
	x.tr.wantCalls("other organisation", "")
	redmineTestWant(t, "the organisation that set it up", x.m.postTicket("1", redmineTestAsk), 200)
	x.tr.take()

	// The token belongs to its site.
	x.try("UPDATE tracker_config SET site = 'https://evil.example.com'")
	redmineTestWant(t, "after the site was changed in the database", x.m.postTicket("2", redmineTestAsk), 409)
	x.tr.wantCalls("after the site was changed in the database", "")
}

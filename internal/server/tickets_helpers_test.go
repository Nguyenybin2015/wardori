package server

// Helpers of the tests of docs/specs/tickets.md. Nothing here reaches the
// internet: fakeTracker takes the place of Jira and GitHub.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	testJiraSite  = "https://acme.atlassian.net"
	testJiraEmail = "bot@acme.example"
	testJiraToken = "jira-s3cr3t-token"
	testIssuesPAT = "issues-s3cr3t-token"
	testClonePAT  = "clone-s3cr3t-token"
	testRepo      = "https://github.com/acme/app"

	askJira   = `{"target":"jira"}`
	askGitHub = `{"target":"github"}`
)

// ---- Jira and GitHub

type trackerCall struct {
	method, url, body string
	header            http.Header
}

func (c trackerCall) creates() bool { return c.method == "POST" }

// fakeTracker is a RoundTripper. Unless told otherwise it creates every ticket
// and says that every repository is private.
type fakeTracker struct {
	t       *testing.T
	mu      sync.Mutex
	calls   []trackerCall
	created int
	reply   func(*http.Request) (*http.Response, error) // may return nil, nil for the usual answer
	unsent  func(*http.Request) bool                    // requests for which there is no connection
}

func answerWith(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Status: fmt.Sprintf("%d %s", code, http.StatusText(code)), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

func (f *fakeTracker) RoundTrip(r *http.Request) (*http.Response, error) {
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
	// Like a real transport, also for requests that only read.
	if tr := httptrace.ContextClientTrace(r.Context()); tr != nil && tr.GotConn != nil {
		tr.GotConn(httptrace.GotConnInfo{})
	}
	if reply != nil {
		if resp, err := reply(r); resp != nil || err != nil {
			return resp, err
		}
	}
	switch path := r.URL.Path; {
	case r.Method == "POST" && strings.HasSuffix(path, "/rest/api/3/issue"):
		return answerWith(201, fmt.Sprintf(`{"id":"1","key":"ABC-%d"}`, f.next())), nil
	case r.Method == "POST" && strings.HasSuffix(path, "/issues"):
		_, repo, _ := strings.Cut(strings.TrimSuffix(path, "/issues"), "/repos/")
		host := strings.TrimPrefix(r.URL.Host, "api.")
		return answerWith(201, fmt.Sprintf(`{"html_url":"https://%s/%s/issues/%d"}`, host, repo, f.next())), nil
	case r.Method == "GET" && strings.Contains(path, "/repos/"):
		return answerWith(200, `{"private":true}`), nil
	}
	f.t.Errorf("unexpected request to a tracker: %s %s", r.Method, r.URL)
	return answerWith(404, "{}"), nil
}

func (f *fakeTracker) next() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created++
	return f.created
}

func (f *fakeTracker) on(reply func(*http.Request) (*http.Response, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reply, f.unsent = reply, nil
}

func (f *fakeTracker) noConnection(match func(*http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reply, f.unsent = nil, match
}

func onRead(r *http.Request) bool   { return r.Method == "GET" }
func onCreate(r *http.Request) bool { return r.Method == "POST" }

// onlyFor answers some requests, and leaves the others to the usual answer.
func onlyFor(match func(*http.Request) bool, code int, body string) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		if !match(r) {
			return nil, nil
		}
		return answerWith(code, body), nil
	}
}

func failFor(match func(*http.Request) bool) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		if !match(r) {
			return nil, nil
		}
		return nil, errors.New("read tcp: connection reset by peer")
	}
}

// take returns the requests since the last call.
func (f *fakeTracker) take() []trackerCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

// wantCalls checks the methods of the requests since the last look, such as "GET POST".
func (f *fakeTracker) wantCalls(when, want string) []trackerCall {
	f.t.Helper()
	calls := f.take()
	var got []string
	for _, c := range calls {
		got = append(got, c.method)
	}
	if strings.Join(got, " ") != want {
		f.t.Errorf("%s: requests to the tracker %q, want %q", when, got, want)
	}
	return calls
}

// ---- requests to the server

type httpAnswer struct {
	code int
	body string
}

func (a httpAnswer) message() string {
	var out struct{ Error string }
	json.Unmarshal([]byte(a.body), &out)
	return out.Error
}

// ask is for goroutines too: it does not stop the test.
func (c *client) ask(method, path string, in any) httpAnswer {
	body, ok := in.(string)
	if !ok && in != nil {
		body = jsonOf(in)
	}
	req, _ := http.NewRequest(method, c.ts.URL+path, strings.NewReader(body))
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	} else {
		req.Header.Set("X-Wardori", "1")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.Errorf("%s %s: %v", method, path, err)
		return httpAnswer{}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return httpAnswer{resp.StatusCode, string(b)}
}

// prepare makes a change that is not itself under test. When it is refused, the
// checks that follow say what is wrong.
func (c *client) prepare(method, path string, in any) {
	c.Helper()
	if a := c.ask(method, path, in); a.code/100 != 2 {
		c.Logf("setup: %s %s: status %d %s", method, path, a.code, a.body)
	}
}

// want checks a status code, that the message has some words, and that no answer has a token.
func (a httpAnswer) want(t *testing.T, when string, code int, words ...string) {
	t.Helper()
	if a.code != code {
		t.Errorf("%s: status %d, want %d: %s", when, a.code, code, a.body)
		return
	}
	for _, w := range words {
		if !strings.Contains(a.message(), w) {
			t.Errorf("%s: error %q, want one with %q", when, a.message(), w)
		}
	}
	if code >= 400 && a.message() == "" {
		t.Errorf("%s: no error message in %q", when, a.body)
	}
	wantNoToken(t, when, a.body)
}

func wantNoToken(t *testing.T, where, s string) {
	t.Helper()
	for _, secret := range []string{testJiraToken, testIssuesPAT, testClonePAT, basicOf(testJiraEmail, testJiraToken)} {
		if strings.Contains(s, secret) {
			t.Errorf("%s contains the token: %.300s", where, s)
		}
	}
}

func basicOf(user, pass string) string {
	r, _ := http.NewRequest("GET", "/", nil)
	r.SetBasicAuth(user, pass)
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")
}

// ---- tickets

type ticketed struct {
	ID            int64
	Fingerprint   string
	Status        string
	Ticket        json.RawMessage // nil when the field is missing
	TicketTargets *[]string
	History       []event
}

type seenTicket struct {
	Target, Status, URL, CreatedBy string
	CreatedAt                      time.Time
}

// ticketText shows a ticket as "jira done https://... by m@example.com".
func ticketText(raw json.RawMessage) string {
	if raw == nil {
		return "missing"
	}
	if string(raw) == "null" {
		return "null"
	}
	var s seenTicket
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Sprintf("%s (%v)", raw, err)
	}
	if s.URL == "" {
		s.URL = "-"
	}
	return fmt.Sprintf("%s %s %s by %s", s.Target, s.Status, s.URL, s.CreatedBy)
}

func (c *client) detail(fp string) (out ticketed) {
	c.Helper()
	c.do("GET", c.findingPath(fp), nil, 200, &out)
	return out
}

// wantTicket checks a finding in the list and on its own.
func (c *client) wantTicket(when, fp, want string) {
	c.Helper()
	var p page[ticketed]
	c.do("GET", "/api/findings?limit=200", nil, 200, &p)
	i := slices.IndexFunc(p.Items, func(i ticketed) bool { return i.Fingerprint == fp })
	if i < 0 {
		c.Fatalf("%s: finding %s is not in the list", when, fp)
	}
	for _, x := range []struct {
		where string
		raw   json.RawMessage
	}{{"list", p.Items[i].Ticket}, {"detail", c.detail(fp).Ticket}} {
		if got := ticketText(x.raw); got != want {
			c.Errorf("%s: ticket of %s in the %s: %s, want %s", when, fp, x.where, got, want)
		}
	}
}

func (c *client) wantTargets(when, fp, want string) {
	c.Helper()
	got := "missing"
	if ts := c.detail(fp).TicketTargets; ts != nil {
		got = strings.Join(*ts, " ")
	}
	if got != want {
		c.Errorf("%s: ticketTargets of %s: %q, want %q", when, fp, got, want)
	}
}

func (c *client) postTicket(fp, body string) httpAnswer {
	c.Helper()
	return c.ask("POST", c.findingPath(fp)+"/ticket", body)
}

func (c *client) putTicket(fp, link string) httpAnswer {
	c.Helper()
	return c.ask("PUT", c.findingPath(fp)+"/ticket", map[string]string{"url": link})
}

// ticketNotes returns what the history of a finding says about tickets, newest first.
func (c *client) ticketNotes(fp string) (out []string) {
	c.Helper()
	for _, h := range c.detail(fp).History {
		if h.Action == "ticket" {
			out = append(out, h.Actor+" "+h.Note)
		}
	}
	return out
}

// ticketAudits returns the entries about the ticket of a finding, newest first.
func (c *client) ticketAudits(fp string) (out []string) {
	c.Helper()
	var p page[auditEntry]
	c.do("GET", "/api/audit?limit=200", nil, 200, &p)
	target := fmt.Sprintf("finding %d", c.findingID(fp))
	for _, a := range p.Items {
		if a.Action == "finding.ticket" && a.Target == target {
			out = append(out, a.Actor+" "+a.Detail)
		}
	}
	return out
}

// wantRecorded checks that the history and the audit log each have exactly these entries, newest first.
func (c *client) wantRecorded(when, fp string, want ...string) {
	c.Helper()
	if got := c.ticketNotes(fp); !slices.Equal(got, want) {
		c.Errorf("%s: history about the ticket of %s: %q, want %q", when, fp, got, want)
	}
	if got := c.ticketAudits(fp); !slices.Equal(got, want) {
		c.Errorf("%s: audit about the ticket of %s: %q, want %q", when, fp, got, want)
	}
}

// ---- a server with Jira and GitHub

type ticketTest struct {
	*env
	admin, m *client // m has the role member in the whole organisation
	tok      *client
	tr       *fakeTracker
	project  int64
}

func ticketConfig(c *Config) {
	c.SecretKey, c.IssuesToken, c.GitToken = testKey, testIssuesPAT, testClonePAT
	c.GitTokenHost, c.GitTokenOrg = "github.com", "acme"
}

func specJira(more ...any) map[string]any {
	in := map[string]any{"site": testJiraSite, "email": testJiraEmail, "token": testJiraToken, "projectKey": "ABC", "issueType": "Bug"}
	for i := 0; i < len(more); i += 2 {
		if in[more[i].(string)] = more[i+1]; more[i+1] == nil {
			delete(in, more[i].(string))
		}
	}
	return in
}

// bareTickets starts a server without tickets or Jira. It has the project app with some findings.
func bareTickets(t *testing.T, change func(*Config), fps ...string) *ticketTest {
	t.Helper()
	e := newEnv(t, func(c *Config) {
		ticketConfig(c)
		if change != nil {
			change(c)
		}
	})
	x := &ticketTest{env: e, tr: &fakeTracker{t: t}}
	e.s.trackers.Transport = x.tr
	x.admin = e.login("acme", "a@example.com", "admin")
	x.m, _ = x.admin.addUser("m@example.com", "member")
	x.tok = x.admin.newToken()
	x.project = x.admin.newProject("app", testRepo)
	var fs []model.Finding
	for _, fp := range fps {
		fs = append(fs, finding(fp))
	}
	x.tok.push(testReport(fs...))
	return x
}

// newTickets also turns tickets on, sets up Jira and confirms the repository.
func newTickets(t *testing.T, fps ...string) *ticketTest {
	t.Helper()
	x := bareTickets(t, nil, fps...)
	x.setUp()
	return x
}

func (x *ticketTest) setUp() {
	x.Helper()
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.admin.prepare("PUT", "/api/jira", specJira())
	x.confirm(true)
}

func (x *ticketTest) confirm(on bool) {
	x.Helper()
	x.admin.prepare("PATCH", fmt.Sprintf("/api/projects/%d", x.project), map[string]bool{"githubIssues": on})
}

// again starts another server on the same database, and returns the same users there.
func (x *ticketTest) again(change func(*Config)) *ticketTest {
	x.Helper()
	e := startEnv(x.T, x.db, func(c *Config) {
		ticketConfig(c)
		if change != nil {
			change(c)
		}
	})
	e.s.trackers.Transport = x.tr
	return &ticketTest{env: e, tr: x.tr, project: x.project,
		admin: &client{env: e, cookie: x.admin.cookie}, m: &client{env: e, cookie: x.m.cookie}, tok: &client{env: e, bearer: x.tok.bearer}}
}

// store writes a ticket as an earlier request left it.
func (x *ticketTest) store(fp, target, status, link string, age time.Duration) {
	x.Helper()
	base := testJiraSite + "/browse/"
	if target == "github" {
		base = testRepo + "/issues/"
	}
	x.try(`INSERT INTO tickets (finding_id, org_id, target, status, base, url, created_by, created_at)
		SELECT id, org_id, $2, $3, $4, $5, 'old@example.com', $6 FROM findings WHERE fingerprint = $1`, fp, target, status, base, link, ago(age))
}

// unknown makes a ticket of which nobody knows whether it exists.
func (x *ticketTest) unknown(fp, target string) {
	x.Helper()
	x.tr.on(failFor(onCreate))
	x.m.postTicket(fp, `{"target":"`+target+`"}`).want(x.T, "connection lost for "+fp, 502)
	x.tr.on(nil)
	x.tr.take()
	x.m.wantTicket("connection lost", fp, target+" unknown - by m@example.com")
}

// try runs SQL on tables that may not exist yet. The checks that follow then say what is wrong.
func (x *ticketTest) try(sql string, args ...any) {
	x.Helper()
	if _, err := x.s.db.exec(context.Background(), sql, args...); err != nil {
		x.Logf("setup: %v", err)
	}
}

type pendingTicket struct {
	x       *ticketTest
	done    chan httpAnswer
	release func()
}

// begin asks for a ticket and returns when the tracker has the first request
// that matches. The tracker answers it after release.
func (x *ticketTest) begin(c *client, fp, body string, match func(*http.Request) bool) *pendingTicket {
	x.Helper()
	arrived, gate := make(chan struct{}, 100), make(chan struct{})
	p := &pendingTicket{x: x, done: make(chan httpAnswer, 1), release: sync.OnceFunc(func() { close(gate) })}
	x.Cleanup(p.release)
	path := c.findingPath(fp) + "/ticket"
	x.tr.on(func(r *http.Request) (*http.Response, error) {
		if !match(r) {
			return nil, nil
		}
		arrived <- struct{}{}
		select {
		case <-gate:
			return nil, nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	go func() { p.done <- c.ask("POST", path, body) }()
	select {
	case <-arrived:
	case a := <-p.done:
		x.Fatalf("POST %s %s: status %d before any request to the tracker, want it to wait for one: %s", path, body, a.code, a.body)
	case <-time.After(10 * time.Second):
		x.Fatalf("POST %s %s: no request to the tracker", path, body)
	}
	return p
}

func (p *pendingTicket) wait() httpAnswer {
	p.x.Helper()
	p.release()
	select {
	case a := <-p.done:
		return a
	case <-time.After(30 * time.Second):
		p.x.Fatal("no answer after the tracker has answered")
		return httpAnswer{}
	}
}

// eventually waits for something that happens after a request.
func (x *ticketTest) eventually(what string, d time.Duration, ok func() bool) {
	x.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			x.Errorf("not within %s: %s", d, what)
			return
		}
	}
}

// ---- what is sent

type sentNode struct {
	Type    string
	Version int
	Text    string
	Attrs   map[string]any
	Marks   []struct {
		Type  string
		Attrs map[string]any
	}
	Content []sentNode
}

type sentJira struct {
	Fields struct {
		Project     struct{ Key string }
		IssueType   struct{ Name string }
		Summary     string
		Description sentNode
	}
}

// flatten returns the text of a document, after checking that it only has
// paragraphs of text and links to Wardori.
func (n sentNode) flatten(t *testing.T, links *[]string) string {
	t.Helper()
	switch n.Type {
	case "text":
		for _, m := range n.Marks {
			if m.Type != "link" {
				t.Errorf("text %q has the mark %s", n.Text, m.Type)
				continue
			}
			*links = append(*links, fmt.Sprint(m.Attrs["href"]))
		}
		return n.Text
	case "doc", "paragraph", "hardBreak":
	default:
		t.Errorf("the description has a node of type %q", n.Type)
	}
	var b strings.Builder
	for _, c := range n.Content {
		b.WriteString(c.flatten(t, links))
	}
	if n.Type != "doc" {
		b.WriteString("\n")
	}
	return b.String()
}

// sentTicket returns the title and the body of the only ticket that was created since the last look.
func (x *ticketTest) sentTicket(when string, id int64) (title, body string) {
	x.Helper()
	calls := slices.DeleteFunc(x.tr.take(), func(c trackerCall) bool { return !c.creates() })
	if len(calls) != 1 {
		x.Errorf("%s: %d tickets created, want 1", when, len(calls))
		return "", ""
	}
	link := fmt.Sprintf("https://ward.example/issues/%d", id)
	if !strings.HasPrefix(calls[0].url, testJiraSite) {
		var in struct{ Title, Body string }
		if err := json.Unmarshal([]byte(calls[0].body), &in); err != nil {
			x.Errorf("%s: GitHub got %q: %v", when, calls[0].body, err)
		}
		if !strings.Contains(outsideCode(in.Body), link) {
			x.Errorf("%s: no link %s in the body %q", when, link, in.Body)
		}
		return in.Title, in.Body
	}
	var in sentJira
	if err := json.Unmarshal([]byte(calls[0].body), &in); err != nil {
		x.Errorf("%s: Jira got %q: %v", when, calls[0].body, err)
	}
	var links []string
	body = in.Fields.Description.flatten(x.T, &links)
	if !slices.Equal(links, []string{link}) {
		x.Errorf("%s: links %q in the description, want only %s", when, links, link)
	}
	return in.Fields.Summary, body
}

var codeFence = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})(.*)$")

// outsideCode returns what GitHub reads as Markdown: everything outside of code blocks and code spans.
func outsideCode(s string) string {
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s)
	var out strings.Builder
	var paragraph []string
	flush := func() {
		text := strings.Join(paragraph, "\n")
		paragraph = nil
		for text != "" {
			i := strings.IndexByte(text, '`')
			if i < 0 {
				break
			}
			if i > 0 && text[i-1] == '\\' { // an escaped backtick starts nothing
				out.WriteString(text[:i+1])
				text = text[i+1:]
				continue
			}
			run := len(text[i:]) - len(strings.TrimLeft(text[i:], "`"))
			out.WriteString(text[:i])
			rest, end := text[i+run:], -1
			for at := 0; at < len(rest); {
				j := strings.IndexByte(rest[at:], '`')
				if j < 0 {
					break
				}
				at += j
				n := len(rest[at:]) - len(strings.TrimLeft(rest[at:], "`"))
				if n == run {
					end = at + n
					break
				}
				at += n
			}
			if end < 0 {
				out.WriteString(text[i : i+run])
				text = rest
			} else {
				out.WriteString(" CODE ")
				text = rest[end:]
			}
		}
		out.WriteString(text + "\n")
	}
	open := ""
	for _, line := range strings.Split(s, "\n") {
		m := codeFence.FindStringSubmatch(line)
		switch {
		case open != "":
			if m != nil && m[1][0] == open[0] && len(m[1]) >= len(open) && strings.TrimSpace(m[2]) == "" {
				open = ""
			}
		case m != nil && (m[1][0] == '~' || !strings.Contains(m[2], "`")):
			flush()
			open = m[1]
		case strings.TrimSpace(line) == "":
			flush()
		case len(paragraph) == 0 && (strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "\t")): // indented code
		default:
			paragraph = append(paragraph, line)
		}
	}
	flush()
	return out.String()
}

// readable undoes the ways to escape text, to find words in it.
func readable(s string) string {
	return html.UnescapeString(strings.NewReplacer(`\`, "", "`", "", "\u200b", "", "\u200c", "", "\u200d", "", "\u2060", "", "\ufeff", "").Replace(s))
}

func wantWords(t *testing.T, when, s string, words ...string) {
	t.Helper()
	for _, w := range words {
		if !strings.Contains(readable(s), w) {
			t.Errorf("%s: %q is missing in %.2000q", when, w, s)
		}
	}
}

func wantNoWords(t *testing.T, when, s string, words ...string) {
	t.Helper()
	for _, w := range words {
		if strings.Contains(readable(s), w) {
			t.Errorf("%s: %q must not be in %.2000q", when, w, s)
		}
	}
}

func wantTitle(t *testing.T, when, title string) {
	t.Helper()
	if n := utf8.RuneCountInString(title); n > 250 || strings.ContainsAny(title, "\r\n\u2028\u2029") || !utf8.ValidString(title) {
		t.Errorf("%s: title of %d characters, want one line of at most 250: %q", when, n, title)
	}
}

func githubState(c *client, project int64) string {
	c.Helper()
	var p map[string]any
	c.do("GET", fmt.Sprintf("/api/projects/%d", project), nil, 200, &p)
	v, ok := p["githubIssues"]
	if !ok {
		return "missing"
	}
	return fmt.Sprintf("%q", v)
}

func (c *client) wantGitHub(when string, project int64, want string) {
	c.Helper()
	if got := githubState(c, project); got != fmt.Sprintf("%q", want) {
		c.Errorf("%s: githubIssues of project %d is %s, want %q", when, project, got, want)
	}
}

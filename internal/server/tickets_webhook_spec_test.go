package server

// Tests of tickets that are sent to a webhook. The number at the start of
// every name is that of the example in the specification. Nothing here reaches
// the internet: webhookTestFake takes the place of the receiver.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	webhookTestPath    = "/api/trackers/webhook"
	webhookTestOrigin  = "https://hooks.example.com"
	webhookTestSite    = webhookTestOrigin + "/in/a%20b?key=K1"
	webhookTestProject = "https://linear.app/acme/"
	webhookTestLink    = webhookTestProject + "issue/A-1"
	webhookTestReply   = `{"url":"` + webhookTestLink + `"}`
	webhookTestKey     = "webhook-key-of-exactly-32-bytes!"

	webhookTestAsk   = `{"target":"webhook"}`
	webhookTestRetry = `{"target":"webhook","retry":true}`

	webhookTestDone    = "webhook done " + webhookTestLink + " by m@example.com"
	webhookTestNoLink  = "webhook done - by m@example.com"
	webhookTestUnknown = "webhook unknown - by m@example.com"
)

var webhookTestToken = webhookTestSecret([]byte(webhookTestKey))

func webhookTestSecret(key []byte) string {
	return "whsec_" + base64.StdEncoding.EncodeToString(key)
}

// ---- helpers

// webhookTestFake answers for the webhook, and leaves everything else to the
// other fakes. Unless told otherwise it answers with a link.
type webhookTestFake struct{ redmineTestFake }

func (f webhookTestFake) RoundTrip(r *http.Request) (*http.Response, error) {
	if host := r.URL.Hostname(); host != "hooks.example.com" && host != "h.example.com" {
		return f.redmineTestFake.RoundTrip(r)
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
	return answerWith(200, webhookTestReply), nil
}

func webhookTestSettings(more ...any) map[string]any {
	in := map[string]any{"site": webhookTestSite, "project": webhookTestProject, "token": webhookTestToken}
	for i := 0; i < len(more); i += 2 {
		if in[more[i].(string)] = more[i+1]; more[i+1] == nil {
			delete(in, more[i].(string))
		}
	}
	return in
}

func webhookTestUse(x *ticketTest) *ticketTest {
	x.s.trackers.Transport = webhookTestFake{redmineTestFake{gitlabFake{x.tr}}}
	return x
}

// webhookTestBare starts a server without tickets or trackers, but with the fake webhook.
func webhookTestBare(t *testing.T, change func(*Config), fps ...string) *ticketTest {
	t.Helper()
	return webhookTestUse(bareTickets(t, change, fps...))
}

// webhookTestNew also turns tickets on and sets up the webhook, and nothing else.
func webhookTestNew(t *testing.T, fps ...string) *ticketTest {
	t.Helper()
	x := webhookTestBare(t, nil, fps...)
	webhookTestSetUp(x)
	return x
}

// webhookTestAll sets up every tracker there is.
func webhookTestAll(t *testing.T, fps ...string) *ticketTest {
	t.Helper()
	x := webhookTestUse(newTickets(t, fps...))
	x.setUpGitLab()
	redmineTestSetUp(x)
	webhookTestSetUp(x)
	return x
}

func webhookTestSetUp(x *ticketTest, more ...any) {
	x.Helper()
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.admin.prepare("PUT", webhookTestPath, webhookTestSettings(more...))
}

func webhookTestAgain(x *ticketTest, change func(*Config)) *ticketTest {
	x.Helper()
	return webhookTestUse(x.again(change))
}

func webhookTestLogTo(log *syncBuffer) func(*Config) {
	return func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
}

func webhookTestNoToken(t *testing.T, where, s string) {
	t.Helper()
	wantNoToken(t, where, s)
	for _, w := range []string{webhookTestToken, strings.TrimPrefix(webhookTestToken, "whsec_"), webhookTestKey} {
		if strings.Contains(s, w) {
			t.Errorf("%s contains the key of the webhook: %.300s", where, s)
			return
		}
	}
}

// webhookTestNoAddress checks that a text has neither the key nor more of the address than its host.
func webhookTestNoAddress(t *testing.T, where, s string) {
	t.Helper()
	webhookTestNoToken(t, where, s)
	for _, w := range []string{"/in/a", "key=K1", "key%3DK1"} {
		if i := strings.Index(s, w); i >= 0 {
			t.Errorf("%s contains %q of the address: %.400s", where, w, s[max(0, i-200):])
		}
	}
}

// webhookTestWant checks an answer to somebody who asks for a ticket.
func webhookTestWant(t *testing.T, when string, a httpAnswer, code int, words ...string) {
	t.Helper()
	a.want(t, when, code)
	for _, w := range words {
		if a.code == code && !strings.Contains(strings.ToLower(a.message()), strings.ToLower(w)) {
			t.Errorf("%s: error %q, want one with %q", when, a.message(), w)
		}
	}
	webhookTestNoAddress(t, when, a.body)
}

// webhookTestAdmin checks an answer about the settings, which may have the address.
func webhookTestAdmin(t *testing.T, when string, a httpAnswer, code int, words ...string) {
	t.Helper()
	a.want(t, when, code, words...)
	webhookTestNoToken(t, when, a.body)
}

func webhookTestState(configured, available bool, more ...any) map[string]any {
	out := map[string]any{"configured": configured, "available": available, "tokenSet": configured, "site": "", "project": ""}
	if configured {
		in := webhookTestSettings(more...)
		out["site"], out["project"] = in["site"], in["project"]
	}
	return out
}

// webhookTestWantIn checks that an answer has exactly these fields.
func webhookTestWantIn(t *testing.T, when string, a httpAnswer, want map[string]any) {
	t.Helper()
	webhookTestAdmin(t, when, a, 200)
	if a.code != 200 {
		return
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(a.body), &got); err != nil {
		t.Errorf("%s: %v: %s", when, err, a.body)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) { // maps are printed in order
		t.Errorf("%s: the webhook is %v, want %v", when, got, want)
	}
}

func webhookTestWantStored(c *client, when string, want map[string]any) {
	c.Helper()
	webhookTestWantIn(c.T, when+": GET "+webhookTestPath, c.ask("GET", webhookTestPath, nil), want)
}

func webhookTestAudits(c *client, action string) []auditEntry {
	c.Helper()
	return slices.DeleteFunc(c.trackerAudits(action), func(a auditEntry) bool { return a.Target != "webhook" })
}

// webhookTestID is what the receiver tells repeated tickets by.
func webhookTestID(publicURL string, finding int64) string {
	return fmt.Sprintf("ticket_%.12s_%d", fmt.Sprintf("%x", sha256.Sum256([]byte(publicURL))), finding)
}

// webhookTestCheck checks a request, apart from what is in data, and returns that.
func webhookTestCheck(t *testing.T, when string, c trackerCall, url, id string) map[string]any {
	t.Helper()
	if c.method != "POST" || c.url != url {
		t.Errorf("%s: %s %s, want POST %s", when, c.method, c.url, url)
	}
	if auth, ok := c.header["Authorization"]; ok {
		t.Errorf("%s: with Authorization %.60q, want none", when, auth)
	}
	if h := c.header.Values("Content-Type"); !slices.Equal(h, []string{"application/json"}) {
		t.Errorf("%s: Content-Type %q, want application/json", when, h)
	}
	if got := c.header.Values("webhook-id"); !slices.Equal(got, []string{id}) {
		t.Errorf("%s: webhook-id %q, want %q", when, got, id)
	}
	stamp := c.header.Get("webhook-timestamp")
	seconds, err := strconv.ParseInt(stamp, 10, 64)
	if d := time.Since(time.Unix(seconds, 0)); err != nil || d < -time.Minute || d > time.Minute {
		t.Errorf("%s: webhook-timestamp %q, want the seconds of now", when, stamp)
	}
	mac := hmac.New(sha256.New, []byte(webhookTestKey))
	mac.Write([]byte(id + "." + stamp + "." + c.body))
	if got, want := c.header.Values("webhook-signature"), "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)); !slices.Equal(got, []string{want}) {
		t.Errorf("%s: webhook-signature %q, want %q", when, got, want)
	}
	webhookTestNoAddress(t, when+": the body", c.body)

	var in map[string]any
	if err := json.Unmarshal([]byte(c.body), &in); err != nil {
		t.Errorf("%s: sent %.500q: %v", when, c.body, err)
	}
	data, _ := in["data"].(map[string]any)
	if len(in) != 3 || in["type"] != "ticket.create" || data == nil {
		t.Errorf("%s: sent %.500s, want only type, timestamp and data", when, c.body)
	}
	if want := time.Unix(seconds, 0).UTC().Format("2006-01-02T15:04:05Z"); in["timestamp"] != want {
		t.Errorf("%s: timestamp %v in the body, want %s as in the header", when, in["timestamp"], want)
	}
	return data
}

// webhookTestSent checks the only request since the last look, and returns its data.
func webhookTestSent(x *ticketTest, when, fp string) map[string]any {
	x.Helper()
	calls := x.tr.wantCalls(when, "POST")
	if len(calls) != 1 {
		return nil
	}
	return webhookTestCheck(x.T, when, calls[0], webhookTestSite, webhookTestID("https://ward.example", x.m.findingID(fp)))
}

// webhookTestBase checks the fields of a ticket. linkBase must be missing if base is empty.
func webhookTestBase(t *testing.T, when string, raw []byte, base string) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil || got == nil {
		t.Errorf("%s: ticket %q, want one", when, raw)
		return
	}
	want := []string{"createdAt", "createdBy", "status", "target", "url"}
	if base != "" {
		want = []string{"createdAt", "createdBy", "linkBase", "status", "target", "url"}
	}
	var keys []string
	for k := range got {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, want) || base != "" && got["linkBase"] != base {
		t.Errorf("%s: ticket %s, want the fields %q with linkBase %q", when, raw, want, base)
	}
}

// webhookTestWantBase looks at a ticket in the list and on its own.
func webhookTestWantBase(c *client, when, fp, base string) {
	c.Helper()
	webhookTestBase(c.T, when+", detail", c.detail(fp).Ticket, base)
	var p page[ticketed]
	c.do("GET", "/api/findings?limit=200", nil, 200, &p)
	for _, i := range p.Items {
		if i.Fingerprint == fp {
			webhookTestBase(c.T, when+", list", i.Ticket, base)
		}
	}
}

func webhookTestRedirect(code int) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		resp := answerWith(code, webhookTestReply)
		resp.Header.Set("Location", r.URL.String())
		return resp, nil
	}
}

// webhookTestReader gives a text and then an error. With a context it waits for its end before.
type webhookTestReader struct {
	text io.Reader
	ctx  context.Context
}

func (b webhookTestReader) Read(p []byte) (int, error) {
	if n, _ := b.text.Read(p); n > 0 {
		return n, nil
	}
	if b.ctx != nil {
		select {
		case <-b.ctx.Done():
			return 0, b.ctx.Err()
		case <-time.After(40 * time.Second):
		}
	}
	return 0, io.ErrUnexpectedEOF
}

func webhookTestBroken(ctx context.Context, code int) *http.Response {
	resp := answerWith(code, "")
	resp.Body, resp.ContentLength = io.NopCloser(webhookTestReader{strings.NewReader(webhookTestReply), ctx}), -1
	return resp
}

const webhookTestMark = "LINKMARK"

// Links to a ticket, and how they are stored.
var webhookTestGoodLinks = []struct{ in, want string }{
	{webhookTestLink, webhookTestLink},
	{"https://LINEAR.app/ACME/issue/A-1", webhookTestLink},
	{webhookTestProject + "1", webhookTestProject + "1"},
	{webhookTestProject + "Issue/A-1/?id=1&b=x#Top", webhookTestProject + "Issue/A-1/?id=1&b=x#Top"},
	{webhookTestLong(2000), webhookTestLong(2000)},
}

func webhookTestLong(n int) string {
	return webhookTestProject + webhookTestMark + strings.Repeat("x", n-len(webhookTestProject+webhookTestMark))
}

var webhookTestBadLinks = []string{
	webhookTestProject, "https://linear.app/acme", webhookTestMark, "javascript:alert(1)//" + webhookTestMark, "//linear.app/acme/" + webhookTestMark,
	"https://linear.app/other/" + webhookTestMark, "https://linear.app/acme2/" + webhookTestMark, "https://other.example.com/acme/" + webhookTestMark,
	"https://linear.app.evil.example/acme/" + webhookTestMark, "https://linear.app:8443/acme/" + webhookTestMark, "http://linear.app/acme/" + webhookTestMark,
	"https://u:p@linear.app/acme/" + webhookTestMark, "https://u@linear.app/acme/" + webhookTestMark,
	webhookTestProject + "../" + webhookTestMark, webhookTestProject + webhookTestMark + "/../../x", webhookTestProject + webhookTestMark + "/..", webhookTestProject + "./" + webhookTestMark,
	webhookTestProject + "%2e%2e/" + webhookTestMark, webhookTestProject + "%2E%2E/" + webhookTestMark, webhookTestProject + ".%2e/" + webhookTestMark, webhookTestProject + "%2e/" + webhookTestMark,
	webhookTestProject + `a\` + webhookTestMark, webhookTestProject + `..\` + webhookTestMark,
	webhookTestProject + "a " + webhookTestMark, webhookTestProject + "a\t" + webhookTestMark, webhookTestProject + "a\n" + webhookTestMark,
	webhookTestProject + "a\x01" + webhookTestMark, webhookTestProject + "a\x7f" + webhookTestMark,
	webhookTestProject + "é" + webhookTestMark, webhookTestProject + "a\u200b" + webhookTestMark, webhookTestProject + "%zz" + webhookTestMark, webhookTestLong(2001),
}

// ---- 1 to 4: the settings

func TestWh1Settings(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := webhookTestBare(t, webhookTestLogTo(&log), "1")
	webhookTestWantStored(x.admin, "not set up", webhookTestState(false, true))
	a := x.admin.ask("PUT", webhookTestPath, webhookTestSettings("site", "https://Hooks.example.com/in/a%20b?key=K1"))
	webhookTestWantIn(t, "PUT", a, webhookTestState(true, true))
	webhookTestWantStored(x.admin, "stored", webhookTestState(true, true))
	x.wantCount(1, "tracker_config WHERE target = 'webhook' AND site = $1 AND project = $2", webhookTestSite, webhookTestProject)
	for _, secret := range []string{webhookTestToken, webhookTestKey} {
		x.wantCount(0, "tracker_config WHERE position(convert_to($1, 'UTF8') IN token) > 0", secret)
	}

	// Failures do not show the address either.
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	echo := `{"error":"bad key ` + webhookTestToken + ` for ` + webhookTestSite + `"}`
	for _, tc := range []struct {
		when  string
		reply func(*http.Request) (*http.Response, error)
	}{
		{"500", onlyFor(onCreate, 500, echo)}, {"401", onlyFor(onCreate, 401, echo)}, {"redirect", webhookTestRedirect(307)}, {"connection lost", failFor(onCreate)},
	} {
		x.tr.on(tc.reply)
		webhookTestWant(t, tc.when, x.m.postTicket("1", webhookTestAsk), 502)
		x.try("DELETE FROM tickets")
	}
	x.tr.noConnection(onCreate)
	webhookTestWant(t, "no connection", x.m.postTicket("1", webhookTestAsk), 502)
	x.tr.on(onlyFor(onCreate, 200, echo))
	webhookTestWant(t, "200 without a link", x.m.postTicket("1", webhookTestAsk), 200)

	webhookTestAdmin(t, "DELETE", x.admin.ask("DELETE", webhookTestPath, nil), 204)
	webhookTestAdmin(t, "DELETE again", x.admin.ask("DELETE", webhookTestPath, nil), 404)
	webhookTestWantStored(x.admin, "deleted", webhookTestState(false, true))
	x.m.wantTicket("deleted", "1", webhookTestNoLink)
	for action, words := range map[string][]string{
		"tracker.update": {webhookTestOrigin, webhookTestProject, "token changed true"}, "tracker.delete": {webhookTestOrigin, webhookTestProject},
	} {
		got := webhookTestAudits(x.admin, action)
		if len(got) != 1 {
			t.Errorf("audit %s %+v, want one entry for webhook", action, got)
		}
		for _, e := range got {
			if e.Actor != "a@example.com" {
				t.Errorf("audit %+v, want it by a@example.com", e)
			}
			for _, w := range words {
				if !strings.Contains(e.Detail, w) {
					t.Errorf("audit %s: %q lacks %q", action, e.Detail, w)
				}
			}
			webhookTestNoAddress(t, "audit "+action, e.Detail)
		}
	}
	webhookTestNoAddress(t, "the log", log.String())
}

func TestWh1bAddressIsKept(t *testing.T) {
	t.Parallel()
	x := webhookTestBare(t, nil, "1")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	for _, tc := range []struct{ in, want string }{
		{"https://h.example.com/hook/", "https://h.example.com/hook/"},
		{"https://h.example.com/hook", "https://h.example.com/hook"},
		{"https://h.example.com", "https://h.example.com"},
		{"https://H.Example.COM:443/Hook/", "https://h.example.com/Hook/"},
		{"https://h.example.com:8443/hook", "https://h.example.com:8443/hook"},
		{"https://h.example.com/a%2Fb//c?x=%41&y=a+b", "https://h.example.com/a%2Fb//c?x=%41&y=a+b"},
	} {
		webhookTestWantIn(t, "PUT "+tc.in, x.admin.ask("PUT", webhookTestPath, webhookTestSettings("site", tc.in)), webhookTestState(true, true, "site", tc.want))
		webhookTestWantStored(x.admin, tc.in, webhookTestState(true, true, "site", tc.want))
		webhookTestWant(t, tc.in, x.m.postTicket("1", webhookTestAsk), 200)
		var got []string
		for _, c := range x.tr.take() {
			got = append(got, c.method+" "+c.url)
		}
		if !slices.Equal(got, []string{"POST " + tc.want}) {
			t.Errorf("%s: requests %q, want one POST to %s", tc.in, got, tc.want)
		}
		x.try("DELETE FROM tickets")
	}
}

func TestWh2OnlyAdmins(t *testing.T) {
	t.Parallel()
	x := webhookTestBare(t, nil, "1")
	x.admin.prepare("PUT", webhookTestPath, webhookTestSettings())
	for _, role := range []string{"member", "developer", "viewer"} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			u.wantCode(role, method, webhookTestPath, jsonOf(webhookTestSettings("project", "https://evil.example/")), 403)
		}
	}
	webhookTestWantStored(x.admin, "refused", webhookTestState(true, true))
}

func TestWh3BadSettings(t *testing.T) {
	t.Parallel()
	x := webhookTestBare(t, nil, "1", "2")
	long := func(head, tail string, n int) string { return head + strings.Repeat("p", n-len(head+tail)) + tail }
	bad := []map[string]any{{}, webhookTestSettings("site", nil)}
	for _, site := range []any{
		"", 1, "h.example.com/hook", "http://h.example.com/hook", "ftp://h.example.com/hook", "https://", "https:///hook", "javascript:alert(1)",
		"https://bot:pw@h.example.com/hook", "https://bot@h.example.com/hook", "https://h.example.com/hook#x", "https://h.example.com/hook#", "https://h.example.com/hook?a=1#x",
		"https://localhost/hook", "https://127.0.0.1/hook", "https://10.0.0.1/hook", "https://192.168.1.1/hook", "https://169.254.169.254/hook", "https://[::1]/hook",
		"https://h.example.com/a b", "https://h.example.com/a?b=c d", "https://h.example.com/a\tb", "https://h.example.com/a\nb", "https://h.example.com/a?b=\r\nc", "https://h.example.com/a\x01b", "https://h.example.com/a\x7fb",
		`https://h.example.com\hook`, `https://h.example.com/a\b`, `https://h.example.com/a?b=\c`, long("https://h.example.com/", "", 2001),
	} {
		bad = append(bad, webhookTestSettings("site", site))
	}
	for _, project := range []any{
		1, "linear.app/acme/", "http://linear.app/acme/", "ftp://linear.app/acme/", "https://", "https:///", "https:///acme/", "javascript:alert(1)/",
		"https://bot:pw@linear.app/acme/", "https://bot@linear.app/acme/", "https://linear.app/acme/?x=/", "https://linear.app/?", "https://linear.app/acme/#/", "https://linear.app/#",
		`https://linear.app\acme/`, `https://linear.app/a\b/`, "https://linear.app/a%20b/", "https://linear.app/%2e%2e/", "https://linear.app/a b/", "https://linear.app/a\tb/", "https://linear.app/a\nb/",
		"https://linear.app/./", "https://linear.app/../", "https://linear.app/a/./b/", "https://linear.app/a/../b/", "https://linear.app//", "https://linear.app//acme/", "https://linear.app/acme//", "https://linear.app/a//b/",
		"https://linear.app", "https://linear.app/acme", long("https://linear.app/", "/", 501),
	} {
		bad = append(bad, webhookTestSettings("project", project))
	}
	encoded := strings.TrimPrefix(webhookTestToken, "whsec_")
	for _, token := range []any{
		5, encoded, "whsec" + encoded, "sec_" + encoded, "whsec_", "whsec_!", "whsec_" + encoded[:20] + " " + encoded[20:], "whsec_" + encoded[:20] + "\n" + encoded[20:],
		"whsec_" + strings.TrimRight(encoded, "="), "whsec_" + encoded + "=", "whsec_" + base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 33)),
		webhookTestSecret(make([]byte, 23)), webhookTestSecret(make([]byte, 65)),
	} {
		bad = append(bad, webhookTestSettings("token", token))
	}
	refuse := func(when string, state map[string]any, audits int) {
		t.Helper()
		for _, in := range bad {
			a := x.admin.ask("PUT", webhookTestPath, in)
			what := fmt.Sprintf("%s, PUT %.200s", when, jsonOf(in))
			webhookTestAdmin(t, what, a, 400)
			if strings.Contains(a.message(), "GitLab") || strings.Contains(a.message(), "Redmine") {
				t.Errorf("%s: error %q is about another tracker", what, a.message())
			}
		}
		webhookTestAdmin(t, when+", broken JSON", x.admin.ask("PUT", webhookTestPath, "{"), 400)
		webhookTestWantStored(x.admin, when, state)
		if got := webhookTestAudits(x.admin, "tracker.update"); len(got) != audits {
			t.Errorf("%s: audit %+v, want %d entries", when, got, audits)
		}
	}
	refuse("nothing stored", webhookTestState(false, true), 0)
	for _, token := range []any{nil, "", "  "} {
		webhookTestAdmin(t, fmt.Sprintf("the first time with the token %v", token), x.admin.ask("PUT", webhookTestPath, webhookTestSettings("token", token)), 400)
	}
	webhookTestWantStored(x.admin, "the first time without a token", webhookTestState(false, true))
	webhookTestSetUp(x)
	refuse("stored before", webhookTestState(true, true), 1)
	webhookTestWant(t, "with what was stored before", x.m.postTicket("1", webhookTestAsk), 200)
	webhookTestSent(x, "with what was stored before", "1")

	for _, tc := range []struct{ field, in, want string }{
		{"site", long("https://h.example.com/", "", 2000), long("https://h.example.com/", "", 2000)},
		{"project", "", ""},
		{"project", "https://linear.app/", "https://linear.app/"},
		{"project", "https://Linear.App:443/Acme/", "https://linear.app/Acme/"},
		{"project", "https://tickets.example.com:8443/a/b/", "https://tickets.example.com:8443/a/b/"},
		{"project", "https://localhost/", "https://localhost/"}, // the server does not call it
		{"project", "https://10.0.0.1/browse/", "https://10.0.0.1/browse/"},
		{"project", long("https://linear.app/", "/", 500), long("https://linear.app/", "/", 500)},
	} {
		when := fmt.Sprintf("%s %.60q", tc.field, tc.in)
		webhookTestAdmin(t, when, x.admin.ask("PUT", webhookTestPath, webhookTestSettings(tc.field, tc.in)), 200)
		webhookTestWantStored(x.admin, when, webhookTestState(true, true, tc.field, tc.want))
	}
	webhookTestAdmin(t, "without a project", x.admin.ask("PUT", webhookTestPath, webhookTestSettings("project", nil)), 200)
	webhookTestWantStored(x.admin, "without a project", webhookTestState(true, true, "project", ""))
	for _, n := range []int{24, 64} {
		webhookTestAdmin(t, fmt.Sprintf("a key of %d bytes", n), x.admin.ask("PUT", webhookTestPath, webhookTestSettings("token", webhookTestSecret(bytes.Repeat([]byte{0xfb}, n)))), 200)
	}
}

func TestWh4TokenIsKept(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1")
	const other = "https://tickets.example.com/"
	webhookTestAdmin(t, "another project without the token", x.admin.ask("PUT", webhookTestPath, webhookTestSettings("token", nil, "project", other)), 200)
	want := webhookTestState(true, true, "project", other)
	webhookTestWantStored(x.admin, "another project", want)
	for _, site := range []string{
		"https://h.example.com/in/a%20b?key=K1", webhookTestOrigin + ":8443/in/a%20b?key=K1", webhookTestOrigin + "/in/a%20b/?key=K1", webhookTestOrigin + "/In/a%20b?key=K1",
		webhookTestOrigin + "/in/a%20c?key=K1", webhookTestOrigin + "/in/a%20b?key=K2", webhookTestOrigin + "/in/a%20b?key=k1", webhookTestOrigin + "/in/a%20b", webhookTestOrigin,
	} {
		webhookTestAdmin(t, site+" without the token", x.admin.ask("PUT", webhookTestPath, webhookTestSettings("token", nil, "site", site)), 400, "token")
	}
	webhookTestWantStored(x.admin, "refused", want)
	webhookTestWant(t, "a ticket with the old token", x.m.postTicket("1", webhookTestAsk), 200)
	webhookTestSent(x, "a ticket with the old token", "1")
}

// ---- 5 to 9: sending

func TestWh5Request(t *testing.T) {
	t.Parallel()
	x := webhookTestBare(t, nil)
	webhookTestSetUp(x)
	const command = "npm install lodash@4.17.21 && npm test"
	sca, code, iac, image, licence := finding("1"), ofKind("code", model.KindCode, "semgrep"), ofKind("iac", model.KindIaC, "trivy"), finding("image"), finding("licence")
	code.RuleID, code.Severity, code.Location = "js/xss", model.Critical, model.Location{File: "a.js", StartLine: 3}
	code.Description, code.Remediation = "one\n\ntwo", command
	iac.RuleID, iac.Severity, iac.Location = "AWS-1", model.Low, model.Location{Resource: "aws_s3_bucket.logs"}
	image.Kind, image.Severity, image.Package.FixedVersion = model.KindContainer, model.Medium, ""
	licence.Kind, licence.Severity = model.KindLicense, model.Unknown
	r := reportOf("app", sca, code, iac, image, licence)
	r.Scanners[0].Kinds = []model.Kind{model.KindSCA, model.KindCode, model.KindIaC, model.KindContainer, model.KindLicense}
	x.tok.push(r)
	x.admin.prepare("POST", "/api/environments", `{"name":"qa"}`)
	x.admin.prepare("PATCH", fmt.Sprintf("/api/projects/%d", x.project), `{"environment":"qa"}`)

	for fp, more := range map[string]map[string]any{
		"1":       {},
		"code":    {"title": "[Critical] Bug code", "severity": "critical", "kind": "code", "rule": "js/xss", "package": "", "fixedIn": "", "file": "a.js:3", "description": "one\n\ntwo", "howToFix": command},
		"iac":     {"title": "[Low] Bug iac", "severity": "low", "kind": "configuration", "rule": "AWS-1", "package": "", "fixedIn": "", "file": "", "resource": "aws_s3_bucket.logs"},
		"image":   {"title": "[Medium] Bug image", "severity": "medium", "kind": "container image", "rule": "CVE-2026-image", "fixedIn": ""},
		"licence": {"title": "[Unknown] Bug licence", "severity": "unknown", "kind": "licence", "rule": "CVE-2026-licence"},
	} {
		id := x.m.findingID(fp)
		want := map[string]any{"id": id, "url": fmt.Sprintf("https://ward.example/issues/%d", id), "title": "[High] Bug 1", "severity": "high",
			"project": "app", "environment": "qa", "kind": "vulnerable dependency", "rule": "CVE-2026-1", "package": "lodash 1.0.0", "fixedIn": "1.0.1",
			"file": "package.json", "resource": "", "description": "", "howToFix": ""}
		for k, v := range more {
			want[k] = v
		}
		webhookTestWant(t, fp, x.m.postTicket(fp, webhookTestAsk), 200)
		if got := webhookTestSent(x, fp, fp); jsonOf(got) != jsonOf(want) {
			t.Errorf("%s: data %s, want %s", fp, jsonOf(got), jsonOf(want))
		}
	}
}

func TestWh5WhoMaySend(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1")
	for role, want := range map[string]int{"viewer": 403, "developer": 403, "none": 404} {
		u, _ := x.admin.addUser(role+"@example.com", role)
		u.wantCode(role, "POST", x.m.findingPath("1")+"/ticket", webhookTestAsk, want)
	}
	x.tr.wantCalls("refused", "")
	x.m.wantTicket("refused", "1", "null")
	x.m.wantTargets("refused", "1", "webhook")
	x.m.ignoreFor("1", 0)
	webhookTestWant(t, "an ignored issue", x.m.postTicket("1", webhookTestAsk), 409)
	x.tr.wantCalls("an ignored issue", "")
}

// TestWh5RealConnection uses the client of the server, to see what is on the wire.
func TestWh5RealConnection(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	var conns atomic.Int32
	calls := make(chan trackerCall, 10)
	handle := func(w http.ResponseWriter) { io.WriteString(w, webhookTestReply) }
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls <- trackerCall{r.Method, "https://" + r.Host + r.RequestURI, string(body), r.Header}
		handle(w)
	}))
	ts.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	site := ts.URL + "/in/a%20b?key=K1"

	var log syncBuffer
	x := webhookTestBare(t, webhookTestLogTo(&log), "ok", "hangs up", "breaks off", "redirect", "private", "closed", "no name")
	webhookTestSetUp(x, "site", site)
	x = x.dial()
	send := func(fp string, requests, code int, ticket string) {
		t.Helper()
		webhookTestWant(t, fp, x.m.postTicket(fp, webhookTestAsk), code)
		x.m.wantTicket(fp, fp, ticket)
		if len(calls) != requests {
			t.Errorf("%s: %d requests, want %d", fp, len(calls), requests)
		}
		for len(calls) > 0 {
			webhookTestCheck(t, fp, <-calls, site, webhookTestID("https://ward.example", x.m.findingID(fp)))
		}
	}
	send("ok", 1, 200, webhookTestDone)

	// Example 9: the webhook got the request, and then hung up.
	handle = func(w http.ResponseWriter) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}
	send("hangs up", 1, 502, webhookTestUnknown)
	// Example 7: it said yes, and the rest of the answer is missing.
	handle = func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", "1000")
		io.WriteString(w, webhookTestReply)
	}
	send("breaks off", 1, 200, webhookTestNoLink)
	handle = func(w http.ResponseWriter) {
		w.Header().Set("Location", site)
		w.WriteHeader(307)
	}
	send("redirect", 1, 502, "null")

	// Example 9b: there is no connection. The address was stored while it was allowed.
	os.Unsetenv("WARDORI_ALLOW_PRIVATE_TICKETS")
	x = x.dial()
	before := conns.Load()
	send("private", 0, 502, "null")
	if n := conns.Load() - before; n != 0 {
		t.Errorf("%d connections to a private address", n)
	}
	os.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	x = x.dial()
	ts.Close()
	send("closed", 0, 502, "null")
	resolveWith(t, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no name server in this test")
	})
	webhookTestSetUp(x)
	send("no name", 0, 502, "null")
	webhookTestNoAddress(t, "the log", log.String())
}

func TestWh6AnswerWithLink(t *testing.T) {
	t.Parallel()
	var fps []string
	for i := range webhookTestGoodLinks {
		fps = append(fps, fmt.Sprint(i))
	}
	x := webhookTestNew(t, append(fps, "201", "202", "299")...)
	for i, link := range webhookTestGoodLinks {
		fp, when := fmt.Sprint(i), fmt.Sprintf("answer with %.80s", link.in)
		x.tr.on(onlyFor(onCreate, 200, jsonOf(map[string]any{"ok": true, "url": link.in})))
		a := x.m.postTicket(fp, webhookTestAsk)
		webhookTestWant(t, when, a, 200)
		want := "webhook done " + link.want + " by m@example.com"
		if got := ticketText(json.RawMessage(a.body)); a.code == 200 && got != want {
			t.Errorf("%s: %s, want %s", when, got, want)
		}
		x.m.wantTicket(when, fp, want)
		x.m.wantTargets(when, fp, "")
		x.admin.wantRecorded(when, fp, "m@example.com "+link.want) // example 18
	}
	for _, code := range []int{201, 202, 299} {
		fp := fmt.Sprint(code)
		x.tr.on(onlyFor(onCreate, code, webhookTestReply))
		webhookTestWant(t, fp, x.m.postTicket(fp, webhookTestAsk), 200)
		x.m.wantTicket(fp, fp, webhookTestDone)
	}
	x.wantCount(len(fps)+3, "tickets WHERE target = 'webhook' AND base = $1", webhookTestProject)
}

func TestWh7AnswerWithoutLink(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := webhookTestBare(t, webhookTestLogTo(&log), "1", "recorded", "no project")
	webhookTestSetUp(x)
	warnings := func() int { return strings.Count(log.String(), "level=WARN") }
	accepted := func(when, fp, base string, reply func(*http.Request) (*http.Response, error)) {
		t.Helper()
		x.tr.on(reply)
		a := x.m.postTicket(fp, webhookTestAsk)
		webhookTestWant(t, when, a, 200)
		if a.code == 200 {
			if got := ticketText(json.RawMessage(a.body)); got != webhookTestNoLink {
				t.Errorf("%s: %s, want %s", when, got, webhookTestNoLink)
			}
			webhookTestBase(t, when, []byte(a.body), base)
		}
		x.m.wantTicket(when, fp, webhookTestNoLink)
		if strings.Contains(a.body, webhookTestMark) {
			t.Errorf("%s: the answer has the link: %s", when, a.body)
		}
	}
	for _, code := range []int{200, 201, 202, 204, 299} {
		accepted(fmt.Sprint(code), "1", webhookTestProject, onlyFor(onCreate, code, ""))
		x.try("DELETE FROM tickets")
	}
	for _, body := range []string{"ok", "<html>", "[]", "null", "{}", `"` + webhookTestLink + `"`, `{"url":null}`, `{"url":""}`, `{"url":5}`, `{"url":["` + webhookTestLink + `"]}`, `{"link":"` + webhookTestLink + `"}`,
		strings.TrimSuffix(webhookTestReply, "}"), `{"url":"` + webhookTestLink + `","pad":"` + strings.Repeat("x", 3<<19) + `"}`} {
		accepted(fmt.Sprintf("answer %.80q", body), "1", webhookTestProject, onlyFor(onCreate, 200, body))
		x.try("DELETE FROM tickets")
	}
	accepted("an answer that breaks off", "1", webhookTestProject, func(*http.Request) (*http.Response, error) { return webhookTestBroken(nil, 200), nil })
	x.try("DELETE FROM tickets")
	for _, link := range webhookTestBadLinks {
		when, before := fmt.Sprintf("answer with %.80q", link), warnings()
		accepted(when, "1", webhookTestProject, onlyFor(onCreate, 200, jsonOf(map[string]string{"url": link})))
		if warnings() == before {
			t.Errorf("%s: no warning in the log", when)
		}
		x.try("DELETE FROM tickets")
	}

	// Example 18: the history does not have the address.
	accepted("recorded", "recorded", webhookTestProject, onlyFor(onCreate, 200, ""))
	x.admin.wantRecorded("recorded", "recorded", "m@example.com webhook")

	webhookTestAdmin(t, "no project", x.admin.ask("PUT", webhookTestPath, webhookTestSettings("project", "")), 200)
	before := warnings()
	accepted("no project", "no project", "", onlyFor(onCreate, 200, `{"url":"`+webhookTestProject+webhookTestMark+`"}`))
	if warnings() == before {
		t.Error("no project: no warning in the log")
	}
	x.admin.wantRecorded("no project", "no project", "m@example.com webhook")
	if strings.Contains(log.String(), webhookTestMark) {
		t.Error("the log has a link that was not used")
	}
	webhookTestNoAddress(t, "the log", log.String())
}

// TestWh7LateAnswer has an answer without a link that comes after somebody else has changed the ticket.
func TestWh7LateAnswer(t *testing.T) {
	t.Parallel()
	const pasted = webhookTestProject + "pasted"
	for name, tc := range map[string]struct {
		change func(*ticketTest) httpAnswer
		want   string
		code   int // of the late request, 0 for any but a failure of the server
	}{
		"the link was pasted": {func(x *ticketTest) httpAnswer { return x.admin.putTicket("1", pasted) }, "webhook done " + pasted + " by m@example.com", 200},
		"sent again":          {func(x *ticketTest) httpAnswer { return x.admin.postTicket("1", webhookTestRetry) }, "webhook done " + webhookTestLink + " by a@example.com", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := webhookTestNew(t, "1")
			arrived, gate := make(chan struct{}, 1), make(chan struct{})
			first := true // the requests come one after the other
			x.tr.on(func(*http.Request) (*http.Response, error) {
				if !first {
					return nil, nil
				}
				first = false
				arrived <- struct{}{}
				<-gate
				return answerWith(200, ""), nil
			})
			path, done := x.m.findingPath("1")+"/ticket", make(chan httpAnswer, 1)
			go func() { done <- x.m.ask("POST", path, webhookTestAsk) }()
			select {
			case <-arrived:
			case a := <-done:
				t.Fatalf("POST: status %d before any request to the webhook: %s", a.code, a.body)
			}
			webhookTestWantBase(x.m, "being sent", "1", "") // example 19
			x.try("UPDATE tickets SET created_at = now() - interval '6 minutes'")
			x.s.maintain(t.Context())
			x.m.wantTicket("maintain", "1", webhookTestUnknown)
			webhookTestWant(t, name, tc.change(x), 200)
			x.m.wantTicket(name, "1", tc.want)
			close(gate)
			if a := <-done; a.code == 500 || a.code == 0 || tc.code != 0 && a.code != tc.code {
				t.Errorf("the late request: status %d %s, want %d", a.code, a.body, tc.code)
			}
			x.m.wantTicket("late answer", "1", tc.want)
		})
	}
}

func TestWh8Refused(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1")
	for _, code := range []int{301, 302, 303, 307, 308, 400, 401, 403, 404, 409, 410, 422, 429} {
		when := fmt.Sprintf("the webhook answers %d", code)
		if x.tr.on(onlyFor(onCreate, code, webhookTestReply)); code/100 == 3 {
			x.tr.on(webhookTestRedirect(code))
		}
		webhookTestWant(t, when, x.m.postTicket("1", webhookTestAsk), 502, "the webhook", fmt.Sprint(code))
		x.tr.wantCalls(when, "POST")
		x.m.wantTicket(when, "1", "null")
		x.m.wantTargets(when, "1", "webhook")
	}
	x.tr.on(func(*http.Request) (*http.Response, error) { return webhookTestBroken(nil, 400), nil })
	webhookTestWant(t, "400 that breaks off", x.m.postTicket("1", webhookTestAsk), 502, "the webhook", "400")
	x.m.wantTicket("400 that breaks off", "1", "null")
	x.admin.wantRecorded("refused", "1")
	x.tr.on(nil)
	webhookTestWant(t, "the webhook is well again", x.m.postTicket("1", webhookTestAsk), 200)
}

func TestWh9NobodyKnows(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1")
	replies := map[string]func(*http.Request) (*http.Response, error){"connection lost": failFor(onCreate)}
	for _, code := range []int{500, 502, 503, 504} {
		replies[fmt.Sprint(code)] = onlyFor(onCreate, code, webhookTestReply)
	}
	for when, reply := range replies {
		x.tr.on(reply)
		x.tr.take()
		webhookTestWant(t, when, x.m.postTicket("1", webhookTestAsk), 502, "the webhook")
		x.tr.wantCalls(when, "POST")
		x.m.wantTicket(when, "1", webhookTestUnknown)
		x.m.wantTargets(when, "1", "webhook")
		x.tr.on(nil)
		webhookTestWant(t, when+", then an ordinary POST", x.m.postTicket("1", webhookTestAsk), 409)
		x.tr.wantCalls(when+", then an ordinary POST", "")
		x.try("DELETE FROM tickets")
	}
	x.admin.wantRecorded("nobody knows", "1")
}

// TestWh9Timeout waits for the real limit of 20 seconds.
func TestWh9Timeout(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	x := webhookTestBare(t, webhookTestLogTo(&log), "silent", "accepted", "refused")
	webhookTestSetUp(x)
	paths, ids := map[string]string{}, map[string]string{}
	for _, fp := range []string{"silent", "accepted", "refused"} {
		paths[fp] = x.m.findingPath(fp) + "/ticket"
		ids[webhookTestID("https://ward.example", x.m.findingID(fp))] = fp
	}
	x.tr.on(func(r *http.Request) (*http.Response, error) {
		switch ids[r.Header.Get("webhook-id")] {
		case "accepted": // the status comes, and the rest never does
			return webhookTestBroken(r.Context(), 200), nil
		case "refused":
			return webhookTestBroken(r.Context(), 400), nil
		}
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(40 * time.Second):
			return nil, errors.New("the client did not give up")
		}
	})
	type ended struct {
		fp   string
		a    httpAnswer
		took time.Duration
	}
	start, done := time.Now(), make(chan ended, len(paths))
	for fp, path := range paths {
		go func() {
			a := x.m.ask("POST", path, webhookTestAsk)
			done <- ended{fp, a, time.Since(start)}
		}()
	}
	codes := map[string]int{"silent": 502, "accepted": 200, "refused": 502}
	for range paths {
		e := <-done
		webhookTestWant(t, e.fp, e.a, codes[e.fp])
		if e.took > 30*time.Second || e.fp == "silent" && e.took < 15*time.Second {
			t.Errorf("%s: answered after %s, want about 20 seconds", e.fp, e.took)
		}
	}
	x.m.wantTicket("timeout", "silent", webhookTestUnknown)
	x.m.wantTicket("timeout", "accepted", webhookTestNoLink)
	x.m.wantTicket("timeout", "refused", "null")
	webhookTestNoAddress(t, "the log", log.String())
}

func TestWh9bNoConnection(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1")
	x.tr.noConnection(onCreate)
	webhookTestWant(t, "no connection", x.m.postTicket("1", webhookTestAsk), 502, "the webhook")
	x.tr.wantCalls("no connection", "POST")
	x.m.wantTicket("no connection", "1", "null")
	x.m.wantTargets("no connection", "1", "webhook")
	x.admin.wantRecorded("no connection", "1")
	x.tr.on(nil)
	webhookTestWant(t, "connected again", x.m.postTicket("1", webhookTestAsk), 200)
}

// ---- 10 to 13: after an unknown result, or without a link

// webhookTestTwice asks for a ticket twice, and checks that the receiver can tell that it is the same.
func webhookTestTwice(x *ticketTest, fp string, first func(*http.Request) (*http.Response, error), code int, ticket string) {
	x.Helper()
	x.tr.on(first)
	x.tr.take()
	webhookTestWant(x.T, "the first time", x.m.postTicket(fp, webhookTestAsk), code)
	x.m.wantTicket("the first time", fp, ticket)
	calls := x.tr.take()
	time.Sleep(1100 * time.Millisecond) // the timestamp has whole seconds
	x.tr.on(nil)
	webhookTestWant(x.T, "again", x.admin.postTicket(fp, webhookTestRetry), 200)
	x.m.wantTicket("again", fp, "webhook done "+webhookTestLink+" by a@example.com")
	calls = append(calls, x.tr.take()...)
	if len(calls) != 2 {
		x.Errorf("%d requests, want 2", len(calls))
		return
	}
	id := webhookTestID("https://ward.example", x.m.findingID(fp))
	for i, c := range calls {
		webhookTestCheck(x.T, fmt.Sprintf("request %d", i+1), c, webhookTestSite, id)
	}
	for _, name := range []string{"webhook-timestamp", "webhook-signature"} {
		if a, b := calls[0].header.Get(name), calls[1].header.Get(name); a == b {
			x.Errorf("both requests have the %s %q, want a new one", name, a)
		}
	}
	if audits := x.admin.ticketAudits(fp); len(audits) == 0 || !strings.Contains(audits[0], webhookTestLink) || !strings.Contains(audits[0], "retry") {
		x.Errorf("audit %q, want the newest with the link and the word retry", audits)
	}
}

func TestWh10SendAgain(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1", "2")
	webhookTestTwice(x, "1", failFor(onCreate), 502, webhookTestUnknown)

	// Another installation has the same numbers, but other ids.
	y := webhookTestAgain(x, func(c *Config) { c.PublicURL = "https://other.example" })
	webhookTestWant(t, "another installation", y.m.postTicket("2", webhookTestAsk), 200)
	for _, c := range y.tr.wantCalls("another installation", "POST") {
		webhookTestCheck(t, "another installation", c, webhookTestSite, webhookTestID("https://other.example", y.m.findingID("2")))
	}
}

func TestWh11PasteLink(t *testing.T) {
	t.Parallel()
	fps := []string{"bad", "moved"}
	for i := range webhookTestGoodLinks {
		fps = append(fps, fmt.Sprint(i))
	}
	x := webhookTestNew(t, fps...)
	for i, link := range webhookTestGoodLinks {
		fp, when := fmt.Sprint(i), fmt.Sprintf("PUT %.80s", link.in)
		x.unknown(fp, "webhook")
		a := x.admin.putTicket(fp, link.in)
		webhookTestWant(t, when, a, 200)
		if a.code == 200 {
			webhookTestBase(t, when, []byte(a.body), "")
		}
		x.m.wantTicket(when, fp, "webhook done "+link.want+" by m@example.com")
		x.m.wantTargets(when, fp, "")
		x.admin.wantRecorded(when, fp, "a@example.com "+link.want)
	}
	webhookTestWant(t, "PUT again", x.m.putTicket("0", webhookTestProject+"2"), 409)

	x.unknown("bad", "webhook")
	for _, link := range append([]string{""}, webhookTestBadLinks...) {
		webhookTestWant(t, fmt.Sprintf("PUT %.80q", link), x.m.putTicket("bad", link), 400)
	}
	x.m.wantTicket("refused", "bad", webhookTestUnknown)
	x.admin.wantRecorded("refused", "bad")

	// What counts is the attempt, not the settings of today.
	x.unknown("moved", "webhook")
	webhookTestAdmin(t, "another project", x.admin.ask("PUT", webhookTestPath, webhookTestSettings("project", "https://tickets.example.com/")), 200)
	webhookTestWant(t, "a link of the new project", x.m.putTicket("moved", "https://tickets.example.com/1"), 400)
	webhookTestWant(t, "a link of the old project", x.m.putTicket("moved", webhookTestLink), 200)
}

func TestWh12UnknownWithoutProject(t *testing.T) {
	t.Parallel()
	x := webhookTestBare(t, nil, "1")
	webhookTestSetUp(x, "project", "")
	x.unknown("1", "webhook")
	webhookTestWantBase(x.m, "unknown", "1", "")
	webhookTestWant(t, "PUT", x.m.putTicket("1", webhookTestLink), 409)
	webhookTestAdmin(t, "a project afterwards", x.admin.ask("PUT", webhookTestPath, webhookTestSettings()), 200)
	webhookTestWant(t, "PUT with a project afterwards", x.m.putTicket("1", webhookTestLink), 409)
	x.m.wantTicket("refused", "1", webhookTestUnknown)
	webhookTestWant(t, "retry", x.m.postTicket("1", webhookTestRetry), 200)
	x.m.wantTicket("retry", "1", webhookTestDone)
}

func TestWh13DoneWithoutLink(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1")
	x.tr.on(onlyFor(onCreate, 200, ""))
	webhookTestWant(t, "POST", x.m.postTicket("1", webhookTestAsk), 200)
	x.m.wantTicket("sent", "1", webhookTestNoLink)
	x.tr.take()
	a := x.m.postTicket("1", webhookTestAsk)
	webhookTestWant(t, "POST again", a, 409, "webhook")
	if msg := strings.TrimRight(a.message(), " ."); strings.HasSuffix(msg, ":") || strings.Contains(msg, ": ;") {
		t.Errorf("POST again: error %q ends in a colon without a link", a.message())
	}
	x.tr.wantCalls("POST again", "")
	x.m.wantTicket("refused", "1", webhookTestNoLink)
}

func TestWh13bSendAgain(t *testing.T) {
	t.Parallel()
	x := webhookTestAll(t, "1", "jira", "closed")
	v, _ := x.admin.addUser("v@example.com", "viewer")
	empty := onlyFor(onCreate, 200, "")
	for _, fp := range []string{"jira", "closed"} {
		x.tr.on(empty)
		webhookTestWant(t, fp, x.m.postTicket(fp, webhookTestAsk), 200)
		x.m.wantTargets("sent", fp, "jira github gitlab redmine webhook")
		v.wantTargets("sent, for a viewer", fp, "")
	}
	webhookTestTwice(x, "1", empty, 200, webhookTestNoLink)
	x.m.wantTargets("sent again", "1", "")

	x.tr.on(nil)
	webhookTestWant(t, "to Jira", x.m.postTicket("jira", `{"target":"jira","retry":true}`), 200)
	x.m.wantTicket("to Jira", "jira", "jira done "+jiraOne+" by m@example.com")

	x.m.ignoreFor("closed", 0)
	x.tr.take()
	x.m.wantTargets("ignored", "closed", "")
	webhookTestWant(t, "ignored", x.m.postTicket("closed", webhookTestRetry), 409)
	x.tr.wantCalls("ignored", "")
	x.m.wantTicket("ignored", "closed", webhookTestNoLink)
}

func TestWh13cPasteLink(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1", "none")
	x.tr.on(onlyFor(onCreate, 200, ""))
	webhookTestWant(t, "POST", x.m.postTicket("1", webhookTestAsk), 200)
	webhookTestWantBase(x.m, "sent", "1", webhookTestProject)
	webhookTestWant(t, "a link elsewhere", x.m.putTicket("1", "https://other.example.com/1"), 400)
	x.m.wantTicket("refused", "1", webhookTestNoLink)
	webhookTestWant(t, "PUT", x.admin.putTicket("1", webhookTestLink), 200)
	x.m.wantTicket("pasted", "1", webhookTestDone)
	x.m.wantTargets("pasted", "1", "")
	webhookTestWantBase(x.m, "pasted", "1", "")
	x.admin.wantRecorded("pasted", "1", "a@example.com "+webhookTestLink, "m@example.com webhook")

	webhookTestAdmin(t, "no project", x.admin.ask("PUT", webhookTestPath, webhookTestSettings("project", "")), 200)
	webhookTestWant(t, "POST without a project", x.m.postTicket("none", webhookTestAsk), 200)
	webhookTestWantBase(x.m, "sent without a project", "none", "")
	webhookTestAdmin(t, "a project afterwards", x.admin.ask("PUT", webhookTestPath, webhookTestSettings()), 200)
	webhookTestWant(t, "PUT without a project", x.m.putTicket("none", webhookTestLink), 409)
	x.m.wantTicket("refused", "none", webhookTestNoLink)
	x.admin.wantRecorded("refused", "none", "m@example.com webhook")
}

func TestWh13dDoneWithLink(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1")
	webhookTestWant(t, "POST", x.m.postTicket("1", webhookTestAsk), 200)
	x.tr.take()
	webhookTestWant(t, "retry", x.m.postTicket("1", webhookTestRetry), 409, webhookTestLink)
	webhookTestWant(t, "PUT", x.m.putTicket("1", webhookTestProject+"2"), 409)
	x.tr.wantCalls("refused", "")
	x.m.wantTicket("refused", "1", webhookTestDone)
	x.m.wantTargets("refused", "1", "")
}

// ---- 14: what is sent

func TestWh14Text(t *testing.T) {
	t.Parallel()
	const (
		secret = "hunter2-SECRETMARK"
		evil   = "<b>x</b> &lt; <img src=http://e> @all ![x](http://e) \"q\" \\ é\n\nline\x07 two\x1b[31m\x7f\u0085 end\r\nlast"
		clean  = "<b>x</b> &lt; <img src=http://e> @all ![x](http://e) \"q\" \\ é\n\nline two[31m end\nlast"
	)
	x := webhookTestNew(t)
	hidden := secretFinding("secret", "generic-api-key", "Found "+secret)
	hidden.Severity, hidden.Description, hidden.Remediation = model.High, "The value is "+secret, "Rotate "+secret
	hidden.Location = model.Location{File: "config/settings.py", StartLine: 7, Snippet: "KEY = '" + secret + "'"}
	text, long, fits := finding("text"), finding("long"), finding("fits")
	text.Title, text.Description, text.Remediation, text.Location.Snippet = "<i>@all</i>\x07 #1", evil, evil, "SNIPPETMARK"
	long.Title, long.Description, long.Remediation = strings.Repeat("é", 400), strings.Repeat("x", 50_000), strings.Repeat("y", 50_000)
	fits.Description, fits.Remediation = strings.Repeat("x", 9_900), strings.Repeat("y", 4_900)
	over := finding("over")
	over.Description, over.Remediation = strings.Repeat("é", 10_001), strings.Repeat("é", 5_001)
	r := testReport(hidden, text, long, fits, over)
	r.Scanners[0].Kinds = append(r.Scanners[0].Kinds, model.KindSecret)
	x.tok.push(r)
	x.m.do("PATCH", x.m.findingPath("text"), map[string]any{"status": "ignored", "reason": "REASONMARK", "until": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)}, 200, nil)
	x.expire("text")

	data := map[string]map[string]any{}
	for _, fp := range []string{"secret", "text", "long", "fits", "over"} {
		webhookTestWant(t, fp, x.m.postTicket(fp, webhookTestAsk), 200)
		data[fp] = webhookTestSent(x, fp, fp)
		all := jsonOf(data[fp])
		for _, w := range []string{"SECRETMARK", "The value is", "Rotate", "SNIPPETMARK", "REASONMARK", "@example.com"} {
			if strings.Contains(all, w) {
				t.Errorf("%s: %q was sent: %.500s", fp, w, all)
			}
		}
		for name, v := range data[fp] {
			if s, ok := v.(string); ok && strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }) {
				t.Errorf("%s: control characters in %s: %.300q", fp, name, s)
			}
		}
	}
	for name, want := range map[string]any{"title": "[High] Hard-coded secret: generic api key", "kind": "secret", "rule": "generic-api-key", "file": "config/settings.py:7"} {
		if got := data["secret"][name]; got != want {
			t.Errorf("secret: %s is %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]any{"title": "[High] <i>@all</i> #1", "description": clean, "howToFix": clean} {
		if got := data["text"][name]; got != want {
			t.Errorf("text: %s is %q, want %q", name, got, want)
		}
	}
	for name, limit := range map[string]int{"title": 250, "description": 10_000, "howToFix": 5_000} {
		for _, fp := range []string{"long", "over"} {
			s, _ := data[fp][name].(string)
			if n := utf8.RuneCountInString(s); n > limit || name != "title" && n < limit*9/10 {
				t.Errorf("%s: %s of %d characters, want almost %d", fp, name, n, limit)
			}
		}
	}
	if data["fits"]["description"] != fits.Description || data["fits"]["howToFix"] != fits.Remediation {
		t.Error("fits: a text below the limit was changed")
	}
}

// ---- 15 to 17, 19: who can use it

func TestWh15AllTargets(t *testing.T) {
	t.Parallel()
	x := webhookTestAll(t, "1")
	v, _ := x.admin.addUser("v@example.com", "viewer")
	x.m.wantTargets("all", "1", "jira github gitlab redmine webhook")
	v.wantTargets("viewer", "1", "")
	x.admin.prepare("DELETE", redmineTestPath, nil)
	x.m.wantTargets("without Redmine", "1", "jira github gitlab webhook")
	x.admin.prepare("DELETE", webhookTestPath, nil)
	x.m.wantTargets("without the webhook", "1", "jira github gitlab")
	x.tr.wantCalls("no ticket was asked for", "")
}

func TestWh16Upgrade(t *testing.T) {
	t.Parallel()
	// The settings as a server with the same key stored them.
	old := redmineTestNew(t, "1")
	old.setUpGitLab()
	org := orgID(old.env, "acme")
	tokens := map[string][]byte{}
	for _, target := range []string{"gitlab", "redmine"} {
		var token []byte
		old.value(&token, "SELECT token FROM tracker_config WHERE target = $1", target)
		tokens[target] = token
	}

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
		if name < "migrations/012" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (id, name) OVERRIDING SYSTEM VALUE VALUES ($1, 'acme')", org)
	exec(`INSERT INTO org_settings (org_id, flags) SELECT id, '{"tickets":true}' FROM orgs`)
	exec("INSERT INTO tracker_config (org_id, target, site, project, token) VALUES ($1, 'gitlab', $2, $3, $4)", org, gitlabSite, gitlabProject, tokens["gitlab"])
	exec("INSERT INTO tracker_config (org_id, target, site, project, token) VALUES ($1, 'redmine', $2, $3, $4)", org, redmineTestSite, redmineTestProject, tokens["redmine"])
	exec("INSERT INTO projects (org_id, name, repo_url, repo_key) SELECT id, 'app', $1, 'github.com/acme/app' FROM orgs", testRepo)
	exec(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status)
		SELECT org_id, id, fp, 'sca', 'high', 1, 1, 'unknown', false, false, '', jsonb_build_object('fingerprint', fp, 'title', 'Bug', 'severity', 'high'), 'open'
		FROM projects, unnest(ARRAY['jira', 'github', 'gitlab', 'redmine', 'lost', 'new', 'newer']) fp`)
	links := map[string]string{"jira": jiraOne, "github": githubOne, "gitlab": gitlabIssue(1), "redmine": redmineTestIssue(1)}
	for _, row := range [][]string{
		{"jira", "jira", "done", testJiraSite + "/browse/"}, {"github", "github", "done", testRepo + "/issues/"},
		{"gitlab", "gitlab", "done", gitlabBase}, {"redmine", "redmine", "done", redmineTestSite + "/issues/"}, {"lost", "redmine", "unknown", redmineTestSite + "/issues/"},
	} {
		exec(`INSERT INTO tickets (finding_id, org_id, target, status, base, url, created_by, created_at)
			SELECT id, org_id, $2, $3, $4, $5, 'old@example.com', '2026-01-02T03:04:05Z' FROM findings WHERE fingerprint = $1`, row[0], row[1], row[2], row[3], links[row[0]])
	}
	stored := func() (out string) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT (SELECT string_agg(concat_ws(' ', id, finding_id, org_id, target, status, base, url, created_by, created_at), E'\n' ORDER BY id) FROM tickets)
			|| E'\n' || (SELECT string_agg(concat_ws(' ', org_id, target, site, project, token), E'\n' ORDER BY target) FROM tracker_config)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := stored()

	x := webhookTestUse(&ticketTest{env: startEnv(t, dsn, ticketConfig), tr: &fakeTracker{t: t}})
	c := x.login("acme", "a@example.com", "admin")
	if after := stored(); after != before {
		t.Errorf("after the upgrade:\n%s\nwant:\n%s", after, before)
	}
	for target, link := range links {
		c.wantTicket("upgraded", target, target+" done "+link+" by old@example.com")
	}
	c.wantTicket("upgraded", "lost", "redmine unknown - by old@example.com")
	c.wantGitLab("upgraded", gitlabState(true, true))
	redmineTestWantStored(c, "upgraded", redmineTestState(true, true))
	redmineTestWant(t, "Redmine with the settings from before", c.postTicket("new", redmineTestAsk), 200)
	redmineTestWant(t, "pasting the link of an old ticket", c.putTicket("lost", redmineTestIssue(9)), 200)
	webhookTestWantStored(c, "upgraded", webhookTestState(false, true))
	webhookTestAdmin(t, "setting up the webhook after the upgrade", c.ask("PUT", webhookTestPath, webhookTestSettings()), 200)
	webhookTestWant(t, "a ticket for the webhook after the upgrade", c.postTicket("newer", webhookTestAsk), 200)
}

func TestWh17TurnedOff(t *testing.T) {
	t.Parallel()
	x := webhookTestBare(t, nil, "1")
	webhookTestAdmin(t, "PUT while turned off", x.admin.ask("PUT", webhookTestPath, webhookTestSettings()), 200)
	webhookTestWantStored(x.admin, "turned off", webhookTestState(true, true))
	webhookTestWant(t, "POST while turned off", x.m.postTicket("1", webhookTestAsk), 409, turnedOff)
	x.m.wantTargets("turned off", "1", "")
	x.tr.wantCalls("turned off", "")
	webhookTestAdmin(t, "DELETE while turned off", x.admin.ask("DELETE", webhookTestPath, nil), 204)
}

func TestWh17NotUsable(t *testing.T) {
	t.Parallel()
	x := webhookTestBare(t, nil, "1")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	refused := func(when string, x *ticketTest, words ...string) {
		t.Helper()
		webhookTestWant(t, when, x.m.postTicket("1", webhookTestAsk), 409, words...)
		x.m.wantTicket(when, "1", "null")
		x.tr.wantCalls(when, "")
	}
	noKey := func(c *Config) { c.SecretKey = "" }
	refused("not set up", x, "the webhook")
	x.m.wantTargets("not set up", "1", "")

	y := webhookTestAgain(x, noKey)
	webhookTestWantStored(y.admin, "not set up, without a key", webhookTestState(false, false))
	webhookTestAdmin(t, "PUT without a key", y.admin.ask("PUT", webhookTestPath, webhookTestSettings()), 409, "WARDORI_SECRET_KEY")
	webhookTestWantStored(y.admin, "refused", webhookTestState(false, false))

	webhookTestSetUp(x)
	y = webhookTestAgain(x, noKey)
	webhookTestWantStored(y.admin, "the key was removed", webhookTestState(true, false))
	y.m.wantTargets("the key was removed", "1", "")
	refused("the key was removed", y, "WARDORI_SECRET_KEY")

	y = webhookTestAgain(x, func(c *Config) { c.SecretKey = otherKey })
	refused("the key was changed", y, "token")
	webhookTestAdmin(t, "PUT without the token after the key was changed", y.admin.ask("PUT", webhookTestPath, webhookTestSettings("token", nil, "project", "")), 400, "token")
	webhookTestWantStored(x.admin, "refused", webhookTestState(true, true))
	webhookTestWant(t, "with the right key", x.m.postTicket("1", webhookTestAsk), 200)
}

func TestWh17Organisations(t *testing.T) {
	t.Parallel()
	x := webhookTestNew(t, "1", "2")
	b := x.login("beta", "b@example.com", "admin")
	b.prepare("PATCH", "/api/features", `{"tickets":true}`)
	b.newProject("theirs", testRepo)
	b.newToken().push(reportOf("theirs", finding("b1")))

	webhookTestWantStored(b, "set up by another organisation", webhookTestState(false, true))
	b.wantTargets("other organisation", "b1", "")
	webhookTestWant(t, "the webhook of another organisation", b.postTicket("b1", webhookTestAsk), 409)
	b.wantTicket("refused", "b1", "null")
	webhookTestWant(t, "a finding of another organisation", b.ask("POST", x.admin.findingPath("1")+"/ticket", webhookTestAsk), 404)
	webhookTestAdmin(t, "deleting what is not there", b.ask("DELETE", webhookTestPath, nil), 404)
	webhookTestWantStored(x.admin, "not changed", webhookTestState(true, true))

	// A row copied to another organisation is of no use there.
	x.try("INSERT INTO tracker_config (org_id, target, site, project, token) SELECT $1, target, site, project, token FROM tracker_config", orgID(x.env, "beta"))
	webhookTestWant(t, "with the copied token of another organisation", b.postTicket("b1", webhookTestAsk), 409)
	x.tr.wantCalls("other organisation", "")
	webhookTestWant(t, "the organisation that set it up", x.m.postTicket("1", webhookTestAsk), 200)
	x.tr.take()

	// The token belongs to its address.
	x.try("UPDATE tracker_config SET site = 'https://h.example.com/hook'")
	webhookTestWant(t, "after the site was changed in the database", x.m.postTicket("2", webhookTestAsk), 409)
	x.tr.wantCalls("after the site was changed in the database", "")
}

func TestWh19LinkBase(t *testing.T) {
	t.Parallel()
	x := webhookTestAll(t, "jira", "github", "gitlab", "redmine", "webhook", "creating")
	for _, tc := range []struct{ target, base, link string }{
		{"jira", testJiraSite + "/browse/", jiraOne}, {"github", testRepo + "/issues/", githubOne}, {"gitlab", gitlabBase, gitlabIssue(1)},
		{"redmine", redmineTestSite + "/issues/", redmineTestIssue(1)}, {"webhook", webhookTestProject, webhookTestLink},
	} {
		x.unknown(tc.target, tc.target)
		webhookTestWantBase(x.m, tc.target+" unknown", tc.target, tc.base)
		a := x.m.putTicket(tc.target, tc.link)
		a.want(t, "PUT for "+tc.target, 200)
		webhookTestBase(t, "PUT for "+tc.target, []byte(a.body), "")
		webhookTestWantBase(x.m, tc.target+" done", tc.target, "")
	}
	p := x.begin(x.m, "creating", webhookTestAsk, onCreate)
	webhookTestWantBase(x.m, "creating", "creating", "")
	a := p.wait()
	webhookTestWant(t, "POST", a, 200)
	webhookTestBase(t, "POST", []byte(a.body), "")
}

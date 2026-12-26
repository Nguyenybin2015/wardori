package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const password = "correct horse battery"

func TestMain(m *testing.M) {
	bcryptCost = bcrypt.MinCost
	os.Setenv("WARDORI_ALLOW_PRIVATE_SSO", "1")   // the fake provider is on localhost
	os.Setenv("WARDORI_ALLOW_PRIVATE_SLACK", "1") // the fake Slack endpoint is on localhost
	os.Exit(m.Run())
}

type env struct {
	*testing.T
	s  *server
	ts *httptest.Server
	db string
}

var dbCounter atomic.Int64

// newDB creates an empty database and returns its URL.
func newDB(t *testing.T) string {
	base := os.Getenv("WARDORI_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("WARDORI_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("wdr_%d_%d", time.Now().UnixNano(), dbCounter.Add(1))
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		admin.Close(ctx)
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// newEnv starts a server on a database of its own.
func newEnv(t *testing.T, change func(*Config)) *env { return startEnv(t, newDB(t), change) }

func startEnv(t *testing.T, db string, change func(*Config)) *env {
	cfg := Config{DatabaseURL: db, PublicURL: "https://ward.example/", Logger: slog.New(slog.NewTextHandler(t.Output(), nil))}
	if change != nil {
		change(&cfg)
	}
	s, err := newServer(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.handler())
	t.Cleanup(func() {
		ts.Close()
		s.notify.Wait()
		s.close()
	})
	return &env{t, s, ts, db}
}

func (e *env) sql(q string, args ...any) {
	e.Helper()
	if _, err := e.s.db.exec(context.Background(), q, args...); err != nil {
		e.Fatal(err)
	}
}

type client struct {
	*env
	cookie, bearer string
	noCSRF         bool
	from           string // X-Forwarded-For
	device         string
}

// do sends a request, checks the status code and decodes the response into out.
func (c *client) do(method, path string, in any, want int, out any) *http.Response {
	c.Helper()
	var body io.Reader
	switch v := in.(type) {
	case nil:
	case string:
		body = strings.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			c.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.ts.URL+path, body)
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	if c.from != "" {
		req.Header.Set("X-Forwarded-For", c.from)
	}
	if c.device != "" {
		req.AddCookie(&http.Cookie{Name: deviceCookie, Value: c.device})
	}
	if !c.noCSRF && c.bearer == "" {
		req.Header.Set("X-Wardori", "1")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		c.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.Fatalf("%s %s: %v: %s", method, path, err, b)
		}
	}
	return resp
}

func (e *env) login(org, email, role string) *client {
	e.Helper()
	if err := CreateUser(context.Background(), e.db, org, email, password, role); err != nil {
		e.Fatal(err)
	}
	return e.session(email)
}

func (e *env) session(email string) *client {
	e.Helper()
	c := &client{env: e}
	resp := c.do("POST", "/api/login", map[string]string{"email": email, "password": password}, 200, nil)
	c.cookie = cookie(resp, sessionCookie).Value
	return c
}

func (c *client) newToken() *client {
	c.Helper()
	var tok struct{ Token string }
	c.do("POST", "/api/tokens", map[string]string{"name": "ci"}, 201, &tok)
	return &client{env: c.env, bearer: tok.Token}
}

func (c *client) push(r *model.Report) (res ingestResult) {
	c.Helper()
	c.do("POST", "/api/ingest", r, 200, &res)
	return res
}

func cookie(r *http.Response, name string) *http.Cookie {
	for _, c := range r.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return &http.Cookie{}
}

// issues returns fingerprint -> issue for a project.
func (c *client) issues(project int64) map[string]issue {
	c.Helper()
	var p page[issue]
	c.do("GET", fmt.Sprintf("/api/findings?project=%d&limit=200", project), nil, 200, &p)
	m := map[string]issue{}
	for _, i := range p.Items {
		m[i.Fingerprint] = i
	}
	return m
}

func (c *client) wantStatus(project int64, want map[string]string) {
	c.Helper()
	got := c.issues(project)
	for fp, st := range want {
		if got[fp].Status != st {
			c.Errorf("finding %s is %q, want %q", fp, got[fp].Status, st)
		}
	}
	if len(got) != len(want) {
		c.Errorf("%d findings, want %d", len(got), len(want))
	}
}

var (
	clockMu sync.Mutex
	clock   = time.Now().Add(-time.Hour)
)

func finding(fp string) model.Finding {
	return model.Finding{Fingerprint: fp, Kind: model.KindSCA, RuleID: "CVE-2026-" + fp, Title: "Bug " + fp, Severity: model.High, Score: 500,
		Sources: []string{"fake"}, Package: &model.Package{Name: "lodash", Version: "1.0.0", Ecosystem: "npm", FixedVersion: "1.0.1"}, Location: model.Location{File: "package.json"}}
}

// testReport makes a complete SCA and code report, newer than all previous ones.
func testReport(fs ...model.Finding) *model.Report {
	clockMu.Lock()
	defer clockMu.Unlock()
	clock = clock.Add(time.Second)
	return &model.Report{SchemaVersion: 1, Project: "app", TargetType: "directory", Branch: "main", Commit: "abc", StartedAt: clock, FinishedAt: clock,
		Scanners: []model.ScannerRun{{Name: "fake", Status: "ok", Kinds: []model.Kind{model.KindSCA, model.KindCode}}},
		Packages: []model.Package{{Name: "lodash", Version: "1.0.0", Ecosystem: "npm"}}, Findings: fs}
}

func TestAuth(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.TrustedProxies = []string{"127.0.0.1"} })
	c := e.login("acme", "Ann@Example.com", "admin")
	var u user
	c.do("GET", "/api/me", nil, 200, &u)
	if u.Email != "ann@example.com" || u.Role != "admin" || u.Org != "acme" || u.ID == 0 {
		t.Errorf("%+v", u)
	}
	anon := &client{env: e}
	resp := anon.do("POST", "/api/login", map[string]string{"email": "ann@example.com", "password": password}, 200, nil)
	if ck := cookie(resp, sessionCookie); !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" {
		t.Errorf("cookie %+v", ck)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self';") {
		t.Error(csp)
	}
	anon.do("GET", "/api/me", nil, 401, nil)
	anon.do("GET", "/api/nope", nil, 404, nil)
	anon.do("GET", "/healthz", nil, 200, nil)
	(&client{env: e, bearer: "wdr_wrong"}).do("GET", "/api/me", nil, 401, nil)
	(&client{env: e, bearer: "wdr_wrong", cookie: c.cookie}).do("GET", "/api/me", nil, 401, nil)

	var plain int
	e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		return db.QueryRow(t.Context(), "SELECT count(*) FROM sessions WHERE token_hash = $1", []byte(c.cookie)).Scan(&plain)
	})
	if plain != 0 {
		t.Error("session token stored in the clear")
	}

	other := e.session("ann@example.com")
	other.do("POST", "/api/logout", nil, 204, nil)
	other.do("GET", "/api/me", nil, 401, nil)
	e.sql("UPDATE sessions SET expires_at = now()")
	c.do("GET", "/api/me", nil, 401, nil)

	bad := map[string]string{"email": "ann@example.com", "password": "wrong"}
	for range 10 {
		anon.do("POST", "/api/login", bad, 401, nil)
	}
	anon.do("POST", "/api/login", bad, 429, nil)
	anon.do("POST", "/api/login", map[string]string{"email": "nobody@example.com", "password": "wrong"}, 401, nil)
}

func TestCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.noCSRF = true
	c.do("GET", "/api/me", nil, 200, nil)
	c.do("POST", "/api/projects", `{"name":"x"}`, 403, nil)
	c.do("DELETE", "/api/users/1", nil, 403, nil)
	c.do("POST", "/api/login", `{}`, 403, nil)
	c.do("POST", "/api/logout", nil, 403, nil)
	c.noCSRF = false
	c.do("POST", "/api/projects", `{"name":"x"}`, 201, nil)
}

func TestRoles(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	admin := e.login("acme", "admin@example.com", "admin")
	tok := admin.newToken()
	res := tok.push(testReport(finding("1")))
	id := admin.issues(res.ProjectID)["1"].ID

	mk := func(role string) *client {
		admin.do("POST", "/api/users", map[string]string{"email": role + "@example.com", "password": password, "role": role}, 201, nil)
		return e.session(role + "@example.com")
	}
	adminOnly := func(c *client) {
		t.Helper()
		for _, rt := range []string{"GET /api/tokens", "POST /api/tokens", "DELETE /api/tokens/1", "GET /api/users", "POST /api/users", "DELETE /api/users/1", "GET /api/audit"} {
			m, p, _ := strings.Cut(rt, " ")
			c.do(m, p, nil, 403, nil)
		}
	}
	memberOnly := func(c *client) {
		t.Helper()
		c.do("PATCH", fmt.Sprintf("/api/findings/%d", id), `{"status":"ignored","reason":"x"}`, 403, nil)
		c.do("POST", "/api/projects", `{"name":"x"}`, 403, nil)
		c.do("DELETE", fmt.Sprintf("/api/projects/%d", res.ProjectID), nil, 403, nil)
		c.do("POST", fmt.Sprintf("/api/projects/%d/scan", res.ProjectID), nil, 403, nil)
	}
	view, memb := mk("viewer"), mk("member")
	view.do("GET", "/api/overview", nil, 200, nil)
	for _, c := range []*client{view, tok} {
		adminOnly(c)
		memberOnly(c)
	}
	adminOnly(memb)
	memb.do("PATCH", fmt.Sprintf("/api/findings/%d", id), `{"status":"ignored","reason":"x"}`, 200, nil)
	memb.do("POST", "/api/ingest", testReport(), 403, nil)
	memb.do("DELETE", fmt.Sprintf("/api/projects/%d", res.ProjectID), nil, 204, nil)
}

func TestTenantIsolation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	a, b := e.login("acme", "a@example.com", "admin"), e.login("evil", "b@example.com", "admin")
	res := a.newToken().push(testReport(finding("1")))
	fid := a.issues(res.ProjectID)["1"].ID
	var toks []tokenRow
	a.do("GET", "/api/tokens", nil, 200, &toks)
	var me user
	a.do("GET", "/api/me", nil, 200, &me)

	routes := []string{"GET /api/projects/%d", "GET /api/projects/%d/scans", "GET /api/projects/%d/packages"}
	for _, rt := range routes {
		m, p, _ := strings.Cut(fmt.Sprintf(rt, res.ProjectID), " ")
		a.do(m, p, nil, 200, nil)
	}
	for _, rt := range append(routes, "POST /api/projects/%d/scan", "DELETE /api/projects/%d") {
		m, p, _ := strings.Cut(fmt.Sprintf(rt, res.ProjectID), " ")
		b.do(m, p, nil, 404, nil)
	}
	b.do("GET", fmt.Sprintf("/api/findings/%d", fid), nil, 404, nil)
	b.do("PATCH", fmt.Sprintf("/api/findings/%d", fid), `{"status":"ignored","reason":"x"}`, 404, nil)
	b.do("DELETE", fmt.Sprintf("/api/tokens/%d", toks[0].ID), nil, 404, nil)
	b.do("DELETE", fmt.Sprintf("/api/users/%d", me.ID), nil, 404, nil)
	if got := b.issues(res.ProjectID); len(got) != 0 {
		t.Error("findings leaked")
	}
	var ps []project
	b.do("GET", "/api/projects", nil, 200, &ps)
	var ov overview
	b.do("GET", "/api/overview", nil, 200, &ov)
	var us []user
	b.do("GET", "/api/users", nil, 200, &us)
	var btoks []tokenRow
	b.do("GET", "/api/tokens", nil, 200, &btoks)
	if len(ps) != 0 || ov.Projects != 0 || ov.Open.High != 0 || len(us) != 1 || len(btoks) != 0 {
		t.Errorf("leak: %v %+v %v %v", ps, ov, us, btoks)
	}
	var au page[auditEntry]
	b.do("GET", "/api/audit", nil, 200, &au)
	for _, x := range au.Items {
		if strings.Contains(x.Actor, "a@example.com") {
			t.Error("audit leaked")
		}
	}
	// The same project name in another organisation is another project.
	if r := b.newToken().push(testReport()); r.ProjectID == res.ProjectID {
		t.Error("report went into a foreign project")
	}
	a.wantStatus(res.ProjectID, map[string]string{"1": "open"})
}

func TestUsersAndTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	admin := e.login("acme", "admin@example.com", "admin")
	add := func(email, pw, role string, want int) (u user) {
		t.Helper()
		admin.do("POST", "/api/users", map[string]string{"email": email, "password": pw, "role": role}, want, &u)
		return u
	}
	add("x@example.com", "short", "viewer", 400)
	add("x@example.com", strings.Repeat("a", 73), "viewer", 400)
	add("x@example.com", password, "root", 400)
	add("not an email", password, "viewer", 400)
	add("admin@example.com", password, "viewer", 409)
	u := add("x@example.com", password, "admin", 201)
	x := e.session("x@example.com")
	var me user
	admin.do("GET", "/api/me", nil, 200, &me)
	admin.do("DELETE", fmt.Sprintf("/api/users/%d", me.ID), nil, 409, nil)

	// Two admins deleting each other at once: one must survive.
	var wg sync.WaitGroup
	for c, id := range map[*client]int64{admin: u.ID, x: me.ID} {
		wg.Go(func() {
			req, _ := http.NewRequest("DELETE", fmt.Sprintf("%s/api/users/%d", e.ts.URL, id), nil)
			req.Header.Set("X-Wardori", "1")
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		})
	}
	wg.Wait()
	var admins int
	e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		return db.QueryRow(t.Context(), "SELECT count(*) FROM users WHERE role = 'admin'").Scan(&admins)
	})
	if admins != 1 {
		t.Fatalf("%d admins left", admins)
	}

	c := e.login("acme", "c@example.com", "admin")
	v := add2(c, "v@example.com")
	vs := e.session("v@example.com")
	c.do("DELETE", fmt.Sprintf("/api/users/%d", v.ID), nil, 204, nil)
	vs.do("GET", "/api/me", nil, 401, nil)

	tok := c.newToken()
	tok.push(testReport())
	var toks []tokenRow
	c.do("GET", "/api/tokens", nil, 200, &toks)
	if len(toks) != 1 || toks[0].LastUsedAt == nil || !strings.HasPrefix(tok.bearer, toks[0].Prefix) {
		t.Errorf("%+v", toks)
	}
	c.do("DELETE", fmt.Sprintf("/api/tokens/%d", toks[0].ID), nil, 204, nil)
	tok.do("POST", "/api/ingest", testReport(), 401, nil)

	var au page[auditEntry]
	c.do("GET", "/api/audit?limit=200", nil, 200, &au)
	seen := map[string]bool{}
	for _, a := range au.Items {
		seen[a.Action] = true
	}
	for _, want := range []string{"login", "user.create", "user.delete", "token.create", "token.delete", "project.create"} {
		if !seen[want] {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func add2(c *client, email string) (u user) {
	c.do("POST", "/api/users", map[string]string{"email": email, "password": password, "role": "viewer"}, 201, &u)
	return u
}

func TestLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	first := testReport(finding("1"), finding("2"))
	res := tok.push(first)
	p := res.ProjectID
	if res.New != 2 || res.Fixed != 0 || res.Open != 2 || res.URL != fmt.Sprintf("https://ward.example/projects/%d", p) {
		t.Errorf("%+v", res)
	}
	again := tok.push(first)
	if again.New != 0 || again.Open != 2 || again.ScanID != res.ScanID {
		t.Errorf("replay: %+v", again)
	}

	// 2 disappears, but the scanner failed.
	r := testReport(finding("1"))
	r.Scanners[0].Status = "error"
	tok.push(r)
	c.wantStatus(p, map[string]string{"1": "open", "2": "open"})
	// 2 disappears, but its kind was not scanned.
	r = testReport(finding("1"))
	r.Scanners[0].Kinds = []model.Kind{model.KindCode}
	tok.push(r)
	c.wantStatus(p, map[string]string{"1": "open", "2": "open"})
	// 2 is really gone.
	mid := testReport(finding("1"))
	if res = tok.push(mid); res.Fixed != 1 || res.Open != 1 {
		t.Errorf("%+v", res)
	}
	c.wantStatus(p, map[string]string{"1": "open", "2": "fixed"})
	if c.issues(p)["2"].FixedAt == nil {
		t.Error("fixedAt not set")
	}

	// Older than the last report: recorded, without effect.
	old := testReport(finding("2"), finding("3"))
	old.StartedAt = mid.StartedAt.Add(-time.Millisecond)
	tok.push(old)
	c.wantStatus(p, map[string]string{"1": "open", "2": "fixed"})

	// Another branch: counted only.
	br := testReport(finding("9"))
	br.Branch = "feature"
	if res = tok.push(br); res.New != 1 || res.Fixed != 0 || res.Open != 1 {
		t.Errorf("%+v", res)
	}
	c.wantStatus(p, map[string]string{"1": "open", "2": "fixed"})
	var scans []scan
	c.do("GET", fmt.Sprintf("/api/projects/%d/scans", p), nil, 200, &scans)
	if len(scans) != 6 || scans[0].Branch != "feature" || scans[0].Counts.High != 1 || scans[0].Status != "done" {
		t.Errorf("%d scans, %+v", len(scans), scans[0])
	}

	// Back again; an empty branch counts as the default one.
	r = testReport(finding("1"), finding("2"))
	r.Branch = ""
	if res = tok.push(r); res.New != 1 || res.Open != 2 {
		t.Errorf("%+v", res)
	}
	two := c.issues(p)["2"]
	if two.Status != "open" || two.FixedAt != nil {
		t.Errorf("%+v", two)
	}
	var detail struct {
		issue
		History []event
	}
	c.do("GET", fmt.Sprintf("/api/findings/%d", two.ID), nil, 200, &detail)
	var actions []string
	for _, h := range detail.History {
		actions = append(actions, h.Action)
	}
	if strings.Join(actions, " ") != "reopened fixed opened" || detail.RuleID != "CVE-2026-2" {
		t.Error(actions, detail.RuleID)
	}
	var proj project
	c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
	if proj.Branch != "main" || proj.LastScanAt == nil || proj.LastScanStatus != "done" || proj.Open.High != 2 || proj.Score != 500 {
		t.Errorf("%+v", proj)
	}
	var pk page[model.Package]
	c.do("GET", fmt.Sprintf("/api/projects/%d/packages?q=LOD", p), nil, 200, &pk)
	if pk.Total != 1 || pk.Items[0].Name != "lodash" {
		t.Errorf("%+v", pk)
	}
	var ov overview
	c.do("GET", "/api/overview", nil, 200, &ov)
	if ov.Projects != 1 || ov.Open.High != 2 || ov.ByKind["sca"] != 2 || ov.Fixable != 2 || len(ov.Trend) != 30 || ov.Trend[29].High != 2 || ov.Trend[28].High != 0 || len(ov.TopProjects) != 1 {
		t.Errorf("%+v", ov)
	}
}

func TestIgnores(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	p := tok.push(testReport(finding("1"), finding("2"), finding("3"))).ProjectID
	is := c.issues(p)
	patch := func(fp, body string, want int) {
		t.Helper()
		c.do("PATCH", fmt.Sprintf("/api/findings/%d", is[fp].ID), body, want, nil)
	}
	patch("1", `{"status":"ignored"}`, 400)
	patch("1", `{"status":"fixed"}`, 400)
	patch("1", `{"status":"ignored","reason":"x","until":"2020-01-01T00:00:00Z"}`, 400)
	patch("1", `{"status":"ignored","reason":"a\u0000b"}`, 400)
	patch("1", `{"status":"ignored","reason":"test code","until":null}`, 200)
	patch("2", `{"status":"ignored","reason":"later","until":"2099-01-01T00:00:00Z"}`, 200)

	policy := func(fp string) model.Finding {
		f := finding(fp)
		f.Ignored, f.IgnoreReason = true, "policy says so"
		return f
	}
	// Human ignores survive, also when the policy ignores the same finding.
	tok.push(testReport(policy("1"), finding("2"), policy("3")))
	c.wantStatus(p, map[string]string{"1": "ignored", "2": "ignored", "3": "ignored"})
	is = c.issues(p)
	if is["1"].IgnoreReason != "test code" || is["3"].IgnoreReason != "policy says so" || is["2"].IgnoreUntil == nil {
		t.Errorf("%+v", is)
	}
	patch("3", `{"status":"open"}`, 409)

	// The policy rule is removed, and the date of 2 passes.
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE fingerprint = '2'")
	tok.push(testReport(finding("1"), finding("2"), finding("3")))
	c.wantStatus(p, map[string]string{"1": "ignored", "2": "open", "3": "open"})

	// An ignored finding that goes away and returns is still ignored.
	tok.push(testReport(finding("2"), finding("3")))
	c.wantStatus(p, map[string]string{"1": "fixed", "2": "open", "3": "open"})
	patch("1", `{"status":"open"}`, 409)
	tok.push(testReport(finding("1"), finding("2"), finding("3")))
	c.wantStatus(p, map[string]string{"1": "ignored", "2": "open", "3": "open"})

	patch("1", `{"status":"open"}`, 200)
	c.wantStatus(p, map[string]string{"1": "open", "2": "open", "3": "open"})

	// Expiry without a new scan.
	patch("2", `{"status":"ignored","reason":"later","until":"2099-01-01"}`, 200)
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE fingerprint = '2'")
	e.s.maintain(t.Context())
	c.wantStatus(p, map[string]string{"1": "open", "2": "open", "3": "open"})
}

func TestSeparateJobs(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	sca := testReport(finding("1"))
	sca.Scanners[0].Kinds = []model.Kind{model.KindSCA}
	f := finding("2")
	f.Kind, f.Package = model.KindCode, nil
	code := testReport(f)
	code.Scanners[0].Kinds = []model.Kind{model.KindCode}
	tok.push(code)
	p := tok.push(sca).ProjectID // started first, pushed last
	c.wantStatus(p, map[string]string{"1": "open", "2": "open"})
}

func TestConcurrentIngest(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	var reports []*model.Report
	for i := range 12 {
		var fs []model.Finding
		for j := range 5 {
			fs = append(fs, finding(fmt.Sprint(i+j)))
		}
		reports = append(reports, testReport(fs...))
	}
	var wg sync.WaitGroup
	for _, r := range reports {
		b, _ := json.Marshal(r)
		wg.Go(func() {
			req, _ := http.NewRequest("POST", e.ts.URL+"/api/ingest", bytes.NewReader(b))
			req.Header.Set("Authorization", "Bearer "+tok.bearer)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Error(resp.Status)
			}
		})
	}
	wg.Wait()
	var p page[issue]
	c.do("GET", "/api/findings?status=open", nil, 200, &p)
	got := map[string]bool{}
	for _, i := range p.Items {
		got[i.Fingerprint] = true
	}
	for j := range 5 { // the state of the newest report, whatever the order of arrival
		if !got[fmt.Sprint(11+j)] || p.Total != 5 {
			t.Errorf("total %d, open %v", p.Total, got)
		}
	}
}

func TestBadInput(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	tok.do("POST", "/api/ingest", `{`, 400, nil)
	r := testReport(finding("1"))
	r.Findings[0].Title = "a\x00b"
	tok.do("POST", "/api/ingest", r, 400, nil)
	r = testReport(finding("1"))
	r.Findings[0].Kind = "nope"
	tok.do("POST", "/api/ingest", r, 400, nil)
	c.do("POST", "/api/projects", `{"name":"`+strings.Repeat("x", 2<<20)+`"}`, 413, nil)
	c.do("POST", "/api/projects", `{"name":"x","repoUrl":"https://10.0.0.1/a"}`, 400, nil)
	c.do("POST", "/api/projects", `{"name":"x","branch":"--evil"}`, 400, nil)
	for _, q := range []string{"limit=x", "limit=-1", "offset=99999999999", "status=x", "severity=high,x", "kind=x", "reach=x", "sort=x", "kev=x", "project=x", "q=%00", "q=%ff"} {
		c.do("GET", "/api/findings?"+q, nil, 400, nil)
	}
	c.do("GET", "/api/findings/99999999999999999999", nil, 404, nil)
	c.do("GET", "/api/projects/abc", nil, 404, nil)
}

func TestFindingFilters(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	a, b, d := finding("1"), finding("2"), finding("3")
	a.KEV, a.Severity, a.Score = true, model.Low, 900
	b.Severity, b.Score, b.Reachability = model.Critical, 100, model.ReachCalled
	d.Kind, d.Package, d.Title = model.KindSecret, nil, "100% leaked_key"
	c.newToken().push(testReport(a, b, d))
	for q, want := range map[string]string{
		"":                          "1 3 2",
		"sort=severity":             "2 3 1",
		"kev=1":                     "1",
		"fixable=1":                 "1 2",
		"severity=low,critical":     "1 2",
		"kind=secret":               "3",
		"reach=called":              "2",
		"q=0%25%20LEAKED_":          "3",
		"q=cve-2026-2":              "2",
		"q=%25x":                    "",
		"limit=1&offset=1":          "3",
		"status=fixed":              "",
		"sort=newest&status=open":   "3 2 1",
		"limit=9999&kind=sca&kev=0": "1 2",
	} {
		var p page[issue]
		c.do("GET", "/api/findings?"+q, nil, 200, &p)
		var got []string
		for _, i := range p.Items {
			got = append(got, i.Fingerprint)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %v, want %s", q, got, want)
		}
	}
}

var deliverySeq atomic.Int64

func hook(e *env, secret, event, body string) (int, string) {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/webhooks/github", strings.NewReader(body))
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-GitHub-Delivery", fmt.Sprintf("test-delivery-%d", deliverySeq.Add(1)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func noScan(context.Context, string, ScanRequest) (*model.Report, error) {
	return nil, errors.New("unexpected scan")
}

func TestGitHubWebhook(t *testing.T) {
	t.Parallel()
	body := `{"ref":"refs/heads/main","repository":{"clone_url":"https://github.com/Acme/App.git","default_branch":"main"}}`
	if code, _ := hook(newEnv(t, nil), "", "push", body); code != 404 {
		t.Errorf("without a secret: %d", code)
	}
	e := newEnv(t, func(c *Config) { c.GitHubWebhookSecret, c.Scan = "s3", noScan })
	for _, org := range []string{"a", "b"} {
		c := e.login(org, org+"@example.com", "member")
		c.do("POST", "/api/projects", `{"name":"app","repoUrl":"https://github.com/acme/app"}`, 201, nil)
		c.do("POST", "/api/projects", `{"name":"other","repoUrl":"https://github.com/acme/other"}`, 201, nil)
	}
	if code, _ := hook(e, "wrong", "push", body); code != 401 {
		t.Error(code)
	}
	queued := func() (n int) {
		e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT count(*) FROM scans WHERE status = 'queued' AND trigger = 'webhook'").Scan(&n)
		})
		return n
	}
	for _, tc := range []struct {
		event, body string
		want        int // queued after it
	}{
		{"ping", body, 0},
		{"push", strings.Replace(body, "heads/main", "heads/dev", 1), 0},
		{"push", strings.Replace(body, "heads/main", "tags/main", 1), 0},
		{"push", body, 2},
		{"push", body, 2}, // still waiting
	} {
		code, got := hook(e, "s3", tc.event, tc.body)
		if code/100 != 2 || got != "{}" {
			t.Errorf("%s %s: %d %s", tc.event, tc.body, code, got)
		}
		if n := queued(); n != tc.want {
			t.Errorf("%s %s: %d queued, want %d", tc.event, tc.body, n, tc.want)
		}
	}
}

func TestSlack(t *testing.T) {
	t.Parallel()
	got := make(chan string, 10)
	slack := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer slack.Close()
	e := newEnv(t, func(c *Config) { c.SlackWebhook = slack.URL })
	tok := e.login("acme", "a@example.com", "admin").newToken()
	low := finding("3")
	low.Severity = model.Low
	tok.push(testReport(finding("1"), low))
	tok.push(testReport(finding("1"), low))
	e.s.notify.Wait()
	if msg := <-got; !strings.Contains(msg, "1 new high") || strings.Contains(msg, "Bug") || len(got) != 0 {
		t.Error(msg, len(got))
	}
}

// gitServer serves a repository with one commit over HTTPS and returns its URL.
func gitServer(t *testing.T) string {
	backend := "/usr/lib/git-core/git-http-backend"
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git http-backend is not available")
	}
	root := t.TempDir()
	work := filepath.Join(root, "app.git")
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", work}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	os.Mkdir(work, 0o755)
	run("init", "-q", "-b", "trunk")
	os.WriteFile(filepath.Join(work, "main.txt"), []byte("hello"), 0o644)
	os.Symlink("/etc/passwd", filepath.Join(work, "link"))
	run("add", ".")
	run("commit", "-q", "-m", "x")
	ts := httptest.NewTLSServer(&cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}})
	t.Cleanup(ts.Close)
	ca := filepath.Join(root, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o644)
	t.Setenv("GIT_SSL_CAINFO", ca)
	t.Setenv("WARDORI_ALLOW_PRIVATE_GIT", "1")
	return ts.URL + "/app.git"
}

func (c *client) waitScan(project, id int64) scan {
	c.Helper()
	for range 200 {
		var scans []scan
		c.do("GET", fmt.Sprintf("/api/projects/%d/scans", project), nil, 200, &scans)
		for _, s := range scans {
			if s.ID == id && (s.Status == "done" || s.Status == "failed") {
				return s
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	c.Fatal("scan did not finish")
	return scan{}
}

func TestWorker(t *testing.T) {
	repo := gitServer(t)
	var mu sync.Mutex
	var dirs []string
	mode := "ok"
	e := newEnv(t, func(c *Config) {
		c.Scan = func(_ context.Context, dir string, p ScanRequest) (*model.Report, error) {
			mu.Lock()
			defer mu.Unlock()
			dirs = append(dirs, dir)
			if b, err := os.ReadFile(filepath.Join(dir, "main.txt")); err != nil || string(b) != "hello" {
				t.Errorf("clone: %s %v", b, err)
			}
			if st, err := os.Lstat(filepath.Join(dir, "link")); err != nil || !st.Mode().IsRegular() {
				t.Errorf("symlink was checked out: %v %v", st, err)
			}
			if st, _ := os.Stat(filepath.Dir(dir)); st.Mode().Perm() != 0o700 {
				t.Errorf("temp dir mode %v", st.Mode())
			}
			switch mode {
			case "fail":
				return nil, fmt.Errorf("broken file %s/x", dir)
			case "panic":
				panic("boom")
			}
			f := finding("1")
			f.Location.Snippet = "nul \x00 byte"
			r := testReport(f)
			r.Project, r.Branch, r.Commit = "spoofed", p.Branch, p.Commit
			return r, nil
		}
	})
	c := e.login("acme", "a@example.com", "member")
	var plain, p project
	c.do("POST", "/api/projects", `{"name":"plain"}`, 201, &plain)
	c.do("POST", fmt.Sprintf("/api/projects/%d/scan", plain.ID), nil, 409, nil)
	c.do("POST", "/api/projects", map[string]string{"name": "app", "repoUrl": repo}, 201, &p)
	var a, b struct{ ScanID int64 }
	path := fmt.Sprintf("/api/projects/%d/scan", p.ID)
	c.do("POST", path, nil, 202, &a)
	c.do("POST", path, nil, 202, &b)
	if a != b {
		t.Error("queued scans are not deduplicated")
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.s.runWorker(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	s := c.waitScan(p.ID, a.ScanID)
	if s.Status != "done" || s.Branch != "trunk" || len(s.Commit) != 40 || s.Counts.High != 1 || s.FinishedAt == nil || s.Trigger != "manual" {
		t.Errorf("%+v", s)
	}
	c.wantStatus(p.ID, map[string]string{"1": "open"})
	c.do("GET", fmt.Sprintf("/api/projects/%d", p.ID), nil, 200, &p)
	if p.Branch != "trunk" {
		t.Errorf("%+v", p)
	}

	for m, want := range map[string]string{"fail": "scan failed: broken file /repo/x", "panic": "internal error, see the server log"} {
		mu.Lock()
		mode = m
		mu.Unlock()
		c.do("POST", path, nil, 202, &a)
		if s = c.waitScan(p.ID, a.ScanID); s.Status != "failed" || s.Error != want {
			t.Errorf("%s: %+v", m, s)
		}
	}
	c.wantStatus(p.ID, map[string]string{"1": "open"}) // a failed scan fixes nothing
	mu.Lock()
	defer mu.Unlock()
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Dir(d)); !os.IsNotExist(err) {
			t.Errorf("%s was not removed", d)
		}
	}
}

func TestQueueMaintenance(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.Scan = noScan })
	c := e.login("acme", "a@example.com", "member")
	var ids []int64
	for i := range 4 {
		var p project
		c.do("POST", "/api/projects", map[string]string{"name": fmt.Sprint(i), "repoUrl": "https://github.com/a/b"}, 201, &p)
		ids = append(ids, p.ID)
	}
	insert := `INSERT INTO scans (project_id, status, trigger, heartbeat_at, attempts) VALUES ($1, 'running', 'manual', now() - $2::interval, $3)`
	e.sql(insert, ids[0], "10 minutes", 1) // crashed
	e.sql(insert, ids[1], "10 minutes", 3) // crashes every time
	e.sql(insert, ids[2], "5 seconds", 1)  // alive on another server
	e.sql("UPDATE projects SET created_at = now() - interval '2 days' WHERE id = $1", ids[3])
	e.s.maintain(t.Context())
	e.s.maintain(t.Context())
	for i, want := range []string{"queued", "failed", "running", "queued"} {
		var scans []scan
		c.do("GET", fmt.Sprintf("/api/projects/%d/scans", ids[i]), nil, 200, &scans)
		if len(scans) != 1 || scans[0].Status != want {
			t.Errorf("project %d: %+v, want %s", i, scans, want)
		}
	}
}

func TestRunShutdown(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errc := make(chan error, 1)
	ready := make(chan string, 1)
	cfg := e.s.cfg
	cfg.Addr = "127.0.0.1:0"
	cfg.OnListen = func(addr string) { ready <- addr }
	go func() { errc <- Run(ctx, cfg) }()
	select {
	case <-ready:
	case err := <-errc:
		t.Fatalf("Run exited before listening: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("server did not start listening")
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
}

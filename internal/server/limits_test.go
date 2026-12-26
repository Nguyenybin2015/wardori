package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// stall opens an upload that announces more than it sends.
func stall(e *env, token string) net.Conn {
	e.Helper()
	conn, err := net.Dial("tcp", e.ts.Listener.Addr().String())
	if err != nil {
		e.Fatal(err)
	}
	e.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "POST /api/ingest HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: 100000\r\n\r\n{", token)
	return conn
}

func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	start := time.Now()
	f()
	if took := time.Since(start); took > d {
		t.Errorf("%s took %v", what, took)
	}
}

func TestStalledUploads(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	a, b := e.login("a", "a@example.com", "admin").newToken(), e.login("b", "b@example.com", "admin").newToken()
	e.s.spool.grace, e.s.ingestWait = 2*time.Second, 200*time.Millisecond
	var conns []net.Conn
	for range 4 {
		conns = append(conns, stall(e, a.bearer))
	}
	for i := 0; e.s.spool.used.Load() < 4 && i < 100; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	within(t, time.Second, "report of another organisation", func() { b.push(testReport(finding("1"))) })
	resp := a.do("POST", "/api/ingest", testReport(), 503, nil)
	if resp.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != 408 {
			t.Errorf("stalled upload: %v %v", resp, err)
		}
	}
	a.push(testReport())
	if n := e.s.spool.used.Load(); n != 0 {
		t.Errorf("%d bytes still counted", n)
	}

	e.s.spool.max = 100 // the disk is full
	if resp := a.do("POST", "/api/ingest", testReport(), 503, nil); resp.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	if n := e.s.spool.used.Load(); n != 0 {
		t.Errorf("%d bytes still counted", n)
	}
	e.s.spool.max = maxSpool

	// Reports of one organisation that are being processed do not keep others out.
	for range 2 {
		release, _ := e.s.orgIngests.acquire(t.Context(), orgID(e, "a"), 0)
		defer release()
	}
	a.do("POST", "/api/ingest", testReport(), 503, nil)
	b.push(testReport())
}

// hold runs f while a transaction that has executed sql is open.
func (e *env) hold(sql string, f func(), args ...any) {
	e.Helper()
	db, err := pgx.Connect(context.Background(), e.db)
	if err != nil {
		e.Fatal(err)
	}
	defer db.Close(context.Background())
	tx, _ := db.Begin(context.Background())
	if _, err := tx.Exec(context.Background(), sql, args...); err != nil {
		e.Fatal(err)
	}
	f()
	tx.Rollback(context.Background())
}

func TestBusyOrganisation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.Scan = noScan })
	a, b := e.login("a", "a@example.com", "admin"), e.login("b", "b@example.com", "admin")
	var p project
	a.do("POST", "/api/projects", `{"name":"app","repoUrl":"https://github.com/a/b"}`, 201, &p)
	path := fmt.Sprintf("/api/projects/%d/scan", p.ID)
	e.hold("SELECT 1 FROM projects WHERE id = $1 FOR UPDATE", func() {
		codes := make(chan int, 40)
		for range 40 {
			go func() { codes <- a.status("POST", path, "") }()
		}
		time.Sleep(300 * time.Millisecond)
		within(t, time.Second, "health check", func() { b.do("GET", "/healthz", nil, 200, nil) })
		within(t, time.Second, "another organisation", func() { b.do("GET", "/api/projects", nil, 200, nil) })
		within(t, 12*time.Second, "giving up", func() {
			for range 40 {
				if code := <-codes; code != 503 {
					t.Errorf("status %d", code)
				}
			}
		})
	}, p.ID)
	a.do("POST", path, nil, 202, nil)
}

// TestDuringIngest holds up a report in the middle of its work.
func TestDuringIngest(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.Scan = noScan })
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	p := tok.push(testReport(finding("1"))).ProjectID
	e.sql("UPDATE projects SET repo_url = 'https://github.com/a/b'")
	var toks []tokenRow
	c.do("GET", "/api/tokens", nil, 200, &toks)
	body, _ := json.Marshal(testReport(finding("2")))

	got := make(chan int, 1)
	e.hold("SELECT pg_advisory_xact_lock($1, $2)", func() {
		go func() { got <- tok.status("POST", "/api/ingest", string(body)) }()
		time.Sleep(300 * time.Millisecond)
		within(t, time.Second, "scan", func() { c.do("POST", fmt.Sprintf("/api/projects/%d/scan", p), nil, 202, nil) })
		within(t, time.Second, "revoking the token", func() { c.do("DELETE", fmt.Sprintf("/api/tokens/%d", toks[0].ID), nil, 204, nil) })
		select {
		case code := <-got:
			t.Errorf("the report did not wait: %d", code)
		default:
		}
	}, int32(projectLock), int32(p))
	if code := <-got; code != 401 {
		t.Errorf("report of a revoked token: status %d", code)
	}
	c.wantStatus(p, map[string]string{"1": "open"})
}

func TestGitTokenRepository(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.GitToken, c.GitTokenHost, c.GitTokenOrg = "t", "git.example.com", "acme" })
	root := e.login("acme", "root@example.com", "admin")
	other := e.login("other", "o@example.com", "member")
	narrow := e.login("acme", "narrow@example.com", "none")
	var me user
	narrow.do("GET", "/api/me", nil, 200, &me)
	root.do("POST", "/api/grants", map[string]any{"subjectType": "user", "subjectId": me.ID, "role": "member", "project": "mine-*"}, 201, nil)
	create := func(c *client, name, repo string, want int) {
		t.Helper()
		c.do("POST", "/api/projects", map[string]string{"name": name, "repoUrl": repo}, want, nil)
	}
	create(narrow, "mine-1", "https://GIT.example.com/secret/repo", 403)
	create(narrow, "mine-1", "https://public.example.com/a/b", 201)
	create(narrow, "mine-2", "", 201)
	create(root, "x", "https://git.example.com/secret/repo", 201)
	create(other, "x", "https://git.example.com/secret/repo", 201) // gets no token
}

func TestProjectNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	c.do("POST", "/api/projects", `{"name":"pay-*"}`, 400, nil)
	r := testReport()
	r.Project = "*"
	tok.do("POST", "/api/ingest", r, 400, nil)
	var me user
	c.do("GET", "/api/me", nil, 200, &me)
	for scope, want := range map[string]int{"a*": 201, "*": 201, "a*b": 400, "a**": 400} {
		c.do("POST", "/api/grants", map[string]any{"subjectType": "user", "subjectId": me.ID, "role": "viewer", "project": scope}, want, nil)
	}
}

func TestEmailLookalikes(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, map[string]any{"allowedDomains": []string{}})
	root.do("POST", "/api/users", map[string]string{"email": "mike@corp.example", "password": password, "role": "member"}, 201, nil)
	for _, mail := range []string{"mi\u212ae@corp.example", "m\u0130ke@corp.example"} {
		root.do("POST", "/api/users", map[string]string{"email": mail, "password": password, "role": "viewer"}, 400, nil)
		(&client{env: e}).do("POST", "/api/login", map[string]string{"email": mail, "password": password}, 401, nil)
		if err := CreateUser(t.Context(), e.db, "acme", mail, password, "viewer"); err == nil {
			t.Error("CreateUser accepted " + mail)
		}
		p.set(map[string]any{"email": mail})
		if loc := e.browser().signIn(p); loc != "/login?sso_error=not_allowed" {
			t.Errorf("%s: %s", mail, loc)
		}
	}
	configure(root, p, 400, map[string]any{"allowedDomains": []string{"\u212aorp.example"}})
}

func TestFairQueue(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.Scan = noScan })
	big, small := e.login("big", "a@example.com", "member"), e.login("small", "b@example.com", "member")
	e.sql(`INSERT INTO projects (org_id, name, repo_url, repo_key, created_at)
		SELECT id, 'p' || g, 'https://github.com/a/b', 'github.com/a/b', now() - interval '1 week' FROM orgs, generate_series(1, 210) g WHERE name = 'big'`)
	e.s.maintain(t.Context()) // schedules, for half of the queue
	queued := func(where string) (n int) {
		e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT count(*) FROM scans s JOIN projects p ON p.id = s.project_id JOIN orgs o ON o.id = p.org_id WHERE s.status = 'queued' AND "+where).Scan(&n)
		})
		return n
	}
	if n := queued("true"); n != maxQueued/2 {
		t.Errorf("%d scheduled", n)
	}
	e.s.maintain(t.Context())
	if n := queued("true"); n != maxQueued/2 {
		t.Errorf("%d scheduled after a second round", n)
	}
	s := e.s
	s.cfg.GitHubWebhookSecret = "s3"
	hook(e, "s3", "push", `{"ref":"refs/heads/main","repository":{"clone_url":"https://github.com/a/b","default_branch":"main"}}`)
	if n := queued("true"); n != maxQueued {
		t.Errorf("%d queued by the webhook", n)
	}
	var ps []project
	big.do("GET", "/api/projects", nil, 200, &ps)
	refused := 0
	for _, p := range ps {
		if code := big.status("POST", fmt.Sprintf("/api/projects/%d/scan", p.ID), ""); code == 429 {
			refused++
		} else if code != 202 {
			t.Errorf("status %d", code)
		}
	}
	if refused != 10 || queued("true") != maxQueued {
		t.Errorf("%d refused, %d queued", refused, queued("true"))
	}

	// The small organisation comes last, but does not wait for the others.
	for _, name := range []string{"x", "y"} {
		var p project
		small.do("POST", "/api/projects", map[string]string{"name": name, "repoUrl": "https://github.com/c/d"}, 201, &p)
		small.do("POST", fmt.Sprintf("/api/projects/%d/scan", p.ID), nil, 202, nil)
	}
	var order []string
	claim := func() job {
		j, err := s.claim(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, j.org)
		return j
	}
	first := claim()
	second := claim() // while the first is running
	e.sql("UPDATE scans SET status = 'done' WHERE id = $1", first.id)
	third := claim()
	e.sql("UPDATE scans SET status = 'done' WHERE id = ANY($1)", []int64{second.id, third.id})
	claim() // nothing is running, so the turns decide
	if got := strings.Join(order, " "); got != "big small big small" {
		t.Error(got)
	}
	claim() // now only the big one has work: both workers may do it
	claim()
	if got := order[4:]; !slices.Equal(got, []string{"big", "big"}) {
		t.Error(got)
	}
}

func TestLoginLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.TrustedProxies = []string{"127.0.0.0/8"} })
	e.login("acme", "root@example.com", "admin")
	e.login("acme", "other@example.com", "admin")
	e.s.loginDelay = 0
	good := map[string]string{"email": "root@example.com", "password": password}
	bad := map[string]string{"email": "root@example.com", "password": "wrong"}

	own := &client{env: e, from: "198.51.100.1"}
	resp := own.do("POST", "/api/login", good, 200, nil)
	dev := cookie(resp, deviceCookie)
	if !dev.HttpOnly || dev.MaxAge < 1e6 || strings.Contains(dev.Value, "root") {
		t.Errorf("%+v", dev)
	}
	for i := range 150 { // more than the former limit per account, from everywhere
		(&client{env: e, from: fmt.Sprintf("203.0.113.%d", i)}).do("POST", "/api/login", bad, 401, nil)
	}
	(&client{env: e, from: "192.0.2.1"}).do("POST", "/api/login", good, 200, nil)
	e.s.loginDelay = 400 * time.Millisecond
	start := time.Now()
	(&client{env: e, from: "192.0.2.2"}).do("POST", "/api/login", bad, 401, nil)
	if time.Since(start) < 400*time.Millisecond {
		t.Error("guesses are not slowed down")
	}
	start = time.Now()
	(&client{env: e, from: "192.0.2.3"}).do("POST", "/api/login", map[string]string{"email": "nobody@example.com", "password": "x"}, 401, nil)
	if time.Since(start) > 300*time.Millisecond {
		t.Error("another account is slowed down")
	}

	// The address of the known browser is blocked, but the browser is not.
	for range 10 {
		own.do("POST", "/api/login", bad, 401, nil)
	}
	own.do("POST", "/api/login", good, 429, nil)
	for _, forged := range []string{dev.Value + "x", "9" + dev.Value, e.s.deviceToken("root@example.com", time.Now().Add(-time.Second)), "x", ""} {
		(&client{env: e, from: own.from, device: forged}).do("POST", "/api/login", good, 429, nil)
	}
	known := &client{env: e, from: own.from, device: dev.Value}
	start = time.Now()
	known.do("POST", "/api/login", good, 200, nil)
	if time.Since(start) > 300*time.Millisecond {
		t.Error("the known browser is slowed down")
	}
	// It is known for one account only, and has a limit too.
	e.s.loginDelay = 0
	for range 10 {
		known.do("POST", "/api/login", map[string]string{"email": "other@example.com", "password": "x"}, 401, nil)
	}
	known.do("POST", "/api/login", map[string]string{"email": "other@example.com", "password": password}, 429, nil)
	for range 30 {
		known.do("POST", "/api/login", bad, 401, nil)
	}
	known.do("POST", "/api/login", good, 429, nil)
}

// TestUndeclaredProxy has all users arrive from one local address.
func TestUndeclaredProxy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login("acme", "root@example.com", "admin")
	e.s.loginDelay = 0
	c := &client{env: e, from: "203.0.113.5"}
	for range 60 {
		c.do("POST", "/api/login", map[string]string{"email": "root@example.com", "password": "wrong"}, 401, nil)
	}
	c.do("POST", "/api/login", map[string]string{"email": "root@example.com", "password": password}, 200, nil)
}

func TestSpoofedAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	h := e.s.handler()
	for i := range 11 {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"email":"a@example.com","password":"x"}`))
		r.RemoteAddr = "198.51.100.9:5"
		r.Header.Set("X-Wardori", "1")
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if want := map[bool]int{true: 429, false: 401}[i == 10]; w.Code != want {
			t.Errorf("attempt %d: %d", i, w.Code)
		}
	}
}

func TestSSOGroupsNeedSSOSession(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, map[string]any{"defaultRole": "none"})
	var g group
	root.do("POST", "/api/groups", map[string]any{"name": "admins", "externalName": "x"}, 201, &g)
	root.do("POST", "/api/grants", map[string]any{"subjectType": "group", "subjectId": g.ID, "role": "admin"}, 201, nil)
	root.do("POST", "/api/projects", `{"name":"app"}`, 201, nil)
	pw := e.login("acme", "ann@corp.example", "none")
	p.set(map[string]any{"groups": []string{"x"}})
	b := e.browser()
	b.signIn(p)
	b.client().do("GET", "/api/users", nil, 200, nil)
	pw.do("GET", "/api/users", nil, 403, nil)
	var me profile
	if pw.do("GET", "/api/me", nil, 200, &me); me.Role != "none" {
		t.Errorf("%+v", me)
	}
	access := func() string {
		var acc struct{ Projects []projectAccess }
		root.do("GET", fmt.Sprintf("/api/users/%d/access", me.ID), nil, 200, &acc)
		return fmt.Sprint(acc.Projects)
	}
	if got := access(); !strings.Contains(got, "[group admins (only when signed in through single sign-on)]") {
		t.Error(got)
	}
	root.do("PUT", fmt.Sprintf("/api/groups/%d", g.ID), map[string]any{"name": "admins", "externalName": "x", "memberIds": []int64{me.ID}}, 200, nil)
	pw.do("GET", "/api/users", nil, 200, nil)
	if got := access(); !strings.Contains(got, "[group admins]") {
		t.Error(got)
	}
	root.do("PUT", fmt.Sprintf("/api/groups/%d", g.ID), map[string]any{"name": "admins", "externalName": "x"}, 200, nil)

	// Another claim means other groups.
	b.client().do("GET", "/api/users", nil, 200, nil)
	configure(root, p, 200, map[string]any{"defaultRole": "none", "groupsClaim": "roles"})
	b.client().do("GET", "/api/users", nil, 403, nil)
}

func TestSSOLoginCSRF(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, nil)
	for site, want := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 302, "none": 302, "": 302} {
		req, _ := http.NewRequest("GET", e.ts.URL+"/api/sso/start?org=acme", nil)
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%q: %d", site, resp.StatusCode)
		}
	}
	b := e.browser()
	b.cookies[sessionCookie] = root.cookie
	if loc := b.signIn(p); loc != "/login?sso_error=failed" || b.cookies[sessionCookie] != root.cookie {
		t.Errorf("another user's session was replaced: %s", loc)
	}
	root.do("GET", "/api/me", nil, 200, nil)
	// Signing in again as oneself works, and so does it after signing out.
	b = e.browser()
	b.signIn(p)
	if loc := b.signIn(p); loc != landed {
		t.Error(loc)
	}
	e.sql("UPDATE sessions SET expires_at = now() WHERE NOT sso")
	b.cookies[sessionCookie] = root.cookie
	if loc := b.signIn(p); loc != landed {
		t.Error(loc)
	}
}

func TestSSOAdminNeedsVerifiedEmail(t *testing.T) {
	t.Parallel()
	e, _, p := ssoEnv(t, nil)
	p.set(map[string]any{"email": "root@example.com", "email_verified": nil})
	if loc := e.browser().signIn(p); loc != "/login?sso_error=not_allowed" {
		t.Error(loc)
	}
	p.set(map[string]any{"email": "root@example.com"})
	if loc := e.browser().signIn(p); loc != landed {
		t.Error(loc)
	}
	p.set(map[string]any{"email": "root@example.com", "email_verified": nil}) // linked, still requires verified email
	if loc := e.browser().signIn(p); loc != "/login?sso_error=not_allowed" {
		t.Error(loc)
	}
	p.set(map[string]any{"email": "root@example.com"})
	if loc := e.browser().signIn(p); loc != landed {
		t.Error(loc)
	}
}

// TestApplyKeepsReport makes sure that a second attempt sees the same report.
func TestApplyKeepsReport(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	var p project
	c.do("POST", "/api/projects", `{"name":"app"}`, 201, &p)
	f := finding("1")
	f.Ignored, f.IgnoreReason = true, "policy"
	r := testReport(f)
	for range 2 {
		e.s.applyTx(t.Context(), func(tx pgx.Tx) error {
			_, err := e.s.apply(t.Context(), tx, p.ID, r, 0, 0, nil)
			if err != nil {
				t.Error(err)
			}
			return fmt.Errorf("roll back")
		})
	}
	if !r.Findings[0].Ignored || r.Findings[0].IgnoreReason != "policy" {
		t.Errorf("%+v", r.Findings[0])
	}
}

// The health check must answer even when no connection is left for requests.
func TestHealthWhenBusy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	for range poolSize {
		c, err := e.s.db.db.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Release()
	}
	within(t, time.Second, "health check", func() { (&client{env: e}).do("GET", "/healthz", nil, 200, nil) })
}

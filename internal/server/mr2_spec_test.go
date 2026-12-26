package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestV2SSORequiresVerifiedEmail(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, nil)

	type localCase struct {
		name     string
		email    string
		orgRole  string
		wantRole string
		grant    func(userIDs ...int64)
	}
	cases := []localCase{
		{
			name:     "direct_admin_grant",
			email:    "direct-admin@corp.example",
			orgRole:  "none",
			wantRole: "admin",
			grant: func(userIDs ...int64) {
				for _, userID := range userIDs {
					root.do("POST", "/api/grants", map[string]any{"subjectType": "user", "subjectId": userID, "role": "admin"}, 201, nil)
				}
			},
		},
		{
			name:     "group_admin_grant",
			email:    "group-admin@corp.example",
			orgRole:  "none",
			wantRole: "admin",
			grant: func(userIDs ...int64) {
				var g struct{ ID int64 }
				root.do("POST", "/api/groups", map[string]any{"name": "sso-admins", "memberIds": userIDs}, 201, &g)
				root.do("POST", "/api/grants", map[string]any{"subjectType": "group", "subjectId": g.ID, "role": "admin"}, 201, nil)
			},
		},
		{name: "member", email: "member@corp.example", orgRole: "member", wantRole: "member"},
		{name: "developer", email: "developer@corp.example", orgRole: "developer", wantRole: "developer"},
		{name: "viewer", email: "viewer@corp.example", orgRole: "viewer", wantRole: "viewer"},
	}

	variants := []struct {
		name string
		val  any
	}{
		{"omitted", nil},
		{"false_bool", false},
		{"false_string", "false"},
		{"json_null", json.RawMessage("null")},
	}

	countIdentities := func(sub string) (n int) {
		e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT count(*) FROM identities WHERE subject = $1", sub).Scan(&n)
		})
		return n
	}
	countUsers := func(email string) (n int) {
		e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT count(*) FROM users WHERE email = $1", email).Scan(&n)
		})
		return n
	}

	for _, tc := range cases {
		var u, uOK user
		okEmail := "verified-" + tc.email
		root.do("POST", "/api/users", map[string]string{"email": tc.email, "password": password, "role": tc.orgRole}, 201, &u)
		root.do("POST", "/api/users", map[string]string{"email": okEmail, "password": password, "role": tc.orgRole}, 201, &uOK)
		if tc.grant != nil {
			tc.grant(u.ID, uOK.ID)
		}
		for _, v := range variants {
			t.Run(tc.name+"/"+v.name, func(t *testing.T) {
				sub := "sub-" + tc.name + "-" + v.name
				p.set(map[string]any{"sub": sub, "email": tc.email, "email_verified": v.val})
				b := e.browser()
				if loc := b.signIn(p); loc != "/login?sso_error=not_allowed" {
					t.Errorf("location = %q, want %q", loc, "/login?sso_error=not_allowed")
				}
				if b.cookies[sessionCookie] != "" {
					t.Errorf("unexpected session cookie set")
				}
				if n := countIdentities(sub); n != 0 {
					t.Errorf("identities count for %s = %d, want 0", sub, n)
				}
			})
		}

		subOK := "sub-" + tc.name + "-verified"
		t.Run(tc.name+"/verified_true", func(t *testing.T) {
			p.set(map[string]any{"sub": subOK, "email": okEmail, "email_verified": true})
			b := e.browser()
			if loc := b.signIn(p); loc != landed {
				t.Fatalf("location = %q, want %q", loc, landed)
			}
			if b.cookies[sessionCookie] == "" {
				t.Fatalf("expected session cookie")
			}
			var me profile
			b.client().do("GET", "/api/me", nil, 200, &me)
			if me.Role != tc.wantRole || me.Email != okEmail {
				t.Errorf("me = %+v, want role %q email %q", me, tc.wantRole, okEmail)
			}
			if n := countIdentities(subOK); n != 1 {
				t.Errorf("identities count for %s = %d, want 1", subOK, n)
			}
		})

		t.Run(tc.name+"/repeat_omitted", func(t *testing.T) {
			p.set(map[string]any{"sub": subOK, "email": okEmail, "email_verified": nil})
			b := e.browser()
			if loc := b.signIn(p); loc != "/login?sso_error=not_allowed" {
				t.Errorf("repeat sign-in with omitted email_verified: location = %q, want %q", loc, "/login?sso_error=not_allowed")
			}
			if b.cookies[sessionCookie] != "" {
				t.Errorf("repeat sign-in with omitted email_verified set session cookie")
			}
		})
	}

	for _, v := range variants {
		t.Run("jit/"+v.name, func(t *testing.T) {
			sub := "sub-jit-" + v.name
			email := "jit-" + v.name + "@corp.example"
			p.set(map[string]any{"sub": sub, "email": email, "email_verified": v.val})
			b := e.browser()
			if loc := b.signIn(p); loc != "/login?sso_error=not_allowed" {
				t.Errorf("location = %q, want %q", loc, "/login?sso_error=not_allowed")
			}
			if b.cookies[sessionCookie] != "" {
				t.Errorf("unexpected session cookie set")
			}
			if n := countIdentities(sub); n != 0 {
				t.Errorf("identities count for %s = %d, want 0", sub, n)
			}
			if n := countUsers(email); n != 0 {
				t.Errorf("users count for %s = %d, want 0", email, n)
			}
		})
	}

	t.Run("jit/verified_true", func(t *testing.T) {
		sub := "sub-jit-verified"
		email := "jit-verified@corp.example"
		p.set(map[string]any{"sub": sub, "email": email, "email_verified": true})
		b := e.browser()
		if loc := b.signIn(p); loc != landed {
			t.Fatalf("location = %q, want %q", loc, landed)
		}
		if b.cookies[sessionCookie] == "" {
			t.Fatalf("expected session cookie")
		}
		var me profile
		b.client().do("GET", "/api/me", nil, 200, &me)
		if me.Email != email || me.Role != "viewer" {
			t.Errorf("me = %+v, want role viewer email %q", me, email)
		}
		if n := countIdentities(sub); n != 1 {
			t.Errorf("identities count = %d, want 1", n)
		}
		if n := countUsers(email); n != 1 {
			t.Errorf("users count = %d, want 1", n)
		}

		// Repeat sign-in for already-linked JIT user with omitted email_verified must fail (Q2-A).
		p.set(map[string]any{"sub": sub, "email": email, "email_verified": nil})
		b2 := e.browser()
		if loc := b2.signIn(p); loc != "/login?sso_error=not_allowed" {
			t.Errorf("repeat JIT sign-in with omitted email_verified: location = %q, want %q", loc, "/login?sso_error=not_allowed")
		}
		if b2.cookies[sessionCookie] != "" {
			t.Errorf("repeat JIT sign-in with omitted email_verified set session cookie")
		}
	})
}

func TestV24APITokenIngestOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	admin := e.login("acme", "admin@example.com", "admin")
	admin.do("POST", "/api/users", map[string]string{"email": "viewer@example.com", "password": password, "role": "viewer"}, 201, nil)
	view := e.session("viewer@example.com")

	var orgTokRes struct {
		ID    int64
		Token string
	}
	admin.do("POST", "/api/tokens", map[string]any{"name": "org-wide"}, 201, &orgTokRes)
	orgTok := &client{env: e, bearer: orgTokRes.Token}

	var scopedTokRes struct {
		ID    int64
		Token string
	}
	admin.do("POST", "/api/tokens", map[string]any{"name": "scoped", "project": ptr("pay-*"), "environment": ptr("production")}, 201, &scopedTokRes)
	scopedTok := &client{env: e, bearer: scopedTokRes.Token}

	orgReport := testReport(finding("1"))
	orgReport.Project, orgReport.Environment = "pay-api", "production"
	res := orgTok.push(orgReport)

	scopedReport := testReport(finding("1"))
	scopedReport.Project, scopedReport.Environment = "pay-api", "production"
	scopedTok.push(scopedReport)

	fid := admin.issues(res.ProjectID)["1"].ID
	readRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{"GET", "/api/me", ""},
		{"GET", "/api/overview", ""},
		{"GET", "/api/projects", ""},
		{"GET", fmt.Sprintf("/api/projects/%d", res.ProjectID), ""},
		{"GET", fmt.Sprintf("/api/projects/%d/scans", res.ProjectID), ""},
		{"GET", fmt.Sprintf("/api/projects/%d/packages", res.ProjectID), ""},
		{"GET", "/api/findings", ""},
		{"GET", fmt.Sprintf("/api/findings/%d", fid), ""},
		{"PATCH", fmt.Sprintf("/api/findings/%d", fid), `{"status":"ignored","reason":"x"}`},
		{"GET", "/api/environments", ""},
	}
	for name, tok := range map[string]*client{"org-wide": orgTok, "scoped": scopedTok} {
		t.Run(name, func(t *testing.T) {
			for _, rt := range readRoutes {
				if got := tok.status(rt.method, rt.path, rt.body); got != 403 {
					t.Errorf("%s %s: status %d, want 403", rt.method, rt.path, got)
				}
			}
		})
	}

	t.Run("invalid_revoked_expired", func(t *testing.T) {
		var rev struct {
			ID    int64
			Token string
		}
		admin.do("POST", "/api/tokens", map[string]any{"name": "revoked"}, 201, &rev)
		admin.do("DELETE", fmt.Sprintf("/api/tokens/%d", rev.ID), nil, 204, nil)

		var exp struct {
			ID    int64
			Token string
		}
		admin.do("POST", "/api/tokens", map[string]any{"name": "expired"}, 201, &exp)
		e.sql("UPDATE tokens SET expires_at = now() WHERE id = $1", exp.ID)

		for name, bearer := range map[string]string{
			"invalid": "wdr_invalid",
			"revoked": rev.Token,
			"expired": exp.Token,
		} {
			c := &client{env: e, bearer: bearer}
			if got := c.status("GET", "/api/me", ""); got != 401 {
				t.Errorf("%s GET /api/me: status %d, want 401", name, got)
			}
			body, _ := json.Marshal(testReport())
			if got := c.status("POST", "/api/ingest", string(body)); got != 401 {
				t.Errorf("%s POST /api/ingest: status %d, want 401", name, got)
			}
		}
	})

	t.Run("viewer_control", func(t *testing.T) {
		for _, path := range []string{"/api/me", "/api/overview", "/api/projects", "/api/findings"} {
			view.do("GET", path, nil, 200, nil)
		}
	})
}

func hookWithHeaders(e *env, secret, event, delivery, xff, body string) *http.Response {
	e.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/webhooks/github", strings.NewReader(body))
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-GitHub-Event", event)
	if delivery != "" {
		req.Header.Set("X-GitHub-Delivery", delivery)
	}
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func TestV12GroupZeroWildcardGrantHTTPSAndWebhook(t *testing.T) {
	t.Parallel()

	t.Run("group_zero", func(t *testing.T) {
		e := newEnv(t, nil)
		admin := e.login("acme", "admin@example.com", "admin")
		if got := admin.status("PUT", "/api/groups/0", `{"name":"zero"}`); got != 404 {
			t.Errorf("PUT /api/groups/0: status %d, want 404", got)
		}
		var n int
		e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT count(*) FROM groups").Scan(&n)
		})
		if n != 0 {
			t.Errorf("groups count = %d, want 0", n)
		}
	})

	t.Run("wildcard_grant", func(t *testing.T) {
		e := newEnv(t, func(c *Config) {
			c.GitToken = "tok"
			c.GitTokenHost = "git.example.com"
			c.GitTokenOrg = "acme"
		})
		admin := e.login("acme", "admin@example.com", "admin")

		var u user
		admin.do("POST", "/api/users", map[string]string{"email": "wild@example.com", "password": password, "role": "none"}, 201, &u)
		admin.do("POST", "/api/grants", map[string]any{"subjectType": "user", "subjectId": u.ID, "role": "member", "project": "*", "environment": nil}, 201, nil)
		wild := e.session("wild@example.com")
		var me profile
		wild.do("GET", "/api/me", nil, 200, &me)
		if me.Role != "member" {
			t.Errorf("GET /api/me Role = %q, want %q", me.Role, "member")
		}
		if got := wild.status("POST", "/api/projects", `{"name":"tok-app","repoUrl":"https://git.example.com/acme/repo"}`); got != 201 {
			t.Errorf("POST /api/projects with GitTokenHost repo: status %d, want 201", got)
		}

		// Control: project "*" limited to one environment is NOT an org-wide role.
		var uEnv user
		admin.do("POST", "/api/users", map[string]string{"email": "envonly@example.com", "password": password, "role": "none"}, 201, &uEnv)
		admin.do("POST", "/api/grants", map[string]any{"subjectType": "user", "subjectId": uEnv.ID, "role": "member", "project": "*", "environment": "production"}, 201, nil)
		envOnly := e.session("envonly@example.com")
		var meEnv profile
		envOnly.do("GET", "/api/me", nil, 200, &meEnv)
		if meEnv.Role != "none" {
			t.Errorf("control GET /api/me Role = %q, want %q", meEnv.Role, "none")
		}
	})

	t.Run("secure_cookies_and_hsts", func(t *testing.T) {
		e := newEnv(t, func(c *Config) { c.SecureCookies = true })
		if err := CreateUser(t.Context(), e.db, "acme", "admin@example.com", password, "admin"); err != nil {
			t.Fatal(err)
		}
		resp := (&client{env: e}).do("POST", "/api/login", map[string]string{"email": "admin@example.com", "password": password}, 200, nil)
		if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
			t.Errorf("Strict-Transport-Security = %q, want %q", got, "max-age=31536000")
		}
		if ck := cookie(resp, sessionCookie); !ck.Secure {
			t.Errorf("session cookie Secure = %v, want true (%+v)", ck.Secure, ck)
		}
	})

	t.Run("webhook_replay_and_validation", func(t *testing.T) {
		dsn := newDB(t)
		cfgFn := func(c *Config) {
			c.GitHubWebhookSecret = "s3"
			c.Scan = noScan
			c.TrustedProxies = []string{"127.0.0.1"}
		}
		e1 := startEnv(t, dsn, cfgFn)
		c := e1.login("acme", "member@example.com", "member")
		c.do("POST", "/api/projects", `{"name":"app","repoUrl":"https://github.com/acme/app"}`, 201, nil)

		body := `{"ref":"refs/heads/main","repository":{"clone_url":"https://github.com/Acme/App.git","default_branch":"main"}}`
		counts := func(e *env) (queued, total int) {
			e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
				return db.QueryRow(t.Context(), "SELECT count(*) FILTER (WHERE status = 'queued'), count(*) FROM scans").Scan(&queued, &total)
			})
			return queued, total
		}

		resp := hookWithHeaders(e1, "s3", "push", "del-1", "203.0.113.1", body)
		if resp.StatusCode != 202 {
			t.Fatalf("first webhook: status %d, want 202", resp.StatusCode)
		}
		e1.sql("UPDATE scans SET status = 'running'")

		// Recreated server on the same DB must still reject the replayed X-GitHub-Delivery.
		e2 := startEnv(t, dsn, cfgFn)
		resp = hookWithHeaders(e2, "s3", "push", "del-1", "203.0.113.1", body)
		if resp.StatusCode != 202 {
			t.Errorf("replay webhook: status %d, want 202", resp.StatusCode)
		}
		if q, tot := counts(e2); q != 0 || tot != 1 {
			t.Errorf("after replay: queued=%d total=%d, want 0, 1", q, tot)
		}

		// Missing X-GitHub-Delivery -> 400.
		if resp = hookWithHeaders(e2, "s3", "push", "", "203.0.113.2", body); resp.StatusCode != 400 {
			t.Errorf("missing delivery: status %d, want 400", resp.StatusCode)
		}
		// Invalid branches -> 400.
		for i, badRef := range []string{"refs/heads/--upload-pack=evil", "refs/heads/a..b"} {
			badBody := strings.Replace(body, "refs/heads/main", badRef, 1)
			if resp = hookWithHeaders(e2, "s3", "push", fmt.Sprintf("del-bad-%d", i), "203.0.113.2", badBody); resp.StatusCode != 400 {
				t.Errorf("invalid branch %q: status %d, want 400", badRef, resp.StatusCode)
			}
		}
		if q, tot := counts(e2); q != 0 || tot != 1 {
			t.Errorf("after invalid webhooks: queued=%d total=%d, want 0, 1", q, tot)
		}

		// Invalid signature rate limit: first 10 return 401, 11th returns 429 with Retry-After.
		for i := range 10 {
			resp = hookWithHeaders(e2, "wrong", "push", fmt.Sprintf("del-sig-bad-%d", i), "203.0.113.10", body)
			if resp.StatusCode != 401 {
				t.Errorf("bad sig #%d: status %d, want 401", i+1, resp.StatusCode)
			}
		}
		resp = hookWithHeaders(e2, "wrong", "push", "del-sig-bad-10", "203.0.113.10", body)
		if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
			t.Errorf("bad sig #11: status %d Retry-After=%q, want 429 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"))
		}

		// Valid signature burst: >15 valid signed webhooks must all succeed (202), never 429.
		for i := range 16 {
			resp = hookWithHeaders(e2, "s3", "push", fmt.Sprintf("del-burst-%d", i), "203.0.113.11", body)
			if resp.StatusCode != 202 {
				t.Errorf("valid burst #%d: status %d, want 202", i+1, resp.StatusCode)
			}
		}
	})
}

func TestV13SSRFRepoURLGitTokenAndSlack(t *testing.T) {
	t.Run("parseRepoURL_and_parseIssuer", func(t *testing.T) {
		t.Setenv("WARDORI_ALLOW_PRIVATE_GIT", "0")
		t.Setenv("WARDORI_ALLOW_PRIVATE_SSO", "0")

		badHosts := []string{
			"127.1",
			"0177.0.0.1",
			"0x7f000001",
			"2130706433",
			"127.0.1",
			"0x7f.0.0.1",
			"sub.localhost",
			"example.com:0",
			"example.com:0443",
			"example.com:99999",
			"example.com:",
			"a..b",
		}
		for _, h := range badHosts {
			rawRepo := "https://" + h + "/a"
			if u, err := parseRepoURL(rawRepo); err == nil {
				t.Errorf("parseRepoURL(%q) accepted as %s", rawRepo, u)
			}
			rawIss := "https://" + h
			if iss, err := parseIssuer(rawIss); err == nil {
				t.Errorf("parseIssuer(%q) accepted as %s", rawIss, iss)
			}
		}
		for _, okRepo := range []string{"https://github.com:443/acme/app", "https://8.8.8.8/x"} {
			if _, err := parseRepoURL(okRepo); err != nil {
				t.Errorf("parseRepoURL(%q) rejected: %v", okRepo, err)
			}
		}
		for _, okIss := range []string{"https://github.com:443", "https://8.8.8.8"} {
			if _, err := parseIssuer(okIss); err != nil {
				t.Errorf("parseIssuer(%q) rejected: %v", okIss, err)
			}
		}
	})

	t.Run("usesGitToken_and_gitEnv_port_443", func(t *testing.T) {
		t.Setenv("WARDORI_ALLOW_PRIVATE_GIT", "1")
		s := &server{cfg: Config{GitToken: "sekrit", GitTokenHost: "github.com", GitTokenOrg: "acme"}}
		for raw, want := range map[string]bool{
			"https://github.com:443/o/r":  true,
			"https://github.com:8443/o/r": false,
		} {
			u, err := parseRepoURL(raw)
			if err != nil {
				t.Fatalf("parseRepoURL(%q): %v", raw, err)
			}
			if got := s.usesGitToken("acme", u); got != want {
				t.Errorf("usesGitToken(%q) = %v, want %v", raw, got, want)
			}
			env, err := s.gitEnv(t.Context(), u, "acme", t.TempDir())
			if err != nil {
				t.Fatalf("gitEnv(%q): %v", raw, err)
			}
			if got := strings.Contains(strings.Join(env, "\n"), "extraHeader"); got != want {
				t.Errorf("gitEnv(%q) contains extraHeader = %v, want %v", raw, got, want)
			}
		}
	})

	t.Run("git_stderr_scrubbing", func(t *testing.T) {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:sekrit"))
		bin := t.TempDir()
		script := fmt.Sprintf("#!/bin/sh\necho 'Authorization: Basic %s sekrit' >&2\nexit 1\n", basic)
		if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		path := bin + string(os.PathListSeparator) + os.Getenv("PATH")
		t.Setenv("PATH", path)
		s := &server{cfg: Config{GitToken: "sekrit"}}
		_, err := s.git(t.Context(), []string{"PATH=" + path}, t.TempDir(), "clone")
		if err == nil {
			t.Fatal("expected git error")
		}
		if strings.Contains(err.Error(), "sekrit") || strings.Contains(err.Error(), basic) {
			t.Errorf("git error leaked token or base64 credential: %s", err)
		}
	})

	t.Run("gitEnv_version_check", func(t *testing.T) {
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\necho 'git version 2.36.0'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("WARDORI_ALLOW_PRIVATE_GIT", "0")
		s := &server{}
		u, err := url.Parse("https://github.com/o/r")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.gitEnv(t.Context(), u, "acme", t.TempDir()); err == nil || !strings.Contains(err.Error(), "2.37") {
			t.Errorf("gitEnv with git 2.36.0: err = %v, want error mentioning 2.37", err)
		}
	})

	t.Run("slack_ssrf_and_redirects", func(t *testing.T) {
		var httpHits, tlsHits, tlsConns, targetHits atomic.Int64
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(httpSrv.Close)

		tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tlsHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		tlsSrv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				tlsConns.Add(1)
			}
		}
		tlsSrv.StartTLS()
		t.Cleanup(tlsSrv.Close)

		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)

		redir302 := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
		t.Cleanup(redir302.Close)
		redir307 := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
		t.Cleanup(redir307.Close)

		t.Setenv("WARDORI_ALLOW_PRIVATE_SLACK", "0")
		if err := postSlack(httpSrv.URL, "hi"); err == nil {
			t.Errorf("postSlack to private http server succeeded, want error")
		}
		if httpHits.Load() != 0 {
			t.Errorf("private http server received %d hits, want 0", httpHits.Load())
		}
		if err := postSlack(tlsSrv.URL, "hi"); err == nil {
			t.Errorf("postSlack to private https server succeeded, want error")
		}
		if tlsConns.Load() != 0 || tlsHits.Load() != 0 {
			t.Errorf("private https server received %d conns and %d hits, want 0, 0", tlsConns.Load(), tlsHits.Load())
		}

		t.Setenv("WARDORI_ALLOW_PRIVATE_SLACK", "1")
		for code, srv := range map[int]*httptest.Server{302: redir302, 307: redir307} {
			if err := postSlack(srv.URL, "hi"); err == nil {
				t.Errorf("postSlack following %d redirect succeeded, want error", code)
			}
		}
		if targetHits.Load() != 0 {
			t.Errorf("redirect target received %d hits, want 0", targetHits.Load())
		}
		targetHits.Store(0)
		if err := postSlack(target.URL, "hi"); err != nil {
			t.Errorf("direct postSlack with WARDORI_ALLOW_PRIVATE_SLACK=1 failed: %v", err)
		}
		if targetHits.Load() != 1 {
			t.Errorf("direct target received %d hits, want 1", targetHits.Load())
		}
	})
}

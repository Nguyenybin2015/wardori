package server

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

var rsaKeys = sync.OnceValue(func() (keys [2]*rsa.PrivateKey) {
	for i := range keys {
		keys[i], _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	return keys
})

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// idp is a small OpenID provider.
type idp struct {
	*testing.T
	ts     *httptest.Server
	secret string

	mu     sync.Mutex
	claims map[string]any // added to, or replacing, the standard ones; nil deletes
	header map[string]any
	forged bool // sign with a key that is not published
	doc    map[string]any
	hits   int
	tokens int                   // requests to the token endpoint
	codes  map[string]url.Values // code -> authorization request
}

func newIDP(t *testing.T) *idp {
	p := &idp{T: t, secret: "client-secret", codes: map[string]url.Values{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.hits++
		doc := map[string]any{"issuer": p.ts.URL, "authorization_endpoint": p.ts.URL + "/auth", "token_endpoint": p.ts.URL + "/token",
			"jwks_uri": p.ts.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"none", "HS256", "RS256"}}
		maps.Copy(doc, p.doc)
		json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := rsaKeys()[0].PublicKey
		fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"k","use":"sig","alg":"RS256","n":%q,"e":%q}]}`, b64(pub.N.Bytes()), b64(big.NewInt(int64(pub.E)).Bytes()))
	})
	mux.HandleFunc("POST /token", p.token)
	p.ts = httptest.NewTLSServer(mux)
	p.ts.Config.ErrorLog = nil
	t.Cleanup(p.ts.Close)
	return p
}

func (p *idp) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens++
	req, ok := p.codes[r.FormValue("code")]
	delete(p.codes, r.FormValue("code"))
	id, secret, _ := r.BasicAuth()
	challenge := sha256.Sum256([]byte(r.FormValue("code_verifier")))
	if !ok || id != "client" || secret != p.secret || b64(challenge[:]) != req.Get("code_challenge") || r.FormValue("redirect_uri") != req.Get("redirect_uri") {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":"invalid_grant"}`)
		return
	}
	claims := map[string]any{"iss": p.ts.URL, "aud": "client", "sub": "s1", "email": "Ann@Corp.example", "email_verified": true,
		"nonce": req.Get("nonce"), "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range p.claims {
		if claims[k] = v; v == nil {
			delete(claims, k)
		}
	}
	header := map[string]any{"alg": "RS256", "kid": "k"}
	maps.Copy(header, p.header)
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(input))
	key := rsaKeys()[0]
	if p.forged {
		key = rsaKeys()[1]
	}
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if header["alg"] == "none" {
		sig = nil
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": input + "." + b64(sig)})
}

// authorize plays the browser's visit to the provider and returns the callback parameters.
func (p *idp) authorize(location string) url.Values {
	p.Helper()
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, p.ts.URL+"/auth?") {
		p.Fatalf("redirected to %s", location)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" || q.Get("state") == "" || q.Get("nonce") == "" ||
		!strings.HasPrefix(q.Get("redirect_uri"), "https://ward.example/api/sso/callback/") || !strings.Contains(q.Get("scope"), "openid") {
		p.Errorf("authorization request %v", q)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	code := randomToken()
	p.codes[code] = q
	return url.Values{"state": {q.Get("state")}, "code": {code}}
}

func (p *idp) set(claims map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claims = claims
}

// browser keeps cookies and does not follow redirects.
type browser struct {
	*env
	cookies map[string]string
}

func (b *browser) get(path string) (int, string) {
	b.Helper()
	req, _ := http.NewRequest("GET", b.ts.URL+path, nil)
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		b.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			b.Errorf("cookie %+v", c)
		}
		if b.cookies[c.Name] = c.Value; c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		}
	}
	return resp.StatusCode, resp.Header.Get("Location")
}

func (e *env) browser() *browser { return &browser{e, map[string]string{}} }

// start begins a sign-in and returns the parameters of the callback.
func (b *browser) start(p *idp) url.Values {
	b.Helper()
	code, loc := b.get("/api/sso/start?org=acme&return=/projects/7%3Fa=b")
	if code != 302 {
		b.Fatalf("start: %d %s", code, loc)
	}
	return p.authorize(loc)
}

func (b *browser) callback(org string, q url.Values) (int, string) {
	b.Helper()
	return b.get(fmt.Sprintf("/api/sso/callback/%d?%s", orgID(b.env, org), q.Encode()))
}

// signIn does the whole flow and returns the page the browser ends on.
func (b *browser) signIn(p *idp) string {
	b.Helper()
	code, loc := b.callback("acme", b.start(p))
	if code != 303 {
		b.Fatalf("callback: %d", code)
	}
	return loc
}

func (b *browser) client() *client { return &client{env: b.env, cookie: b.cookies[sessionCookie]} }

const landed = "/projects/7?a=b"

func (e *env) trust(p *idp) {
	e.s.oidc = newOIDCClient(p.ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
}

func ssoEnv(t *testing.T, more map[string]any) (*env, *client, *idp) {
	e := newEnv(t, func(c *Config) { c.SecretKey = testKey })
	p := newIDP(t)
	e.trust(p)
	root := e.login("acme", "root@example.com", "admin")
	configure(root, p, 200, more)
	return e, root, p
}

func configure(c *client, p *idp, want int, more map[string]any) (out map[string]any) {
	c.Helper()
	in := map[string]any{"enabled": true, "issuer": p.ts.URL, "clientId": "client", "clientSecret": p.secret, "label": "Corp",
		"allowedDomains": []string{}, "groupsClaim": "groups", "defaultRole": "viewer", "requireSso": false}
	maps.Copy(in, more)
	c.do("PUT", "/api/sso", in, want, &out)
	return out
}

func TestSSOSignIn(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, nil)
	b := e.browser()
	b.cookies[sessionCookie] = "planted" // session fixation
	if loc := b.signIn(p); loc != landed {
		t.Fatal(loc)
	}
	if b.cookies[sessionCookie] == "planted" || b.cookies[ssoCookie] != "" {
		t.Errorf("cookies %v", b.cookies)
	}
	var me profile
	b.client().do("GET", "/api/me", nil, 200, &me)
	if me.Email != "ann@corp.example" || me.Role != "viewer" || me.HasPassword || !me.SSO {
		t.Errorf("%+v", me)
	}
	b.client().do("POST", "/api/me/password", map[string]string{"current": "", "new": password}, 409, nil)
	for _, pw := range []string{"", password} {
		(&client{env: e}).do("POST", "/api/login", map[string]string{"email": "ann@corp.example", "password": pw}, 401, nil)
	}

	// The same subject is the same user, even with a new address.
	p.set(map[string]any{"email": "ann.new@corp.example"})
	b2 := e.browser()
	b2.signIn(p)
	var again profile
	b2.client().do("GET", "/api/me", nil, 200, &again)
	if again.ID != me.ID {
		t.Errorf("%+v", again)
	}
	// Another subject does not inherit the account that has its address.
	p.set(map[string]any{"sub": "s2"})
	if loc := e.browser().signIn(p); loc != "/login?sso_error=not_allowed" {
		t.Error(loc)
	}

	// An existing user is linked, and keeps role and password.
	root.do("POST", "/api/users", map[string]string{"email": "bob@corp.example", "password": password, "role": "member"}, 201, nil)
	p.set(map[string]any{"sub": "bob", "email": "BOB@corp.example", "email_verified": true})
	b3 := e.browser()
	b3.signIn(p)
	b3.client().do("GET", "/api/me", nil, 200, &me)
	if me.Email != "bob@corp.example" || me.Role != "member" || !me.HasPassword || !me.SSO {
		t.Errorf("%+v", me)
	}
	var sessions, long int
	e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		return db.QueryRow(t.Context(), "SELECT count(*) FILTER (WHERE sso), count(*) FILTER (WHERE sso AND expires_at > now() + interval '12 hours') FROM sessions").Scan(&sessions, &long)
	})
	if sessions != 3 || long != 0 {
		t.Errorf("%d sso sessions, %d too long", sessions, long)
	}
	if p.hits > 2 {
		t.Errorf("discovery fetched %d times", p.hits)
	}

	// Switching SSO off ends its sessions, and only those.
	configure(root, p, 200, map[string]any{"enabled": false, "clientSecret": ""})
	b3.client().do("GET", "/api/me", nil, 401, nil)
	root.do("GET", "/api/me", nil, 200, nil)
}

func TestSSORefusals(t *testing.T) {
	t.Parallel()
	e, _, p := ssoEnv(t, map[string]any{"allowedDomains": []string{"Corp.example"}})
	e.login("evil", "taken@corp.example", "admin")
	for name, tc := range map[string]struct {
		want   string
		claims map[string]any
		header map[string]any
		forged bool
	}{
		"no email":           {"not_allowed", map[string]any{"email": nil}, nil, false},
		"broken email":       {"not_allowed", map[string]any{"email": "Ann <ann@corp.example>"}, nil, false},
		"unverified":         {"not_allowed", map[string]any{"email_verified": false}, nil, false},
		"unverified string":  {"not_allowed", map[string]any{"email_verified": "false"}, nil, false},
		"wrong domain":       {"not_allowed", map[string]any{"email": "ann@other.example"}, nil, false},
		"subdomain":          {"not_allowed", map[string]any{"email": "ann@x.corp.example"}, nil, false},
		"suffix":             {"not_allowed", map[string]any{"email": "ann@evilcorp.example"}, nil, false},
		"other organisation": {"not_allowed", map[string]any{"email": "taken@corp.example"}, nil, false},
		"nonce":              {"failed", map[string]any{"nonce": "x"}, nil, false},
		"no nonce":           {"failed", map[string]any{"nonce": nil}, nil, false},
		"audience":           {"failed", map[string]any{"aud": "someone"}, nil, false},
		"two audiences":      {"failed", map[string]any{"aud": []string{"client", "someone"}}, nil, false},
		"authorized party":   {"failed", map[string]any{"azp": "someone"}, nil, false},
		"issuer":             {"failed", map[string]any{"iss": "https://evil.example"}, nil, false},
		"expired":            {"failed", map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}, nil, false},
		"no subject":         {"failed", map[string]any{"sub": ""}, nil, false},
		"NUL in subject":     {"failed", map[string]any{"sub": "a\x00b"}, nil, false},
		"signature":          {"failed", nil, nil, true},
		"alg none":           {"failed", nil, map[string]any{"alg": "none"}, false},
		"alg HS256":          {"failed", nil, map[string]any{"alg": "HS256"}, false},
	} {
		p.mu.Lock()
		p.claims, p.header, p.forged = tc.claims, tc.header, tc.forged
		p.mu.Unlock()
		b := e.browser()
		if loc := b.signIn(p); loc != "/login?sso_error="+tc.want {
			t.Errorf("%s: %s", name, loc)
		}
		if b.cookies[sessionCookie] != "" {
			t.Errorf("%s: got a session", name)
		}
	}
	p.mu.Lock()
	p.claims, p.header, p.forged = nil, nil, false
	p.mu.Unlock()
	if loc := e.browser().signIn(p); loc != landed {
		t.Error("the unmodified token must work: " + loc)
	}
}

func TestSSOState(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, nil)
	expect := func(b *browser, q url.Values, want string) {
		t.Helper()
		if _, loc := b.callback("acme", q); loc != want {
			t.Errorf("%s, want %s", loc, want)
		}
	}
	const expired = "/login?sso_error=expired"
	with := func(q url.Values, k, v string) url.Values {
		q = maps.Clone(q)
		q.Set(k, v)
		return q
	}

	b := e.browser()
	q := b.start(p)
	expect(b, with(q, "state", "x"), expired)
	b = e.browser()
	q = b.start(p)
	keep := maps.Clone(b.cookies)
	expect(b, q, landed)
	b.cookies = keep
	expect(b, q, expired) // replay

	// Login CSRF: the attacker's response in the victim's browser.
	b = e.browser()
	q = b.start(p)
	expect(e.browser(), q, expired)
	expect(b, q, expired) // used up by the attempt
	victim := e.browser()
	victim.start(p)
	expect(victim, e.browser().start(p), expired)

	b = e.browser()
	q = b.start(p)
	e.sql("UPDATE sso_states SET expires_at = now()")
	expect(b, q, expired)
	expect(e.browser(), url.Values{}, expired)

	b = e.browser()
	q = b.start(p)
	expect(b, with(q, "error", "access_denied"), "/login?sso_error=denied")
	b = e.browser()
	q = b.start(p)
	expect(b, with(q, "error", "server_error"), "/login?sso_error=failed")
	b = e.browser()
	q = b.start(p)
	expect(b, with(q, "code", "guess"), "/login?sso_error=failed")
	b = e.browser()
	q = b.start(p)
	expect(b, with(q, "iss", "https://evil.example"), "/login?sso_error=failed")
	b = e.browser()
	q = b.start(p)
	expect(b, with(q, "iss", p.ts.URL), landed)

	// Configuration removed while the browser was away.
	b = e.browser()
	q = b.start(p)
	e.sql("UPDATE sso_config SET enabled = false")
	expect(b, q, "/login?sso_error=unavailable")
	b = e.browser()
	for _, org := range []string{"acme", "nope", "", "a%27--"} {
		if code, loc := b.get("/api/sso/start?org=" + org); code != 303 || loc != "/login?sso_error=unavailable" {
			t.Errorf("%q: %d %s", org, code, loc)
		}
	}
	for _, bad := range []string{"//evil.example", "https://evil.example", `/\evil.example`, "evil", "/a%0d%0aX:y", "/%00", "javascript:alert(1)", "/%09/evil.example"} {
		if code, loc := b.get("/api/sso/start?org=acme&return=" + bad); code != 400 {
			t.Errorf("return %q: %d %s", bad, code, loc)
		}
	}
	e.s.logins.period = time.Hour
	for range 5000 {
		e.s.logins.allow("sso callback 127.0.0.1", 5000)
	}
	last, _ := b.callback("acme", nil)
	if last != 429 {
		t.Errorf("callback is not limited: %d", last)
	}
	_ = root
}

func TestSSOGroups(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, map[string]any{"defaultRole": "none", "groupsClaim": "roles"})
	mk := func(name, external string) (g group) {
		root.do("POST", "/api/groups", map[string]any{"name": name, "externalName": external}, 201, &g)
		return g
	}
	devs, admins, manual := mk("devs", "x-devs"), mk("admins", "x-admins"), mk("manual", "")
	grant := func(g group, role string) {
		root.do("POST", "/api/grants", map[string]any{"subjectType": "group", "subjectId": g.ID, "role": role}, 201, nil)
	}
	grant(devs, "developer")
	grant(admins, "admin")
	role := func(b *browser) string {
		t.Helper()
		var me profile
		b.client().do("GET", "/api/me", nil, 200, &me)
		return me.Role
	}
	signIn := func(claim any) *browser {
		t.Helper()
		p.set(map[string]any{"roles": claim, "groups": []string{"x-admins"}}) // the wrong claim must not count
		b := e.browser()
		if loc := b.signIn(p); loc != landed {
			t.Fatal(loc)
		}
		return b
	}
	b := signIn(nil)
	if r := role(b); r != "none" {
		t.Error(r)
	}
	b.client().do("GET", "/api/users", nil, 403, nil)
	if b = signIn([]string{"x-devs", "unknown", "X-ADMINS"}); role(b) != "developer" {
		t.Error(role(b))
	}
	if b = signIn("x-admins"); role(b) != "admin" {
		t.Error(role(b))
	}
	b.client().do("GET", "/api/users", nil, 200, nil)

	// The manual membership survives, the ones from SSO go away.
	var me profile
	b.client().do("GET", "/api/me", nil, 200, &me)
	root.do("PUT", fmt.Sprintf("/api/groups/%d", manual.ID), map[string]any{"name": "manual", "memberIds": []int64{me.ID}}, 200, nil)
	old := b
	if b = signIn([]string{}); role(b) != "none" || role(old) != "none" {
		t.Error("rights from a removed group remain")
	}
	members := func() string {
		var gs []group
		root.do("GET", "/api/groups", nil, 200, &gs)
		s := ""
		for _, g := range gs {
			for _, m := range g.Members {
				s += g.Name + ":" + m.Via + " "
			}
		}
		return s
	}
	if m := members(); m != "manual:manual " {
		t.Error(m)
	}
	signIn([]string{"x-devs"})
	if m := members(); m != "devs:sso manual:manual " {
		t.Error(m)
	}
	// Renaming the external group removes who came in through the old name.
	root.do("PUT", fmt.Sprintf("/api/groups/%d", devs.ID), map[string]any{"name": "devs", "externalName": "y"}, 200, nil)
	if m := members(); m != "manual:manual " {
		t.Error(m)
	}
	var au page[auditEntry]
	root.do("GET", "/api/audit?limit=200", nil, 200, &au)
	for _, want := range []string{"login.sso", "user.groups", "user.create", "sso.update"} {
		if !slices.ContainsFunc(au.Items, func(a auditEntry) bool { return a.Action == want }) {
			t.Errorf("audit lacks %s", want)
		}
	}
	for _, a := range au.Items {
		if strings.Contains(fmt.Sprint(a), p.secret) {
			t.Error("secret in the audit log")
		}
	}
}

// TestSSOGroupOverage has a user in too many groups for the token.
func TestSSOGroupOverage(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, nil)
	missing := func() (n int) {
		var au page[auditEntry]
		root.do("GET", "/api/audit?limit=200", nil, 200, &au)
		for _, a := range au.Items {
			if a.Action == "user.groups_missing" && a.Target == "ann@corp.example" {
				n++
			}
		}
		return n
	}
	overage := func(claim string) map[string]any {
		return map[string]any{"_claim_names": map[string]string{claim: "src1"}, "_claim_sources": map[string]any{"src1": map[string]string{"endpoint": "https://graph.example/x"}}}
	}
	for _, tc := range []struct {
		claims map[string]any
		want   int
	}{{nil, 0}, {overage("other"), 0}, {overage("groups"), 1}} {
		p.set(tc.claims)
		if loc := e.browser().signIn(p); loc != landed {
			t.Error(loc)
		}
		if n := missing(); n != tc.want {
			t.Errorf("%v: %d entries, want %d", tc.claims, n, tc.want)
		}
	}
}

// TestSSOMixUp plays a malicious provider of one organisation that sends the
// victim's browser on to the provider of another one, to be given its code.
func TestSSOMixUp(t *testing.T) {
	t.Parallel()
	e, _, honest := ssoEnv(t, nil)
	evil := newIDP(t)
	pool := x509.NewCertPool()
	pool.AddCert(honest.ts.Certificate())
	pool.AddCert(evil.ts.Certificate())
	e.s.oidc = newOIDCClient(pool)
	configure(e.login("evil", "evil@evil.example", "admin"), evil, 200, nil)

	start := func(b *browser, org string) url.Values {
		t.Helper()
		_, loc := b.get("/api/sso/start?org=" + org)
		u, err := url.Parse(loc)
		if err != nil || u.Query().Get("state") == "" {
			t.Fatal(loc)
		}
		return u.Query()
	}
	for name, tc := range map[string]struct{ state, org string }{
		"victim's state, honest address":   {"victim", "acme"}, // the only address the honest provider returns codes to
		"attacker's state, honest address": {"attacker", "acme"},
		"attacker's state, evil address":   {"attacker", "evil"},
	} {
		attacker, victim := e.browser(), e.browser()
		own := start(attacker, "acme") // the attacker will want to redeem the code here
		lured := start(victim, "evil")
		// The evil provider redirects to the honest one with the attacker's challenge and
		// nonce. The victim has a session there, so a code comes back at once.
		code := honest.authorize(honest.ts.URL + "/auth?" + own.Encode()).Get("code")
		q := url.Values{"code": {code}, "state": {map[string]string{"victim": lured.Get("state"), "attacker": own.Get("state")}[tc.state]}}
		if status, loc := victim.callback(tc.org, q); status != 303 || !strings.HasPrefix(loc, "/login?sso_error=") {
			t.Errorf("%s: %d %s", name, status, loc)
		}
		if evil.tokens != 0 || honest.tokens != 0 {
			t.Fatalf("%s: the code was sent to a token endpoint", name)
		}
		if victim.cookies[sessionCookie] != "" {
			t.Errorf("%s: got a session", name)
		}
	}
	// Each organisation's own flow still works.
	if loc := e.browser().signIn(honest); loc != landed {
		t.Error(loc)
	}
	if status, _ := e.browser().get("/api/sso/callback?code=x&state=y"); status != 404 {
		t.Errorf("shared callback: %d", status)
	}
}

func TestSSOConfig(t *testing.T) {
	t.Parallel()
	bare := newEnv(t, nil).login("acme", "a@example.com", "admin")
	var out map[string]any
	bare.do("GET", "/api/sso", nil, 200, &out)
	if out["available"] != false || out["configured"] != false {
		t.Error(out)
	}
	bare.do("PUT", "/api/sso", `{"issuer":"https://x.example"}`, 409, nil)

	e := newEnv(t, func(c *Config) { c.SecretKey = testKey })
	p, other := newIDP(t), newIDP(t)
	e.trust(p)
	c := e.login("acme", "root@example.com", "admin")
	anon := &client{env: e}
	config := func(want string) {
		t.Helper()
		var raw json.RawMessage
		anon.do("GET", "/api/auth-config", nil, 200, &raw)
		if string(raw) != `{"sso":`+want+`}` {
			t.Error(string(raw))
		}
	}
	config(`{"enabled":false,"org":null,"label":null}`)
	configure(c, p, 400, map[string]any{"clientSecret": ""})
	for _, bad := range []map[string]any{
		{"issuer": "http://idp.example"}, {"issuer": "https://a:b@idp.example"}, {"issuer": ""}, {"issuer": p.ts.URL + "/nothing"}, {"clientId": ""},
		{"defaultRole": "admin"}, {"defaultRole": "x"}, {"allowedDomains": []string{"a b"}}, {"allowedDomains": []string{"*"}},
		{"issuer": "https://login.microsoftonline.com/common/v2.0"}, {"issuer": "https://login.microsoftonline.com/Organizations/v2.0"},
		{"issuer": "https://login.microsoftonline.com/consumers/v2.0"}, {"issuer": "https://accounts.google.com"},
	} {
		configure(c, p, 400, bad)
	}
	out = configure(c, p, 200, map[string]any{"requireSso": true})
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), p.secret) || out["secretSet"] != true || out["redirectUrl"] != fmt.Sprintf("https://ward.example/api/sso/callback/%d", orgID(e, "acme")) {
		t.Error(string(b))
	}
	var stored []byte
	e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		return db.QueryRow(t.Context(), "SELECT client_secret FROM sso_config").Scan(&stored)
	})
	if len(stored) == 0 || strings.Contains(string(stored), p.secret) {
		t.Error("secret is not encrypted")
	}
	config(`{"enabled":true,"org":"acme","label":"Corp"}`)
	configure(c, p, 200, map[string]any{"clientSecret": nil, "label": "New"})

	// The stored secret must not be sent to a new issuer.
	configure(c, other, 400, map[string]any{"clientSecret": nil})
	configure(c, other, 200, nil)
	configure(c, p, 200, nil)

	second := e.login("beta", "b@example.com", "admin")
	config(`{"enabled":true,"org":null,"label":null}`)
	second.do("GET", "/api/sso", nil, 200, &out)
	if out["configured"] != false || out["issuer"] != "" {
		t.Errorf("another organisation's configuration: %v", out)
	}
	second.do("DELETE", "/api/sso", nil, 404, nil)
	c.do("DELETE", "/api/sso", nil, 204, nil)
	config(`{"enabled":false,"org":null,"label":null}`)
}

func TestRequireSSO(t *testing.T) {
	t.Parallel()
	e, root, p := ssoEnv(t, nil)
	m := e.login("acme", "m@corp.example", "member")
	g := e.login("acme", "g@corp.example", "none")
	var me profile
	g.do("GET", "/api/me", nil, 200, &me)
	root.do("POST", "/api/grants", map[string]any{"subjectType": "user", "subjectId": me.ID, "role": "admin"}, 201, nil)
	g.do("GET", "/api/users", nil, 200, nil)
	tok := root.newToken()

	configure(root, p, 200, map[string]any{"requireSso": true})
	m.do("GET", "/api/me", nil, 401, nil)
	g.do("GET", "/api/me", nil, 401, nil) // only the organisation role counts for emergency access
	root.do("GET", "/api/me", nil, 200, nil)
	tok.do("GET", "/api/me", nil, 403, nil)
	tok.push(testReport())
	anon := &client{env: e}
	anon.do("POST", "/api/login", map[string]string{"email": "m@corp.example", "password": password}, 403, nil)
	anon.do("POST", "/api/login", map[string]string{"email": "m@corp.example", "password": "wrong"}, 401, nil)
	e.session("root@example.com")

	p.set(map[string]any{"email": "m@corp.example"})
	b := e.browser()
	if loc := b.signIn(p); loc != landed {
		t.Error(loc)
	}
	b.client().do("GET", "/api/me", nil, 200, nil)
	var u profile
	b.client().do("GET", "/api/me", nil, 200, &u)
	root.do("DELETE", fmt.Sprintf("/api/users/%d", u.ID), nil, 204, nil)
	b.client().do("GET", "/api/me", nil, 401, nil)
}

// TestSSRF is not parallel: it switches off the exception the other tests need.
func TestSSRF(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_SSO", "0")
	p := newIDP(t)
	o := newOIDCClient(p.ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
	if _, err := o.provider(t.Context(), p.ts.URL, true); err == nil || !strings.Contains(err.Error(), "public internet") || p.hits != 0 {
		t.Errorf("private issuer: %v, %d hits", err, p.hits)
	}
	// By name, so that only the check of the dialled address can catch it.
	if _, err := o.http.Get(strings.Replace(p.ts.URL, "127.0.0.1", "localhost", 1)); err == nil || !strings.Contains(err.Error(), "public internet") {
		t.Error(err)
	}
	for _, bad := range []string{"https://127.0.0.1", "https://localhost/x", "https://169.254.169.254", "https://[::1]", "https://10.1.2.3/realms/a", "https://100.100.100.200"} {
		if _, err := parseIssuer(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}

	t.Setenv("WARDORI_ALLOW_PRIVATE_SSO", "1")
	for _, k := range []string{"jwks_uri", "token_endpoint", "authorization_endpoint"} {
		p.doc = map[string]any{k: "http://127.0.0.1/x"}
		if _, err := o.provider(t.Context(), p.ts.URL, true); err == nil {
			t.Errorf("%s without https accepted", k)
		}
	}
	p.doc = map[string]any{"issuer": "https://other.example"}
	if _, err := o.provider(t.Context(), p.ts.URL, true); err == nil {
		t.Error("document of another issuer accepted")
	}
	p.doc = map[string]any{"padding": strings.Repeat("x", 2*maxProviderBody)}
	if _, err := o.provider(t.Context(), p.ts.URL, true); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Error(err)
	}
	redirect := httptest.NewTLSServer(http.RedirectHandler(p.ts.URL+"/jwks", http.StatusFound))
	defer redirect.Close()
	if resp, err := o.http.Get(redirect.URL); err != nil || resp.StatusCode != 302 {
		t.Errorf("redirect was followed: %v %v", resp, err)
	}
}

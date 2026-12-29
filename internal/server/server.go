// Package server is the Wardori dashboard backend: REST API, embedded web
// app and background scan worker on top of PostgreSQL.
package server

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	maxBody       = 1 << 20
	maxIngestBody = 64 << 20
	maxLimit      = 200
	poolSize      = 24
	orgPoolSize   = 8 // connections that one organisation can use at a time
)

type Config struct {
	DatabaseURL         string
	Addr                string
	PublicURL           string
	GitToken            string // sent only to GitTokenHost, for projects of GitTokenOrg
	GitTokenHost        string
	GitTokenOrg         string
	IssuesToken         string // opens GitHub issues; for the same host and organisation as GitToken
	GitHubWebhookSecret string
	SlackWebhook        string
	SecureCookies       bool
	TrustedProxies      []string // addresses or CIDRs whose X-Forwarded-For is believed
	SecretKey           string   // base64 of 32 bytes; encrypts client secrets, needed for single sign-on
	Scan                func(ctx context.Context, dir string, p ScanRequest) (*model.Report, error)
	Logger              *slog.Logger
	OnListen            func(addr string)
}

type ScanRequest struct {
	Project, Branch, Commit, SourceRepo string
	Skip                                []model.Kind // kinds that the organisation turned off
	History                             bool         // also look for secrets in earlier commits
	CheckKeys                           bool         // ask who issued a leaked key whether it still works
}

type server struct {
	cfg       Config
	log       *slog.Logger
	db        *pool
	logins    *limiter
	bcryptSem chan struct{} // bounds CPU spent on password hashing
	health    *pool         // of its own, so that a busy server is not reported as dead
	deviceKey []byte        // signs the cookie of browsers that have signed in before

	spool        *spool
	uploads      *slots // reports being received, per organisation
	orgIngests   *slots // reports being processed, per organisation
	ingests      *slots // reports being processed; bounds memory
	exports      *slots // files being made of the list of findings, for all organisations
	ingestWait   time.Duration
	loginDelay   time.Duration // longest slow-down of guesses at one account
	delayed      atomic.Int64
	proxies      []netip.Prefix
	proxyWarning sync.Once
	wake         chan struct{} // tells the worker that a scan was queued
	notify       sync.WaitGroup
	notifySem    chan struct{} // bounds concurrent Slack notifications
	oidc         *oidcClient
	aead         cipher.AEAD  // nil without a secret key
	trackers     *http.Client // talks to Jira, GitHub, GitLab, Redmine and webhooks
	ai           *http.Client // talks to the Anthropic API
}

func (s *server) close() {
	s.db.close()
	s.health.close()
}

// Run migrates the database, then serves until ctx is cancelled.
func Run(ctx context.Context, cfg Config) error {
	s, err := newServer(ctx, cfg)
	if err != nil {
		return err
	}
	defer s.close()

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var worker sync.WaitGroup
	worker.Go(func() { s.runWorker(ctx) })

	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	s.log.Info("listening", "addr", ln.Addr().String())
	if cfg.OnListen != nil {
		cfg.OnListen(ln.Addr().String())
	}

	select {
	case err = <-served:
	case <-ctx.Done():
		s.log.Info("shutting down")
		stop, done := context.WithTimeout(context.Background(), 20*time.Second)
		defer done()
		err = srv.Shutdown(stop)
		<-served
	}
	cancel()
	worker.Wait()
	s.notify.Wait()
	return err
}

func newServer(ctx context.Context, cfg Config) (*server, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	proxies, err := parseProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(cfg.SecretKey)
	if err != nil {
		return nil, err
	}
	db, err := newPool(ctx, cfg.DatabaseURL, poolSize)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db); err != nil {
		return nil, err
	}
	db.perOrg = newSlots(orgPoolSize)
	health, err := newPool(ctx, cfg.DatabaseURL, 1)
	if err != nil {
		return nil, err
	}
	deviceKey, err := serverKey(ctx, db, "device")
	if err != nil {
		return nil, err
	}
	return &server{
		cfg: cfg, log: cfg.Logger, db: db,
		logins:    newLimiter(15 * time.Minute),
		bcryptSem: make(chan struct{}, 4),
		health:    health,
		deviceKey: deviceKey,

		spool:      &spool{max: maxSpool, grace: 10 * time.Second},
		uploads:    newSlots(4),
		orgIngests: newSlots(2),
		ingests:    newSlots(4),
		exports:    newSlots(2),
		ingestWait: 30 * time.Second,
		loginDelay: 5 * time.Second,
		proxies:    proxies,
		wake:       make(chan struct{}, 1),
		notifySem:  make(chan struct{}, 8),
		oidc:       newOIDCClient(nil),
		aead:       aead,
		trackers:   newPublicClient("the tracker", trackerTimeout, allowPrivateTickets),
		ai:         newPublicClient("the Anthropic API", aiTimeout, func() bool { return false }),
	}, nil
}

// access is what a route asks of the caller as such. What a caller may do with
// a certain project is decided in access.go.
type access int

const (
	public    access = iota
	person           // signed-in user, not an API token
	adminOnly        // user with an organisation-wide admin role
	tokenOnly        // API token
)

type handlerFunc func(w http.ResponseWriter, r *http.Request, c *caller) error

type route struct {
	pattern string
	need    access
	handle  handlerFunc
}

func (s *server) routes() []route {
	return []route{
		{"POST /api/login", public, s.login},
		{"POST /api/logout", public, s.logout},
		{"GET /api/auth-config", public, s.authConfig},
		{"GET /api/sso/start", public, s.ssoStart},
		{"GET /api/sso/callback/{org}", public, s.ssoCallback},

		{"GET /api/me", person, s.me},
		{"POST /api/me/password", person, s.changePassword},
		{"GET /api/environments", person, s.listEnvironments},
		{"GET /api/overview", person, s.overview},
		{"GET /api/projects", person, s.listProjects},
		{"POST /api/projects", person, s.createProject},
		{"GET /api/projects/{id}", person, s.getProject},
		{"PATCH /api/projects/{id}", person, s.updateProject},
		{"DELETE /api/projects/{id}", person, s.deleteProject},
		{"POST /api/projects/{id}/scan", person, s.scanProject},
		{"GET /api/projects/{id}/scans", person, s.listScans},
		{"GET /api/projects/{id}/packages", person, s.listPackages},
		{"GET /api/projects/{id}/owners", person, s.listOwners},
		{"GET /api/findings", person, s.listFindings},
		{"GET /api/findings/export", person, s.exportFindings},
		{"GET /api/findings/ai-markdown", person, s.aiMarkdown},
		{"GET /api/upgrades", person, s.listUpgrades},
		{"GET /api/upgrades/ai-markdown", person, s.upgradesAIMarkdown},
		{"GET /api/findings/{id}", person, s.getFinding},
		{"PATCH /api/findings/{id}", person, s.triage},
		{"POST /api/findings/{id}/ticket", person, s.createTicket},
		{"PUT /api/findings/{id}/ticket", person, s.linkTicket},
		{"POST /api/findings/{id}/suggestion", person, s.suggest},
		{"GET /api/report", person, s.downloadReport},
		{"POST /api/ingest", tokenOnly, s.ingest},

		{"GET /api/features", adminOnly, s.getFeatures},
		{"PATCH /api/features", adminOnly, s.patchFeatures},
		{"GET /api/sla", adminOnly, s.getSLA},
		{"PUT /api/sla", adminOnly, s.putSLA},
		{"GET /api/stale-projects", adminOnly, s.getStaleDays},
		{"PUT /api/stale-projects", adminOnly, s.putStaleDays},
		{"GET /api/report-schedule", adminOnly, s.getReportSchedule},
		{"PUT /api/report-schedule", adminOnly, s.putReportSchedule},
		{"POST /api/report-schedule/test", adminOnly, s.testReport},
		{"GET /api/automation/rules", adminOnly, s.listAutomationRules},
		{"POST /api/automation/rules", adminOnly, s.createAutomationRule},
		{"PUT /api/automation/rules/{id}", adminOnly, s.updateAutomationRule},
		{"DELETE /api/automation/rules/{id}", adminOnly, s.deleteAutomationRule},
		{"POST /api/automation/rules/preview", adminOnly, s.previewAutomationRule},
		{"GET /api/ai", adminOnly, s.getAI},
		{"PUT /api/ai", adminOnly, s.putAI},
		{"DELETE /api/ai", adminOnly, s.deleteAI},
		{"GET /api/jira", adminOnly, s.getJira},
		{"PUT /api/jira", adminOnly, s.putJira},
		{"DELETE /api/jira", adminOnly, s.deleteJira},
		{"GET /api/trackers/{target}", adminOnly, s.getTracker},
		{"PUT /api/trackers/{target}", adminOnly, s.putTracker},
		{"DELETE /api/trackers/{target}", adminOnly, s.deleteTracker},
		{"GET /api/sso", adminOnly, s.getSSO},
		{"PUT /api/sso", adminOnly, s.putSSO},
		{"DELETE /api/sso", adminOnly, s.deleteSSO},
		{"POST /api/environments", adminOnly, s.createEnvironment},
		{"DELETE /api/environments/{name}", adminOnly, s.deleteEnvironment},
		{"GET /api/groups", adminOnly, s.listGroups},
		{"POST /api/groups", adminOnly, s.createGroup},
		{"PUT /api/groups/{id}", adminOnly, s.updateGroup},
		{"DELETE /api/groups/{id}", adminOnly, s.deleteGroup},
		{"GET /api/grants", adminOnly, s.listGrants},
		{"POST /api/grants", adminOnly, s.createGrant},
		{"DELETE /api/grants/{id}", adminOnly, s.deleteGrant},
		{"GET /api/tokens", adminOnly, s.listTokens},
		{"POST /api/tokens", adminOnly, s.createToken},
		{"DELETE /api/tokens/{id}", adminOnly, s.deleteToken},
		{"GET /api/users", adminOnly, s.listUsers},
		{"POST /api/users", adminOnly, s.createUser},
		{"PATCH /api/users/{id}", adminOnly, s.updateUser},
		{"DELETE /api/users/{id}", adminOnly, s.deleteUser},
		{"GET /api/users/{id}/access", adminOnly, s.userAccess},
		{"GET /api/audit", adminOnly, s.listAudit},
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		mux.Handle(rt.pattern, s.endpoint(rt))
	}
	// Authenticated by its signature, so outside the session and CSRF checks.
	mux.HandleFunc("POST /api/webhooks/github", func(w http.ResponseWriter, r *http.Request) {
		s.finish(w, r, s.githubWebhook(w, r))
	})
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		s.finish(w, r, errNotFound)
	})
	mux.HandleFunc("/", serveSPA(distFS()))
	return s.secure(mux)
}

// endpoint is the single place where authentication, CSRF protection and route access are enforced.
func (s *server) endpoint(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.finish(w, r, func() error {
			var c *caller
			if rt.need != public {
				var err error
				if c, err = s.authenticate(r); err != nil {
					return err
				}
			}
			// A cross-site page cannot set a custom header without a CORS preflight, which is never granted.
			byToken := c != nil && c.token
			if r.Method != http.MethodGet && r.Method != http.MethodHead && !byToken && r.Header.Get("X-Wardori") != "1" {
				return fail(http.StatusForbidden, "missing X-Wardori header")
			}
			switch rt.need {
			case public:
			case person:
				if c.token {
					return errForbidden
				}
			case tokenOnly:
				if !c.token {
					return fail(http.StatusForbidden, "an API token is required")
				}
			default:
				if c.token || c.orgRole() < admin {
					return errForbidden
				}
			}
			if c != nil {
				r = r.WithContext(context.WithValue(r.Context(), orgKey{}, c.org))
			}
			return rt.handle(w, r, c)
		}())
	})
}

func (s *server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; "+
			"img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		if s.cfg.SecureCookies {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic", "path", r.URL.Path, "value", v, "stack", string(debug.Stack()))
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type apiError struct {
	code  int
	msg   string
	retry int // seconds, for Retry-After
}

func (e *apiError) Error() string { return e.msg }

func fail(code int, format string, args ...any) error {
	return &apiError{code: code, msg: fmt.Sprintf(format, args...)}
}

var errNotFound = fail(http.StatusNotFound, "not found")

// finish reports err to the client. Only apiError messages are meant for users.
func (s *server) finish(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		return
	}
	var ae *apiError
	if !errors.As(err, &ae) {
		if r.Context().Err() != nil {
			return // client is gone
		}
		if isBusy(err) {
			ae = errBusy
		} else {
			s.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
			ae = &apiError{code: http.StatusInternalServerError, msg: "internal error"}
		}
	}
	if ae.retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(ae.retry))
	}
	writeJSON(w, ae.code, map[string]string{"error": ae.msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(b)
	return nil
}

func noContent(w http.ResponseWriter, err error) error {
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
	}
	return err
}

func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return nil, fail(http.StatusRequestEntityTooLarge, "request body is larger than %d MB", limit>>20)
	}
	if err != nil {
		return nil, fail(http.StatusBadRequest, "could not read request body")
	}
	return b, nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	b, err := readBody(w, r, maxBody)
	if err != nil {
		return err
	}
	return unmarshal(b, v)
}

func unmarshal(b []byte, v any) error {
	if indexNUL(b) >= 0 {
		return fail(http.StatusBadRequest, "NUL characters are not allowed")
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fail(http.StatusBadRequest, "invalid JSON or wrong field type")
	}
	return nil
}

// indexNUL finds an escaped NUL character, which PostgreSQL cannot store. A raw NUL is invalid JSON anyway.
func indexNUL(b []byte) int {
	for i := 0; ; i += 2 { // skips the escaped character, so that \\u0000 is not a match
		n := bytes.IndexByte(b[min(i, len(b)):], '\\')
		if n < 0 {
			return -1
		}
		i += n
		if bytes.HasPrefix(b[i:], []byte(`\u0000`)) {
			return i
		}
	}
}

func stripNUL(b []byte) []byte {
	var out []byte
	for {
		i := indexNUL(b)
		if i < 0 {
			return append(out, b...)
		}
		out = append(out, b[:i]...)
		b = b[i+len(`\u0000`):]
	}
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, errNotFound
	}
	return id, nil
}

// query wraps URL parameters and remembers the first invalid one.
type query struct {
	url.Values
	err error
}

func newQuery(r *http.Request) *query {
	q := &query{Values: r.URL.Query()}
	for k, vs := range q.Values {
		for _, v := range vs {
			if strings.ContainsRune(v, 0) || !utf8.ValidString(v) || len(v) > 1000 {
				q.reject(k)
			}
		}
	}
	return q
}

func (q *query) reject(name string) {
	if q.err == nil {
		q.err = fail(http.StatusBadRequest, "invalid value for parameter %q", name)
	}
}

func (q *query) int(name string, def int) int {
	v := q.Get(name)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 32)
	if err != nil || n < 0 {
		q.reject(name)
	}
	return int(n)
}

func (q *query) limit() int { return min(q.int("limit", 50), maxLimit) }

func (q *query) flag(name string) bool {
	switch q.Get(name) {
	case "", "0", "false":
		return false
	case "1", "true":
		return true
	}
	q.reject(name)
	return false
}

// list splits a comma separated parameter whose values must all be in allowed.
func (q *query) list(name string, allowed map[string]bool) []string {
	if q.Get(name) == "" {
		return nil
	}
	vs := strings.Split(q.Get(name), ",")
	for _, v := range vs {
		if !allowed[v] {
			q.reject(name)
		}
	}
	return vs
}

func set(vs ...string) map[string]bool {
	m := make(map[string]bool, len(vs))
	for _, v := range vs {
		m[v] = true
	}
	return m
}

type page[T any] struct {
	Total int `json:"total"`
	Items []T `json:"items"`
}

func (s *server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if _, err := s.health.exec(ctx, "SELECT 1"); err != nil {
		s.log.Error("health check failed", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "database unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

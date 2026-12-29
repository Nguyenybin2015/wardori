package server

// Tests of docs/specs/feature-flags-existing.md. The code at the start of every
// name is that of the example in the specification.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const turnedOff = "this feature is turned off"

// flagNames are the flags that start turned on.
var flagNames = []string{
	"manualScan", "scheduledScan", "webhookScan", "reportUpload",
	"scanDependencies", "scanCode", "scanSecrets", "scanConfig", "scanLicenses",
	"ignoreIssues", "aiExport", "packages", "trends", "slackNew",
	"riskOwner", // of docs/specs/risk-owner.md
	"export",    // of docs/specs/export-findings.md
}

// ---- helpers

func checkFlags(t *testing.T, where string, got map[string]any, off []string) {
	t.Helper()
	for _, name := range flagNames {
		want := !slices.Contains(off, name)
		if v, ok := got[name]; !ok {
			t.Errorf("%s: flag %s is missing, want %t", where, name, want)
		} else if v != want {
			t.Errorf("%s: flag %s is %v, want %t", where, name, v, want)
		}
	}
}

// wantFlags checks all flags in /api/me and, for an administrator, in /api/features.
func (c *client) wantFlags(off ...string) {
	c.Helper()
	var me struct {
		Role     string
		Features map[string]any
	}
	c.do("GET", "/api/me", nil, 200, &me)
	checkFlags(c.T, "GET /api/me", me.Features, off)
	if me.Role == "admin" {
		var all map[string]any
		c.do("GET", "/api/features", nil, 200, &all)
		checkFlags(c.T, "GET /api/features", all, off)
	}
}

func (c *client) turn(on bool, names ...string) {
	c.Helper()
	body := map[string]bool{}
	for _, n := range names {
		body[n] = on
	}
	c.do("PATCH", "/api/features", body, 200, nil)
}

func (c *client) refused(method, path string, in any) {
	c.Helper()
	var out struct{ Error string }
	c.do(method, path, in, 409, &out)
	if out.Error != turnedOff {
		c.Errorf("%s %s: error %q, want %q", method, path, out.Error, turnedOff)
	}
}

func (c *client) newProject(name, repo string) int64 {
	c.Helper()
	var p project
	c.do("POST", "/api/projects", map[string]string{"name": name, "repoUrl": repo}, 201, &p)
	return p.ID
}

func ofKind(fp string, k model.Kind, source string) model.Finding {
	f := finding(fp)
	f.Kind, f.Sources = k, []string{source}
	if k != model.KindSCA && k != model.KindLicense {
		f.Package = nil
	}
	return f
}

func skippedRun(k model.Kind) model.ScannerRun {
	return model.ScannerRun{Name: string(k), Kinds: []model.Kind{}, Status: "skipped", Error: "turned off by a feature flag"}
}

func (e *env) wantScans(when string, project int64, trigger string, want int) {
	e.Helper()
	var n int
	e.value(&n, "SELECT count(*) FROM scans WHERE project_id = $1 AND trigger = $2", project, trigger)
	if n != want {
		e.Errorf("%s: project %d has %d scans with trigger %s, want %d", when, project, n, trigger, want)
	}
}

// work runs the background worker until the test ends.
func (e *env) work() {
	ctx, cancel := context.WithCancel(e.Context())
	done := make(chan struct{})
	go func() { e.s.runWorker(ctx); close(done) }()
	e.Cleanup(func() { cancel(); <-done })
}

// deliver sends a signed push with a delivery id of the caller's choice.
func (e *env) deliver(secret, id, body string) {
	e.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/webhooks/github", strings.NewReader(body))
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-GitHub-Event", "push")
	req.Header.Set("X-GitHub-Delivery", id)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 202 || string(b) != "{}" {
		e.Errorf("delivery %s: status %d %s, want 202 {}", id, resp.StatusCode, b)
	}
}

// slackLog records every message.
type slackLog struct {
	*httptest.Server
	mu   sync.Mutex
	msgs []string
}

func newSlackLog(t *testing.T) *slackLog {
	l := &slackLog{}
	l.Server = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		l.mu.Lock()
		defer l.mu.Unlock()
		l.msgs = append(l.msgs, string(b))
	}))
	t.Cleanup(l.Close)
	return l
}

// take returns the messages since the last call.
func (l *slackLog) take(e *env) []string {
	e.s.notify.Wait()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.msgs
	l.msgs = nil
	return out
}

func urgent(fp string) model.Finding { return withSeverity(fp, model.Critical) }

// ---- G1 to G4: the flags

func TestG1AllFlagsAreOnAfterInstall(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	for _, u := range []*client{c, v} {
		u.wantFlags()
		u.wantFeatures(false, false)
	}
}

func TestG1UpgradeKeepsSettings(t *testing.T) {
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
		if name < "migrations/007" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (name) VALUES ('acme')")
	exec("INSERT INTO org_settings (org_id, sla, sla_slack, sla_critical, sla_high) SELECT id, true, true, 3, 10 FROM orgs")

	c := startEnv(t, dsn, nil).login("acme", "a@example.com", "admin")
	c.wantFeatures(true, true)
	c.wantSLA(3, 10, nil, nil)
	c.wantFlags()
	c.turn(false, "packages")
	c.wantFlags("packages")
	c.wantFeatures(true, true)
	c.wantSLA(3, 10, nil, nil)
}

func TestG2AdminTurnsOffOneFlag(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	var before, out map[string]any
	c.do("GET", "/api/features", nil, 200, &before)
	c.do("PATCH", "/api/features", `{"aiExport":false}`, 200, &out)
	before["aiExport"] = false
	if !reflect.DeepEqual(out, before) {
		t.Errorf("PATCH: %v, want %v", out, before)
	}
	c.wantFlags("aiExport")
	v.wantFlags("aiExport")
	c.wantFeatures(false, false)
	if got := c.audits("features.update"); !slices.Equal(got, []string{"aiExport: true -> false"}) {
		t.Errorf("audit %q, want only %q", got, "aiExport: true -> false")
	}
}

func TestG2EveryFlagCanBeTurnedOffAndOn(t *testing.T) {
	t.Parallel()
	for _, name := range flagNames {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newEnv(t, nil).login("acme", "a@example.com", "admin")
			c.turn(false, name)
			c.wantFlags(name)
			c.turn(true, name)
			c.wantFlags()
			want := []string{name + ": false -> true", name + ": true -> false"} // newest first
			if got := c.audits("features.update"); !slices.Equal(got, want) {
				t.Errorf("audit %q, want %q", got, want)
			}
		})
	}
}

func TestG3OnlyAdminsChangeFlags(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, role := range []string{"viewer", "developer", "member"} {
		u, _ := c.addUser(role+"@example.com", role)
		u.do("PATCH", "/api/features", `{"aiExport":false}`, 403, nil)
	}
	c.wantFlags()
	c.do("PATCH", "/api/features", `{"aiExport":false}`, 200, nil)
}

func TestG4BadFlagRequests(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, body := range []string{
		`{"nope":false}`, `{"AIExport":false}`,
		`{"aiExport":null}`, `{"aiExport":"false"}`, `{"aiExport":0}`, `{"aiExport":{}}`,
		`{"aiExport":false,"nope":true}`, `{"aiExport":false,"packages":null}`, `{"aiExport":false,"packages":"no"}`,
	} {
		if got := c.status("PATCH", "/api/features", body); got != 400 {
			t.Errorf("PATCH %s: status %d, want 400", body, got)
		}
	}
	c.wantFlags()
	c.wantFeatures(false, false)
	if got := c.audits("features.update"); len(got) != 0 {
		t.Errorf("audit %q, want none", got)
	}
}

// ---- G5: the API while a flag is off

func TestG5ManualScanOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.Scan = noScan })
	c := e.login("acme", "a@example.com", "admin")
	dev, _ := c.addUser("d@example.com", "developer")
	view, _ := c.addUser("v@example.com", "viewer")
	other := e.login("evil", "b@example.com", "admin")
	id := c.newProject("app", "https://github.com/acme/app")
	path := fmt.Sprintf("/api/projects/%d/scan", id)

	c.turn(false, "manualScan")
	dev.refused("POST", path, nil)
	c.refused("POST", path, nil)
	e.wantScans("turned off", id, "manual", 0)
	(&client{env: e}).do("POST", path, nil, 401, nil)
	other.do("POST", path, nil, 404, nil)
	view.do("POST", path, nil, 403, nil)

	c.turn(true, "manualScan")
	dev.do("POST", path, nil, 202, nil)
	e.wantScans("turned on again", id, "manual", 1)
}

func TestG5ReportUploadOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	var out struct{ Token string }
	c.do("POST", "/api/tokens", map[string]any{"name": "scoped", "project": "app"}, 201, &out)
	scoped := &client{env: e, bearer: out.Token}
	p := tok.push(testReport(finding("1"))).ProjectID

	c.turn(false, "reportUpload")
	tok.refused("POST", "/api/ingest", testReport(finding("2")))
	scoped.refused("POST", "/api/ingest", testReport(finding("2")))
	fresh := testReport(finding("3"))
	fresh.Project = "new-project"
	tok.refused("POST", "/api/ingest", fresh)
	e.wantCount(1, "projects")
	e.wantCount(1, "scans")
	c.wantStatus(p, map[string]string{"1": "open"})

	(&client{env: e}).do("POST", "/api/ingest", testReport(), 401, nil)
	(&client{env: e, bearer: "wdr_wrong"}).do("POST", "/api/ingest", testReport(), 401, nil)
	c.do("POST", "/api/ingest", testReport(), 403, nil)
	scoped.do("POST", "/api/ingest", fresh, 403, nil)

	c.turn(true, "reportUpload")
	tok.push(testReport(finding("1"), finding("2")))
	c.wantStatus(p, map[string]string{"1": "open", "2": "open"})
}

func TestG5IgnoreIssuesOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	view, _ := c.addUser("v@example.com", "viewer")
	other := e.login("evil", "b@example.com", "admin")
	p := c.newToken().push(testReport(finding("1"))).ProjectID
	path := fmt.Sprintf("/api/findings/%d", c.issues(p)["1"].ID)
	const body = `{"status":"ignored","reason":"x"}`

	c.turn(false, "ignoreIssues")
	c.refused("PATCH", path, body)
	(&client{env: e}).do("PATCH", path, body, 401, nil)
	other.do("PATCH", path, body, 404, nil)
	view.do("PATCH", path, body, 403, nil)
	c.wantStatus(p, map[string]string{"1": "open"})

	c.turn(true, "ignoreIssues")
	c.do("PATCH", path, body, 200, nil)
}

func TestG5AIExportOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	view, _ := c.addUser("v@example.com", "viewer")
	tok := c.newToken()
	tok.push(testReport(finding("1")))
	const path = "/api/findings/ai-markdown"

	c.turn(false, "aiExport")
	c.refused("GET", path, nil)
	view.refused("GET", path, nil)
	(&client{env: e}).do("GET", path, nil, 401, nil)
	tok.do("GET", path, nil, 403, nil)

	c.turn(true, "aiExport")
	view.do("GET", path, nil, 200, nil)
}

func TestG5PackagesOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	view, _ := c.addUser("v@example.com", "viewer")
	nobody, _ := c.addUser("n@example.com", "none")
	other := e.login("evil", "b@example.com", "admin")
	tok := c.newToken()
	path := fmt.Sprintf("/api/projects/%d/packages", tok.push(testReport()).ProjectID)

	c.turn(false, "packages")
	c.refused("GET", path, nil)
	view.refused("GET", path, nil)
	(&client{env: e}).do("GET", path, nil, 401, nil)
	other.do("GET", path, nil, 404, nil)
	nobody.do("GET", path, nil, 404, nil)
	tok.do("GET", path, nil, 403, nil)

	c.turn(true, "packages") // the data was kept
	var pk page[model.Package]
	view.do("GET", path, nil, 200, &pk)
	if pk.Total != 1 || pk.Items[0].Name != "lodash" {
		t.Errorf("packages after turning the flag on again: %+v", pk)
	}
}

// ---- G6 to G8: scans of the server

func TestG6ScheduledScanOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.Scan = noScan })
	a, b := e.login("acme", "a@example.com", "admin"), e.login("beta", "b@example.com", "admin")
	pa, pb := a.newProject("app", "https://github.com/a/a"), b.newProject("app", "https://github.com/b/b")
	e.sql("UPDATE projects SET created_at = now() - interval '2 days'")

	a.turn(false, "scheduledScan")
	e.s.maintain(t.Context())
	e.wantScans("off in A", pa, "schedule", 0)
	e.wantScans("off in A", pb, "schedule", 1)

	a.turn(true, "scheduledScan")
	e.s.maintain(t.Context())
	e.wantScans("on again in A", pa, "schedule", 1)
	e.wantScans("on again in A", pb, "schedule", 1)
}

func TestG7WebhookScanOff(t *testing.T) {
	t.Parallel()
	const secret = "s3"
	const body = `{"ref":"refs/heads/main","repository":{"clone_url":"https://github.com/Acme/App.git","default_branch":"main"}}`
	e := newEnv(t, func(c *Config) { c.GitHubWebhookSecret, c.Scan = secret, noScan })
	a, b := e.login("acme", "a@example.com", "admin"), e.login("beta", "b@example.com", "admin")
	const repo = "https://github.com/acme/app"
	pa, pb := a.newProject("app", repo), b.newProject("app", repo)

	a.turn(false, "webhookScan")
	e.deliver(secret, "first", body)
	e.wantScans("off in A", pa, "webhook", 0)
	e.wantScans("off in A", pb, "webhook", 1)
	e.wantCount(1, "webhook_deliveries WHERE delivery_id = 'first'")

	b.turn(false, "webhookScan") // nobody is left to queue for
	e.deliver(secret, "second", body)
	e.wantCount(1, "webhook_deliveries WHERE delivery_id = 'second'")

	a.turn(true, "webhookScan")
	e.deliver(secret, "first", body)
	e.deliver(secret, "second", body)
	e.wantScans("same deliveries after turning it on", pa, "webhook", 0)
	e.deliver(secret, "third", body)
	e.wantScans("new push after turning it on", pa, "webhook", 1)
	e.wantScans("new push, off in B", pb, "webhook", 1)
}

func TestG8ScansThatWaitOrRunAreFinished(t *testing.T) {
	repo := gitServer(t)
	started := make(chan struct{}, 10)
	release := make(chan struct{})
	e := newEnv(t, func(c *Config) {
		c.Scan = func(ctx context.Context, _ string, _ ScanRequest) (*model.Report, error) {
			started <- struct{}{}
			select {
			case <-release:
				return testReport(), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	})
	c := e.login("acme", "a@example.com", "admin")
	e.work()
	for flag, trigger := range map[string]string{"manualScan": "manual", "scheduledScan": "schedule", "webhookScan": "webhook"} {
		scans := map[int64]int64{} // by project
		for i := range workers + 1 {
			p := c.newProject(fmt.Sprint(trigger, i), repo)
			var id int64
			e.value(&id, "INSERT INTO scans (project_id, status, trigger) VALUES ($1, 'queued', $2) RETURNING id", p, trigger)
			scans[p] = id
		}
		e.s.wakeWorker()
		for range workers {
			select {
			case <-started:
			case <-time.After(20 * time.Second):
				t.Fatal("the scans did not start")
			}
		}
		e.wantCount(workers, "scans WHERE status = 'running'")
		e.wantCount(1, "scans WHERE status = 'queued'")
		c.turn(false, flag)
		for range scans {
			release <- struct{}{}
		}
		<-started // the one that waited
		for p, id := range scans {
			if s := c.waitScan(p, id); s.Status != "done" {
				t.Errorf("%s turned off: scan %d is %s (%s), want done", flag, id, s.Status, s.Error)
			}
		}
	}
}

// ---- G9 to G13b: kinds of scans

// skips records the kinds that the server asked the scanner to leave out.
type skips struct {
	mu     sync.Mutex
	last   []string
	report func() *model.Report
}

func (s *skips) scan(_ context.Context, _ string, p ScanRequest) (*model.Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = []string{}
	for _, k := range p.Skip {
		s.last = append(s.last, string(k))
	}
	slices.Sort(s.last)
	return s.report(), nil
}

func (s *skips) want(t *testing.T, when string, kinds ...string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.Join(s.last, " ") != strings.Join(kinds, " ") {
		t.Errorf("%s: ScanRequest.Skip = %v, want %v", when, s.last, kinds)
	}
}

func TestG9SkippedKindsReachTheScanner(t *testing.T) {
	repo := gitServer(t)
	rec := &skips{report: func() *model.Report {
		r := testReport()
		r.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
			skippedRun(model.KindSecret), skippedRun(model.KindLicense),
		}
		return r
	}}
	e := newEnv(t, func(c *Config) { c.Scan = rec.scan })
	c := e.login("acme", "a@example.com", "admin")
	p := c.newProject("app", repo)
	seed := testReport(ofKind("dep", model.KindSCA, "trivy"), ofKind("key", model.KindSecret, "gitleaks"), ofKind("gpl", model.KindLicense, "policy"))
	seed.Branch = "trunk"
	seed.Scanners = []model.ScannerRun{
		{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA, model.KindLicense}},
		{Name: "gitleaks", Status: "ok", Kinds: []model.Kind{model.KindSecret}},
	}
	c.newToken().push(seed)

	path := fmt.Sprintf("/api/projects/%d/scan", p)
	var q struct{ ScanID int64 }
	c.do("POST", path, nil, 202, &q)
	c.turn(false, "scanSecrets", "scanLicenses") // after queuing, before the start
	e.work()
	if s := c.waitScan(p, q.ScanID); s.Status != "done" {
		t.Fatalf("scan: %+v", s)
	}
	rec.want(t, "scanSecrets and scanLicenses off", "license", "secret")
	c.wantStatus(p, map[string]string{"dep": "fixed", "key": "open", "gpl": "open"})
	var got project
	c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &got)
	if got.LastScanPartial {
		t.Error("lastScanPartial is true, want false when only flags left kinds out")
	}

	c.turn(true, "scanSecrets", "scanLicenses")
	c.do("POST", path, nil, 202, &q)
	c.waitScan(p, q.ScanID)
	rec.want(t, "all on")
}

func TestG9EveryScanFlagHasItsKind(t *testing.T) {
	repo := gitServer(t)
	rec := &skips{report: func() *model.Report { return testReport() }}
	e := newEnv(t, func(c *Config) { c.Scan = rec.scan })
	c := e.login("acme", "a@example.com", "admin")
	p := c.newProject("app", repo)
	e.work()
	for flag, kind := range map[string]string{
		"scanDependencies": "sca", "scanCode": "code", "scanSecrets": "secret", "scanConfig": "iac", "scanLicenses": "license",
	} {
		c.turn(false, flag)
		var q struct{ ScanID int64 }
		c.do("POST", fmt.Sprintf("/api/projects/%d/scan", p), nil, 202, &q)
		c.waitScan(p, q.ScanID)
		rec.want(t, flag+" off", kind)
		c.turn(true, flag)
	}
}

func TestG10OneKindOfScanMustStayOn(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	refuse := func(body string) {
		t.Helper()
		before := c.audits("features.update")
		var out struct{ Error string }
		c.do("PATCH", "/api/features", body, 409, &out)
		if out.Error == "" || out.Error == turnedOff {
			t.Errorf("PATCH %s: error %q, want one that says that one kind must stay on", body, out.Error)
		}
		if after := c.audits("features.update"); len(after) != len(before) {
			t.Errorf("PATCH %s: audit %q", body, after)
		}
	}
	refuse(`{"scanDependencies":false,"scanCode":false,"scanSecrets":false,"scanConfig":false,"scanLicenses":false}`)
	refuse(`{"scanDependencies":false,"scanCode":false,"scanSecrets":false,"scanConfig":false,"scanLicenses":false,"aiExport":false}`)
	c.wantFlags()

	four := []string{"scanDependencies", "scanCode", "scanSecrets", "scanConfig"}
	c.turn(false, four...)
	c.wantFlags(four...)
	refuse(`{"scanLicenses":false}`)
	c.wantFlags(four...)
}

func TestG11CIReportsKeepAllKinds(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	c.turn(false, "scanSecrets", "scanLicenses")
	report := func(fs ...model.Finding) *model.Report {
		r := testReport(fs...)
		r.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA, model.KindLicense}},
			{Name: "gitleaks", Status: "ok", Kinds: []model.Kind{model.KindSecret}},
		}
		return r
	}
	res := tok.push(report(ofKind("dep", model.KindSCA, "trivy"), ofKind("key", model.KindSecret, "gitleaks"), ofKind("gpl", model.KindLicense, "policy")))
	if res.New != 3 || res.Open != 3 {
		t.Errorf("%+v, want 3 new and 3 open", res)
	}
	c.wantStatus(res.ProjectID, map[string]string{"dep": "open", "key": "open", "gpl": "open"})
	tok.push(report(ofKind("dep", model.KindSCA, "trivy")))
	c.wantStatus(res.ProjectID, map[string]string{"dep": "open", "key": "fixed", "gpl": "fixed"})
}

func TestG12bSkippedKindsDoNotMakeAScanPartial(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	r := testReport()
	r.Scanners = append(r.Scanners, skippedRun(model.KindSecret), skippedRun(model.KindLicense))
	path := fmt.Sprintf("/api/projects/%d", tok.push(r).ProjectID)
	var p project
	c.do("GET", path, nil, 200, &p)
	if p.LastScanPartial || len(p.LastScanNotes) != 0 {
		t.Errorf("lastScanPartial %t, notes %q; want false and none", p.LastScanPartial, p.LastScanNotes)
	}
	r = testReport()
	r.Scanners = append(r.Scanners, skippedRun(model.KindSecret), model.ScannerRun{Name: "trivy", Status: "error", Error: "boom", Kinds: []model.Kind{model.KindLicense}})
	tok.push(r)
	c.do("GET", path, nil, 200, &p)
	if !p.LastScanPartial {
		t.Error("lastScanPartial is false although a scanner failed")
	}
}

func TestG13bLicenceScanReplacesPackages(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	path := fmt.Sprintf("/api/projects/%d/packages", tok.push(testReport()).ProjectID)
	want := func(when, names string) {
		t.Helper()
		var pk page[model.Package]
		c.do("GET", path, nil, 200, &pk)
		var got []string
		for _, p := range pk.Items {
			got = append(got, p.Name)
		}
		if strings.Join(got, " ") != names {
			t.Errorf("%s: packages %v, want %s", when, got, names)
		}
	}
	push := func(runs ...model.ScannerRun) {
		t.Helper()
		r := testReport()
		r.Scanners = append(runs, skippedRun(model.KindSCA))
		r.Packages = []model.Package{{Name: "express", Version: "4.0.0", Ecosystem: "npm"}, {Name: "react", Version: "19.0.0", Ecosystem: "npm"}}
		tok.push(r)
	}
	want("before", "lodash")
	push(model.ScannerRun{Name: "trivy", Status: "error", Error: "boom", Kinds: []model.Kind{model.KindLicense}})
	want("license failed", "lodash")
	push(model.ScannerRun{Name: "gitleaks", Status: "ok", Kinds: []model.Kind{model.KindSecret}})
	want("nothing listed packages", "lodash")
	push(model.ScannerRun{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindLicense}})
	want("license complete", "express react")
}

// ---- G14 to G19

func TestG14ReopenWhileIgnoringIsOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	m, _ := c.addUser("m@example.com", "member")
	tok := c.newToken()
	p := tok.push(testReport(finding("open"), finding("kept"), finding("back"))).ProjectID
	is := c.issues(p)
	path := func(fp string) string { return fmt.Sprintf("/api/findings/%d", is[fp].ID) }
	for _, fp := range []string{"kept", "back"} {
		m.do("PATCH", path(fp), `{"status":"ignored","reason":"test code"}`, 200, nil)
	}

	c.turn(false, "ignoreIssues")
	m.refused("PATCH", path("open"), `{"status":"ignored","reason":"x"}`)
	m.do("PATCH", path("back"), `{"status":"open"}`, 200, nil)
	c.wantStatus(p, map[string]string{"open": "open", "kept": "ignored", "back": "open"})
	// Ignores from before and those of the policy file stay in effect.
	tok.push(testReport(byPolicy("open", nil), finding("kept"), finding("back")))
	c.wantStatus(p, map[string]string{"open": "ignored", "kept": "ignored", "back": "open"})
}

func TestG15NoMessageAboutNewIssues(t *testing.T) {
	t.Parallel()
	slack := newSlackLog(t)
	e := newEnv(t, func(c *Config) { c.SlackWebhook = slack.URL })
	a, b := e.login("acme", "a@example.com", "admin"), e.login("beta", "b@example.com", "admin")
	ta, tb := a.newToken(), b.newToken()

	a.turn(false, "slackNew")
	ta.push(testReport(urgent("1")))
	res := tb.push(testReport(urgent("1")))
	if got := slack.take(e); len(got) != 1 || !strings.Contains(got[0], res.URL+`"`) {
		t.Errorf("messages %q, want only one with %s", got, res.URL)
	}
	a.turn(true, "slackNew")
	res = ta.push(testReport(urgent("1"), urgent("2")))
	if got := slack.take(e); len(got) != 1 || !strings.Contains(got[0], res.URL+`"`) || !strings.Contains(got[0], "1 new critical") {
		t.Errorf("messages after turning it on again: %q, want one about one issue with %s", got, res.URL)
	}
}

func TestG15NoMessageAfterAServerScan(t *testing.T) {
	repo := gitServer(t)
	slack := newSlackLog(t)
	n := 0
	rec := &skips{report: func() *model.Report { n++; return testReport(urgent(fmt.Sprint(n))) }}
	e := newEnv(t, func(c *Config) { c.SlackWebhook, c.Scan = slack.URL, rec.scan })
	c := e.login("acme", "a@example.com", "admin")
	p := c.newProject("app", repo)
	e.work()
	scan := func() []string {
		t.Helper()
		var q struct{ ScanID int64 }
		c.do("POST", fmt.Sprintf("/api/projects/%d/scan", p), nil, 202, &q)
		if s := c.waitScan(p, q.ScanID); s.Status != "done" {
			t.Fatalf("scan: %+v", s)
		}
		// The message follows the end of the scan.
		var got []string
		for i := 0; i < 20 && len(got) == 0; i++ {
			time.Sleep(50 * time.Millisecond)
			got = slack.take(e)
		}
		return got
	}
	c.turn(false, "slackNew")
	if got := scan(); len(got) != 0 {
		t.Errorf("messages %q, want none", got)
	}
	c.turn(true, "slackNew")
	if got := scan(); len(got) != 1 {
		t.Errorf("messages %q, want one", got)
	}
}

func TestG16SlackNewWithoutWebhook(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, on := range []bool{false, true} {
		var out map[string]any
		c.do("PATCH", "/api/features", map[string]bool{"slackNew": on}, 200, &out)
		if out["slackNew"] != on || out["slackConfigured"] != false {
			t.Errorf("slackNew %v, slackConfigured %v; want %t and false", out["slackNew"], out["slackConfigured"], on)
		}
	}
	c.wantFlags()
}

func TestG17TrendsOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()
	tok.push(testReport(finding("1"), finding("2")))
	tok.push(testReport(finding("1")))
	get := func() (m map[string]any) {
		t.Helper()
		c.do("GET", "/api/overview", nil, 200, &m)
		return m
	}
	before := get()
	if trend, _ := before["trend"].([]any); len(trend) != 30 || before["mttrDays"] == nil || before["fixedLast30d"] != 1.0 {
		t.Fatalf("overview while on: %v", before)
	}
	c.turn(false, "trends")
	off := get()
	for _, k := range []string{"trend", "mttrDays"} {
		if v, ok := off[k]; !ok || v != nil {
			t.Errorf("%s = %v (present: %t), want null", k, v, ok)
		}
	}
	want := map[string]any{}
	for k, v := range before {
		want[k] = v
	}
	want["trend"], want["mttrDays"] = nil, nil
	if !reflect.DeepEqual(off, want) {
		t.Errorf("overview %v, want %v", off, want)
	}
	c.turn(true, "trends")
	if on := get(); !reflect.DeepEqual(on, before) {
		t.Errorf("overview after turning it on again %v, want %v", on, before)
	}
}

func TestG18OtherOrganisationsAreNotAffected(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	a, b := e.login("acme", "a@example.com", "admin"), e.login("beta", "b@example.com", "admin")
	a.turn(false, "aiExport")
	a.wantFlags("aiExport")
	b.wantFlags()
	a.refused("GET", "/api/findings/ai-markdown", nil)
	b.do("GET", "/api/findings/ai-markdown", nil, 200, nil)
	if got := b.audits("features.update"); len(got) != 0 {
		t.Errorf("audit of the other organisation: %q", got)
	}
}

func TestG19LocalDashboard(t *testing.T) {
	rec := httptest.NewRecorder()
	newLocalHandler(testReport(finding("1")), nil).ServeHTTP(rec, httptest.NewRequest("GET", "/api/me", nil))
	var me struct{ Features map[string]any }
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || rec.Code != 200 {
		t.Fatal(rec.Code, err)
	}
	for _, name := range append([]string{"sla", "slaSlack", "tickets"}, flagNames...) {
		want := slices.Contains([]string{"aiExport", "packages", "trends"}, name)
		if v, ok := me.Features[name]; !ok || v != want {
			t.Errorf("%s = %v (present: %t), want %t", name, v, ok, want)
		}
	}
}

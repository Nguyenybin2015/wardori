package server

// Tests of docs/specs/secrets-in-history.md.

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	historyFlag   = "scanSecretHistory"
	historyCommit = "0123456789abcdef0123456789abcdef01234567"
)

func historySecret(fp string) model.Finding {
	return model.Finding{Fingerprint: fp, Kind: model.KindSecret, RuleID: "github-pat", Title: "Secret in git history: github pat", Severity: model.High, Score: 540,
		Sources: []string{"gitleaks-history"}, Location: model.Location{File: "src/a.py", StartLine: 3, Commit: historyCommit}}
}

func TestH16AIMarkdownNamesTheCommit(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.newToken().push(testReport(historySecret("old"), finding("1")))
	req, _ := http.NewRequest("GET", c.ts.URL+"/api/findings/ai-markdown", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var got []string
	for l := range strings.Lines(string(b)) {
		if strings.HasPrefix(l, "- Location: ") {
			got = append(got, strings.TrimSpace(l))
		}
	}
	if want := []string{"- Location: src/a.py:3 (commit 0123456)", "- Location: package.json"}; !slices.Equal(got, want) {
		t.Errorf("locations %q, want %q", got, want)
	}
}

func TestH16TicketNamesTheCommit(t *testing.T) {
	file := func(f model.Finding) string {
		for _, fact := range (&server{}).describe(&issue{Finding: f}).facts {
			if strings.HasPrefix(fact, "File: ") {
				return fact
			}
		}
		return ""
	}
	f := historySecret("old")
	if got, want := file(f), "File: src/a.py:3 (commit 0123456)"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	f.Location.Commit = ""
	if got, want := file(f), "File: src/a.py:3"; got != want {
		t.Errorf("without a commit: %q, want %q", got, want)
	}
}

func TestH17FlagIsOffByDefault(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	want := func(when string, on bool) {
		t.Helper()
		var all map[string]any
		c.do("GET", "/api/features", nil, 200, &all)
		if all[historyFlag] != on {
			t.Errorf("%s: GET /api/features: %s is %v, want %t", when, historyFlag, all[historyFlag], on)
		}
		var me struct{ Features map[string]any }
		c.do("GET", "/api/me", nil, 200, &me)
		if me.Features[historyFlag] != on {
			t.Errorf("%s: GET /api/me: %s is %v, want %t", when, historyFlag, me.Features[historyFlag], on)
		}
	}
	want("at first", false)
	for _, on := range []bool{true, false} {
		var out map[string]any
		c.do("PATCH", "/api/features", map[string]bool{historyFlag: on}, 200, &out)
		if out[historyFlag] != on {
			t.Errorf("PATCH answers %s = %v, want %t", historyFlag, out[historyFlag], on)
		}
		want(fmt.Sprintf("set to %t", on), on)
	}
}

// cloned is what a scan was given.
type cloned struct {
	history bool
	shallow string // git rev-parse --is-shallow-repository
	commits string // how many can be reached from HEAD
	file    string
}

type cloneLog struct {
	mu   sync.Mutex
	last cloned
}

func (l *cloneLog) scan(ctx context.Context, dir string, p ScanRequest) (*model.Report, error) {
	git := func(args ...string) string {
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			return fmt.Sprintf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	b, _ := os.ReadFile(filepath.Join(dir, "main.txt"))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = cloned{p.History, git("rev-parse", "--is-shallow-repository"), git("rev-list", "--count", "HEAD"), string(b)}
	return testReport(), nil
}

// scanNow scans the project and returns what the scanner was given.
func (l *cloneLog) scanNow(c *client, project int64) cloned {
	c.Helper()
	l.mu.Lock()
	l.last = cloned{}
	l.mu.Unlock()
	var q struct{ ScanID int64 }
	c.do("POST", fmt.Sprintf("/api/projects/%d/scan", project), nil, 202, &q)
	if s := c.waitScan(project, q.ScanID); s.Status != "done" {
		c.Fatalf("scan is %s (%s), want done", s.Status, s.Error)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last
}

// historyServer is gitServer with three commits. It returns the directory above the repository too.
func historyServer(t *testing.T) (repo, root string) {
	t.Helper()
	repo = gitServer(t)
	root = filepath.Dir(os.Getenv("GIT_SSL_CAINFO"))
	for i := range 2 {
		cmd := exec.Command("git", "-C", filepath.Join(root, "app.git"), "commit", "-q", "--allow-empty", "-m", fmt.Sprint(i))
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git commit: %v %s", err, out)
		}
	}
	return repo, root
}

func TestH18HistoryNeedsBothFlags(t *testing.T) {
	repo, _ := historyServer(t)
	l := &cloneLog{}
	e := newEnv(t, func(c *Config) { c.Scan = l.scan })
	c := e.login("acme", "a@example.com", "admin")
	p := c.newProject("app", repo)
	e.work()
	check := func(when string, want bool) {
		t.Helper()
		if got := l.scanNow(c, p); got.history != want {
			t.Errorf("%s: ScanRequest.History = %t, want %t", when, got.history, want)
		}
	}
	check("at first", false)
	c.turn(true, historyFlag)
	check("both on", true)
	c.turn(false, "scanSecrets")
	check("scanSecrets off", false)
	c.turn(false, historyFlag)
	c.turn(true, "scanSecrets")
	check(historyFlag+" off", false)
}

func TestH19HistoryIsFetched(t *testing.T) {
	repo, _ := historyServer(t)
	l := &cloneLog{}
	e := newEnv(t, func(c *Config) { c.Scan = l.scan })
	c := e.login("acme", "a@example.com", "admin")
	p := c.newProject("app", repo)
	e.work()
	if got, want := l.scanNow(c, p), (cloned{false, "true", "1", "hello"}); got != want {
		t.Errorf("history off: %+v, want %+v", got, want)
	}
	c.turn(true, historyFlag)
	if got, want := l.scanNow(c, p), (cloned{true, "false", "3", "hello"}); got != want {
		t.Errorf("history on: %+v, want %+v", got, want)
	}
}

// depthOne is the line of the git protocol that asks for one commit; its length comes first.
var depthOne = regexp.MustCompile(`000cdeepen 1|000ddeepen 1\n`)

func TestH19ScanWithoutHistoryWhenItCannotBeFetched(t *testing.T) {
	_, root := historyServer(t)
	git := &cgi.Handler{Path: "/usr/lib/git-core/git-http-backend", Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	var refused atomic.Int64
	// It has the certificate of gitServer. It serves only the newest commit.
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			sent, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			plain := sent
			if r.Header.Get("Content-Encoding") == "gzip" {
				z, err := gzip.NewReader(bytes.NewReader(sent))
				if err == nil {
					plain, err = io.ReadAll(z)
				}
				if err != nil {
					t.Error(err)
				}
			}
			if bytes.Contains(plain, []byte("want ")) && !depthOne.Match(plain) {
				refused.Add(1)
				http.Error(w, "no history today", http.StatusInternalServerError)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(sent))
		}
		git.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	l := &cloneLog{}
	e := newEnv(t, func(c *Config) { c.Scan = l.scan })
	c := e.login("acme", "a@example.com", "admin")
	p := c.newProject("app", ts.URL+"/app.git")
	c.turn(true, historyFlag)
	e.work()
	if got, want := l.scanNow(c, p), (cloned{true, "true", "1", "hello"}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if refused.Load() == 0 {
		t.Error("the server did not ask for the history")
	}
}

func TestH20HistoryIssuesAreClosedByHistoryOnly(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	tok := c.newToken()
	run := func(name, status, note string) model.ScannerRun {
		return model.ScannerRun{Name: name, Status: status, Error: note, Kinds: []model.Kind{model.KindSecret}}
	}
	push := func(runs []model.ScannerRun, fs ...model.Finding) int64 {
		t.Helper()
		r := testReport(fs...)
		r.Scanners = runs
		return tok.push(r).ProjectID
	}
	gitleaks, history := run("gitleaks", "ok", ""), run("gitleaks-history", "ok", "")
	both := []model.ScannerRun{gitleaks, history}
	current := ofKind("current", model.KindSecret, "gitleaks")
	for _, tc := range []struct {
		name string
		runs []model.ScannerRun
		old  string // status of the issue from the history
	}{
		{"no history", []model.ScannerRun{gitleaks}, "open"},
		{"history with a note", []model.ScannerRun{gitleaks, run("gitleaks-history", "ok", "shallow clone")}, "open"},
		{"history failed", []model.ScannerRun{gitleaks, run("gitleaks-history", "error", "boom")}, "open"},
		{"history ok", both, "fixed"},
	} {
		p := push(both, current, historySecret("old"))
		c.wantStatus(p, map[string]string{"current": "open", "old": "open"})
		push(tc.runs)
		got := c.issues(p)
		if got["old"].Status != tc.old {
			t.Errorf("%s: the issue of the history is %q, want %q", tc.name, got["old"].Status, tc.old)
		}
		if got["current"].Status != "fixed" {
			t.Errorf("%s: the issue of the current code is %q, want fixed", tc.name, got["current"].Status)
		}
	}
}

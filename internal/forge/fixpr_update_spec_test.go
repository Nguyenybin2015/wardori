package forge

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/fix"
)

var _ func(ctx context.Context, dir, base, token string, p fix.Plan, body string) (FixPR, error) = UpdateFixPR

// statefulPR is a pull or merge request kept by prAPI.
type statefulPR struct {
	number      int
	state       string // open, closed or merged
	head, base  string
	title, body string
	fork        bool
	createdAt   time.Time
}

// prAPI imitates the pull request endpoints of both providers, with state.
type prAPI struct {
	*httptest.Server
	provider string
	mu       sync.Mutex
	prs      []*statefulPR
	writes   []string // "METHOD path"
	payloads []map[string]any
	fail     string // method that answers 500 and echoes the credentials
}

func (a *prAPI) list() string {
	if a.provider == GitLab {
		return "/projects/own%2Fr/merge_requests"
	}
	return "/repos/own/r/pulls"
}

func (a *prAPI) create() string { return "POST " + a.list() }

func (a *prAPI) update(number int) string {
	method := map[string]string{GitHub: "PATCH", GitLab: "PUT"}[a.provider]
	return fmt.Sprintf("%s %s/%d", method, a.list(), number)
}

func (a *prAPI) url(number int) string {
	if a.provider == GitLab {
		return fmt.Sprintf("https://gitlab.com/own/r/-/merge_requests/%d", number)
	}
	return fmt.Sprintf("https://github.com/own/r/pull/%d", number)
}

func (a *prAPI) add(pr statefulPR) *statefulPR {
	pr.number = 1
	for _, p := range a.prs {
		pr.number = max(pr.number, p.number+1)
	}
	a.prs = append(a.prs, &pr)
	return &pr
}

func (a *prAPI) json(p *statefulPR) map[string]any {
	created := p.createdAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	createdStr := created.UTC().Format(time.RFC3339)
	if a.provider == GitLab {
		state, source := p.state, 1
		if state == "open" {
			state = "opened"
		}
		if p.fork {
			source = 2
		}
		return map[string]any{"id": 1000 + p.number, "iid": p.number, "web_url": a.url(p.number), "state": state, "title": p.title,
			"description": p.body, "source_branch": p.head, "target_branch": p.base, "source_project_id": source, "target_project_id": 1, "created_at": createdStr}
	}
	state, repo := p.state, "Own/R" // GitHub names ignore case
	var mergedAt any
	if state == "merged" {
		state, mergedAt = "closed", "2026-01-02T03:04:05Z"
	}
	if p.fork {
		repo = "own/r-fork"
	}
	return map[string]any{"id": 1000 + p.number, "number": p.number, "html_url": a.url(p.number), "state": state, "merged_at": mergedAt,
		"title": p.title, "body": p.body, "created_at": createdStr, "base": map[string]any{"ref": p.base},
		"head": map[string]any{"ref": p.head, "repo": map[string]any{"full_name": repo}}}
}

func (a *prAPI) find(q map[string][]string) []map[string]any {
	get := func(key string) string { return strings.Join(q[key], "") }
	head, base, state, perPage := get("source_branch"), get("target_branch"), cmp.Or(get("state"), "all"), 20
	if a.provider == GitHub {
		head, base, state, perPage = strings.TrimPrefix(get("head"), "own:"), get("base"), cmp.Or(get("state"), "open"), 30
	}
	out := []map[string]any{}
	for _, p := range a.prs {
		v := a.json(p)
		if (head == "" || head == p.head) && (base == "" || base == p.base) && (state == "all" || state == v["state"]) {
			out = append(out, v)
		}
	}
	if get("sort") != "asc" {
		slices.Reverse(out)
	}
	page := 1
	_, _ = fmt.Sscan(get("per_page"), &perPage)
	_, _ = fmt.Sscan(get("page"), &page)
	lo := min((page-1)*perPage, len(out))
	return out[lo:min(lo+perPage, len(out))]
}

func (a *prAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	auth, path := r.Header.Get("Authorization"), r.URL.EscapedPath()
	if auth != "Bearer "+token {
		reply(401, map[string]any{"message": "bad credentials"})
		return
	}
	var in map[string]any
	if r.Method != http.MethodGet {
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.writes, a.payloads = append(a.writes, r.Method+" "+path), append(a.payloads, in)
	}
	if r.Method == a.fail {
		reply(500, map[string]any{"message": "failed for " + auth})
		return
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if s, ok := in[k].(string); ok {
				return s
			}
		}
		return ""
	}
	if path == a.list() {
		switch r.Method {
		case http.MethodGet:
			reply(200, a.find(r.URL.Query()))
		case http.MethodPost:
			pr := a.add(statefulPR{state: "open", title: str("title"), body: str("body", "description"),
				head: str("head", "source_branch"), base: str("base", "target_branch")})
			reply(201, a.json(pr))
		default:
			reply(405, nil)
		}
		return
	}
	for _, p := range a.prs {
		if path != fmt.Sprintf("%s/%d", a.list(), p.number) {
			continue
		}
		if r.Method != http.MethodGet && r.Method+" "+path != a.update(p.number) {
			break
		}
		p.title, p.body = cmp.Or(str("title"), p.title), cmp.Or(str("body", "description"), p.body)
		reply(200, a.json(p))
		return
	}
	reply(404, map[string]any{"message": "Not Found"})
}

// updateEnv is newRepo with a stateful API and a git that counts pushes.
type updateEnv struct {
	*testing.T
	bare, work, dev string // dev is a colleague's clone
	branch          string
	api             *prAPI
	log, race       string
}

// result is what one run returned and did.
type result struct {
	FixPR
	err      error
	pushes   int
	writes   []string
	payloads []map[string]any
}

func newUpdateEnv(t *testing.T, provider string) *updateEnv {
	bare, work := newRepo(t)
	e := &updateEnv{T: t, bare: bare, work: work, dev: filepath.Join(t.TempDir(), "dev"), branch: updateBranch("main"), api: &prAPI{provider: provider}}
	e.api.Server = httptest.NewServer(e.api)
	t.Cleanup(e.api.Close)
	e.connect(work)
	gitOut(t, bare, "clone", "-q", bare, e.dev)
	gitOut(t, e.dev, "config", "user.name", "Colleague")
	gitOut(t, e.dev, "config", "user.email", "colleague@example.com")

	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	e.log, e.race = filepath.Join(bin, "pushes"), filepath.Join(bin, "race")
	writeFile(t, e.log, "")
	writeFile(t, filepath.Join(bin, "git"), fmt.Sprintf(`#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = push ]; then
    echo push >>'%s'
    if [ -f '%s' ]; then '%s' --git-dir='%s' update-ref $(cat '%s'); fi
    break
  fi
done
exec '%s' "$@"
`, e.log, e.race, realGit, bare, e.race, realGit))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return e
}

// connect points origin of a clone at the provider, rewritten to the bare repository.
func (e *updateEnv) connect(clone string) {
	remote := "https://" + e.api.provider + ".com/own/r.git"
	gitOut(e.T, clone, "remote", "set-url", "origin", remote)
	gitOut(e.T, clone, "config", "url.file://"+e.bare+".insteadOf", remote)
}

func (e *updateEnv) countPushes() int {
	data, err := os.ReadFile(e.log)
	if err != nil {
		e.Fatal(err)
	}
	return strings.Count(string(data), "push")
}

func (e *updateEnv) runIn(clone, base string, p fix.Plan) result {
	e.Helper()
	pushes, writes := e.countPushes(), len(e.api.writes)
	pr, err := updateVerifiedFixPR(context.Background(), filepath.Join(clone, "app"), base, token, p, "Body", func(r Repo, tok string) (*Client, error) {
		c, err := New(r, tok)
		if err == nil {
			c.BaseURL = e.api.URL
		}
		return c, err
	}, passingGateOpts())
	if err != nil && strings.Contains(err.Error(), token) {
		e.Errorf("token in error: %v", err)
	}
	return result{pr, err, e.countPushes() - pushes, e.api.writes[writes:], e.api.payloads[writes:]}
}

func (e *updateEnv) run(p fix.Plan) result {
	e.Helper()
	return e.runIn(e.work, "main", p)
}

// want checks a run without errors. A left alone result must have a reason.
func (e *updateEnv) want(r result, status, url string, pushes int, writes ...string) {
	e.Helper()
	if r.err != nil || r.Status != status || r.URL != url {
		e.Fatalf("got %+v, error %v; want %s %s", r.FixPR, r.err, status, url)
	}
	if r.pushes != pushes || !slices.Equal(r.writes, writes) {
		e.Fatalf("%s: %d pushes and writes %v; want %d and %v", status, r.pushes, r.writes, pushes, writes)
	}
	if status == LeftAlone && strings.TrimSpace(r.Reason) == "" {
		e.Fatal("left alone without a reason")
	}
}

func (e *updateEnv) opened(p fix.Plan) {
	e.Helper()
	e.want(e.run(p), Opened, e.api.url(1), 1, e.api.create())
}

func (e *updateEnv) sha(rev string) string { return gitOut(e.T, e.bare, "rev-parse", rev) }

func (e *updateEnv) requirements() string {
	return gitOut(e.T, e.bare, "show", e.branch+":app/requirements.txt")
}

// pushBase commits a file to main from the colleague's clone.
func (e *updateEnv) pushBase(file, data string) {
	writeFile(e.T, filepath.Join(e.dev, file), data)
	gitOut(e.T, e.dev, "add", ".")
	gitOut(e.T, e.dev, "commit", "-qm", "change "+file)
	gitOut(e.T, e.dev, "push", "-q", "origin", "main")
}

// refused checks a run that met a branch without evidence from that run.
func (e *updateEnv) refused(r result) {
	e.Helper()
	if r.err == nil || !strings.Contains(r.err.Error(), "UNVERIFIED") || r.FixPR != (FixPR{}) {
		e.Fatalf("got %+v, error %v; want UNVERIFIED", r.FixPR, r.err)
	}
	if r.pushes != 0 || len(r.writes) != 0 {
		e.Fatalf("refused with %d pushes and writes %v", r.pushes, r.writes)
	}
}

// commit creates a commit in the bare repository without moving a branch.
func (e *updateEnv) commit(tree, message string, parents ...string) string {
	args := []string{"-c", "user.name=x", "-c", "user.email=x@x", "commit-tree", "-m", message}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	return gitOut(e.T, e.bare, append(args, tree)...)
}

var trailerRE = regexp.MustCompile(`(?:^|\n)Wardori-Fix: (\S+) (\S+)$`)

// checkCommit verifies the commit on the fix branch and returns its plan hash.
func (e *updateEnv) checkCommit() string {
	e.Helper()
	if got := gitOut(e.T, e.bare, "log", "-1", "--format=%P", e.branch); got != e.sha("main") {
		e.Errorf("parents %q, want only the current base", got)
	}
	msg := gitOut(e.T, e.bare, "log", "-1", "--format=%B", e.branch)
	m := trailerRE.FindStringSubmatch(msg)
	if m == nil {
		e.Fatalf("no trailer on the last line of %q", msg)
	}
	if m[2] != e.sha(e.branch+"^{tree}") {
		e.Errorf("trailer has tree %s", m[2])
	}
	return m[1]
}

func eachProvider(t *testing.T, test func(e *updateEnv)) {
	for _, provider := range []string{GitHub, GitLab} {
		t.Run(provider, func(t *testing.T) { test(newUpdateEnv(t, provider)) })
	}
}

func django(to string) fix.Plan {
	return fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", to)}}
}

func TestF1_OpenFixPRUnchanged(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	url, err := openVerifiedFixPR(context.Background(), filepath.Join(e.work, "app"), "main", token, django("3.2.13"), "Body", func(r Repo, tok string) (*Client, error) {
		c, err := New(r, tok)
		if err == nil {
			c.BaseURL = e.api.URL
		}
		return c, err
	}, passingGateOpts())
	if err != nil || url != e.api.url(1) || !slices.Equal(e.api.writes, []string{e.api.create()}) {
		t.Fatal(url, err, e.api.writes)
	}
	branch := branchName("main", django("3.2.13"))
	if !regexp.MustCompile(`^wardori/fix-[0-9a-f]{12}$`).MatchString(branch) {
		t.Errorf("branch %q", branch)
	}
	got := e.api.payloads[0]
	body, _ := got["body"].(string)
	if !strings.HasPrefix(body, "Body") || !strings.Contains(body, "Remediation Evidence Block") || got["head"] != branch {
		t.Errorf("payload %v", got)
	}
	if msg := gitOut(t, e.bare, "log", "-1", "--format=%B", branch); strings.Contains(msg, "Wardori-Fix") {
		t.Errorf("message %q", msg)
	}
}

func TestF3_StatusValues(t *testing.T) {
	if got := []string{Opened, Updated, Unchanged, LeftAlone}; !slices.Equal(got, []string{"opened", "updated", "unchanged", "left alone"}) {
		t.Errorf("got %q", got)
	}
}

func TestF3_WorkingCopyUndisturbed(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	gitOut(t, e.work, "switch", "-qc", "feature")
	gitOut(t, e.work, "commit", "-q", "--allow-empty", "-m", "unpushed")
	writeFile(t, filepath.Join(e.work, "staged"), "x")
	gitOut(t, e.work, "add", "staged")
	writeFile(t, filepath.Join(e.work, "app/requirements.txt"), "django==3.2 # dirty\n")
	hookRan := filepath.Join(t.TempDir(), "hook-ran")
	for _, hook := range []string{"post-checkout", "pre-commit", "commit-msg", "pre-push"} {
		writeFile(t, filepath.Join(e.work, ".git/hooks", hook), "#!/bin/sh\ntouch '"+hookRan+"'\nexit 1\n")
	}
	state := func() string {
		return gitOut(t, e.work, "status", "--porcelain=v2", "--branch") + gitOut(t, e.work, "diff") +
			gitOut(t, e.work, "for-each-ref", "refs/heads") + gitOut(t, e.work, "worktree", "list")
	}
	before := state()
	check := func(step string) {
		t.Helper()
		if after := state(); after != before {
			t.Errorf("%s: working copy disturbed:\n%s\n---\n%s", step, before, after)
		}
		if left, _ := os.ReadDir(os.Getenv("TMPDIR")); len(left) != 0 {
			t.Errorf("%s: temporary files left: %v", step, left)
		}
		if _, err := os.Stat(hookRan); err == nil {
			t.Errorf("%s: a hook ran", step)
		}
	}
	e.opened(django("3.2.13"))
	check("opened")
	e.want(e.run(django("3.2.13")), Unchanged, e.api.url(1), 0)
	check("unchanged")
	e.want(e.run(django("3.2.14")), Updated, e.api.url(1), 1, e.api.update(1))
	check("updated")
	if r := e.run(fix.Plan{Upgrades: []fix.Upgrade{pin("flask", "1.0", "1.1")}}); r.err == nil {
		t.Errorf("nothing applied: got %+v", r.FixPR)
	}
	check("nothing applied")
	gitOut(t, e.bare, "update-ref", "refs/heads/"+e.branch, e.commit("main^{tree}", "theirs", e.branch))
	e.want(e.run(django("3.2.15")), LeftAlone, e.api.url(1), 0)
	check("left alone")
}

func TestF3_TokenNotInErrors(t *testing.T) {
	// runIn looks for the token in every error.
	t.Run("api", func(t *testing.T) {
		eachProvider(t, func(e *updateEnv) {
			e.api.fail = "POST"
			if r := e.run(django("3.2.13")); r.err == nil || !strings.Contains(r.err.Error(), "***") {
				e.Errorf("create: %v", r.err)
			}
			e.api.fail = ""
			// The pushed branch has no evidence from a new run.
			if r := e.run(django("3.2.13")); r.err == nil || len(r.writes) != 0 {
				e.Errorf("recovery: %v %v", r.err, r.writes)
			}
			gitOut(e.T, e.bare, "update-ref", "-d", "refs/heads/"+e.branch)
			e.opened(django("3.2.13"))
			e.api.fail, _, _ = strings.Cut(e.api.update(1), " ")
			if r := e.run(django("3.2.14")); r.err == nil || !strings.Contains(r.err.Error(), "***") {
				e.Errorf("update: %v", r.err)
			}
		})
	})
	t.Run("push", func(t *testing.T) {
		e := newUpdateEnv(t, GitHub)
		writeFile(t, filepath.Join(e.bare, "hooks/pre-receive"), "#!/bin/sh\necho 'refused "+token+"' >&2\nexit 1\n")
		if r := e.run(django("3.2.13")); r.err == nil || !strings.Contains(r.err.Error(), "refused ***") || len(r.writes) != 0 {
			t.Errorf("error %v, writes %v", r.err, r.writes)
		}
	})
}

func TestF3_UnreachableRemoteHidesToken(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	t.Setenv("WARDORI_FORGE", GitHub)
	gitOut(t, e.work, "config", "http.sslVerify", "false")
	gitOut(t, e.work, "remote", "set-url", "origin", strings.Replace(srv.URL, "https://", "https://x:"+token+"@", 1)+"/own/r.git")
	if r := e.run(django("3.2.13")); r.err == nil || len(r.writes) != 0 {
		t.Errorf("error %v, writes %v", r.err, r.writes)
	}
}

func TestF4_BranchPerBase(t *testing.T) {
	a, b := updateBranch("main"), updateBranch("release")
	for _, name := range []string{a, b} {
		if !regexp.MustCompile(`^wardori/fixes-[0-9a-f]{12}$`).MatchString(name) {
			t.Errorf("branch %q", name)
		}
	}
	if a == b || a != updateBranch("main") {
		t.Errorf("main %q, release %q", a, b)
	}

	e := newUpdateEnv(t, GitHub)
	gitOut(t, e.bare, "branch", "release", "main")
	e.opened(django("3.2.13"))
	e.want(e.runIn(e.work, "release", django("3.2.13")), Opened, e.api.url(2), 1, e.api.create())
	if x, y := e.api.prs[0], e.api.prs[1]; x.head != a || x.base != "main" || y.head != b || y.base != "release" {
		t.Errorf("pull requests %+v %+v", x, y)
	}
}

func TestF5_CommitTrailer(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	e.pushBase("app/requirements.txt", "django==3.2\njinja2==2.0\n")
	d, j := pin("django", "3.2", "3.2.13"), pin("jinja2", "2.0", "2.1")
	e.opened(fix.Plan{Upgrades: []fix.Upgrade{d, j}})
	both := e.checkCommit()
	if got := gitOut(t, e.bare, "diff", "--name-only", "main", e.branch); got != "app/requirements.txt" {
		t.Errorf("changed %q", got)
	}
	e.want(e.run(fix.Plan{Upgrades: []fix.Upgrade{j, d}}), Unchanged, e.api.url(1), 0)
	e.want(e.run(fix.Plan{Upgrades: []fix.Upgrade{d}}), Updated, e.api.url(1), 1, e.api.update(1))
	if one := e.checkCommit(); one == both {
		t.Errorf("both plans have hash %s", one)
	}
}

func TestF6_Opened(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		r := e.run(django("3.2.13"))
		e.want(r, Opened, e.api.url(1), 1, e.api.create())
		plan := e.checkCommit()
		if got := e.requirements(); got != "django==3.2.13 # web\nflask>=1.0" {
			e.Errorf("content %q", got)
		}
		pr := e.api.prs[0]
		if pr.head != e.branch || pr.base != "main" || pr.title != "fix(deps): upgrade django to 3.2.13" ||
			!strings.HasPrefix(pr.body, "<!-- wardori-fix: "+plan+" -->") || !strings.Contains(pr.body, "Body") {
			e.Errorf("pull request %+v", pr)
		}
	})
}

func TestF7_ChangedBranchLeftAlone(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		ours := e.sha(e.branch)
		msg := gitOut(e.T, e.bare, "log", "-1", "--format=%B", ours)
		prs := e.api.prs
		for name, theirs := range map[string]string{
			"extra commit":                  e.commit("main^{tree}", "theirs", ours),
			"amended with the same message": e.commit("main^{tree}", msg, "main"),
			"merge commit":                  e.commit(ours+"^{tree}", msg, "main", ours),
			"no trailer":                    e.commit(ours+"^{tree}", "fix(deps): upgrade django to 3.2.13", "main"),
		} {
			e.Run(name, func(t *testing.T) {
				e := *e
				e.T = t
				gitOut(t, e.bare, "update-ref", "refs/heads/"+e.branch, theirs)
				for _, p := range []fix.Plan{django("3.2.13"), django("3.2.14")} {
					e.api.prs = prs
					e.want(e.run(p), LeftAlone, e.api.url(1), 0)
					e.api.prs = nil
					e.want(e.run(p), LeftAlone, "", 0)
					if e.sha(e.branch) != theirs {
						t.Fatal("overwrote their commit")
					}
				}
			})
		}
	})
}

func TestF8_Unchanged(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		sha := e.sha(e.branch)
		e.want(e.run(django("3.2.13")), Unchanged, e.api.url(1), 0)
		e.pushBase("README.md", "unrelated\n")
		e.want(e.run(django("3.2.13")), Unchanged, e.api.url(1), 0)
		if e.sha(e.branch) != sha {
			e.Error("branch moved")
		}
	})
}

func TestF9_PlanChanged(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		before := e.checkCommit()
		e.pushBase("README.md", "unrelated\n")
		r := e.run(django("3.2.14"))
		e.want(r, Updated, e.api.url(1), 1, e.api.update(1))
		plan := e.checkCommit()
		if plan == before {
			e.Error("same plan hash")
		}
		if got := e.requirements(); got != "django==3.2.14 # web\nflask>=1.0" {
			e.Errorf("content %q", got)
		}
		key := map[string]string{GitHub: "body", GitLab: "description"}[e.api.provider]
		body, _ := r.payloads[0][key].(string)
		if len(r.payloads[0]) != 2 || r.payloads[0]["title"] != "fix(deps): upgrade django to 3.2.14" ||
			!strings.HasPrefix(body, "<!-- wardori-fix: "+plan+" -->") || !strings.Contains(body, "Body") {
			e.Errorf("payload %v", r.payloads[0])
		}
		e.want(e.run(django("3.2.14")), Unchanged, e.api.url(1), 0)
	})
}

func TestF9_BaseFilesChanged(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		e.pushBase("app/requirements.txt", "django==3.2 # web\nflask>=2.0\n")
		e.want(e.run(django("3.2.13")), Updated, e.api.url(1), 1, e.api.update(1))
		e.checkCommit()
		if got := e.requirements(); got != "django==3.2.13 # web\nflask>=2.0" {
			e.Errorf("content %q", got)
		}
	})
}

func TestF9_RaceKeepsTheirCommit(t *testing.T) {
	for _, existing := range []bool{true, false} {
		t.Run(fmt.Sprintf("branch exists %t", existing), func(t *testing.T) {
			e := newUpdateEnv(t, GitHub)
			parent := "main"
			if existing {
				e.opened(django("3.2.13"))
				parent = e.branch
			}
			theirs := e.commit("main^{tree}", "theirs", parent)
			writeFile(t, e.race, "refs/heads/"+e.branch+" "+theirs)
			r := e.run(django("3.2.14"))
			if r.err == nil || r.pushes != 1 || len(r.writes) != 0 {
				t.Errorf("error %v, %d pushes, writes %v", r.err, r.pushes, r.writes)
			}
			if got := gitOut(t, e.bare, "for-each-ref", "--format=%(objectname)", "refs/heads/"+e.branch); got != theirs {
				t.Errorf("branch at %q, want their commit", got)
			}
		})
	}
}

func TestF10_ClosedWithSamePlanLeftAlone(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		p := django("3.2.13")
		e.opened(p)
		sha := e.sha(e.branch)
		e.api.prs[0].state = "closed"
		check := func(step string) {
			e.Helper()
			r := e.run(p)
			e.want(r, LeftAlone, e.api.url(1), 0)
			if !strings.Contains(strings.ToLower(r.Reason), "closed") {
				e.Errorf("%s: reason %q", step, r.Reason)
			}
		}
		check("branch kept")
		if e.sha(e.branch) != sha {
			e.Error("branch moved")
		}
		e.pushBase("app/requirements.txt", "django==3.2 # web\nflask>=2.0\n")
		check("base changed")
		gitOut(e.T, e.bare, "update-ref", "-d", "refs/heads/"+e.branch)
		check("branch deleted")
		if got := gitOut(e.T, e.bare, "for-each-ref", "refs/heads/"+e.branch); got != "" {
			e.Errorf("branch is back: %s", got)
		}
	})
}

func TestF10_OpensAgain(t *testing.T) {
	const same, other = "3.2.13", "3.2.14"
	for _, tc := range []struct {
		name    string
		state   string // of the first pull request
		newer   string // state of a later one with the same plan, if any
		next    string
		deleted bool
		pushes  int
	}{
		{"closed with another plan", "closed", "", other, false, 1},
		{"closed with another plan, branch deleted", "closed", "", other, true, 1},
		{"merged, branch deleted", "merged", "", same, true, 1},
		{"closed, then merged", "closed", "merged", same, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachProvider(t, func(e *updateEnv) {
				e.opened(django(same))
				first := e.api.prs[0]
				first.state = tc.state
				if tc.newer != "" {
					newer := *first
					newer.state = tc.newer
					e.api.add(newer)
				}
				if tc.deleted {
					gitOut(e.T, e.bare, "update-ref", "-d", "refs/heads/"+e.branch)
				}
				e.want(e.run(django(tc.next)), Opened, e.api.url(len(e.api.prs)), tc.pushes, e.api.create())
				if got, want := e.requirements(), "django=="+tc.next+" # web\nflask>=1.0"; got != want {
					e.Errorf("content %q", got)
				}
			})
		})
	}
}

// The merged commit is still on the branch: opening it again would need no push,
// and so would skip verification.
func TestF10_MergedBranchKeptIsRefused(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		e.api.prs[0].state = "merged"
		e.refused(e.run(django("3.2.13")))
	})
}

func TestF10_LatestPullRequestDecides(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		e.opened(django("3.2.13"))
		newer := *e.api.prs[0]
		e.api.prs[0].state, newer.state = "merged", "closed"
		e.api.add(newer)
		e.want(e.run(django("3.2.13")), LeftAlone, e.api.url(2), 0)
	})
}

func TestF10_ForksAndOtherBasesIgnored(t *testing.T) {
	for name, change := range map[string]func(*statefulPR){
		"open fork":         func(p *statefulPR) { p.fork = true },
		"closed fork":       func(p *statefulPR) { p.fork, p.state = true, "closed" },
		"closed other base": func(p *statefulPR) { p.base, p.state = "release", "closed" },
	} {
		t.Run(name, func(t *testing.T) {
			eachProvider(t, func(e *updateEnv) {
				e.opened(django("3.2.13"))
				change(e.api.prs[0])
				// That one is not ours, so the branch has no pull request.
				e.refused(e.run(django("3.2.13")))
				gitOut(e.T, e.bare, "update-ref", "-d", "refs/heads/"+e.branch)
				e.want(e.run(django("3.2.13")), Opened, e.api.url(2), 1, e.api.create())
				// A newer one that does not count must not hide ours either.
				hidden := *e.api.prs[0]
				e.api.add(hidden)
				e.want(e.run(django("3.2.13")), Unchanged, e.api.url(2), 0)
				e.want(e.run(django("3.2.14")), Updated, e.api.url(2), 1, e.api.update(2))
				e.api.prs[1].state = "closed"
				e.want(e.run(django("3.2.14")), LeftAlone, e.api.url(2), 0)
			})
		})
	}
}

func TestF11_PartialFailure(t *testing.T) {
	eachProvider(t, func(e *updateEnv) {
		p := fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.13"), pin("flask", "1.0", "1.1")}}
		r := e.run(p)
		if failed := fix.Failed(r.err); len(failed) != 1 || failed[0].Name != "flask" {
			e.Fatalf("got %+v, error %v; want only flask to fail", r.FixPR, r.err)
		}
		r.err = nil
		e.want(r, Opened, e.api.url(1), 1, e.api.create())
		e.checkCommit()
		if pr := e.api.prs[0]; pr.title != "fix(deps): upgrade django to 3.2.13" || !strings.Contains(pr.body, "- flask 1.0 -> 1.1") {
			e.Errorf("pull request %+v", pr)
		}
		if got := e.requirements(); got != "django==3.2.13 # web\nflask>=1.0" {
			e.Errorf("content %q", got)
		}
		sha := e.sha(e.branch)
		r = e.run(p)
		r.err = nil // whether the failure is reported again is not specified
		e.want(r, Unchanged, e.api.url(1), 0)
		if e.sha(e.branch) != sha {
			e.Error("branch moved")
		}
	})
}

func TestF11_AllFailed(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	bad := fix.Plan{Upgrades: []fix.Upgrade{pin("flask", "1.0", "1.1")}}
	fails := func() {
		t.Helper()
		if r := e.run(bad); r.err == nil || r.pushes != 0 || len(r.writes) != 0 {
			t.Errorf("error %v, %d pushes, writes %v", r.err, r.pushes, r.writes)
		}
	}
	fails()
	if got := gitOut(t, e.bare, "for-each-ref", "--format=%(refname)"); got != "refs/heads/main" {
		t.Errorf("refs %s", got)
	}
	e.opened(django("3.2.13"))
	fails()
}

func TestF12_ShallowClone(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	e.pushBase("README.md", "one\n")
	clone := func() string {
		dir := filepath.Join(t.TempDir(), "shallow")
		gitOut(t, e.bare, "clone", "-q", "--depth", "1", "file://"+e.bare, dir)
		e.connect(dir)
		if gitOut(t, dir, "rev-parse", "--is-shallow-repository") != "true" {
			t.Fatal("not shallow")
		}
		return dir
	}
	e.want(e.runIn(clone(), "main", django("3.2.13")), Opened, e.api.url(1), 1, e.api.create())
	e.checkCommit()
	e.pushBase("README.md", "two\n")
	e.pushBase("README.md", "three\n")
	e.want(e.runIn(clone(), "main", django("3.2.13")), Unchanged, e.api.url(1), 0)
	e.pushBase("app/requirements.txt", "django==3.2 # web\nflask>=2.0\n")
	e.want(e.runIn(clone(), "main", django("3.2.13")), Updated, e.api.url(1), 1, e.api.update(1))
	e.checkCommit()
	if n := gitOut(t, e.bare, "rev-list", "--count", e.branch); n != "6" {
		t.Errorf("branch has %s commits, want the whole history", n)
	}
}

func TestF12_FullCloneStaysFull(t *testing.T) {
	e := newUpdateEnv(t, GitHub)
	e.opened(django("3.2.13"))
	e.pushBase("README.md", "one\n")
	e.want(e.run(django("3.2.13")), Unchanged, e.api.url(1), 0)
	e.pushBase("app/requirements.txt", "django==3.2 # web\nflask>=2.0\n")
	e.want(e.run(django("3.2.13")), Updated, e.api.url(1), 1, e.api.update(1))
	if got := gitOut(t, e.work, "rev-parse", "--is-shallow-repository"); got != "false" {
		t.Error("the clone became shallow")
	}
}

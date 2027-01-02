package forge

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/fix"
)

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	// The helpers read bare repositories, which a global
	// safe.bareRepository=explicit would refuse.
	cmd := exec.Command("git", append([]string{"-c", "safe.bareRepository=all"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
		t.Fatal(err)
	}
}

// newRepo returns a bare origin and a clone whose configured remote looks like
// GitHub but is rewritten to the bare repository.
func newRepo(t *testing.T) (bare, work string) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip(err)
	}
	clearForgeEnv(t)
	installFakePython(t)
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // lock files
	root := t.TempDir()
	bare, work = filepath.Join(root, "bare.git"), filepath.Join(root, "work")
	gitOut(t, root, "init", "-q", "--bare", "-b", "main", bare)
	gitOut(t, root, "init", "-q", "-b", "main", work)
	gitOut(t, work, "config", "user.name", "Dev")
	gitOut(t, work, "config", "user.email", "dev@example.com")
	gitOut(t, work, "config", "url."+bare+".insteadOf", "https://github.com/own/r.git")
	gitOut(t, work, "remote", "add", "origin", "https://github.com/own/r.git")
	writeFile(t, filepath.Join(work, "app/requirements.txt"), "django==3.2 # web\nflask>=1.0\n")
	gitOut(t, work, "add", ".")
	gitOut(t, work, "commit", "-qm", "init")
	gitOut(t, work, "push", "-q", "origin", "main")
	return bare, work
}

func pin(name, from, to string) fix.Upgrade {
	return fix.Upgrade{Ecosystem: "pypi", Name: name, From: from, To: to, File: "requirements.txt", Fixes: []string{"CVE-1"}}
}

func TestOpenFixPR(t *testing.T) {
	bare, work := newRepo(t)
	api := newFakeAPI(t, GitHub)
	newClient := func(r Repo, tok string) (*Client, error) {
		c, err := New(r, tok)
		if err == nil {
			c.BaseURL = api.URL
		}
		return c, err
	}

	// The user is on another branch, with an unpushed commit, staged and
	// unstaged changes, and hooks that must not run.
	gitOut(t, work, "switch", "-qc", "feature")
	gitOut(t, work, "commit", "-q", "--allow-empty", "-m", "unpushed")
	writeFile(t, filepath.Join(work, "staged"), "x")
	gitOut(t, work, "add", "staged")
	writeFile(t, filepath.Join(work, "app/requirements.txt"), "django==3.2 # dirty\n")
	for _, hook := range []string{"post-checkout", "pre-commit", "commit-msg", "pre-push"} {
		writeFile(t, filepath.Join(work, ".git/hooks", hook), "#!/bin/sh\ntouch "+filepath.Join(work, "hook-ran")+"\nexit 1\n")
	}
	state := func() string {
		return gitOut(t, work, "status", "--porcelain=v2", "--branch") + gitOut(t, work, "diff") +
			gitOut(t, work, "for-each-ref", "refs/heads") + gitOut(t, work, "worktree", "list")
	}
	before := state()

	dir := filepath.Join(work, "app")
	// One upgrade that fails stops all of them.
	partial := fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.13"), pin("flask", "1.0", "1.1")}}
	url, err := openVerifiedFixPR(context.Background(), dir, "main", token, partial, "Body", newClient, passingGateOpts())
	if url != "" || len(fix.Failed(err)) != 1 || fix.Failed(err)[0].Name != "flask" || len(api.bodies) != 0 {
		t.Fatal(url, err, api.bodies)
	}

	plan := fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.13")}}
	url, err = openVerifiedFixPR(context.Background(), dir, "main", token, plan, "Body", newClient, passingGateOpts())
	if url != "https://new" || err != nil {
		t.Fatal(url, err)
	}
	if after := state(); after != before {
		t.Errorf("working copy disturbed:\n%s\n---\n%s", before, after)
	}
	if left, _ := os.ReadDir(os.Getenv("TMPDIR")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	branch := branchName("main", plan)
	if got := api.bodies[0]; got["head"] != branch || got["base"] != "main" || got["title"] != "fix(deps): upgrade django to 3.2.13" {
		t.Errorf("PR %v", got)
	}
	wantMsg := "fix(deps): upgrade django to 3.2.13\n\n- django 3.2 -> 3.2.13 in requirements.txt (CVE-1)"
	if got := gitOut(t, bare, "log", "-1", "--format=%B", branch); got != wantMsg {
		t.Errorf("message %q", got)
	}
	if got := gitOut(t, bare, "rev-parse", branch+"^"); got != gitOut(t, bare, "rev-parse", "main") {
		t.Error("not based on the remote base branch")
	}
	if got := gitOut(t, bare, "diff", "--name-only", "main", branch); got != "app/requirements.txt" {
		t.Errorf("changed %q", got)
	}
	if got := gitOut(t, bare, "show", branch+":app/requirements.txt"); got != "django==3.2.13 # web\nflask>=1.0" {
		t.Errorf("content %q", got)
	}

	// Somebody pushes to the fix branch: a second run must keep their commit.
	theirs := gitOut(t, bare, "-c", "user.name=x", "-c", "user.email=x@x", "commit-tree", "-p", branch, "-m", "theirs", branch+"^{tree}")
	gitOut(t, bare, "update-ref", "refs/heads/"+branch, theirs)
	// The API lists no pull request for it, and nothing is verified for a new one.
	if url, err := openVerifiedFixPR(context.Background(), dir, "main", token, plan, "Body", newClient, passingGateOpts()); url != "" || err == nil || !strings.Contains(err.Error(), "UNVERIFIED") {
		t.Fatal(url, err)
	}
	if len(api.bodies) != 1 {
		t.Errorf("opened another pull request: %v", api.bodies)
	}
	if got := gitOut(t, bare, "rev-parse", branch); got != theirs {
		t.Error("overwrote somebody else's commit")
	}
}

func TestOpenFixPRErrors(t *testing.T) {
	bare, work := newRepo(t)
	api := newFakeAPI(t, GitHub)
	newClient := func(r Repo, tok string) (*Client, error) {
		c, err := New(r, tok)
		if err == nil {
			c.BaseURL = api.URL
		}
		return c, err
	}
	dir := filepath.Join(work, "app")
	good := fix.Plan{Upgrades: []fix.Upgrade{pin("django", "3.2", "3.2.13")}}
	for name, tc := range map[string]struct {
		base string
		plan fix.Plan
		want string
	}{
		"empty plan":    {"main", fix.Plan{Manual: good.Upgrades}, "nothing to upgrade"},
		"no such base":  {"nope", good, "does not exist"},
		"invalid base":  {"--upload-pack=x y", good, "invalid base"},
		"nothing works": {"main", fix.Plan{Upgrades: []fix.Upgrade{pin("flask", "1.0", "1.1")}}, "no file changed"},
	} {
		if url, err := openVerifiedFixPR(context.Background(), dir, tc.base, token, tc.plan, "", newClient, passingGateOpts()); err == nil || url != "" || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %q %v", name, url, err)
		}
	}
	if got := gitOut(t, bare, "for-each-ref", "--format=%(refname)"); got != "refs/heads/main" {
		t.Errorf("refs %s", got)
	}
	if got := gitOut(t, work, "worktree", "list"); strings.Contains(got, "\n") {
		t.Errorf("worktrees left: %s", got)
	}
}

func TestBranchNameIgnoresOrder(t *testing.T) {
	a, b := pin("a", "1", "2"), pin("b", "1", "2")
	if branchName("main", fix.Plan{Upgrades: []fix.Upgrade{a, b}}) != branchName("main", fix.Plan{Upgrades: []fix.Upgrade{b, a}}) {
		t.Error("order matters")
	}
	if branchName("main", fix.Plan{Upgrades: []fix.Upgrade{a}}) == branchName("main", fix.Plan{Upgrades: []fix.Upgrade{b}}) {
		t.Error("collision")
	}
}

// The token must reach the remote's own host, once, and nobody else.
func TestGitAuthentication(t *testing.T) {
	_, work := newRepo(t)
	var elsewhere, got []string
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		elsewhere = append(elsewhere, r.Header.Values("Authorization")...)
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Values("Authorization")...)
		http.Redirect(w, r, other.URL+r.URL.String(), http.StatusFound)
	}))
	defer srv.Close()

	remote := srv.URL + "/own/r.git"
	repo, err := ParseRemote(remote)
	if err != nil {
		t.Fatal(err)
	}
	gitOut(t, work, "config", "http.sslVerify", "false")
	gitOut(t, work, "config", "http."+srv.URL+"/.extraHeader", "Authorization: Basic c3RhbGU=")
	g := &git{dir: work}
	g.authenticate(remote, repo, token)
	_, err = g.runNetwork(context.Background(), "ls-remote", remote)
	if err == nil {
		t.Fatal("redirect was followed")
	}
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	if len(got) != 1 || got[0] != "Basic "+basic {
		t.Errorf("sent %q", got)
	}
	_, _ = g.runNetwork(context.Background(), "ls-remote", other.URL+"/own/r.git")
	if len(elsewhere) != 0 {
		t.Errorf("token sent to another host: %q", elsewhere)
	}

	for _, remote := range []string{"git@github.com:o/r", "http://github.com/o/r", "ssh://git@github.com/o/r"} {
		g := &git{}
		g.authenticate(remote, Repo{Provider: GitHub, Host: "github.com"}, token)
		if len(g.authConfig) != 0 {
			t.Errorf("%s: token configured", remote)
		}
	}
}

// installFakePython makes virtual environments whose pip only records its
// arguments, so that no test installs from the network.
func installFakePython(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	script := `#!/bin/sh
mkdir -p "$3/bin"
printf '#!/bin/sh\necho "$@" > "%s/installed"\n' "$3" > "$3/bin/python"
chmod +x "$3/bin/python"
`
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

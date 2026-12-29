package engine

// Tests of docs/specs/secrets-in-history.md. They run the real Gitleaks on
// repositories with keys that are made up for each test.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/report"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

const (
	historyName    = "gitleaks-history"
	historyAuthor  = "Quackenbush"
	historyEmail   = "q9431@example.com"
	historyMessage = "commitmessage7782"
)

func randomText(t *testing.T, alphabet string, n int) string {
	t.Helper()
	var b strings.Builder
	for range n {
		i, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			t.Fatal(err)
		}
		b.WriteByte(alphabet[i.Int64()])
	}
	return b.String()
}

// newPAT makes a key of the rule github-pat.
func newPAT(t *testing.T) string {
	return "ghp_" + randomText(t, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 36)
}

func line(key string) string { return "T = \"" + key + "\"\n" }

type gitRepo struct {
	*testing.T
	dir string
}

// newRepo makes an empty repository. The test is skipped without the tools.
func newRepo(t *testing.T) *gitRepo {
	t.Helper()
	if _, _, err := tools.Find("gitleaks"); err != nil {
		t.Skip(err)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip(err)
	}
	r := &gitRepo{t, filepath.Join(t.TempDir(), "repo")}
	if err := os.Mkdir(r.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	r.git("init", "-q", "-b", "main")
	return r
}

func (r *gitRepo) gitAt(date string, args ...string) string {
	r.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME="+historyAuthor, "GIT_AUTHOR_EMAIL="+historyEmail, "GIT_COMMITTER_NAME="+historyAuthor, "GIT_COMMITTER_EMAIL="+historyEmail,
		"GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *gitRepo) git(args ...string) string {
	r.Helper()
	return r.gitAt("2026-06-01T12:00:00Z", args...)
}

// commit writes the files, deletes those without content and returns the hash.
func (r *gitRepo) commit(day string, files map[string]string) string {
	r.Helper()
	for name, content := range files {
		p := filepath.Join(r.dir, name)
		if content == "" {
			if err := os.Remove(p); err != nil {
				r.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			r.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			r.Fatal(err)
		}
	}
	date := day + "T12:00:00Z"
	r.gitAt(date, "add", "-A", "-f")
	r.gitAt(date, "commit", "-q", "--allow-empty", "-m", historyMessage)
	return r.git("rev-parse", "HEAD")
}

// scanSecrets looks for secrets only, with or without the history.
func scanSecrets(t *testing.T, dir string, history bool, exclude ...string) *model.Report {
	t.Helper()
	cfg := Config{Options: scanner.Options{Target: dir, TargetType: scanner.TargetDirectory, Offline: true, Exclude: exclude,
		Kinds: map[model.Kind]bool{model.KindSecret: true}, Extra: map[string]bool{historyName: history}}}
	r, err := Scan(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func historyRun(t *testing.T, r *model.Report) model.ScannerRun {
	t.Helper()
	i := slices.IndexFunc(r.Scanners, func(s model.ScannerRun) bool { return s.Name == historyName })
	if i < 0 {
		t.Fatalf("no run %s in %+v", historyName, r.Scanners)
	}
	return r.Scanners[i]
}

func wantCleanRun(t *testing.T, r *model.Report) {
	t.Helper()
	if run := historyRun(t, r); run.Status != "ok" || run.Error != "" {
		t.Fatalf("run %s: status %q, error %q, want ok without a note", historyName, run.Status, run.Error)
	}
}

// places lists "source file commit" of all findings, sorted.
func places(r *model.Report) []string {
	out := []string{}
	for _, f := range r.Findings {
		out = append(out, strings.TrimSpace(strings.Join(f.Sources, "+")+" "+f.Location.File+" "+f.Location.Commit))
	}
	slices.Sort(out)
	return out
}

func wantPlaces(t *testing.T, r *model.Report, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := places(r); !slices.Equal(got, want) {
		t.Fatalf("findings %q, want %q", got, want)
	}
}

func TestH1HistoryOnlyWhenAskedFor(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	c := g.commit("2026-01-01", map[string]string{"a.py": line(newPAT(t))})
	g.commit("2026-01-02", map[string]string{"a.py": "x = 1\n"})
	off := scanSecrets(t, g.dir, false)
	wantPlaces(t, off)
	for _, run := range off.Scanners {
		if run.Name == historyName {
			t.Errorf("run %+v, want none when it was not asked for", run)
		}
	}
	on := scanSecrets(t, g.dir, true)
	wantCleanRun(t, on)
	if run := historyRun(t, on); !slices.Equal(run.Kinds, []model.Kind{model.KindSecret}) {
		t.Errorf("kinds %v, want secret", run.Kinds)
	}
	wantPlaces(t, on, historyName+" a.py "+c)
}

func TestH2EveryCommitReachableFromHEAD(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	c1 := g.commit("2026-01-01", map[string]string{"line.py": line(newPAT(t)) + "x = 1\n", "file.py": line(newPAT(t))})
	g.commit("2026-01-02", map[string]string{"line.py": "x = 1\n", "file.py": ""})
	g.git("checkout", "-q", "-b", "merged")
	c2 := g.commit("2026-01-03", map[string]string{"side.py": line(newPAT(t))})
	g.commit("2026-01-04", map[string]string{"side.py": ""})
	g.git("checkout", "-q", "main")
	g.commit("2026-01-05", map[string]string{"main.py": "x = 1\n"})
	g.git("merge", "-q", "--no-ff", "-m", historyMessage, "merged")

	g.git("checkout", "-q", "-b", "other")
	g.commit("2026-01-06", map[string]string{"other.py": line(newPAT(t))})
	g.git("checkout", "-q", "main")
	if err := os.WriteFile(filepath.Join(g.dir, "main.py"), []byte(line(newPAT(t))), 0o600); err != nil {
		t.Fatal(err)
	}
	g.git("stash", "-q")

	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" line.py "+c1, historyName+" file.py "+c1, historyName+" side.py "+c2)
}

func TestH3Finding(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	pat := newPAT(t)
	// Without vowels, so that it has no word that Gitleaks takes for a sample.
	generic := randomText(t, "0123456789BCDFGHJKLMNPQRSTVWXZ", 40)
	c := g.commit("2026-01-01", map[string]string{"src/a.py": "x = 1\ny = 2\n" + line(pat), "src/b.py": "api_key = \"" + generic + "\"\n"})
	g.commit("2026-01-02", map[string]string{"src/a.py": "w = 0\nw = 0\nx = 1\ny = 2\n" + line(pat)}) // on another line
	g.commit("2026-01-03", map[string]string{"src/a.py": "", "src/b.py": ""})
	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" src/a.py "+c, historyName+" src/b.py "+c)
	if len(c) != 40 {
		t.Fatalf("commit %q", c)
	}
	for _, f := range r.Findings {
		rule, severity, at := "github-pat", model.High, 3
		if f.Location.File == "src/b.py" {
			rule, severity, at = "generic-api-key", model.Medium, 1
		}
		if f.Kind != model.KindSecret || f.RuleID != rule || f.Severity != severity || !slices.Equal(f.CWE, []string{"CWE-798"}) ||
			!slices.Equal(f.Sources, []string{historyName}) || f.Location.StartLine != at || f.Fingerprint == "" {
			t.Errorf("%+v, want rule %s, severity %s, CWE-798 and line %d", f, rule, severity, at)
		}
		if !strings.HasPrefix(f.Title, "Secret in git history: ") {
			t.Errorf("title %q", f.Title)
		}
		advice := strings.ToLower(f.Remediation)
		revoke, ignore := strings.Index(advice, "revoke"), strings.Index(advice, "ignore")
		if revoke < 0 || ignore < revoke || !strings.Contains(advice, "history") {
			t.Errorf("remediation %q, want: revoke first, then ignore, because the secret stays in the history", f.Remediation)
		}
		b, err := json.Marshal(f.Location)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"commit":"`+c+`"`) {
			t.Errorf("location %s, want commit %s", b, c)
		}
	}
}

func TestH4OldestOfManyPlaces(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	key := newPAT(t)
	g.commit("2026-03-01", map[string]string{"a.py": line(key)})
	oldest := g.commit("2026-01-01", map[string]string{"b.py": line(key)}) // by its date, not by its place in the graph
	g.commit("2026-02-01", map[string]string{"c.py": line(key), "a.py": "x = 1\n" + line(key)})
	g.commit("2026-04-01", map[string]string{"a.py": "", "b.py": "", "c.py": ""})
	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" b.py "+oldest)
}

func TestH4SecretThatIsStillThere(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	key, gone := newPAT(t), newPAT(t)
	c := g.commit("2026-01-01", map[string]string{"old.py": line(key), "gone.py": line(gone)})
	g.git("mv", "old.py", "new.py")
	g.commit("2026-01-02", map[string]string{"gone.py": ""})
	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, "gitleaks new.py", historyName+" gone.py "+c)
}

// The tag in fingerprints has 16 bits only. It must not decide which secrets are the same.
func TestH4SecretsAreComparedInFull(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	seen := map[[2]byte]string{}
	var a, b string
	for a == "" {
		b = newPAT(t)
		sum := sha256.Sum256([]byte(b))
		tag := [2]byte(sum[:2])
		a, seen[tag] = seen[tag], b
	}
	third := newPAT(t)
	c := g.commit("2026-01-01", map[string]string{"a.py": line(a), "b.py": line(b), "c.py": line(third)})
	g.commit("2026-01-02", map[string]string{"b.py": "", "c.py": ""})
	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, "gitleaks a.py", historyName+" b.py "+c, historyName+" c.py "+c)

	g.commit("2026-01-03", map[string]string{"a.py": ""})
	r = scanSecrets(t, g.dir, true)
	wantPlaces(t, r, historyName+" a.py "+c, historyName+" b.py "+c, historyName+" c.py "+c)
}

func TestH5NothingPrivateInReports(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	pat, generic, current := newPAT(t), randomText(t, "0123456789BCDFGHJKLMNPQRSTVWXZ", 40), newPAT(t)
	c := g.commit("2026-01-01", map[string]string{"a.py": line(pat), "b.py": "api_key = \"" + generic + "\"\n", "c.py": line(current)})
	g.commit("2026-01-02", map[string]string{"a.py": "", "b.py": ""})
	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, "gitleaks c.py", historyName+" a.py "+c, historyName+" b.py "+c)
	for _, format := range report.Formats {
		var out bytes.Buffer
		if err := report.Write(&out, format, r, report.Options{Verbose: true}); err != nil {
			t.Fatal(err)
		}
		for what, s := range map[string]string{"deleted key": pat, "deleted generic key": generic, "current key": current,
			"author": historyAuthor, "email": historyEmail, "commit message": historyMessage} {
			if strings.Contains(out.String(), s) {
				t.Errorf("%s report contains the %s", format, what)
			}
		}
	}
}

func TestH6SnippetsOfOtherFindingsStay(t *testing.T) {
	code := model.Finding{Kind: model.KindCode, RuleID: "eval", Sources: []string{"opengrep"}, Location: model.Location{File: "a.py", StartLine: 3, EndLine: 3, Snippet: "eval(c)"}}
	secret := model.Finding{Kind: model.KindSecret, RuleID: "github-pat", Sources: []string{historyName},
		Location: model.Location{File: "a.py", StartLine: 3, EndLine: 3, Snippet: "REDACTED", Commit: strings.Repeat("a1", 20)}}
	if got := Merge([]model.Finding{code, secret})[0].Location.Snippet; got != "eval(c)" {
		t.Errorf("snippet %q next to a secret in the history, want eval(c)", got)
	}
	secret.Sources, secret.Location.Commit = []string{"gitleaks"}, ""
	if got := Merge([]model.Finding{code, secret})[0].Location.Snippet; got != "" {
		t.Errorf("snippet %q next to a secret in the current file, want none", got)
	}
}

func TestH7Fingerprint(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	key := newPAT(t)
	c := g.commit("2026-01-01", map[string]string{"a.py": "x = 1\n" + line(key)})
	before := scanSecrets(t, g.dir, true)
	wantPlaces(t, before, "gitleaks a.py")
	want := before.Findings[0].Fingerprint

	g.commit("2026-01-02", map[string]string{"a.py": "x = 1\n"})
	r := scanSecrets(t, g.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" a.py "+c)
	if got := r.Findings[0].Fingerprint; got != want {
		t.Errorf("fingerprint %s after the key was deleted, want %s as before", got, want)
	}

	c2 := g.commit("2026-01-03", map[string]string{"a.py": line(newPAT(t)) + "x = 1\n"}) // another key in the same file
	g.commit("2026-01-04", map[string]string{"a.py": "y = 2\n", "b.py": "x = 1\n"})
	r = scanSecrets(t, g.dir, true)
	wantPlaces(t, r, historyName+" a.py "+c, historyName+" a.py "+c2)
	for _, f := range r.Findings {
		if (f.Location.Commit == c) != (f.Fingerprint == want) {
			t.Errorf("commit %s has fingerprint %s, want %s only for %s", f.Location.Commit, f.Fingerprint, want, c)
		}
	}
}

func TestH8ExcludedPaths(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	key, vendored := newPAT(t), newPAT(t)
	g.commit("2026-01-01", map[string]string{"docs/a.py": line(key), "docs/only.py": line(newPAT(t)),
		"node_modules/x/a.js": line(vendored), "node_modules/x/only.js": line(newPAT(t))})
	c := g.commit("2026-01-02", map[string]string{"src/a.py": line(key), "src/b.js": line(vendored)})
	g.commit("2026-01-03", map[string]string{"src/c.py": line(key)})
	g.commit("2026-01-04", map[string]string{"docs/a.py": "", "docs/only.py": "", "node_modules/x/a.js": "", "node_modules/x/only.js": "",
		"src/a.py": "", "src/b.js": "", "src/c.py": ""})
	r := scanSecrets(t, g.dir, true, "docs/")
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" src/a.py "+c, historyName+" src/b.js "+c)
}

func TestH9TargetBelowTheRepository(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	both := newPAT(t)
	g.commit("2026-01-01", map[string]string{"top.py": line(newPAT(t)), "app2/a.py": line(newPAT(t)), "app2/both.py": line(both), "app/keep.txt": "x\n"})
	c := g.commit("2026-01-02", map[string]string{"app/src/a.py": line(newPAT(t)), "app/both.py": line(both)})
	g.commit("2026-01-03", map[string]string{"top.py": "", "app2/a.py": "", "app2/both.py": "", "app/src/a.py": "", "app/both.py": ""})
	r := scanSecrets(t, filepath.Join(g.dir, "app"), true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" src/a.py "+c, historyName+" both.py "+c)
}

func TestH10Worktree(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	g.commit("2026-01-01", map[string]string{"a.py": "x = 1\n"})
	tree := &gitRepo{t, filepath.Join(filepath.Dir(g.dir), "tree")}
	g.git("worktree", "add", "-q", "-b", "feature", tree.dir)
	if st, err := os.Lstat(filepath.Join(tree.dir, ".git")); err != nil || !st.Mode().IsRegular() {
		t.Fatalf(".git of a worktree: %v %v, want a file", st, err)
	}
	c := tree.commit("2026-01-02", map[string]string{"a.py": line(newPAT(t))})
	tree.commit("2026-01-03", map[string]string{"a.py": "x = 1\n"})
	r := scanSecrets(t, tree.dir, true)
	wantCleanRun(t, r)
	wantPlaces(t, r, historyName+" a.py "+c)
}

func TestH11RepositoryCannotHideSecrets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		config []string // name and value; PROGRAM is a script that leaves a mark
		ignore bool     // also use the files and comments of Gitleaks
	}{
		{name: "files and comments", ignore: true},
		{name: "format.pretty", config: []string{"format.pretty", "oneline"}},
		{name: "log.showRoot", config: []string{"log.showRoot", "false"}},
		{name: "color.ui", config: []string{"color.ui", "always"}},
		{name: "diff.noprefix", config: []string{"diff.noprefix", "true"}},
		{name: "diff.mnemonicPrefix", config: []string{"diff.mnemonicPrefix", "true"}},
		{name: "diff.external", config: []string{"diff.external", "PROGRAM"}},
		{name: "textconv", config: []string{"diff.evil.textconv", "PROGRAM"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			g := newRepo(t)
			mark, program := filepath.Join(filepath.Dir(g.dir), "mark"), filepath.Join(filepath.Dir(g.dir), "program")
			if err := os.WriteFile(program, []byte("#!/bin/sh\ntouch '"+mark+"'\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			c := g.commit("2026-01-01", map[string]string{"src/a.py": "T = \"" + newPAT(t) + "\"  # gitleaks:allow\n", ".gitattributes": "*.py diff=evil\n"})
			files := map[string]string{"src/a.py": "x = 1\n"}
			if tc.ignore {
				files[".gitleaks.toml"] = "[allowlist]\npaths = ['''.*''']\n"
				files[".gitleaksignore"] = c + ":src/a.py:github-pat:1\nsrc/a.py:github-pat:1\n"
			}
			g.commit("2026-01-02", files)
			if tc.config != nil {
				g.git("config", tc.config[0], strings.Replace(tc.config[1], "PROGRAM", program, 1))
			}
			r := scanSecrets(t, g.dir, true)
			if _, err := os.Stat(mark); err == nil {
				t.Error("the scan ran a program named by the repository")
			}
			wantCleanRun(t, r)
			wantPlaces(t, r, historyName+" src/a.py "+c)
		})
	}
}

func TestH12ShallowClone(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	g.commit("2026-01-01", map[string]string{"old.py": line(newPAT(t))})
	c := g.commit("2026-01-02", map[string]string{"old.py": "", "a.py": line(newPAT(t))})
	g.commit("2026-01-03", map[string]string{"a.py": "x = 1\n"})
	clone := filepath.Join(filepath.Dir(g.dir), "clone")
	g.git("clone", "-q", "--depth", "2", "file://"+g.dir, clone)
	r := scanSecrets(t, clone, true)
	if run := historyRun(t, r); run.Status != "ok" || !strings.Contains(run.Error, "shallow") {
		t.Errorf("run: status %q, error %q, want ok and a note with the word shallow", run.Status, run.Error)
	}
	wantPlaces(t, r, historyName+" a.py "+c)
}

func TestH13NoRepository(t *testing.T) {
	t.Parallel()
	g := newRepo(t)
	r := scanSecrets(t, g.dir, true) // no commits
	wantCleanRun(t, r)
	wantPlaces(t, r)

	run := historyRun(t, scanSecrets(t, t.TempDir(), true))
	if run.Status != "error" || !strings.Contains(run.Error, "not a git repository") {
		t.Errorf("run: status %q, error %q, want an error with: not a git repository", run.Status, run.Error)
	}
}

func TestH14MissingObjects(t *testing.T) {
	t.Parallel()
	for name, object := range map[string]string{"file": "HEAD~1:b.py", "commit": "HEAD~1"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newRepo(t)
			first := g.commit("2026-01-01", map[string]string{"a.py": line(newPAT(t))})
			g.commit("2026-01-02", map[string]string{"b.py": "x = 1\n"})
			g.commit("2026-01-03", map[string]string{"a.py": "", "b.py": "x = 2\n"})
			r := scanSecrets(t, g.dir, true)
			wantCleanRun(t, r)
			wantPlaces(t, r, historyName+" a.py "+first)

			hash := g.git("rev-parse", object)
			if err := os.Remove(filepath.Join(g.dir, ".git", "objects", hash[:2], hash[2:])); err != nil {
				t.Fatal(err)
			}
			run := historyRun(t, scanSecrets(t, g.dir, true))
			if run.Status != "error" || run.Error == "" {
				t.Errorf("run: status %q, error %q, want error when git cannot read an object", run.Status, run.Error)
			}
		})
	}
}

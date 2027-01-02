package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// dirtyAndClean returns a repository with a finding in app.py and one without.
func dirtyAndClean(t *testing.T) (dirty, clean string) {
	t.Helper()
	dirty = repoWithChange(t)
	clean, err := filepath.EvalSymlinks(initTestGitRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	// The fake finds its secret only where there is an app.py.
	fakeTools(t, `[ -f "$last/app.py" ] || { printf '[]' > "$out"; exit 0; }`)
	return dirty, clean
}

func fakeTools(t *testing.T, guard string) {
	t.Helper()
	args := `out=
last=
for a in "$@"; do
  last=$a
  case "$a" in
    --version|version) echo 1.0.0; exit 0;;
    --output=*|--report-path=*) out="${a#*=}";;
  esac
done
`
	leak := `[{"RuleID":"aws-access-token","Description":"AWS","File":"%s/app.py","StartLine":1,"Secret":"k3y","Match":"key=k3y"}]`
	mr1FakeTools(t, map[string]string{
		"gitleaks": args + guard + "\n" + `printf '` + leak + `' "$last" > "$out"`,
		"opengrep": args + gapOpengrepOK,
	})
}

func TestPreToolUseChecksTheRepositoryThatIsCommitted(t *testing.T) {
	dirty, clean := dirtyAndClean(t)
	sub := filepath.Join(clean, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(clean, dirty)
	if err != nil {
		t.Fatal(err)
	}
	q := shellSingleQuote(dirty)
	for _, command := range []string{
		"git -C " + q + " commit -m x",
		"git -C " + rel + " push",
		"git -C " + filepath.Dir(dirty) + " -C " + filepath.Base(dirty) + " commit -m x",
		"git -c a=b -C " + q + " commit -m x",
		"git --work-tree=" + q + " commit -m x",
		"git --git-dir " + q + "/.git commit -m x",
		"GIT_WORK_TREE=" + q + " git commit -m x",
		"true && git -C " + q + " commit -m x",
		"false || git -C " + q + " push",
		"true; git -C " + q + " commit",
		"echo y | git -C " + q + " commit -F -",
		"true\ngit -C " + q + " commit",
		"env FOO=1 git -C " + q + " commit",
		"FOO=1 git -C " + q + " commit",
		"sudo -u root git -C " + q + " commit",
		"command git -C " + q + " commit",
		"\\git -C " + q + " commit",
		"/usr/bin/git -C " + q + " commit",
		`bash -c "git -C ` + q + ` commit -m x"`,
		`sh -c "cd ` + q + ` && git commit -m x"`,
		`bash -lc "bash -c 'git -C ` + dirty + ` push'"`,
		"eval \"git -C " + dirty + " commit\"",
		"cd " + q + " && git commit -m x",
		"echo \"$(git -C " + q + " commit -m x)\"",
		"env -C " + q + " git commit -m x",
		"git -C " + q + " commit -m \"$(cat <<'EOF'\ndon't \"git -C /nonexistent push\")\nEOF\n)\"",
		// One clean and one dirty repository in one command.
		"git commit -m x && git -C " + q + " push",
		// A mention that cannot be parsed keeps the current repository checked.
		"git -C " + q + " push; $GIT commit",
	} {
		cwd := clean
		if strings.HasSuffix(command, "$GIT commit") {
			cwd = dirty
		}
		code, stdout, stderr := runStdin(t, bashPayload(t, cwd, command), "hook", "pretooluse")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "app.py") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", command, code, stdout, stderr)
		}
	}
	// Another repository is not held back by findings in this one.
	for _, command := range []string{
		"git -C " + shellSingleQuote(clean) + " commit -m x",
		"cd " + shellSingleQuote(clean) + " && git commit -m x",
		"(cd " + shellSingleQuote(clean) + " && git commit -m x)",
		`bash -c "git -C ` + clean + ` commit -m x"`,
	} {
		code, _, stderr := runStdin(t, bashPayload(t, dirty, command), "hook", "pretooluse")
		if code != 0 {
			t.Errorf("%q: exit %d %s", command, code, stderr)
		}
	}
	// A subshell does not move what follows it.
	command := "(cd " + shellSingleQuote(clean) + " && true); git commit -m x"
	if code, _, _ := runStdin(t, bashPayload(t, dirty, command), "hook", "pretooluse"); code != 2 {
		t.Errorf("%q: exit %d", command, code)
	}
}

func TestPreToolUseBlocksAnUnknownRepository(t *testing.T) {
	_, clean := dirtyAndClean(t)
	for _, command := range []string{
		`git -C "$REPO" commit -m x`, "git -C $(mktemp -d) push", "git -C /nonexistent/repo commit",
		"git --git-dir=/srv/bare.git push",
	} {
		code, _, stderr := runStdin(t, bashPayload(t, clean, command), "hook", "pretooluse")
		if code != 2 || !strings.Contains(stderr, "blocked") {
			t.Errorf("%q: exit %d %s", command, code, stderr)
		}
	}
}

// PowerShell keeps backslashes: they are path separators there.
func TestGitTargetsPowerShellBackslashes(t *testing.T) {
	dirs, err := publishDirs(`git -C sub\repo commit`, "/work", true)
	if err != nil || len(dirs) != 1 || dirs[0] != filepath.Join("/work", `sub\repo`) {
		t.Errorf("%q %v", dirs, err)
	}
}

// relocate rewrites the installed hook to a binary that is not there any more.
func relocate(t *testing.T, settings string) (old string) {
	t.Helper()
	old = "/opt/homebrew/Cellar/wardori/0.0.1/bin/wardori"
	if runtime.GOOS == "windows" {
		old = "/c/old/wardori.exe"
	}
	b, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := json.Marshal(gitBashPath(resolvedSelfExe()))
	s := strings.Replace(string(b), strings.Trim(string(exe), `"`), old, 1)
	if s == string(b) {
		t.Fatal("binary path not found in " + s)
	}
	writeFile(t, settings, s)
	return old
}

func TestRelocatedBinaryIsDetectedAndRefreshed(t *testing.T) {
	dir, _ := doctorFixture(t)
	settings := filepath.Join(dir, ".claude", "settings.json")
	old := relocate(t, settings)

	code, stdout, _ := runStdin(t, "", "doctor", dir)
	if code != 2 || !strings.Contains(stdout, "moved or removed") ||
		!strings.Contains(stdout, "wardori hook install --claude-code "+shellSingleQuote(dir)) {
		t.Errorf("doctor: exit %d\n%s", code, stdout)
	}
	// A plain install refreshes it too: .claude is there.
	if out, err := exec.Command("git", "-C", dir, "init", "-q").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	code, stdout, stderr := runStdin(t, "", "hook", "install", dir)
	if code != 0 || !strings.Contains(stdout, "refreshed") || !strings.Contains(stdout, old) {
		t.Errorf("install: exit %d\n%s%s", code, stdout, stderr)
	}
	if code, stdout, _ := runStdin(t, "", "doctor", dir); code != 0 {
		t.Errorf("doctor after refresh: exit %d\n%s", code, stdout)
	}
}

func TestDoctorFindsARelocatedBinaryInUserSettings(t *testing.T) {
	dir, _ := doctorFixture(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runStdin(t, "", "hook", "install", "--claude-code", home); code != 0 {
		t.Fatal(stderr)
	}
	relocate(t, filepath.Join(home, ".claude", "settings.json"))
	code, stdout, _ := runStdin(t, "", "doctor", dir)
	if code != 2 || !strings.Contains(stdout, "moved or removed") ||
		!strings.Contains(stdout, "wardori hook install --claude-code "+shellSingleQuote(home)) {
		t.Errorf("exit %d\n%s", code, stdout)
	}
}

func TestHookInstallDefaultOnlyWhereClaudeCodeIsUsed(t *testing.T) {
	for name, c := range map[string]struct {
		project, home bool
		args          []string
		want          bool
	}{
		"not used":        {},
		"not used, all":   {args: []string{"--target", "all"}},
		"project":         {project: true, want: true},
		"home":            {home: true, want: true},
		"--claude-code":   {args: []string{"--claude-code"}, want: true},
		"--target claude": {args: []string{"--target", "claude"}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			dir := initTestGitRepo(t)
			for d, make := range map[string]bool{dir: c.project, home: c.home} {
				if make {
					if err := os.Mkdir(filepath.Join(d, ".claude"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
			code, stdout, stderr := runStdin(t, "", append(append([]string{"hook", "install"}, c.args...), dir)...)
			if code != 0 {
				t.Fatal(stderr)
			}
			_, err := os.Stat(filepath.Join(dir, ".claude", "settings.json"))
			if (err == nil) != c.want {
				t.Errorf("settings.json written = %v, want %v\n%s", err == nil, c.want, stdout)
			}
			if !c.want && !strings.Contains(stdout, "--claude-code") {
				t.Errorf("no hint how to install it:\n%s", stdout)
			}
		})
	}
}

func TestPreToolUseBlocksACommitAfterAnUnknownCd(t *testing.T) {
	_, clean := dirtyAndClean(t)
	for _, command := range []string{
		`cd "$REPO" && git commit -m x`,
		`cd $(mktemp -d); git push`,
		"cd `pwd`/x && git commit -m x",
		`pushd "$REPO" && git push`,
		`cd -- "$REPO" && git commit -m x`,
		`command cd "$REPO" && git commit -m x`,
		`if cd "$REPO"; then git commit -m x; fi`,
		`{ cd "$REPO"; git commit -m x; }`,
		`cd "$REPO" && cd sub && git commit -m x`,
		`cd "$REPO" && git -C sub commit -m x`,
		`cd "$REPO" && bash -c "git commit -m x"`,
		`bash -c 'cd "$REPO" && git commit -m x'`,
		`env -C "$REPO" git commit -m x`,
		`command env --chdir="$REPO" git commit -m x`,
	} {
		code, _, stderr := runStdin(t, bashPayload(t, clean, command), "hook", "pretooluse")
		if code != 2 || !strings.Contains(stderr, "cannot tell which repository") {
			t.Errorf("%q: exit %d %s", command, code, stderr)
		}
	}
	// The unknown directory matters only for what is committed in it.
	q := shellSingleQuote(clean)
	for _, command := range []string{
		`cd "$REPO" && cd ` + q + ` && git commit -m x`,
		`cd "$REPO" && git -C ` + q + ` commit -m x`,
		`(cd "$REPO" && ls); git commit -m x`,
		`git commit -m x && cd "$REPO"`,
	} {
		code, _, stderr := runStdin(t, bashPayload(t, clean, command), "hook", "pretooluse")
		if code != 0 {
			t.Errorf("%q: exit %d %s", command, code, stderr)
		}
	}
}

func TestPreToolUseReadsChainedWrappers(t *testing.T) {
	dirty, clean := dirtyAndClean(t)
	q := shellSingleQuote(dirty)
	for _, command := range []string{
		"command env -C " + q + " git commit -m x",
		"sudo env -C " + q + " git commit -m x",
		"nohup timeout 5 env -C " + q + " git commit -m x",
		"env VAR=1 command git -C " + q + " push",
		"env -C " + q + " command git commit -m x",
		"command sudo -D " + q + " git commit -m x",
		"command env --chdir=" + q + " git commit -m x",
		"env -C" + q + " git commit -m x",
		`command env -C ` + q + ` bash -c "git commit -m x"`,
		"command cd " + q + " && git commit -m x",
		"if cd " + q + "; then git commit -m x; fi",
	} {
		code, _, stderr := runStdin(t, bashPayload(t, clean, command), "hook", "pretooluse")
		if code != 2 || !strings.Contains(stderr, "app.py") {
			t.Errorf("%q: exit %d %s", command, code, stderr)
		}
	}
}

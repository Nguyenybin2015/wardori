package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func djangoReport(t *testing.T, fixed string) string {
	path := filepath.Join(t.TempDir(), "report.json")
	writeReportJSON(t, path, &model.Report{SchemaVersion: 1, TargetType: "directory", Findings: []model.Finding{{
		Kind: model.KindSCA, RuleID: "CVE-1",
		Package: &model.Package{Ecosystem: "pypi", Name: "django", Version: "3.2", FixedVersion: fixed, File: "requirements.txt", Direct: true},
	}}})
	return path
}

// fixRepo is a clone of a GitHub repository whose API keeps its pull requests in prs.
func fixRepo(t *testing.T) (dir, bare string, prs *[]map[string]any) {
	clearForgeEnv(t)
	installFakePython(t)
	t.Setenv("GITHUB_TOKEN", "gh-tok")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // lock files
	dir, bare = t.TempDir(), filepath.Join(t.TempDir(), "bare.git")
	const remote = "https://github.com/own/r.git"
	writeFile(t, filepath.Join(dir, "requirements.txt"), "django==3.2\n")
	writeFile(t, filepath.Join(dir, ".wardori.yml"), "version: 1\nbuild_cmd: 'true'\ntest_cmd: 'echo \"{\\\"discovered\\\":1,\\\"passed\\\":1,\\\"failed\\\":0}\"'\n")
	prevRescan := prRescanFunc
	prRescanFunc = func(_ context.Context, targetDir, _ string) (*model.Report, error) {
		data, _ := os.ReadFile(filepath.Join(targetDir, "requirements.txt"))
		rep := &model.Report{
			SchemaVersion: 1,
			TargetType:    "directory",
			Scanners: []model.ScannerRun{
				{Name: "osv-scanner", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
				{Name: "trivy", Kinds: []model.Kind{model.KindSCA, model.KindIaC, model.KindLicense}, Status: "ok"},
				{Name: "opengrep", Kinds: []model.Kind{model.KindCode}, Status: "ok"},
				{Name: "gitleaks", Kinds: []model.Kind{model.KindSecret}, Status: "ok"},
				{Name: "coverage", Kinds: []model.Kind{}, Status: "ok"},
			},
		}
		if strings.Contains(string(data), "django==3.2\n") {
			rep.Findings = []model.Finding{{
				Fingerprint: "fp-django",
				Kind:        model.KindSCA,
				RuleID:      "CVE-1",
				Severity:    model.High,
				Sources:     []string{"osv-scanner"},
				Package:     &model.Package{Ecosystem: "pypi", Name: "django", Version: "3.2", File: "requirements.txt", Direct: true},
			}}
		}
		return rep, nil
	}
	t.Cleanup(func() { prRescanFunc = prevRescan })
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"init", "-q", "--bare", "-b", "main", bare},
		{"config", "user.name", "Dev"},
		{"config", "user.email", "dev@example.com"},
		{"config", "url." + bare + ".insteadOf", remote},
		{"remote", "add", "origin", remote},
		{"add", "."},
		{"commit", "-qm", "init"},
		{"push", "-q", "origin", "main"},
	} {
		runGit(t, dir, args...)
	}

	prs = &[]map[string]any{}
	interceptHTTP(t, func(req *http.Request) (*http.Response, error) {
		reply := func(status int, v any) (*http.Response, error) {
			data, err := json.Marshal(v)
			return jsonResponse(status, string(data)), err
		}
		var in map[string]any
		if req.Method != http.MethodGet {
			if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
				return nil, err
			}
		}
		switch {
		case req.Method == http.MethodGet && req.URL.Path == "/repos/own/r/pulls":
			out := []map[string]any{}
			for _, pr := range *prs {
				if state := req.URL.Query().Get("state"); state == "all" || state == pr["state"] {
					out = append(out, pr)
				}
			}
			slices.Reverse(out)
			return reply(200, out)
		case req.Method == http.MethodPost && req.URL.Path == "/repos/own/r/pulls":
			n := len(*prs) + 1
			pr := map[string]any{"number": n, "html_url": fmt.Sprintf("https://github.com/own/r/pull/%d", n), "state": "open", "merged_at": nil,
				"created_at": time.Now().UTC().Format(time.RFC3339),
				"title":      in["title"], "body": in["body"], "base": map[string]any{"ref": in["base"]},
				"head": map[string]any{"ref": in["head"], "repo": map[string]any{"full_name": "own/r"}}}
			*prs = append(*prs, pr)
			return reply(201, pr)
		case req.Method == http.MethodPatch && req.URL.Path == "/repos/own/r/pulls/1":
			(*prs)[0]["title"], (*prs)[0]["body"] = in["title"], in["body"]
			return reply(200, (*prs)[0])
		}
		return reply(404, map[string]any{"message": "Not Found"})
	})
	return dir, bare, prs
}

func TestF1_UpdateNeedsPR(t *testing.T) {
	report := djangoReport(t, "3.2.13")
	for _, args := range [][]string{{"--update"}, {"--update", "--apply"}} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "requirements.txt"), "django==3.2\n")
		_, _, _, err := runCLI(t, append(append([]string{"fix"}, args...), "--from", report, dir)...)
		if err == nil || !strings.Contains(err.Error(), "--update needs --pr") {
			t.Errorf("%v: error %v", args, err)
		}
		if data, _ := os.ReadFile(filepath.Join(dir, "requirements.txt")); string(data) != "django==3.2\n" {
			t.Errorf("%v: changed the manifest to %q", args, data)
		}
	}
}

func TestF1_WithoutUpdateUnchanged(t *testing.T) {
	dir, _, prs := fixRepo(t)
	code, out, _, err := runCLI(t, "fix", "--pr", "--base", "main", "--from", djangoReport(t, "3.2.13"), dir)
	if code != 0 || !strings.HasSuffix(out, "\nPull request: https://github.com/own/r/pull/1\n") {
		t.Fatalf("code %d, error %v, output %q", code, err, out)
	}
	head := (*prs)[0]["head"].(map[string]any)["ref"].(string)
	if !strings.HasPrefix(head, "wardori/fix-") || strings.Contains((*prs)[0]["body"].(string), "wardori-fix") {
		t.Errorf("pull request %v", (*prs)[0])
	}
}

func TestF2_PrintsStatus(t *testing.T) {
	dir, _, prs := fixRepo(t)
	const url = "https://github.com/own/r/pull/1"
	run := func(fixed string) string {
		t.Helper()
		code, out, _, err := runCLI(t, "fix", "--pr", "--update", "--base", "main", "--from", djangoReport(t, fixed), dir)
		if code != 0 || err != nil {
			t.Fatalf("code %d, error %v, output %q", code, err, out)
		}
		return out
	}
	for _, tc := range []struct{ fixed, status string }{{"3.2.13", "opened"}, {"3.2.13", "unchanged"}, {"3.2.14", "updated"}} {
		if out := run(tc.fixed); !strings.HasSuffix(out, "\nPull request: "+url+" ("+tc.status+")\n") {
			t.Fatalf("want %s, output %q", tc.status, out)
		}
	}
	(*prs)[0]["state"] = "closed"
	out := run("3.2.14")
	_, left, ok := strings.Cut(out, "\nPull request left alone: ")
	if !ok || !strings.Contains(left, "closed") || !strings.Contains(left, url) {
		t.Errorf("output %q", out)
	}
	if len(*prs) != 1 {
		t.Errorf("%d pull requests", len(*prs))
	}
}

func TestF2_LeftAloneChangedBranch(t *testing.T) {
	dir, bare, prs := fixRepo(t)
	args := []string{"fix", "--pr", "--update", "--base", "main", "--from", djangoReport(t, "3.2.13"), dir}
	if code, out, _, err := runCLI(t, args...); code != 0 || len(*prs) != 1 {
		t.Fatalf("code %d, error %v, output %q", code, err, out)
	}
	head := (*prs)[0]["head"].(map[string]any)["ref"].(string)
	runGit(t, dir, "commit", "-q", "--allow-empty", "-m", "theirs")
	runGit(t, dir, "push", "-qf", bare, "HEAD:refs/heads/"+head)
	code, out, _, err := runCLI(t, args...)
	if code != 0 || err != nil || !strings.Contains(out, "\nPull request left alone: ") || !strings.Contains(out, "https://github.com/own/r/pull/1") {
		t.Errorf("code %d, error %v, output %q", code, err, out)
	}
}

type actionStep struct {
	If  string            `yaml:"if"`
	Env map[string]string `yaml:"env"`
	Run string            `yaml:"run"`
}

type actionFile struct {
	Inputs map[string]struct {
		Default string `yaml:"default"`
	} `yaml:"inputs"`
	Runs struct {
		Steps []actionStep `yaml:"steps"`
	} `yaml:"runs"`
}

// loadAction returns action.yml and its step that opens pull requests with fixes.
func loadAction(t *testing.T) (actionFile, actionStep) {
	t.Helper()
	data, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	var a actionFile
	if err := yaml.Unmarshal(data, &a); err != nil {
		t.Fatal(err)
	}
	for _, s := range a.Runs.Steps {
		if strings.Contains(s.Run, "fix --pr --update") {
			return a, s
		}
	}
	t.Fatal("no step runs fix --pr --update")
	return a, actionStep{}
}

func TestF13_ActionInput(t *testing.T) {
	data, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	var a actionFile
	if err := yaml.Unmarshal(data, &a); err != nil {
		t.Fatal(err)
	}
	if in, ok := a.Inputs["fix-pull-request"]; !ok || in.Default != "false" {
		t.Errorf("input fix-pull-request: present %t, default %q", ok, in.Default)
	}
	for _, s := range a.Runs.Steps {
		if strings.Contains(s.Run, "${{") {
			t.Errorf("expression inside a script:\n%s", s.Run)
		}
	}
}

func TestF13_ActionFixGuarded(t *testing.T) {
	_, s := loadAction(t)
	guards := s.If + "\n" + s.Run
	for _, v := range s.Env {
		guards += "\n" + v
	}
	for _, want := range []string{"inputs.fix-pull-request", "github.ref_name", "github.event.repository.default_branch", "schedule", "pull_request",
		"::warning::could not open a pull request with fixes"} {
		if !strings.Contains(guards, want) {
			t.Errorf("the step does not mention %s", want)
		}
	}
}

// TestF13_ActionFixRuns runs the script of the step with a fake wardori.
func TestF13_ActionFixRuns(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip(err)
	}
	a, step := loadAction(t)
	if step.If != "" {
		t.Skip("the step has a condition that only GitHub can evaluate")
	}
	exprRE := regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)
	onDefault := map[string]string{"inputs.fix-pull-request": "true", "github.event_name": "push", "github.ref_name": "main", "github.event.repository.default_branch": "main"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range onDefault {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, tc := range []struct {
		name     string
		values   map[string]string
		scanCode int
		noReport bool
		fixCode  int
		wantFix  bool
	}{
		{"clean scan", with(), 0, false, 0, true},
		{"violations", with(), 1, false, 0, true},
		{"fix fails", with(), 0, false, 2, true},
		{"fix fails after violations", with(), 1, false, 2, true},
		{"schedule", with("github.event_name", "schedule", "github.event.repository.default_branch", ""), 0, false, 0, true},
		{"scan failed", with(), 2, false, 0, false},
		{"no report", with(), 0, true, 0, false},
		{"off", with("inputs.fix-pull-request", "false"), 0, false, 0, false},
		{"other branch", with("github.ref_name", "feature"), 0, false, 0, false},
		{"pull request", with("github.event_name", "pull_request_target", "github.event.pull_request.number", "5", "github.event.pull_request.base.sha", "abc"), 0, false, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			log := filepath.Join(tmp, "fix.log")
			fake := fmt.Sprintf(`#!/bin/sh
case "$1" in
scan)
  for a in "$@"; do case "$a" in json=*) [ %t = true ] || echo '{}' >"${a#json=}" ;; esac; done
  exit %d ;;
fix)
  printf '%%s\n' "$@" >'%s'
  exit %d ;;
esac
`, tc.noReport, tc.scanCode, log, tc.fixCode)
			writeFile(t, filepath.Join(tmp, "bin/git"), "#!/bin/sh\nexit 0\n")
			writeFile(t, filepath.Join(tmp, "wardori"), fake)
			for _, f := range []string{"bin/git", "wardori"} {
				if err := os.Chmod(filepath.Join(tmp, f), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			values := map[string]string{"github.event.pull_request.number": "", "github.event.pull_request.base.sha": "",
				"github.server_url": "https://github.com", "github.repository": "own/r", "github.token": "tok"}
			for name, in := range a.Inputs {
				values["inputs."+name] = in.Default
			}
			for k, v := range tc.values {
				values[k] = v
			}
			values["inputs.path"], values["inputs.github-token"] = "sub dir", "tok"
			cmd := exec.Command(bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", step.Run)
			cmd.Dir = tmp
			cmd.Env = []string{"PATH=" + filepath.Join(tmp, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + tmp,
				"RUNNER_TEMP=" + tmp, "GITHUB_OUTPUT=" + filepath.Join(tmp, "output"), "GITHUB_STEP_SUMMARY=" + filepath.Join(tmp, "summary")}
			for k, v := range step.Env {
				v = exprRE.ReplaceAllStringFunc(v, func(expr string) string {
					value, ok := values[exprRE.FindStringSubmatch(expr)[1]]
					if !ok {
						t.Skipf("cannot evaluate %s", expr)
					}
					return value
				})
				cmd.Env = append(cmd.Env, k+"="+v)
			}
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != tc.scanCode {
				t.Errorf("exit code %d, want %d\n%s", code, tc.scanCode, out)
			}
			want := ""
			if tc.wantFix {
				want = strings.Join([]string{"fix", "--pr", "--update", "--base", "main", "--from", filepath.Join(tmp, "wardori-report.json"), "--", "sub dir"}, "\n") + "\n"
			}
			if got, _ := os.ReadFile(log); string(got) != want {
				t.Errorf("fix arguments %q, want %q\n%s", got, want, out)
			}
			if warned := strings.Contains(string(out), "::warning::could not open a pull request with fixes"); warned != (tc.fixCode != 0) {
				t.Errorf("warned %t\n%s", warned, out)
			}
		})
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

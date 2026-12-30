package main

import (
	"encoding/json"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/report"
)

// The corpus is a set of small projects whose flaws are known. It runs the real
// scanners and package managers and needs the network, so only CI and whoever
// sets WARDORI_CORPUS=1 runs it. The expected advisories are old, but new ones
// may appear for the same packages at any time: tests name what must be there.
func corpus(t *testing.T, name string) string {
	t.Helper()
	if os.Getenv("WARDORI_CORPUS") == "" {
		t.Skip("set WARDORI_CORPUS=1 to run the real scanners")
	}
	data, err := os.ReadFile(filepath.Join("testdata", "corpus", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// The files are packed in one, so that a scan of this repository does not find them.
	for part := range strings.SplitSeq("\n"+strings.ReplaceAll(string(data), "\r\n", "\n"), "\n-- ") {
		file, text, ok := strings.Cut(part, " --\n")
		if !ok {
			continue // the comment at the top
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, file)), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, file), text+"\n")
	}
	return dir
}

func corpusScan(t *testing.T, dir string, wantCode int, args ...string) report.AgentReport {
	t.Helper()
	code, stdout, stderr, err := runCLI(t, append([]string{"scan", dir, "--strict", "--format", "agent"}, args...)...)
	if code != wantCode {
		t.Fatalf("exit code %d, want %d: %v\n%s%s", code, wantCode, err, stdout, stderr)
	}
	return agentReport(t, stdout)
}

// wantAdvisory checks one advisory, which must be there exactly once.
func wantAdvisory(t *testing.T, r report.AgentReport, id string, reach model.Reachability, gate string) {
	t.Helper()
	var got []report.AgentFinding
	for _, f := range r.Findings {
		if f.RuleID == id {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Errorf("%s is reported %d times, want once", id, len(got))
		return
	}
	if got[0].Reachability != string(reach) || got[0].Gate != gate {
		t.Errorf("%s: reachability %q, gate %q; want %q, %q", id, got[0].Reachability, got[0].Gate, reach, gate)
	}
}

func filesOf(r report.AgentReport) []string {
	var files []string
	for _, f := range r.Findings {
		files = append(files, f.File)
	}
	slices.Sort(files)
	return slices.Compact(files)
}

const (
	notImported = "passes: the package is not imported"
	notCalled   = "passes: the vulnerable function is not called"
)

func TestCorpusReachability(t *testing.T) {
	t.Run("npm", func(t *testing.T) {
		dir := corpus(t, "npm")
		putPolicy(t, dir, "fail_on_reachable_only: true\n")
		r := corpusScan(t, dir, exitViolations, "--only", "sca")
		wantAdvisory(t, r, "CVE-2020-8203", model.ReachImported, "fails")
		wantAdvisory(t, r, "CVE-2021-44906", model.ReachNotImported, notImported)

		// What proves that minimist is unused is gone: it must fail again.
		writeFile(t, filepath.Join(dir, "args.js"), "module.exports = require(\"minimist\")(process.argv);\n")
		r = corpusScan(t, dir, exitViolations, "--only", "sca")
		wantAdvisory(t, r, "CVE-2021-44906", model.ReachImported, "fails")
	})
	t.Run("python", func(t *testing.T) {
		dir := corpus(t, "python")
		putPolicy(t, dir, "fail_on_reachable_only: true\n")
		r := corpusScan(t, dir, exitViolations, "--only", "sca")
		wantAdvisory(t, r, "CVE-2020-14343", model.ReachImported, "fails")
		wantAdvisory(t, r, "CVE-2024-56326", model.ReachUnknown, "fails") // not proven unused
	})
	t.Run("go", func(t *testing.T) {
		dir := corpus(t, "go")
		putPolicy(t, dir, "fail_on_reachable_only: true\n")
		r := corpusScan(t, dir, exitViolations, "--only", "sca", "--deep")
		got := map[string][2]string{}
		for _, f := range r.Findings {
			if f.RuleID == "CVE-2022-3064" {
				got[f.File] = [2]string{f.Reachability, f.Gate}
			}
		}
		want := map[string][2]string{
			"called/go.mod":   {string(model.ReachCalled), "fails"},
			"uncalled/go.mod": {string(model.ReachNotCalled), notCalled},
		}
		if !maps.Equal(got, want) {
			t.Errorf("CVE-2022-3064: got %v, want %v", got, want)
		}
	})
}

func TestCorpusFindsOnlyTheFlaws(t *testing.T) {
	t.Run("code", func(t *testing.T) {
		r := corpusScan(t, corpus(t, "code"), exitViolations, "--only", "code")
		if got, want := filesOf(r), []string{"exec_bad.js", "sql_bad.py"}; !slices.Equal(got, want) {
			t.Errorf("findings in %v, want %v", got, want)
		}
	})
	t.Run("secret", func(t *testing.T) {
		dir := corpus(t, "secret")
		const letters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		token := "ghp_"
		for range 36 {
			token += string(letters[rand.IntN(len(letters))])
		}
		writeFile(t, filepath.Join(dir, "bad.env"), "GITHUB_TOKEN="+token+"\n")
		code, stdout, stderr, _ := runCLI(t, "scan", dir, "--strict", "--format", "agent", "--only", "secret")
		if code != exitViolations {
			t.Fatalf("exit code %d\n%s", code, stderr)
		}
		if got, want := filesOf(agentReport(t, stdout)), []string{"bad.env"}; !slices.Equal(got, want) {
			t.Errorf("findings in %v, want %v", got, want)
		}
		if strings.Contains(stdout+stderr, token) {
			t.Error("the output contains the token")
		}
	})
	t.Run("infrastructure", func(t *testing.T) {
		r := corpusScan(t, corpus(t, "iac"), exitViolations, "--only", "iac")
		var failing []string
		for _, f := range r.Findings {
			if f.Gate == "fails" {
				failing = append(failing, f.File)
			}
		}
		if slices.Sort(failing); !slices.Equal(slices.Compact(failing), []string{"bad/main.tf"}) {
			t.Errorf("failing findings in %v, want only bad/main.tf", failing)
		}
	})
}

func TestCorpusMissingLockfileIsNotClean(t *testing.T) {
	dir := corpus(t, "npm")
	if err := os.Remove(filepath.Join(dir, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if r := corpusScan(t, dir, exitError, "--only", "sca"); r.Status == "clean" {
		t.Error("the report says clean although nothing was checked")
	}
}

func TestCorpusFix(t *testing.T) {
	for _, tc := range []struct {
		name, project, file, text, verify string
		fixed                             []string
	}{
		{"npm", "npm", "check.js", "require('assert').deepStrictEqual(require('lodash').chunk([1, 2], 1), [[1], [2]]);\n",
			"node check.js", []string{"CVE-2020-8203", "CVE-2021-23337", "CVE-2021-44906"}},
		{"go", "go", "check.txt", "", "cd called && go run . && cd ../uncalled && go run .", []string{"CVE-2022-3064"}},
		{"python", "python", "requirements.txt", "idna==3.6\n",
			`python -c "import idna; assert idna.encode('x.org') == b'x.org'"`, []string{"CVE-2024-3651"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := corpus(t, tc.project)
			writeFile(t, filepath.Join(dir, tc.file), tc.text)
			before := corpusScan(t, dir, 0, "--only", "sca", "--no-fail")
			res := corpusFix(t, dir, tc.verify, 0)
			if res.Status != "verified" || len(res.Changed) == 0 {
				t.Fatalf("result %+v", res)
			}
			after := corpusScan(t, dir, 0, "--only", "sca", "--no-fail")
			for _, id := range tc.fixed {
				reports := func(f report.AgentFinding) bool { return f.RuleID == id }
				if !slices.ContainsFunc(before.Findings, reports) || slices.ContainsFunc(after.Findings, reports) {
					t.Errorf("%s must be there before the fix and not after it", id)
				}
			}
		})
	}
	t.Run("broken tests", func(t *testing.T) {
		dir := corpus(t, "npm")
		writeFile(t, filepath.Join(dir, "check.js"), "require('assert').strictEqual(require('lodash').VERSION, '4.17.15');\n")
		res := corpusFix(t, dir, "node check.js", exitError)
		if res.Status != "not_applied" || len(res.Changed) > 0 || res.Failure == nil || res.Failure.Step != "verify" {
			t.Fatalf("result %+v", res)
		}
		want := corpus(t, "npm")
		for _, name := range []string{"package.json", "package-lock.json"} {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if was, _ := os.ReadFile(filepath.Join(want, name)); string(got) != string(was) {
				t.Errorf("%s changed although the tests failed", name)
			}
		}
	})
}

func corpusFix(t *testing.T, dir, verify string, wantCode int) (res fixResult) {
	t.Helper()
	putPolicy(t, dir, "verify_cmd: "+strconv.Quote(verify)+"\n")
	code, stdout, stderr, err := runCLI(t, "fix", dir, "--apply", "--verify", "--format", "json")
	if code != wantCode {
		t.Fatalf("exit code %d, want %d: %v\n%s%s", code, wantCode, err, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("%v\n%s", err, stdout)
	}
	return res
}

//go:build !windows

package scripts_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeWardori answers like wardori does, by the name of the target: "gap" has a
// failed scanner, "slow" never finishes, "crash" prints no report.
const fakeWardori = `#!/usr/bin/env bash
case "$1 $2" in
  "--version "*) echo "wardori version fake"; exit 0 ;;
  "tools list") echo "NAME PINNED"; exit 0 ;;
  "scan --help") echo "  --receipt string"; exit 0 ;;
esac
dir=$2
while [ $# -gt 0 ]; do [ "$1" = --receipt ] && receipt=$2; shift; done
case $(basename "$dir") in
  slow) sleep 30 ;;
  crash) exit 2 ;;
  gap)
    echo '{"findings":[],"scanners":[{"name":"opengrep","status":"error"},{"name":"trivy","status":"skipped"},{"name":"osv-scanner","status":"ok","error":"one file not read"}]}'
    echo '{"predicate":{"verdict":"UNKNOWN_INCOMPLETE","reasons":[{"code":"SCANNER_ERROR"}]}}' > "$receipt"
    exit 2 ;;
  *)
    echo '{"findings":[{"kind":"code"},{"kind":"sca"},{"kind":"sca"}],"scanners":[{"name":"trivy","status":"ok"}]}'
    echo '{"predicate":{"verdict":"FAIL_FINDINGS","reasons":[]}}' > "$receipt"
    exit 1 ;;
esac
`

type row struct {
	Name     string   `json:"name"`
	Exit     int      `json:"exit"`
	Findings *int     `json:"findings"`
	Verdict  string   `json:"verdict"`
	Failed   []string `json:"failed_scanners"`
	Skipped  []string `json:"skipped_scanners"`
	Partial  []string `json:"partial_scanners"`
	Reasons  []string `json:"reasons"`
}

// setup makes a corpus of one-commit repositories and a manifest that pins them.
func setup(t *testing.T, names ...string) (corpus, manifest, bin string) {
	t.Helper()
	tmp := t.TempDir()
	corpus = filepath.Join(tmp, "corpus")
	var lines []string
	for _, name := range names {
		dir := filepath.Join(corpus, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		git(t, dir, "init", "-q")
		git(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", name, "--allow-empty")
		lines = append(lines, name+" example/"+name+" "+git(t, dir, "rev-parse", "HEAD"))
	}
	manifest = filepath.Join(tmp, "repos.txt")
	bin = filepath.Join(tmp, "wardori")
	write(t, manifest, strings.Join(lines, "\n")+"\n", 0o644)
	write(t, bin, fakeWardori, 0o755)
	return corpus, manifest, bin
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %s", args, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func bench(t *testing.T, args ...string) (string, error) {
	t.Helper()
	for _, tool := range []string{"bash", "git", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	out, err := exec.Command("bash", append([]string{"benchmark-v060.sh"}, args...)...).CombinedOutput()
	return string(out), err
}

func TestBenchmarkHidesNoGap(t *testing.T) {
	corpus, manifest, bin := setup(t, "clean", "gap", "slow", "crash")
	out := filepath.Join(t.TempDir(), "out")
	log, err := bench(t, "--wardori", bin, "--corpus", corpus, "--manifest", manifest, "--out", out, "--timeout", "2", "--no-fetch")
	if err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	data, err := os.ReadFile(filepath.Join(out, "results.json"))
	if err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	var res struct {
		Targets []row `json:"targets"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		t.Fatal(err)
	}
	got := map[string]row{}
	for _, r := range res.Targets {
		got[r.Name] = r
	}
	if r := got["clean"]; r.Exit != 1 || r.Findings == nil || *r.Findings != 3 || r.Verdict != "FAIL_FINDINGS" {
		t.Errorf("clean: %+v", r)
	}
	if r := got["gap"]; r.Verdict != "UNKNOWN_INCOMPLETE" || len(r.Failed) != 1 || len(r.Skipped) != 1 || len(r.Partial) != 1 || len(r.Reasons) != 1 {
		t.Errorf("gap: %+v", r)
	}
	// No report is not "no findings".
	for name, reason := range map[string]string{"slow": "TIMEOUT", "crash": "NO_REPORT"} {
		r := got[name]
		if r.Findings != nil || r.Verdict != "UNKNOWN_INCOMPLETE" || len(r.Reasons) != 1 || r.Reasons[0] != reason {
			t.Errorf("%s: %+v", name, r)
		}
	}
	summary, _ := os.ReadFile(filepath.Join(out, "results.md"))
	if !strings.Contains(string(summary), "3 of 4 targets are UNKNOWN_INCOMPLETE") {
		t.Errorf("summary:\n%s", summary)
	}
}

func TestBenchmarkRefusesAnUnpinnedTree(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, dir string){
		"other commit": func(t *testing.T, dir string) {
			git(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "next", "--allow-empty")
		},
		"changed file": func(t *testing.T, dir string) { write(t, filepath.Join(dir, "extra"), "x", 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			corpus, manifest, bin := setup(t, "clean")
			change(t, filepath.Join(corpus, "clean"))
			log, err := bench(t, "--wardori", bin, "--corpus", corpus, "--manifest", manifest, "--dry-run", "--no-fetch")
			if err == nil {
				t.Fatalf("accepted:\n%s", log)
			}
		})
	}
}

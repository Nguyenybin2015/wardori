package rules

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/tools"
)

var (
	idPattern  = regexp.MustCompile(`^wdr-(js|py|go|java|php|rb|cs)-[a-z0-9-]+$`)
	cwePattern = regexp.MustCompile(`^CWE-[0-9]+$`)
	annotation = regexp.MustCompile(`\b(ruleid|ok): (wdr-[a-z0-9-]+)`)
)

func TestRulesAreComplete(t *testing.T) {
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 || Count() != len(all) {
		t.Fatalf("Count() = %d, loaded %d", Count(), len(all))
	}
	severities := map[string]string{"critical": "ERROR", "high": "ERROR", "medium": "WARNING", "low": "INFO"}
	seen := map[string]bool{}
	for _, r := range all {
		m := r.Metadata
		check := func(ok bool, what string) {
			if !ok {
				t.Errorf("%s (%s): bad or missing %s", r.ID, r.file, what)
			}
		}
		check(idPattern.MatchString(r.ID), "id")
		check(!seen[r.ID], "id (duplicate)")
		seen[r.ID] = true
		check(len(r.Languages) > 0, "languages")
		check(len(r.Message) > 40, "message")
		check(m.Title != "", "metadata.title")
		check(m.OWASP != "", "metadata.owasp")
		check(len(m.Remediation) > 20, "metadata.remediation")
		check(slices.Contains([]string{"HIGH", "MEDIUM", "LOW"}, m.Confidence), "metadata.confidence")
		check(severities[m.Severity] != "" && severities[m.Severity] == r.Severity, "severity mapping")
		check(len(m.CWE) > 0 && !slices.ContainsFunc(m.CWE, func(c string) bool { return !cwePattern.MatchString(c) }), "metadata.cwe")
		check(len(m.References) > 0 && !slices.ContainsFunc(m.References, func(u string) bool { return !strings.HasPrefix(u, "https://") }), "metadata.references")
	}
}

func TestEveryRuleHasFixtures(t *testing.T) {
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		// opengrep test pairs rules/x/y.yaml with testdata/x/y.*
		base := strings.TrimSuffix(strings.TrimPrefix(r.file, "rules/"), path.Ext(r.file))
		fixtures, err := filepath.Glob(filepath.Join("testdata", filepath.FromSlash(base)+".*"))
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, f := range fixtures {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range annotation.FindAllStringSubmatch(string(data), -1) {
				if m[2] == r.ID {
					found[m[1]] = true
				}
			}
		}
		if !found["ruleid"] || !found["ok"] {
			t.Errorf("%s: positive fixture %t, negative fixture %t", r.ID, found["ruleid"], found["ok"])
		}
	}
}

func opengrep(t *testing.T, args ...string) (stdout []byte, err error) {
	t.Helper()
	bin, _, err := tools.Find("opengrep")
	if err != nil {
		t.Skip("opengrep is not installed: ", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = t.TempDir()
	return cmd.Output()
}

func TestEngine(t *testing.T) {
	config, err := Materialize(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// A file that does not load does not fail its rules' tests, so ask first.
	if out, err := opengrep(t, "validate", config); err != nil {
		t.Fatalf("validate: %v\n%s", err, out)
	}
	testdata, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}
	out, runErr := opengrep(t, "test", "--strict", "--timeout=60", "--json", "--config", config, testdata)
	var report struct {
		Results map[string]struct {
			Checks map[string]struct {
				Passed  bool            `json:"passed"`
				Matches json.RawMessage `json:"matches"`
			} `json:"checks"`
		} `json:"results"`
		ConfigWithErrors []json.RawMessage `json:"config_with_errors"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("test output: %v (%v)\n%s", err, runErr, out)
	}
	tested := 0
	for _, file := range report.Results {
		for id, c := range file.Checks {
			tested++
			if !c.Passed {
				t.Errorf("%s: %s", id, c.Matches)
			}
		}
	}
	if tested != Count() || len(report.ConfigWithErrors) > 0 {
		t.Errorf("engine tested %d of %d rules, config errors %s", tested, Count(), report.ConfigWithErrors)
	}
	if runErr != nil {
		t.Errorf("opengrep test: %v", runErr)
	}
}

// Taint across files needs --enable-interfile; the rules opt in.
func TestEngineInterfile(t *testing.T) {
	config, err := Materialize(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	for name, text := range map[string]string{
		"app.py":   "from flask import Flask, request\nfrom store import find\napp = Flask(__name__)\n\n@app.route('/')\ndef index():\n    return find(request.args['name'])\n",
		"store.py": "def find(name):\n    return cursor.execute(\"SELECT * FROM t WHERE n = '\" + name + \"'\")\n",
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := opengrep(t, "scan", "--json", "--quiet", "--enable-interfile", "-j", "2", "--config", filepath.Join(config, "python"), src)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "wdr-py-sql-injection") {
		t.Errorf("no cross-file finding: %s", out)
	}
}

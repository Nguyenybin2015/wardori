package report

// Tests of docs/specs/package-usage.md.

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// agentTexts are all texts that --format agent writes about a finding with these uses, given as JSON.
func agentTexts(t *testing.T, uses string) []string {
	t.Helper()
	f := model.Finding{Fingerprint: "f1", Kind: model.KindSCA, RuleID: "CVE-2026-0001", Title: "Weak check", Severity: model.High, Score: 540,
		Sources: []string{"osv-scanner"}, Reachability: model.ReachImported, Location: model.Location{File: "package-lock.json"},
		Package: &model.Package{Name: "jsonwebtoken", Version: "8.0.0", Ecosystem: "npm", FixedVersion: "9.0.0", File: "package-lock.json", Direct: true}}
	if err := json.Unmarshal([]byte(`{"uses":`+uses+`}`), &f); err != nil {
		t.Fatal(err)
	}
	r := &model.Report{SchemaVersion: 1, Project: "app", Target: "app", TargetType: "directory", Findings: []model.Finding{f},
		Scanners: []model.ScannerRun{{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}}
	var out struct{ Findings []any }
	if err := json.Unmarshal([]byte(render(t, "agent", r, Options{})), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 1 {
		t.Fatalf("%d findings, want 1", len(out.Findings))
	}
	var texts []string
	var collect func(v any)
	collect = func(v any) {
		switch v := v.(type) {
		case string:
			texts = append(texts, v)
		case []any:
			for _, x := range v {
				collect(x)
			}
		case map[string]any:
			for _, x := range v {
				collect(x)
			}
		}
	}
	collect(out.Findings[0])
	return texts
}

func hasText(texts []string, part string) bool {
	return slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(s, part) })
}

func TestU11AgentFormatSaysWhatIsUsed(t *testing.T) {
	for uses, want := range map[string]string{
		`[{"name":"verify","file":"src/a.js","line":12,"inAdvisory":true},{"name":"sign","file":"src/b.js","line":3}]`: "verify (src/a.js:12, named in the advisory), sign (src/b.js:3)",
		`[{"file":"src/a.js","line":1}]`: "imported (src/a.js:1)",
	} {
		if got := agentTexts(t, uses); !hasText(got, want) {
			t.Errorf("uses %s: no text with %q in %q", uses, want, got)
		}
	}
	for _, uses := range []string{"null", "[]"} {
		if got := agentTexts(t, uses); hasText(got, "Used in code") || hasText(got, "imported (") {
			t.Errorf("uses %s: %q says what is used", uses, got)
		}
	}
}

func TestU11AgentFormatCleansNames(t *testing.T) {
	got := agentTexts(t, `[{"name":"ver\u001b[31mify\u202e","file":"src/\u0007a.js","line":12}]`)
	if want := "verify (src/a.js:12)"; !hasText(got, want) {
		t.Errorf("no text with %q in %q", want, got)
	}
	control := regexp.MustCompile("[\x00-\x1f\x7f\u0080-\u009f\u202a-\u202e]")
	for _, s := range got {
		if control.MatchString(s) {
			t.Errorf("control character in %q", s)
		}
	}
}

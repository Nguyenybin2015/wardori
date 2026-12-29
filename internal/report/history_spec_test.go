package report

// Tests of docs/specs/secrets-in-history.md.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const historyCommit = "0123456789abcdef0123456789abcdef01234567"

func historyFinding(commit string) model.Finding {
	return model.Finding{Fingerprint: "f1", Kind: model.KindSecret, RuleID: "github-pat", Title: "A title", Severity: model.High, Score: 540,
		Sources: []string{"gitleaks-history"}, Location: model.Location{File: "src/a.py", StartLine: 3, Commit: commit}}
}

func historyReport(t *testing.T, format, commit string) string {
	t.Helper()
	r := &model.Report{SchemaVersion: 1, Project: "app", Target: "app", TargetType: "directory", Findings: []model.Finding{historyFinding(commit)},
		Scanners: []model.ScannerRun{{Name: "gitleaks", Status: "ok", Kinds: []model.Kind{model.KindSecret}}}}
	var b bytes.Buffer
	if err := Write(&b, format, r, Options{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestH16LocationText(t *testing.T) {
	f := historyFinding(historyCommit)
	if got, want := locationText(&f), "src/a.py:3 (commit 0123456)"; got != want {
		t.Errorf("locationText = %q, want %q", got, want)
	}
	f = historyFinding("")
	if got, want := locationText(&f), "src/a.py:3"; got != want {
		t.Errorf("without a commit: locationText = %q, want %q", got, want)
	}
	for _, format := range []string{"table", "markdown", "html"} {
		if out := historyReport(t, format, historyCommit); !strings.Contains(out, "(commit 0123456)") {
			t.Errorf("%s report does not contain (commit 0123456)", format)
		}
		if out := historyReport(t, format, ""); strings.Contains(out, "(commit ") {
			t.Errorf("%s names a commit for a finding without one", format)
		}
	}
}

func TestH16SARIFMessage(t *testing.T) {
	message := func(commit string) string {
		var out struct {
			Runs []struct {
				Results []struct{ Message struct{ Text string } }
			}
		}
		if err := json.Unmarshal([]byte(historyReport(t, "sarif", commit)), &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Runs) != 1 || len(out.Runs[0].Results) != 1 {
			t.Fatalf("%+v, want one result", out)
		}
		return out.Runs[0].Results[0].Message.Text
	}
	if got := message(historyCommit); !strings.Contains(got, "commit 0123456") || strings.Contains(got, "01234567") {
		t.Errorf("message %q, want one with commit 0123456", got)
	}
	if got := message(""); strings.Contains(got, "commit") {
		t.Errorf("message %q of a finding without a commit", got)
	}
}

func TestH16AgentFinding(t *testing.T) {
	fields := func(commit string) map[string]any {
		b, err := json.Marshal(ToAgentFinding(historyFinding(commit)))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if got := fields(historyCommit)["commit"]; got != historyCommit {
		t.Errorf("commit = %v, want %s", got, historyCommit)
	}
	if got, ok := fields("")["commit"]; ok {
		t.Errorf("commit = %v for a finding without one, want no such field", got)
	}
}

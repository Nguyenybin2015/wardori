package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func keyCheckReport(t *testing.T, format, status string) string {
	t.Helper()
	f := model.Finding{Fingerprint: "f1", Kind: model.KindSecret, RuleID: "github-pat", Title: "A title", Severity: model.High, Score: 540,
		Sources: []string{"gitleaks"}, Location: model.Location{File: "src/a.py", StartLine: 3}}
	if status != "" {
		f.KeyCheck = &model.KeyCheck{Status: status, Host: "api.github.com", At: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	}
	r := &model.Report{SchemaVersion: 1, Project: "app", Target: "app", TargetType: "directory", Findings: []model.Finding{f},
		Scanners: []model.ScannerRun{{Name: "gitleaks", Status: "ok", Kinds: []model.Kind{model.KindSecret}}}}
	var b bytes.Buffer
	if err := Write(&b, format, r, Options{}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestK11ReportsSayWhetherTheKeyWorks(t *testing.T) {
	const works, refused = "key still works", "key refused by api.github.com"
	for _, format := range []string{"table", "markdown", "html", "agent"} {
		for status, want := range map[string]string{"active": works, "refused": refused, "": ""} {
			out := keyCheckReport(t, format, status)
			for _, text := range []string{works, refused} {
				if got := strings.Contains(out, text); got != (text == want) {
					t.Errorf("%s, key check %q: contains %q is %t", format, status, text, got)
				}
			}
		}
	}
}

func TestK11SARIFProperty(t *testing.T) {
	for _, status := range []string{"active", "refused", ""} {
		var out struct {
			Runs []struct {
				Results []struct{ Properties map[string]any }
			}
		}
		if err := json.Unmarshal([]byte(keyCheckReport(t, "sarif", status)), &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Runs) != 1 || len(out.Runs[0].Results) != 1 {
			t.Fatalf("%+v, want one result", out)
		}
		got, ok := out.Runs[0].Results[0].Properties["keyCheck"]
		if ok != (status != "") || ok && got != status {
			t.Errorf("property keyCheck is %v, want %q", got, status)
		}
	}
}

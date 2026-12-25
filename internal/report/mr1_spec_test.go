package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV11HelperErrorIsWarningNotIncomplete(t *testing.T) {
	helperFail := &model.Report{
		SchemaVersion: 1,
		Project:       "p",
		Target:        "p",
		TargetType:    "directory",
		Scanners: []model.ScannerRun{
			{Name: "osv-scanner", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
			{Name: "intel", Kinds: []model.Kind{}, Status: "error", Error: "intel api timeout"},
			{Name: "reach", Kinds: []model.Kind{}, Status: "error", Error: "govulncheck failed"},
		},
	}

	t.Run("sarif helper error is warning and executionSuccessful true", func(t *testing.T) {
		out := render(t, "sarif", helperFail, Options{})
		var log struct {
			Runs []struct {
				Invocations []struct {
					ExecutionSuccessful        bool
					ToolExecutionNotifications []struct {
						Level   string
						Message struct{ Text string }
					}
				}
			}
		}
		if err := json.Unmarshal([]byte(out), &log); err != nil {
			t.Fatal(err)
		}
		inv := log.Runs[0].Invocations[0]
		if !inv.ExecutionSuccessful {
			t.Errorf("executionSuccessful = false, want true when only kindless helpers failed")
		}
		var sawIntel, sawReach bool
		for _, n := range inv.ToolExecutionNotifications {
			if n.Level == "error" {
				t.Errorf("unexpected error notification for kindless helper: %+v", n)
			}
			if n.Level == "warning" && strings.Contains(n.Message.Text, "intel") && strings.Contains(n.Message.Text, "intel api timeout") {
				sawIntel = true
			}
			if n.Level == "warning" && strings.Contains(n.Message.Text, "reach") && strings.Contains(n.Message.Text, "govulncheck failed") {
				sawReach = true
			}
		}
		if !sawIntel || !sawReach {
			t.Errorf("expected warning notifications for intel and reach, got %+v", inv.ToolExecutionNotifications)
		}
	})

	t.Run("table helper error is warning not incomplete", func(t *testing.T) {
		out := render(t, "table", helperFail, Options{})
		if strings.Contains(strings.ToLower(out), "incomplete") {
			t.Errorf("table reported kindless helper error as incomplete:\n%s", out)
		}
		if !strings.Contains(out, "WARNING") || !strings.Contains(out, "intel api timeout") || !strings.Contains(out, "govulncheck failed") {
			t.Errorf("table missing warning for intel/reach:\n%s", out)
		}
	})

	t.Run("markdown helper error is warning not caution", func(t *testing.T) {
		out := render(t, "markdown", helperFail, Options{})
		if strings.Contains(out, "[!CAUTION]") || strings.Contains(strings.ToLower(out), "scan incomplete") {
			t.Errorf("markdown reported kindless helper error as incomplete:\n%s", out)
		}
		if !strings.Contains(out, "[!WARNING]") || !strings.Contains(out, "intel api timeout") || !strings.Contains(out, "govulncheck failed") {
			t.Errorf("markdown missing warning for intel/reach:\n%s", out)
		}
	})

	t.Run("html helper error is warning not incomplete", func(t *testing.T) {
		out := render(t, "html", helperFail, Options{})
		if strings.Contains(out, "This scan is incomplete") {
			t.Errorf("html reported kindless helper error as incomplete")
		}
		if !strings.Contains(out, "Not everything was checked") || !strings.Contains(out, "intel api timeout") || !strings.Contains(out, "govulncheck failed") {
			t.Errorf("html missing warning for intel/reach")
		}
	})

	t.Run("scanner with kinds failing stays incomplete", func(t *testing.T) {
		r := &model.Report{
			SchemaVersion: 1,
			Project:       "p",
			Target:        "p",
			TargetType:    "directory",
			Scanners: []model.ScannerRun{
				{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "error", Error: "db timeout"},
			},
		}
		var log sarifLog
		if err := json.Unmarshal([]byte(render(t, "sarif", r, Options{})), &log); err != nil {
			t.Fatal(err)
		}
		if log.Runs[0].Invocations[0].ExecutionSuccessful {
			t.Error("expected executionSuccessful=false when scanner with kinds failed")
		}
		if !strings.Contains(render(t, "table", r, Options{}), "SCAN INCOMPLETE") {
			t.Error("expected SCAN INCOMPLETE in table")
		}
		if !strings.Contains(render(t, "markdown", r, Options{}), "[!CAUTION]") {
			t.Error("expected [!CAUTION] in markdown")
		}
		if !strings.Contains(render(t, "html", r, Options{}), "This scan is incomplete") {
			t.Error("expected 'This scan is incomplete' in html")
		}
	})
}

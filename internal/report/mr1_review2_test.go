package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV11Review2UnknownScannerErrorStaysFailed(t *testing.T) {
	for _, tc := range []model.ScannerRun{
		{Name: "bogus", Kinds: []model.Kind{}, Status: "error", Error: "unknown scanner"},
		{Name: "target", Kinds: []model.Kind{}, Status: "error", Error: "bad target"},
	} {
		t.Run(tc.Name, func(t *testing.T) {
			r := &model.Report{
				SchemaVersion: 1,
				Project:       "p",
				Target:        "p",
				TargetType:    "directory",
				Scanners: []model.ScannerRun{
					{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
					tc,
				},
			}

			var log sarifLog
			if err := json.Unmarshal([]byte(render(t, "sarif", r, Options{})), &log); err != nil {
				t.Fatal(err)
			}
			if log.Runs[0].Invocations[0].ExecutionSuccessful {
				t.Errorf("sarif executionSuccessful = true, want false for %s error", tc.Name)
			}
			if out := render(t, "table", r, Options{}); !strings.Contains(out, "SCAN INCOMPLETE") {
				t.Errorf("table missing SCAN INCOMPLETE for %s error:\n%s", tc.Name, out)
			}
			if out := render(t, "markdown", r, Options{}); !strings.Contains(out, "[!CAUTION]") {
				t.Errorf("markdown missing [!CAUTION] for %s error:\n%s", tc.Name, out)
			}
			if out := render(t, "html", r, Options{}); !strings.Contains(out, "This scan is incomplete") {
				t.Errorf("html missing 'This scan is incomplete' for %s error", tc.Name)
			}
		})
	}
}

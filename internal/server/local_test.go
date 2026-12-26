package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestLocalDashboardEndpoints(t *testing.T) {
	now := time.Now().UTC()
	rep := &model.Report{
		SchemaVersion: 1,
		ToolVersion:   "v0.2.0",
		Project:       "acme/demo",
		Target:        ".",
		TargetType:    "directory",
		Branch:        "main",
		StartedAt:     now.Add(-2 * time.Second),
		FinishedAt:    now,
		Scanners: []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
		},
		Packages: []model.Package{
			{Name: "lodash", Version: "4.17.20", Ecosystem: "npm"},
		},
		Findings: []model.Finding{
			{
				Fingerprint: "fp-1",
				Kind:        model.KindSCA,
				RuleID:      "CVE-2021-23337",
				Title:       "Command injection in lodash",
				Severity:    model.Critical,
				KEV:         true,
				Score:       920,
				Package:     &model.Package{Name: "lodash", Version: "4.17.20", FixedVersion: "4.17.21"},
				Location:    model.Location{File: "package-lock.json"},
			},
			{
				Fingerprint: "fp-2",
				Kind:        model.KindCode,
				RuleID:      "wdr-go-sql",
				Title:       "SQL query",
				Severity:    model.Medium,
				Score:       410,
				Ignored:     true,
				Location:    model.Location{File: "main.go", StartLine: 12},
			},
		},
	}

	h := newLocalHandler(rep, nil)

	// /healthz
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"local"`) {
		t.Fatalf("unexpected /healthz: %d %s", rec.Code, rec.Body.String())
	}

	// /api/overview
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/overview status: %d", rec.Code)
	}
	var ov overview
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.Projects != 1 || ov.Open.Critical != 1 || ov.KEV != 1 || ov.Fixable != 1 {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	// /api/findings?status=open&kev=1
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/findings?status=open&kev=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/findings status: %d", rec.Code)
	}
	var pg page[issue]
	if err := json.Unmarshal(rec.Body.Bytes(), &pg); err != nil {
		t.Fatal(err)
	}
	if pg.Total != 1 || len(pg.Items) != 1 || pg.Items[0].RuleID != "CVE-2021-23337" {
		t.Fatalf("unexpected findings page: %+v", pg)
	}

	// /api/findings/ai-markdown
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/findings/ai-markdown", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CVE-2021-23337") {
		t.Fatalf("unexpected ai-markdown: %d %s", rec.Code, rec.Body.String())
	}

	// Read-only mutation blocked with 403
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, "/api/findings/1", strings.NewReader(`{"status":"ignored"}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mutation in local mode, got %d", rec.Code)
	}
}

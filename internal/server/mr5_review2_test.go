package server

import (
	"fmt"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestF11MR5NoneRanMarksProjectPartial(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	t.Run("empty_scanners", func(t *testing.T) {
		r := testReport()
		r.Scanners = []model.ScannerRun{}
		r.Notes = []string{}
		pushed := tok.push(r)
		p := pushed.ProjectID

		var ps []project
		c.do("GET", "/api/projects", nil, 200, &ps)
		if len(ps) != 1 || ps[0].LastScanStatus != "done" || !ps[0].LastScanPartial {
			t.Errorf("GET /api/projects: %+v, want 1 project with lastScanStatus=done lastScanPartial=true", ps)
		}

		var proj project
		c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
		if proj.LastScanStatus != "done" || !proj.LastScanPartial {
			t.Errorf("GET /api/projects/%d: lastScanStatus=%q lastScanPartial=%v, want done/true", p, proj.LastScanStatus, proj.LastScanPartial)
		}
	})

	t.Run("helper_only_empty_kinds", func(t *testing.T) {
		r := testReport()
		r.Scanners = []model.ScannerRun{
			{Name: "intel", Status: "ok", Kinds: []model.Kind{}},
		}
		r.Notes = []string{}
		pushed := tok.push(r)
		p := pushed.ProjectID

		var proj project
		c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
		if !proj.LastScanPartial {
			t.Errorf("GET /api/projects/%d: lastScanPartial=%v, want true", p, proj.LastScanPartial)
		}
	})

	t.Run("legacy_null_scanners_jsonb", func(t *testing.T) {
		r := testReport()
		r.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
		}
		r.Notes = []string{}
		pushed := tok.push(r)
		p := pushed.ProjectID

		e.sql("UPDATE scans SET scanners = 'null'::jsonb WHERE id = $1", pushed.ScanID)

		var proj project
		c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
		if !proj.LastScanPartial {
			t.Errorf("GET /api/projects/%d with scanners=null: lastScanPartial=%v, want true", p, proj.LastScanPartial)
		}
	})

	t.Run("positive_control_ok_with_kind", func(t *testing.T) {
		r := testReport()
		r.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
		}
		r.Notes = []string{}
		pushed := tok.push(r)
		p := pushed.ProjectID

		var proj project
		c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
		if proj.LastScanPartial {
			t.Errorf("GET /api/projects/%d positive control: lastScanPartial=%v, want false", p, proj.LastScanPartial)
		}
	})
}

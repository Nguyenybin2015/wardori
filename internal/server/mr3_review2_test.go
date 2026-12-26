package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV14Review2LateCrossSourceDoesNotReopenOrOverwriteNewerFinding(t *testing.T) {
	t.Run("fixed_finding_not_reopened", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		t1 := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Second)
		t2 := t1.Add(5 * time.Minute)

		f1 := finding("f1")
		f1.Kind = model.KindSCA
		f1.Sources = []string{"trivy"}
		f1.Title = "v1"
		r1 := testReport(f1)
		r1.StartedAt, r1.FinishedAt = t1, t1
		r1.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		p := tok.push(r1).ProjectID

		r2 := testReport()
		r2.StartedAt, r2.FinishedAt = t2, t2
		r2.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		tok.push(r2)

		if got := c.issues(p)["f1"]; got.Status != "fixed" {
			t.Fatalf("after clean trivy scan at t2: f1.status = %q, want %q", got.Status, "fixed")
		}

		fLate := finding("f1")
		fLate.Kind = model.KindSCA
		fLate.Sources = []string{"osv-scanner"}
		fLate.Title = "stale-osv"
		rLate := testReport(fLate)
		rLate.StartedAt, rLate.FinishedAt = t1, t1
		rLate.Scanners = []model.ScannerRun{{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		res := tok.push(rLate)

		got := c.issues(p)["f1"]
		if res.New != 0 {
			t.Errorf("late osv-scanner res.New = %d, want 0", res.New)
		}
		if got.Status != "fixed" {
			t.Errorf("after late osv-scanner at t1: f1.status = %q, want %q", got.Status, "fixed")
		}
		if got.Title != "v1" {
			t.Errorf("after late osv-scanner at t1: f1.title = %q, want %q", got.Title, "v1")
		}
	})

	t.Run("open_finding_not_overwritten", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		t1 := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Second)
		t3 := t1.Add(10 * time.Minute)

		fNew := finding("f1")
		fNew.Kind = model.KindSCA
		fNew.Sources = []string{"trivy"}
		fNew.Title = "newer-trivy"
		rNew := testReport(fNew)
		rNew.StartedAt, rNew.FinishedAt = t3, t3
		rNew.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		p := tok.push(rNew).ProjectID

		fLate := finding("f1")
		fLate.Kind = model.KindSCA
		fLate.Sources = []string{"osv-scanner"}
		fLate.Title = "stale-osv"
		rLate := testReport(fLate)
		rLate.StartedAt, rLate.FinishedAt = t1, t1
		rLate.Scanners = []model.ScannerRun{{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		tok.push(rLate)

		got := c.issues(p)["f1"]
		if got.Status != "open" {
			t.Errorf("after late osv-scanner at t1: f1.status = %q, want %q", got.Status, "open")
		}
		if got.Title != "newer-trivy" {
			t.Errorf("after late osv-scanner at t1: f1.title = %q, want %q", got.Title, "newer-trivy")
		}
	})
}

func TestV14Review2LegacyFloorPreservedAfterFirstPerSourceScan(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	t0 := time.Now().UTC().Add(-90 * time.Minute).Truncate(time.Second)
	t1 := t0.Add(60 * time.Minute)
	t1b := t1.Add(2 * time.Minute)
	t2 := t1.Add(5 * time.Minute)

	fOsv := finding("f_osv")
	fOsv.Kind = model.KindSCA
	fOsv.Sources = []string{"osv-scanner"}
	rInit := testReport(fOsv)
	rInit.StartedAt, rInit.FinishedAt = t1, t1
	rInit.Scanners = []model.ScannerRun{{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
	p := tok.push(rInit).ProjectID

	// Simulate pre-MR3 DB state: f_osv already fixed and projects.state has only legacy 'sca' key.
	e.sql("UPDATE findings SET status = 'fixed', fixed_at = now(), closed_at = now() WHERE project_id = $1 AND fingerprint = 'f_osv'", p)
	e.sql("UPDATE projects SET state = jsonb_build_object('sca', $1::text) WHERE id = $2", t1.Format(time.RFC3339Nano), p)

	rTrivy := testReport()
	rTrivy.StartedAt, rTrivy.FinishedAt = t2, t2
	rTrivy.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
	tok.push(rTrivy)

	fLate := finding("f_osv")
	fLate.Kind = model.KindSCA
	fLate.Sources = []string{"osv-scanner"}
	rLate := testReport(fLate)
	rLate.StartedAt, rLate.FinishedAt = t0, t0
	rLate.Scanners = []model.ScannerRun{{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
	res := tok.push(rLate)

	if res.New != 0 {
		t.Errorf("late osv-scanner at t0 res.New = %d, want 0", res.New)
	}
	if got := c.issues(p)["f_osv"]; got.Status != "fixed" {
		t.Errorf("after late osv-scanner at t0: f_osv.status = %q, want %q", got.Status, "fixed")
	}

	var hasOsvState bool
	if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		return db.QueryRow(t.Context(), "SELECT state ? 'src:osv-scanner:sca' FROM projects WHERE id = $1", p).Scan(&hasOsvState)
	}); err != nil {
		t.Fatal(err)
	}
	if hasOsvState {
		t.Errorf("projects.state contains %q after stale t0 report, want absent", "src:osv-scanner:sca")
	}

	// Control: a new osv-scanner report at t1b (>= legacy floor t1, < trivy's t2) is accepted.
	fNew := finding("f_osv_new")
	fNew.Kind = model.KindSCA
	fNew.Sources = []string{"osv-scanner"}
	rCtrl := testReport(fNew)
	rCtrl.StartedAt, rCtrl.FinishedAt = t1b, t1b
	rCtrl.Scanners = []model.ScannerRun{{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
	tok.push(rCtrl)

	got := c.issues(p)["f_osv_new"]
	if got.ID == 0 || got.Status != "open" {
		t.Errorf("control osv-scanner at t1b: f_osv_new = %+v, want created and open", got)
	}
}

func TestV14Review2EmptyKindSkippedNotPartial(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	r := testReport()
	r.TargetType = "directory"
	r.Notes = []string{}
	r.Scanners = []model.ScannerRun{
		{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
		{Name: "grype", Status: "skipped", Kinds: []model.Kind{}, Error: "does not apply to target type directory"},
		{Name: "intel", Status: "skipped", Kinds: []model.Kind{}, Error: "offline"},
	}
	pushed := tok.push(r)
	p := pushed.ProjectID

	var proj project
	c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
	if proj.LastScanStatus != "done" || proj.LastScanPartial {
		t.Errorf("GET /api/projects/%d: lastScanStatus=%q lastScanPartial=%v, want done/false", p, proj.LastScanStatus, proj.LastScanPartial)
	}

	var ps []project
	c.do("GET", "/api/projects", nil, 200, &ps)
	if len(ps) != 1 || ps[0].LastScanStatus != "done" || ps[0].LastScanPartial {
		t.Errorf("GET /api/projects: %+v, want 1 project with lastScanStatus=done lastScanPartial=false", ps)
	}

	// Simulate legacy/null kinds array on a skipped scanner row.
	e.sql(`UPDATE scans SET scanners = '[{"name":"trivy","status":"ok","kinds":["sca"]},{"name":"grype","status":"skipped","kinds":null,"error":"does not apply"}]'::jsonb WHERE id = $1`, pushed.ScanID)
	proj = project{}
	c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
	if proj.LastScanPartial {
		t.Errorf("GET /api/projects/%d with kinds:null skipped scanner: lastScanPartial=%v, want false", p, proj.LastScanPartial)
	}

	// Control: a skipped scanner covering a kind still marks the scan partial.
	rCtrl := testReport()
	rCtrl.TargetType = "directory"
	rCtrl.Notes = []string{}
	rCtrl.Scanners = []model.ScannerRun{
		{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
		{Name: "osv-scanner", Status: "skipped", Kinds: []model.Kind{model.KindSCA}},
	}
	tok.push(rCtrl)

	proj = project{}
	c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
	if !proj.LastScanPartial {
		t.Errorf("control skipped scanner with KindSCA: lastScanPartial=%v, want true", proj.LastScanPartial)
	}
}

package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV14Review1LegacyStateNotPoisonedByStaleReport(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	f1 := finding("f1")
	rT2 := testReport(f1)
	t2 := rT2.StartedAt
	rT2.Scanners = []model.ScannerRun{{Name: "fake", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
	p := tok.push(rT2).ProjectID

	// Simulate pre-MR3 projects.state containing only the kind timestamp (no src:*:sca keys).
	e.sql("UPDATE projects SET state = jsonb_build_object('sca', $1::text) WHERE id = $2", t2.UTC().Format(time.RFC3339Nano), p)

	fOld := finding("f_old")
	fOld.Sources = []string{"trivy"}
	rT1 := testReport(fOld)
	rT1.StartedAt = t2.Add(-10 * time.Minute)
	rT1.FinishedAt = rT1.StartedAt
	rT1.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
	tok.push(rT1)

	got := c.issues(p)
	if _, ok := got["f_old"]; ok || got["f1"].Status != "open" || len(got) != 1 {
		t.Errorf("after T1 stale report: f_old present=%v f1.status=%q total=%d, want only f1=open", ok, got["f1"].Status, len(got))
	}

	var hasTrivyState bool
	if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		return db.QueryRow(t.Context(), "SELECT state ? 'src:trivy:sca' FROM projects WHERE id = $1", p).Scan(&hasTrivyState)
	}); err != nil {
		t.Fatal(err)
	}
	if hasTrivyState {
		t.Errorf("projects.state contains %q after stale T1 report, want absent", "src:trivy:sca")
	}

	fOld2 := finding("f_old2")
	fOld2.Sources = []string{"trivy"}
	rT1b := testReport(fOld2)
	rT1b.StartedAt = t2.Add(-5 * time.Minute)
	rT1b.FinishedAt = rT1b.StartedAt
	rT1b.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
	tok.push(rT1b)

	fOld3 := finding("f_old3")
	fOld3.Sources = []string{"osv-scanner"}
	rT0 := testReport(fOld3)
	rT0.StartedAt = t2.Add(-time.Hour)
	rT0.FinishedAt = rT0.StartedAt
	rT0.Scanners = []model.ScannerRun{{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
	tok.push(rT0)

	got = c.issues(p)
	_, hasOld2 := got["f_old2"]
	_, hasOld3 := got["f_old3"]
	if hasOld2 || hasOld3 || got["f1"].Status != "open" || len(got) != 1 {
		t.Errorf("after stale T1b/T0 reports: f_old2 present=%v f_old3 present=%v f1.status=%q total=%d, want only f1=open", hasOld2, hasOld3, got["f1"].Status, len(got))
	}
}

func TestV14Review1AllScannersFailedIgnoresEmptyKindSkipped(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	r := testReport()
	r.Scanners = []model.ScannerRun{
		{Name: "trivy", Kinds: []model.Kind{model.KindSCA}, Status: "error", Error: "boom"},
		{Name: "opengrep", Kinds: []model.Kind{model.KindCode}, Status: "error", Error: "boom"},
		{Name: "grype", Kinds: []model.Kind{}, Status: "skipped", Error: "does not apply to target type directory"},
	}
	p := tok.push(r).ProjectID

	var scans []scan
	c.do("GET", fmt.Sprintf("/api/projects/%d/scans", p), nil, 200, &scans)
	if len(scans) != 1 || scans[0].Status != "failed" || scans[0].Error == "" {
		t.Errorf("scans = %+v, want 1 failed scan with non-empty error", scans)
	}

	var proj project
	c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
	if proj.LastScanStatus != "failed" {
		t.Errorf("proj.LastScanStatus = %q, want %q", proj.LastScanStatus, "failed")
	}
}

func TestV16Review1CountOpenAndPolicyIgnoreRenewalAfterExpiry(t *testing.T) {
	t.Run("count_open_includes_expired_ignore", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		f1 := finding("f1")
		f1.Ignored = true
		f1.IgnoreReason = "temp"
		f1.IgnoreUntil = timePtr(time.Now().Add(2 * time.Hour).UTC())
		p := tok.push(testReport(f1)).ProjectID

		// Expire without running maintain().
		e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE project_id = $1 AND fingerprint = 'f1'", p)

		rPartial := testReport()
		rPartial.Scanners = []model.ScannerRun{{Name: "opengrep", Status: "ok", Kinds: []model.Kind{model.KindCode}}}
		res := tok.push(rPartial)

		if res.Open != 1 {
			t.Errorf("res.Open = %d, want 1", res.Open)
		}
	})

	t.Run("policy_ignore_renewal_logs_reopened_then_ignored", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		f2 := finding("f2")
		f2.Ignored = true
		f2.IgnoreReason = "temp"
		f2.IgnoreUntil = timePtr(time.Now().Add(2 * time.Hour).UTC())
		p := tok.push(testReport(f2)).ProjectID

		fid := c.issues(p)["f2"].ID
		if fid == 0 {
			t.Fatal("finding f2 not found")
		}

		e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE id = $1", fid)

		f2Renewed := finding("f2")
		f2Renewed.Ignored = true
		f2Renewed.IgnoreReason = "renewed"
		f2Renewed.IgnoreUntil = timePtr(time.Now().Add(4 * time.Hour).UTC())
		tok.push(testReport(f2Renewed))

		var detail struct {
			issue
			History []event `json:"history"`
		}
		c.do("GET", fmt.Sprintf("/api/findings/%d", fid), nil, 200, &detail)
		if detail.Status != "ignored" || detail.IgnoreReason != "renewed" {
			t.Errorf("finding f2 status=%q ignoreReason=%q, want status=%q ignoreReason=%q", detail.Status, detail.IgnoreReason, "ignored", "renewed")
		}
		if len(detail.History) < 2 ||
			detail.History[0].Action != "ignored" || detail.History[0].Note != "renewed" ||
			detail.History[1].Action != "reopened" || detail.History[1].Note != "ignore expired" {
			t.Errorf("history = %+v, want [0]={ignored, renewed} [1]={reopened, ignore expired}", detail.History)
		}
	})
}

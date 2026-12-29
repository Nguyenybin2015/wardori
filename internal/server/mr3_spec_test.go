package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func timePtr(t time.Time) *time.Time { return &t }

func TestV14CompletenessPerSourcePackagesAndAllErrorStatus(t *testing.T) {
	t.Run("partial_ok_with_error_does_not_close", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		f := finding("c1")
		f.Kind, f.Package, f.Sources = model.KindCode, nil, []string{"opengrep"}
		r1 := testReport(f)
		r1.Scanners = []model.ScannerRun{{Name: "opengrep", Status: "ok", Kinds: []model.Kind{model.KindCode}}}
		p := tok.push(r1).ProjectID

		r2 := testReport()
		r2.Scanners = []model.ScannerRun{{Name: "opengrep", Status: "ok", Error: "1 file not analysed", Kinds: []model.Kind{model.KindCode}}}
		tok.push(r2)

		c.wantStatus(p, map[string]string{"c1": "open"})
		var ps []project
		c.do("GET", "/api/projects", nil, 200, &ps)
		if len(ps) != 1 || ps[0].LastScanStatus != "done" || !ps[0].LastScanPartial {
			t.Errorf("projects = %+v, want lastScanStatus=done lastScanPartial=true", ps)
		}
	})

	t.Run("skipped_scanner_does_not_close", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		f := finding("s1")
		f.Sources = []string{"trivy"}
		r1 := testReport(f)
		r1.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		p := tok.push(r1).ProjectID

		r2 := testReport()
		r2.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
			{Name: "osv-scanner", Status: "skipped", Kinds: []model.Kind{model.KindSCA}},
		}
		tok.push(r2)

		c.wantStatus(p, map[string]string{"s1": "open"})
		var ps []project
		c.do("GET", "/api/projects", nil, 200, &ps)
		if len(ps) != 1 || !ps[0].LastScanPartial {
			t.Errorf("projects = %+v, want lastScanPartial=true", ps)
		}
	})

	t.Run("unlocked_manifest_coverage_does_not_close", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		s1 := finding("s1")
		s1.Sources = []string{"trivy"}
		l1 := finding("l1")
		l1.Kind, l1.Sources = model.KindLicense, []string{"policy"}
		r1 := testReport(s1, l1)
		r1.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA, model.KindLicense}}}
		p := tok.push(r1).ProjectID

		r2 := testReport()
		r2.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA, model.KindLicense}},
			{Name: "coverage", Status: "ok", Error: "dependencies not checked, versions are not pinned by a lockfile: package.json", Kinds: []model.Kind{}},
		}
		tok.push(r2)

		c.wantStatus(p, map[string]string{"s1": "open", "l1": "open"})
	})

	t.Run("missing_opt_in_scanner_does_not_close", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		i1 := finding("i1")
		i1.Kind, i1.Package, i1.Sources = model.KindIaC, nil, []string{"checkov"}
		r1 := testReport(i1)
		r1.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindIaC}},
			{Name: "checkov", Status: "ok", Kinds: []model.Kind{model.KindIaC}},
		}
		p := tok.push(r1).ProjectID

		r2 := testReport()
		r2.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindIaC}}}
		tok.push(r2)
		c.wantStatus(p, map[string]string{"i1": "open"})

		r3 := testReport()
		r3.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindIaC}},
			{Name: "checkov", Status: "ok", Kinds: []model.Kind{model.KindIaC}},
		}
		tok.push(r3)
		c.wantStatus(p, map[string]string{"i1": "fixed"})
	})

	t.Run("license_policy_closes_when_trivy_clean_and_legacy_empty_sources", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		l1 := finding("l1")
		l1.Kind, l1.Sources = model.KindLicense, []string{"policy"}
		old1 := finding("old1")
		old1.Sources = []string{"trivy"}
		r1 := testReport(l1, old1)
		r1.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA, model.KindLicense}}}
		p := tok.push(r1).ProjectID

		e.sql("UPDATE findings SET data = jsonb_set(data, '{sources}', '[]'::jsonb) WHERE project_id = $1 AND fingerprint = 'old1'", p)

		r2 := testReport()
		r2.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA, model.KindLicense}}}
		tok.push(r2)

		c.wantStatus(p, map[string]string{"l1": "fixed", "old1": "fixed"})
	})

	t.Run("separate_scanners_out_of_order_state", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		t1 := finding("t1")
		t1.Sources = []string{"trivy"}
		rTrivy := testReport(t1)
		rTrivy.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		p := tok.push(rTrivy).ProjectID

		g1 := finding("g1")
		g1.Sources = []string{"grype"}
		rGrype := testReport(g1)
		rGrype.StartedAt = rTrivy.StartedAt.Add(-time.Minute)
		rGrype.FinishedAt = rGrype.StartedAt
		rGrype.Scanners = []model.ScannerRun{{Name: "grype", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		tok.push(rGrype)

		c.wantStatus(p, map[string]string{"t1": "open", "g1": "open"})
	})

	t.Run("incomplete_sca_preserves_packages", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		r1 := testReport()
		r1.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
		r1.Packages = []model.Package{
			{Name: "lodash", Version: "1.0.0", Ecosystem: "npm"},
			{Name: "express", Version: "4.0.0", Ecosystem: "npm"},
		}
		p := tok.push(r1).ProjectID

		r2 := testReport()
		r2.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "error", Error: "timeout", Kinds: []model.Kind{model.KindSCA}},
			{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
		}
		r2.Packages = []model.Package{{Name: "tiny", Version: "0.1.0", Ecosystem: "npm"}}
		tok.push(r2)

		var pk page[model.Package]
		c.do("GET", fmt.Sprintf("/api/projects/%d/packages", p), nil, 200, &pk)
		var names []string
		for _, pkg := range pk.Items {
			names = append(names, pkg.Name)
		}
		if pk.Total != 2 || !slices.Contains(names, "lodash") || !slices.Contains(names, "express") {
			t.Errorf("packages total=%d names=%v, want 2 containing lodash and express", pk.Total, names)
		}
	})

	t.Run("all_scanners_error_marks_scan_failed", func(t *testing.T) {
		e := newEnv(t, nil)
		c := e.login("acme", "a@example.com", "admin")
		tok := c.newToken()

		r := testReport()
		r.Scanners = []model.ScannerRun{
			{Name: "trivy", Status: "error", Error: "trivy failed", Kinds: []model.Kind{model.KindSCA}},
			{Name: "opengrep", Status: "error", Error: "opengrep failed", Kinds: []model.Kind{model.KindCode}},
		}
		p := tok.push(r).ProjectID

		var proj project
		c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
		if proj.LastScanStatus != "failed" {
			t.Errorf("proj.LastScanStatus = %q, want %q", proj.LastScanStatus, "failed")
		}
		var scans []scan
		c.do("GET", fmt.Sprintf("/api/projects/%d/scans", p), nil, 200, &scans)
		if len(scans) != 1 || scans[0].Status != "failed" || scans[0].Error == "" {
			t.Errorf("scans = %+v, want 1 failed scan with non-empty error", scans)
		}
	})
}

func TestV25ScanNotesStoredAndReturned(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	wantNotes := []string{"5 file(s) excluded by: vendor/**"}
	r := testReport()
	r.Notes = wantNotes
	p := tok.push(r).ProjectID

	var proj project
	c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
	if !proj.LastScanPartial || !slices.Equal(proj.LastScanNotes, wantNotes) {
		t.Errorf("project lastScanPartial=%v lastScanNotes=%v, want true %v", proj.LastScanPartial, proj.LastScanNotes, wantNotes)
	}

	var scans []scan
	c.do("GET", fmt.Sprintf("/api/projects/%d/scans", p), nil, 200, &scans)
	if len(scans) != 1 || !slices.Equal(scans[0].Notes, wantNotes) {
		t.Errorf("scans = %+v, want notes=%v", scans, wantNotes)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestV15WorkerLeaseFencingAndAtomicMaintain(t *testing.T) {
	t.Run("stale_worker_fenced_by_attempts", func(t *testing.T) {
		repo := gitServer(t)

		runCase := func(t *testing.T, name string, returnErr error) {
			t.Helper()
			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			e := newEnv(t, func(cfg *Config) {
				cfg.Scan = func(_ context.Context, _ string, p ScanRequest) (*model.Report, error) {
					once.Do(func() { close(entered) })
					<-release
					if returnErr != nil {
						return nil, returnErr
					}
					r := testReport(finding("stale"))
					r.Project, r.Branch, r.Commit = p.Project, p.Branch, p.Commit
					return r, nil
				}
			})
			c := e.login("acme", "a@example.com", "member")
			var proj project
			c.do("POST", "/api/projects", map[string]string{"name": "app-" + name, "repoUrl": repo}, 201, &proj)
			c.do("POST", fmt.Sprintf("/api/projects/%d/scan", proj.ID), nil, 202, nil)

			j1, err := e.s.claim(t.Context())
			if err != nil {
				t.Fatalf("claim worker A: %v", err)
			}
			jobCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			go func() {
				e.s.runJob(jobCtx, j1)
				close(done)
			}()

			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				close(release)
				<-done
				t.Fatal("worker A did not enter Scan callback")
			}

			e.sql("UPDATE scans SET heartbeat_at = now() - interval '10 minutes' WHERE id = $1", j1.id)
			e.s.maintain(t.Context())

			j2, err := e.s.claim(t.Context())
			if err != nil {
				close(release)
				<-done
				t.Fatalf("claim worker B: %v", err)
			}
			if j2.id != j1.id {
				close(release)
				<-done
				t.Fatalf("worker B claimed scan %d, want %d", j2.id, j1.id)
			}

			close(release)
			<-done

			var status string
			var attempts int
			var staleCount int
			if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
				if err := db.QueryRow(t.Context(), "SELECT status, attempts FROM scans WHERE id = $1", j1.id).Scan(&status, &attempts); err != nil {
					return err
				}
				return db.QueryRow(t.Context(), "SELECT count(*) FROM findings WHERE project_id = $1 AND fingerprint = 'stale'", proj.ID).Scan(&staleCount)
			}); err != nil {
				t.Fatal(err)
			}
			if status != "running" || attempts != 2 {
				t.Errorf("%s: scan status=%q attempts=%d, want status=\"running\" attempts=2", name, status, attempts)
			}
			if staleCount != 0 {
				t.Errorf("%s: found %d stale findings in DB, want 0", name, staleCount)
			}
		}

		t.Run("stale_report_rejected", func(t *testing.T) {
			runCase(t, "report", nil)
		})
		t.Run("stale_error_rejected", func(t *testing.T) {
			runCase(t, "error", errors.New("stale worker error"))
		})
	})

	t.Run("concurrent_maintain_and_enqueue_atomic", func(t *testing.T) {
		var logs syncBuffer
		e := newEnv(t, func(cfg *Config) {
			cfg.Scan = noScan
			cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		})
		c := e.login("acme", "a@example.com", "member")

		var queuedProj project
		c.do("POST", "/api/projects", map[string]string{"name": "queued-abandoned", "repoUrl": "https://github.com/a/b"}, 201, &queuedProj)
		e.sql("INSERT INTO scans (project_id, status, trigger, heartbeat_at, attempts) VALUES ($1, 'running', 'manual', now() - interval '10 minutes', 1)", queuedProj.ID)
		e.sql("INSERT INTO scans (project_id, status, trigger, branch) VALUES ($1, 'queued', 'manual', 'main')", queuedProj.ID)
		e.s.maintain(t.Context())

		var runningStatus, queuedStatus string
		if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			if err := db.QueryRow(t.Context(), "SELECT status FROM scans WHERE project_id = $1 ORDER BY id ASC LIMIT 1", queuedProj.ID).Scan(&runningStatus); err != nil {
				return err
			}
			return db.QueryRow(t.Context(), "SELECT status FROM scans WHERE project_id = $1 ORDER BY id DESC LIMIT 1", queuedProj.ID).Scan(&queuedStatus)
		}); err != nil {
			t.Fatal(err)
		}
		if runningStatus != "failed" || queuedStatus != "queued" {
			t.Errorf("abandoned+queued: abandoned=%q queued=%q, want failed/queued", runningStatus, queuedStatus)
		}

		// Race concurrent maintain() and enqueue() across several projects.
		for round := range 5 {
			var ids []int64
			for i := range 4 {
				var p project
				c.do("POST", "/api/projects", map[string]string{"name": fmt.Sprintf("race-%d-%d", round, i), "repoUrl": "https://github.com/a/b"}, 201, &p)
				ids = append(ids, p.ID)
				e.sql("INSERT INTO scans (project_id, status, trigger, heartbeat_at, attempts) VALUES ($1, 'running', 'manual', now() - interval '10 minutes', 1)", p.ID)
			}

			var wg sync.WaitGroup
			var enqueueErr atomic.Value
			for range 3 {
				wg.Go(func() {
					e.s.maintain(t.Context())
				})
			}
			for _, id := range ids {
				wg.Go(func() {
					err := e.s.db.tx(t.Context(), func(tx pgx.Tx) error {
						_, err := enqueue(t.Context(), tx, id, "main", "manual")
						return err
					})
					if err != nil {
						enqueueErr.Store(err)
					}
				})
			}
			wg.Wait()

			if err, ok := enqueueErr.Load().(error); ok && err != nil {
				t.Errorf("round %d: enqueue returned unexpected error: %v", round, err)
			}
			for _, id := range ids {
				var queuedCount, runningCount int
				if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
					return db.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE status = 'queued'), count(*) FILTER (WHERE status = 'running') FROM scans WHERE project_id = $1`, id).
						Scan(&queuedCount, &runningCount)
				}); err != nil {
					t.Fatal(err)
				}
				if queuedCount > 1 {
					t.Errorf("round %d project %d: %d queued scans, want <= 1", round, id, queuedCount)
				}
				if runningCount != 0 {
					t.Errorf("round %d project %d: %d running scans left after maintain, want 0", round, id, runningCount)
				}
			}
		}
		if out := logs.String(); strings.Contains(out, "maintenance failed") {
			t.Errorf("maintain logged error during concurrent race:\n%s", out)
		}
	})

	t.Run("orphan_temp_dir_cleanup", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("orphan scan directory cleanup relies on Unix PID and UID checks")
		}
		base := t.TempDir()
		cmd := exec.Command("true")
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		deadPID := cmd.Process.Pid
		if pidAlive(deadPID) {
			t.Skipf("pid %d is still alive", deadPID)
		}

		orphan := filepath.Join(base, fmt.Sprintf("wardori-worker-%d-orphan", deadPID))
		live := filepath.Join(base, fmt.Sprintf("wardori-worker-%d-live", os.Getpid()))
		unrelated := filepath.Join(base, "unrelated-dir")
		for _, d := range []string{orphan, live, unrelated} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		cleanOrphanScanDirs(base)

		if _, err := os.Stat(orphan); !os.IsNotExist(err) {
			t.Errorf("orphan dir %s still exists (err=%v), want removed", orphan, err)
		}
		for _, keep := range []string{live, unrelated} {
			if _, err := os.Stat(keep); err != nil {
				t.Errorf("dir %s should remain intact, got err=%v", keep, err)
			}
		}
	})
}

func TestV16PolicyIgnoreExpiryAndReadTimeExpiration(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	f1 := finding("f1")
	f1.Ignored = true
	f1.IgnoreReason = "temp"
	f1.IgnoreUntil = timePtr(time.Now().Add(2 * time.Hour).UTC())
	p := tok.push(testReport(f1)).ProjectID

	var until *time.Time
	var hasKeyInData bool
	if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		return db.QueryRow(t.Context(), "SELECT ignore_until, data ? 'ignoreUntil' FROM findings WHERE project_id = $1 AND fingerprint = 'f1'", p).
			Scan(&until, &hasKeyInData)
	}); err != nil {
		t.Fatal(err)
	}
	if until == nil {
		t.Errorf("findings.ignore_until is NULL, want non-NULL")
	}
	if hasKeyInData {
		t.Errorf("findings.data contains key 'ignoreUntil', want omitted")
	}

	var list page[issue]
	c.do("GET", fmt.Sprintf("/api/findings?project=%d", p), nil, 200, &list)
	if len(list.Items) != 1 || list.Items[0].Status != "ignored" || list.Items[0].IgnoreUntil == nil {
		t.Errorf("initial GET /api/findings = %+v, want status=ignored with ignoreUntil!=nil", list.Items)
	}
	fid := list.Items[0].ID

	// Expire without running maintain().
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 second' WHERE id = $1", fid)

	var openList page[issue]
	c.do("GET", fmt.Sprintf("/api/findings?project=%d&status=open", p), nil, 200, &openList)
	if openList.Total != 1 || len(openList.Items) != 1 || openList.Items[0].Status != "open" || openList.Items[0].Ignored || openList.Items[0].IgnoreUntil != nil {
		t.Errorf("expired GET /api/findings?status=open = total=%d items=%+v, want 1 open unignored with ignoreUntil=nil", openList.Total, openList.Items)
	}

	var ignoredList page[issue]
	c.do("GET", fmt.Sprintf("/api/findings?project=%d&status=ignored", p), nil, 200, &ignoredList)
	if ignoredList.Total != 0 {
		t.Errorf("expired GET /api/findings?status=ignored total=%d, want 0", ignoredList.Total)
	}

	var proj project
	c.do("GET", fmt.Sprintf("/api/projects/%d", p), nil, 200, &proj)
	if proj.Open.High != 1 {
		t.Errorf("expired GET /api/projects/%d open.high=%d, want 1", p, proj.Open.High)
	}

	var ov overview
	c.do("GET", "/api/overview", nil, 200, &ov)
	if ov.Open.High != 1 || len(ov.Trend) != 30 || ov.Trend[29].High != 1 {
		t.Errorf("expired GET /api/overview open.high=%d trendLen=%d trend29=%+v, want open.high=1 trend[29].high=1", ov.Open.High, len(ov.Trend), ov.Trend)
	}

	c.do("PATCH", fmt.Sprintf("/api/findings/%d", fid), `{"status":"open"}`, 200, nil)

	// maintain() reopens expired policy ignore with event.
	e.sql("UPDATE findings SET status = 'ignored', ignored_by = 'policy', ignore_reason = 'temp', ignore_until = now() - interval '1 second', closed_at = now() WHERE id = $1", fid)
	e.s.maintain(t.Context())
	var status, by, lastAction, lastNote string
	var afterUntil *time.Time
	if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		if err := db.QueryRow(t.Context(), "SELECT status, ignored_by, ignore_until FROM findings WHERE id = $1", fid).Scan(&status, &by, &afterUntil); err != nil {
			return err
		}
		return db.QueryRow(t.Context(), "SELECT action, note FROM finding_events WHERE finding_id = $1 ORDER BY id DESC LIMIT 1", fid).Scan(&lastAction, &lastNote)
	}); err != nil {
		t.Fatal(err)
	}
	if status != "open" || by != "" || afterUntil != nil || lastAction != "reopened" {
		t.Errorf("after maintain: status=%q ignored_by=%q ignore_until=%v lastEvent=(%q, %q), want open/\"\"/nil/reopened", status, by, afterUntil, lastAction, lastNote)
	}

	// Ingest reopens expired policy ignore with "ignore expired" note.
	e.sql("UPDATE findings SET status = 'ignored', ignored_by = 'policy', ignore_reason = 'temp', ignore_until = now() - interval '1 second', closed_at = now() WHERE id = $1", fid)
	tok.push(testReport(finding("f1")))
	if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
		if err := db.QueryRow(t.Context(), "SELECT status FROM findings WHERE id = $1", fid).Scan(&status); err != nil {
			return err
		}
		return db.QueryRow(t.Context(), "SELECT action, note FROM finding_events WHERE finding_id = $1 ORDER BY id DESC LIMIT 1", fid).Scan(&lastAction, &lastNote)
	}); err != nil {
		t.Fatal(err)
	}
	if status != "open" || lastAction != "reopened" || lastNote != "ignore expired" {
		t.Errorf("after ingest: status=%q lastEvent=(%q, %q), want open/(reopened, ignore expired)", status, lastAction, lastNote)
	}
}

func TestV17IngestRejectsInvalidBranch(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	var existing project
	c.do("POST", "/api/projects", `{"name":"existing"}`, 201, &existing)

	for i, bad := range []string{"--evil", "a..b", "foo.lock"} {
		newName := fmt.Sprintf("new-proj-%d", i)
		rNew := testReport()
		rNew.Project = newName
		rNew.Branch = bad
		tok.do("POST", "/api/ingest", rNew, 400, nil)

		var cnt int
		if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT count(*) FROM projects WHERE name = $1", newName).Scan(&cnt)
		}); err != nil {
			t.Fatal(err)
		}
		if cnt != 0 {
			t.Errorf("branch %q created project %q", bad, newName)
		}

		rExist := testReport()
		rExist.Project = existing.Name
		rExist.Branch = bad
		tok.do("POST", "/api/ingest", rExist, 400, nil)

		var branch string
		if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT branch FROM projects WHERE id = $1", existing.ID).Scan(&branch)
		}); err != nil {
			t.Fatal(err)
		}
		if branch != "" {
			t.Errorf("branch %q altered existing project branch to %q", bad, branch)
		}
	}

	rOK := testReport()
	rOK.Project = "valid-branch"
	rOK.Branch = "release/v1.0"
	tok.do("POST", "/api/ingest", rOK, 200, nil)
}

package server

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV14Review3IncompleteCoverageDoesNotAdvancePerSourceState(t *testing.T) {
	t0 := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Second)
	t1 := t0.Add(5 * time.Minute)
	t2 := t0.Add(10 * time.Minute)

	cases := []struct {
		name     string
		coverage model.ScannerRun
	}{
		{
			name: "unlocked_coverage",
			coverage: model.ScannerRun{
				Name:   "coverage",
				Status: "ok",
				Error:  "dependencies not checked, versions are not pinned by a lockfile: package.json",
				Kinds:  []model.Kind{},
			},
		},
		{
			name: "error_coverage",
			coverage: model.ScannerRun{
				Name:   "coverage",
				Status: "error",
				Error:  "no permission to read src",
				Kinds:  []model.Kind{model.KindSCA},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			c := e.login("acme", "a@example.com", "admin")
			tok := c.newToken()

			f0 := finding("f0")
			f0.Kind = model.KindSCA
			f0.Sources = []string{"trivy"}
			r0 := testReport(f0)
			r0.StartedAt, r0.FinishedAt = t0, t0
			r0.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
			p := tok.push(r0).ProjectID

			r2 := testReport()
			r2.StartedAt, r2.FinishedAt = t2, t2
			r2.Findings = []model.Finding{}
			r2.Scanners = []model.ScannerRun{
				{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
				tc.coverage,
			}
			tok.push(r2)

			fNew := finding("f_new")
			fNew.Kind = model.KindSCA
			fNew.Sources = []string{"trivy"}
			r1 := testReport(f0, fNew)
			r1.StartedAt, r1.FinishedAt = t1, t1
			r1.Scanners = []model.ScannerRun{{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}}}
			tok.push(r1)

			got := c.issues(p)
			if i, ok := got["f_new"]; !ok || i.Status != "open" {
				t.Errorf("after complete trivy report at t1: f_new present=%v status=%q, want present and open (all=%+v)", ok, i.Status, got)
			}
		})
	}
}

func TestV14Review3CompleteSourcesMultiSource(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	m1 := finding("m1")
	m1.Kind = model.KindSCA
	m1.Sources = []string{"trivy", "osv-scanner"}
	r1 := testReport(m1)
	r1.Scanners = []model.ScannerRun{
		{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
		{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
	}
	p := tok.push(r1).ProjectID

	r2 := testReport()
	r2.Findings = []model.Finding{}
	r2.Scanners = []model.ScannerRun{
		{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
	}
	tok.push(r2)
	if got := c.issues(p)["m1"]; got.Status != "open" {
		t.Fatalf("after trivy-only clean report: m1.status = %q, want %q", got.Status, "open")
	}

	r3 := testReport()
	r3.Findings = []model.Finding{}
	r3.Scanners = []model.ScannerRun{
		{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
		{Name: "osv-scanner", Status: "ok", Kinds: []model.Kind{model.KindSCA}},
	}
	tok.push(r3)
	if got := c.issues(p)["m1"]; got.Status != "fixed" {
		t.Errorf("after trivy+osv-scanner clean report: m1.status = %q, want %q", got.Status, "fixed")
	}
}

func TestV16Review3ExpiredPolicyIgnoreCountsAndSecondaryBranch(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	tok := c.newToken()

	expired := time.Now().UTC().Add(-time.Hour)
	f1 := finding("f1")
	f1.Ignored = true
	f1.IgnoreReason = "old"
	f1.IgnoreUntil = timePtr(expired)
	rMain := testReport(f1)
	rMain.Branch = "main"
	p := tok.push(rMain).ProjectID

	var scans []scan
	c.do("GET", fmt.Sprintf("/api/projects/%d/scans", p), nil, 200, &scans)
	if len(scans) == 0 || scans[0].Counts.High != 1 {
		t.Errorf("main branch scans[0].Counts.High = %+v, want 1", scans)
	}
	if got := c.issues(p)["f1"]; got.Status != "open" {
		t.Errorf("main branch f1.status = %q, want %q", got.Status, "open")
	}

	f2 := finding("f2")
	f2.Ignored = true
	f2.IgnoreReason = "old"
	f2.IgnoreUntil = timePtr(expired)
	rFeature := testReport(f2)
	rFeature.Branch = "feature"
	res := tok.push(rFeature)

	if res.New != 1 {
		t.Errorf("secondary branch res.New = %d, want 1", res.New)
	}
	scans = nil
	c.do("GET", fmt.Sprintf("/api/projects/%d/scans", p), nil, 200, &scans)
	if len(scans) == 0 || scans[0].Counts.High != 1 {
		t.Errorf("secondary branch scans[0].Counts.High = %+v, want 1", scans)
	}
}

func TestV15Review3ShutdownRequeueAndHeartbeatFencing(t *testing.T) {
	t.Run("shutdown_requeue_fenced_by_attempts", func(t *testing.T) {
		repo := gitServer(t)
		entered := make(chan struct{})
		var once sync.Once
		parentCtx, cancelParent := context.WithCancel(t.Context())
		defer cancelParent()

		e := newEnv(t, func(cfg *Config) {
			cfg.Scan = func(scanCtx context.Context, _ string, _ ScanRequest) (*model.Report, error) {
				once.Do(func() { close(entered) })
				<-scanCtx.Done()
				return nil, parentCtx.Err()
			}
		})
		c := e.login("acme", "a@example.com", "member")
		var proj project
		c.do("POST", "/api/projects", map[string]string{"name": "shutdown-fence", "repoUrl": repo}, 201, &proj)
		c.do("POST", fmt.Sprintf("/api/projects/%d/scan", proj.ID), nil, 202, nil)

		j1, err := e.s.claim(t.Context())
		if err != nil {
			t.Fatalf("claim worker A: %v", err)
		}
		if j1.attempts != 1 {
			t.Fatalf("worker A attempts = %d, want 1", j1.attempts)
		}

		done := make(chan struct{})
		go func() {
			e.s.runJob(parentCtx, j1)
			close(done)
		}()

		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			cancelParent()
			<-done
			t.Fatal("worker A did not enter Scan callback")
		}

		e.sql("UPDATE scans SET heartbeat_at = now() - interval '10 minutes' WHERE id = $1", j1.id)
		e.s.maintain(t.Context())

		j2, err := e.s.claim(t.Context())
		if err != nil {
			cancelParent()
			<-done
			t.Fatalf("claim worker B: %v", err)
		}
		if j2.id != j1.id || j2.attempts != 2 {
			cancelParent()
			<-done
			t.Fatalf("worker B claimed (id=%d, attempts=%d), want (id=%d, attempts=2)", j2.id, j2.attempts, j1.id)
		}

		cancelParent()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("worker A did not exit after parentCtx cancellation")
		}

		var status string
		var attempts int
		if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT status, attempts FROM scans WHERE id = $1", j1.id).Scan(&status, &attempts)
		}); err != nil {
			t.Fatal(err)
		}
		if status != "running" || attempts != 2 {
			t.Errorf("scan status=%q attempts=%d, want status=%q attempts=2", status, attempts, "running")
		}
	})

	t.Run("heartbeat_cancels_stale_worker", func(t *testing.T) {
		orig := heartbeat
		heartbeat = 25 * time.Millisecond
		t.Cleanup(func() { heartbeat = orig })

		repo := gitServer(t)
		entered := make(chan struct{})
		cancelled := make(chan struct{})
		var enterOnce, cancelOnce sync.Once
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		e := newEnv(t, func(cfg *Config) {
			cfg.Scan = func(scanCtx context.Context, _ string, _ ScanRequest) (*model.Report, error) {
				enterOnce.Do(func() { close(entered) })
				<-scanCtx.Done()
				cancelOnce.Do(func() { close(cancelled) })
				return nil, scanCtx.Err()
			}
		})
		c := e.login("acme", "a@example.com", "member")
		var proj project
		c.do("POST", "/api/projects", map[string]string{"name": "heartbeat-fence", "repoUrl": repo}, 201, &proj)
		c.do("POST", fmt.Sprintf("/api/projects/%d/scan", proj.ID), nil, 202, nil)

		j1, err := e.s.claim(t.Context())
		if err != nil {
			t.Fatalf("claim worker A: %v", err)
		}
		if j1.attempts != 1 {
			t.Fatalf("worker A attempts = %d, want 1", j1.attempts)
		}

		done := make(chan struct{})
		go func() {
			e.s.runJob(ctx, j1)
			close(done)
		}()

		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			cancel()
			<-done
			t.Fatal("worker A did not enter Scan callback")
		}

		e.sql("UPDATE scans SET attempts = 2 WHERE id = $1", j1.id)

		select {
		case <-cancelled:
		case <-time.After(2 * time.Second):
			cancel()
			<-done
			t.Fatal("heartbeat did not cancel stale worker within 2s")
		}

		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("worker A did not return after scanCtx cancellation")
		}

		var status string
		var attempts int
		if err := e.s.db.conn(t.Context(), func(db *pgx.Conn) error {
			return db.QueryRow(t.Context(), "SELECT status, attempts FROM scans WHERE id = $1", j1.id).Scan(&status, &attempts)
		}); err != nil {
			t.Fatal(err)
		}
		if status != "running" || attempts != 2 {
			t.Errorf("scan status=%q attempts=%d, want status=%q attempts=2", status, attempts, "running")
		}
	})
}

func TestV15Review3DeadlockRetryWriteAndAdminister(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")

	req, err := http.NewRequest(http.MethodGet, "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.cookie})
	cl, err := e.s.authenticate(req)
	if err != nil {
		t.Fatalf("authenticate caller: %v", err)
	}

	writeCalls := 0
	err = e.s.write(t.Context(), cl, func(pgx.Tx, *caller) error {
		writeCalls++
		if writeCalls == 1 {
			return &pgconn.PgError{Code: "40P01"}
		}
		return nil
	})
	if err != nil || writeCalls != 2 {
		t.Errorf("s.write: err=%v calls=%d, want err=nil calls=2", err, writeCalls)
	}

	adminCalls := 0
	err = e.s.administer(t.Context(), cl, func(pgx.Tx, *caller) error {
		adminCalls++
		if adminCalls == 1 {
			return &pgconn.PgError{Code: "40P01"}
		}
		return nil
	})
	if err != nil || adminCalls != 2 {
		t.Errorf("s.administer: err=%v calls=%d, want err=nil calls=2", err, adminCalls)
	}
}

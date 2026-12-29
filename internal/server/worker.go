package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	workers      = 2
	scanTimeout  = 45 * time.Minute // including the clone
	pollInterval = 5 * time.Second
	maxAttempts  = 3
	maxQueued    = 200 // scans waiting per organisation
)

var heartbeat = 20 * time.Second

// queueMany queues a scan for all projects that match a condition and have none
// waiting, as far as their organisation's share of the queue allows. To be
// completed with trigger and branch, the condition, and the size of the share.
const queueMany = `INSERT INTO scans (project_id, status, trigger, branch)
	SELECT id, 'queued', %[1]s FROM (
		SELECT p.id, p.branch, row_number() OVER (PARTITION BY p.org_id ORDER BY p.id)
			+ (SELECT count(*) FROM scans q JOIN projects o ON o.id = q.project_id WHERE q.status = 'queued' AND o.org_id = p.org_id) AS place
		FROM projects p WHERE NOT EXISTS (SELECT 1 FROM scans WHERE project_id = p.id AND status = 'queued') AND %[2]s
	) due WHERE place <= %[3]d ORDER BY place, id
	ON CONFLICT (project_id) WHERE status = 'queued' DO NOTHING`

type job struct {
	id, project  int64
	orgID        int64
	attempts     int
	org, name    string
	repo, branch string
}

func (s *server) wakeWorker() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// runWorker runs queued scans and periodic maintenance until ctx is cancelled.
func (s *server) runWorker(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	cleanOrphanScanDirs(os.TempDir())
	s.maintain(ctx) // recovers scans of a crashed server before new ones start
	wg.Go(func() {
		for sleep(ctx, time.Minute, nil) {
			s.maintain(ctx)
		}
	})
	if s.cfg.Scan == nil {
		return
	}
	for range workers {
		wg.Go(func() {
			for ctx.Err() == nil {
				j, err := s.claim(ctx)
				switch {
				case err == nil:
					s.wakeWorker() // there may be more for the other goroutine
					s.runJob(ctx, j)
				case errors.Is(err, pgx.ErrNoRows):
					sleep(ctx, pollInterval, s.wake)
				default:
					if ctx.Err() == nil {
						s.log.Error("claiming a scan failed", "err", err)
					}
					sleep(ctx, pollInterval, nil)
				}
			}
		})
	}
}

// sleep waits for d or a signal on wake. It returns false when ctx is done.
func sleep(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-wake:
	}
	return true
}

// maintain does the periodic work. Every step can run on several servers at once.
func (s *server) maintain(ctx context.Context) {
	if err := s.recoverAbandonedScans(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("maintenance failed", "step", "recover abandoned scans", "err", err)
	}
	for _, step := range []struct{ name, sql string }{
		{"reopen expired ignores", `WITH due AS (
				SELECT id FROM findings WHERE status = 'ignored' AND ignore_until <= now() FOR UPDATE SKIP LOCKED
			), reopened AS (
				UPDATE findings SET status = 'open', ignored_by = '', ignore_owner = NULL, ignore_reason = '', ignore_until = NULL, rule_id = NULL, closed_at = NULL,
					` + restartSLA + `
				FROM due WHERE findings.id = due.id RETURNING findings.id
			)
			INSERT INTO finding_events (finding_id, actor, action, note) SELECT id, 'system', 'reopened', 'ignore expired' FROM reopened`},
		{"delete expired sign-ins", "DELETE FROM sso_states WHERE expires_at < now()"},
		{"delete expired sessions", "DELETE FROM sessions WHERE expires_at < now()"},
		{"delete old webhook deliveries", "DELETE FROM webhook_deliveries WHERE received_at < now() - interval '7 days'"},
		{"give up on tickets of a stopped server", "UPDATE tickets SET status = 'unknown' WHERE status = 'creating' AND created_at < now() - interval '5 minutes'"},
	} {
		if _, err := s.db.exec(ctx, step.sql); err != nil && ctx.Err() == nil {
			s.log.Error("maintenance failed", "step", step.name, "err", err)
		}
	}
	if err := s.notifyOverdue(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("maintenance failed", "step", "report overdue findings", "err", err)
	}
	if err := s.sendWeeklyReports(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("maintenance failed", "step", "send weekly reports", "err", err)
	}
	if err := s.sendAutomationTickets(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("maintenance failed", "step", "send automation tickets", "err", err)
	}
	if s.cfg.Scan == nil {
		return
	}
	// New vulnerabilities are published for code that did not change.
	// Half of the queue stays free for scans that somebody asked for.
	n, err := s.db.exec(ctx, fmt.Sprintf(queueMany, "'schedule', branch",
		`repo_url <> '' AND created_at < now() - interval '1 day' AND NOT EXISTS (
			SELECT 1 FROM scans WHERE project_id = p.id AND trigger <> 'push' AND (created_at > now() - interval '1 day' OR status = 'running')) AND `+notTurnedOff(flagScheduledScan), maxQueued/2))
	if err != nil && ctx.Err() == nil {
		s.log.Error("scheduling scans failed", "err", err)
	}
	if n > 0 {
		s.wakeWorker()
	}
}

func (s *server) recoverAbandonedScans(ctx context.Context) error {
	return s.db.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(claimLock)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, project_id, attempts FROM scans
			WHERE status = 'running' AND heartbeat_at < now() - interval '2 minutes'
			ORDER BY id FOR UPDATE SKIP LOCKED`)
		if err != nil {
			return err
		}
		type abandoned struct {
			ID, ProjectID int64
			Attempts      int
		}
		due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[abandoned])
		if err != nil {
			return err
		}
		for _, d := range due {
			var blocked bool
			err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = $1 AND id <> $2
				AND (status = 'queued' OR (status = 'running' AND id > $2)))`, d.ProjectID, d.ID).Scan(&blocked)
			if err != nil {
				return err
			}
			if d.Attempts >= maxAttempts || blocked {
				if _, err := tx.Exec(ctx, `UPDATE scans SET status = 'failed', finished_at = now(),
					error = 'the server stopped while the scan was running'
					WHERE id = $1 AND status = 'running' AND attempts = $2`, d.ID, d.Attempts); err != nil {
					return err
				}
				continue
			}
			sp, err := tx.Begin(ctx)
			if err != nil {
				return err
			}
			_, err = sp.Exec(ctx, `UPDATE scans SET status = 'queued', heartbeat_at = NULL
				WHERE id = $1 AND status = 'running' AND attempts = $2`, d.ID, d.Attempts)
			if err == nil {
				if err := sp.Commit(ctx); err != nil {
					return err
				}
				continue
			}
			_ = sp.Rollback(ctx)
			if !isUniqueViolation(err) {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE scans SET status = 'failed', finished_at = now(),
				error = 'the server stopped while the scan was running'
				WHERE id = $1 AND status = 'running' AND attempts = $2`, d.ID, d.Attempts); err != nil {
				return err
			}
		}
		return nil
	})
}

const claimLock = 0x636c61696d // "claim"

// claim starts the next scan. The organisation with the fewest running scans
// goes first, and among equals the one that has waited longest for a turn.
func (s *server) claim(ctx context.Context) (j job, err error) {
	err = s.db.tx(ctx, func(tx pgx.Tx) error {
		// One at a time, or two workers would not see each other's choice.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(claimLock)); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `UPDATE scans s SET status = 'running', heartbeat_at = now(), attempts = attempts + 1
			FROM projects p JOIN orgs o ON o.id = p.org_id WHERE p.id = s.project_id AND s.id = (
				SELECT q.id FROM scans q JOIN projects qp ON qp.id = q.project_id JOIN orgs qo ON qo.id = qp.org_id
				WHERE q.status = 'queued' AND NOT EXISTS (SELECT 1 FROM scans WHERE project_id = q.project_id AND status = 'running')
				ORDER BY (SELECT count(*) FROM scans r JOIN projects rp ON rp.id = r.project_id WHERE r.status = 'running' AND rp.org_id = qo.id),
					qo.scan_claimed_at NULLS FIRST, q.id
				LIMIT 1 FOR UPDATE OF q SKIP LOCKED)
			RETURNING s.id, p.id, p.org_id, s.attempts, o.name, p.name, p.repo_url, p.branch`).Scan(&j.id, &j.project, &j.orgID, &j.attempts, &j.org, &j.name, &j.repo, &j.branch)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE orgs SET scan_claimed_at = clock_timestamp() WHERE name = $1", j.org)
		return err
	})
	return j, err
}

func (s *server) runJob(ctx context.Context, j job) {
	log := s.log.With("scan", j.id, "project", j.project)
	log.Info("scan started")
	jobCtx, cancel := context.WithTimeout(ctx, scanTimeout)
	var hb sync.WaitGroup
	defer hb.Wait()
	defer cancel()
	hb.Go(func() {
		for sleep(jobCtx, heartbeat, nil) {
			n, err := s.db.exec(jobCtx, "UPDATE scans SET heartbeat_at = now() WHERE id = $1 AND status = 'running' AND attempts = $2", j.id, j.attempts)
			if err == nil && n == 0 { // project deleted, or lease taken by another server
				cancel()
			}
		}
	})

	err := s.cloneAndScan(jobCtx, j)
	if err == nil {
		log.Info("scan finished")
		return
	}
	// ctx may be cancelled already, but the outcome must still be saved.
	save, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer done()
	if ctx.Err() != nil {
		log.Info("scan interrupted by shutdown, queued again")
		n, err := s.db.exec(save, `UPDATE scans s SET status = 'queued', heartbeat_at = NULL, attempts = attempts - 1
			WHERE id = $1 AND status = 'running' AND attempts = $2 AND NOT EXISTS (SELECT 1 FROM scans WHERE project_id = s.project_id AND status = 'queued')`, j.id, j.attempts)
		if err == nil && n > 0 {
			return
		}
		if err != nil && !isUniqueViolation(err) {
			log.Error("requeuing scan failed", "err", err)
		}
	}
	log.Error("scan failed", "err", err)
	msg := "internal error, see the server log"
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		msg = ae.msg
	case jobCtx.Err() != nil:
		msg = "the scan took too long or was cancelled"
	}
	cut(&msg, 1000)
	if _, err := s.db.exec(save, "UPDATE scans SET status = 'failed', finished_at = now(), error = $2 WHERE id = $1 AND status = 'running' AND attempts = $3",
		j.id, strings.ToValidUTF8(strings.ReplaceAll(msg, "\x00", ""), "?"), j.attempts); err != nil {
		log.Error("saving scan status failed", "err", err)
	}
}

func (s *server) cloneAndScan(ctx context.Context, j job) (err error) {
	defer func() { // Scan handles untrusted input; a panic must not take the server down
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v\n%s", v, debug.Stack())
		}
	}()
	settings, err := s.settings(ctx, j.orgID)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", fmt.Sprintf("wardori-worker-%d-", os.Getpid())) // mode 0700
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	dir := filepath.Join(tmp, "repo")
	history := settings.features[flagScanSecrets] && settings.features[flagScanHistory]
	branch, commit, err := s.clone(ctx, j.org, j.repo, j.branch, tmp, dir, history)
	if err != nil {
		return err
	}
	rep, err := s.cfg.Scan(ctx, dir, ScanRequest{Project: j.name, Branch: branch, Commit: commit, SourceRepo: j.repo, Skip: settings.skippedKinds(), History: history,
		CheckKeys: settings.features[flagScanSecrets] && settings.features[flagCheckKeys]})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fail(0, "scan failed: %s", strings.ReplaceAll(err.Error(), tmp, ""))
	}
	if rep == nil {
		return errors.New("scan returned no report")
	}
	if rep, err = sanitize(rep); err != nil {
		return err
	}
	rep.Project, rep.Branch, rep.Commit = j.name, branch, commit
	if err := checkReport(rep); err != nil {
		return err
	}
	var res ingestResult
	for range maxAttempts { // a scan is too expensive to lose it to a lock
		err = s.applyTx(ctx, func(tx pgx.Tx) error {
			res, err = s.apply(ctx, tx, j.project, rep, j.id, j.attempts, nil)
			return err
		})
		if !isBusy(err) {
			break
		}
	}
	if err != nil {
		return err
	}
	s.notifySlack(res)
	return nil
}

func cleanOrphanScanDirs(baseDir string) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return
	}
	self := os.Getpid()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "wardori-worker-") {
			continue
		}
		rest := strings.TrimPrefix(name, "wardori-worker-")
		pidStr, _, ok := strings.Cut(rest, "-")
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 || pid == self || pidAlive(pid) {
			continue
		}
		p := filepath.Join(baseDir, name)
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || !ownedBySelf(info) {
			continue
		}
		_ = os.RemoveAll(p)
	}
}

// sanitize copies a report, dropping text that PostgreSQL cannot store: NUL and invalid UTF-8.
func sanitize(r *model.Report) (*model.Report, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	out := new(model.Report)
	return out, json.Unmarshal(stripNUL(b), out)
}

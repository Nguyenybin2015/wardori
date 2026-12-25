package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type ingestResult struct {
	ProjectID int64  `json:"projectId"`
	ScanID    int64  `json:"scanId"`
	New       int    `json:"new"`
	Fixed     int    `json:"fixed"`
	Open      int    `json:"open"`
	URL       string `json:"url"`

	urgent counts // new critical and high findings
}

func (s *server) ingest(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	// Receiving, processing and waiting for a turn can take longer than the server-wide timeout.
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))

	release, err := s.uploads.acquire(ctx, c.org, s.ingestWait)
	if err != nil {
		return err
	}
	up, err := s.spool.read(w, r, maxIngestBody)
	release()
	if err != nil {
		return err
	}
	defer up.Close()

	// The organisation's own limit comes first, so that its waiting reports do not occupy shared slots.
	release, err = s.orgIngests.acquire(ctx, c.org, s.ingestWait)
	if err != nil {
		return err
	}
	defer release()
	release, err = s.ingests.acquire(ctx, 0, s.ingestWait)
	if err != nil {
		return err
	}
	defer release()

	rep, err := decodeReport(up)
	if err != nil {
		return err
	}
	if _, err := projectName(rep.Project); err != nil {
		return err
	}
	inScope := func(c *caller) error {
		if c.roleOn(rep.Project, rep.Environment) == none {
			return fail(http.StatusForbidden, "this API token is limited to other projects or environments")
		}
		return nil
	}
	if err := inScope(c); err != nil {
		return err
	}
	var res ingestResult
	for range maxAttempts {
		err = s.applyTx(ctx, func(tx pgx.Tx) error {
			project, err := ingestTarget(ctx, tx, c, rep)
			if err != nil {
				return err
			}
			if res, err = s.apply(ctx, tx, project, rep, 0, up.digest); err != nil {
				return err
			}
			// Only now, so that revoking a token does not have to wait for its reports.
			now, err := c.confirm(ctx, tx)
			if err != nil {
				return err
			}
			return inScope(now)
		})
		if !isDeadlock(err) {
			break
		}
	}
	if err != nil {
		return err
	}
	s.notifySlack(res)
	return writeJSON(w, http.StatusOK, res)
}

// applyTx is a transaction that may wait long for other reports of the same project.
func (s *server) applyTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return s.db.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '30s'"); err != nil {
			return err
		}
		return fn(tx)
	})
}

// ingestTarget finds the project of a report, creating it if necessary, and
// keeps it from being moved or deleted.
func ingestTarget(ctx context.Context, tx pgx.Tx, c *caller, rep *model.Report) (id int64, err error) {
	for range 3 { // a project may move away or be deleted between the two statements
		err = tx.QueryRow(ctx, `INSERT INTO projects (org_id, name, environment, target_type) VALUES ($1, $2, $3, $4)
			ON CONFLICT (org_id, name, environment) DO NOTHING RETURNING id`, c.org, rep.Project, rep.Environment, rep.TargetType).Scan(&id)
		if err == nil {
			return id, audit(ctx, tx, c.org, c.name, "project.create", projectLabel(rep.Project, rep.Environment), "first report")
		}
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, "SELECT id FROM projects WHERE org_id = $1 AND name = $2 AND environment = $3 FOR KEY SHARE", c.org, rep.Project, rep.Environment).Scan(&id)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return id, projectConflict(err)
		}
	}
	return 0, fail(http.StatusConflict, "the project is being changed, try again")
}

const projectLock = 0x70726f6a // first key of the per-project advisory lock

type known struct {
	id     int64
	kind   model.Kind
	status string
	by     string // who ignored it: user, policy or empty
	reason string
	until  *time.Time
}

type findingEvent struct{ fingerprint, actor, action, note string }

// apply records a validated report and moves the project's findings to the state
// it describes. scanID is the running scan that produced it, or 0 for a pushed report.
func (s *server) apply(ctx context.Context, tx pgx.Tx, projectID int64, r *model.Report, scanID int64, digest []byte) (ingestResult, error) {
	res := ingestResult{ProjectID: projectID, URL: fmt.Sprintf("%s/projects/%d", s.cfg.PublicURL, projectID)}

	// The advisory lock serialises the reports of a project. The row lock only keeps
	// the project from being changed or deleted: scans and reads go on meanwhile.
	tag, err := tx.Exec(ctx, "SELECT 1 FROM projects WHERE id = $1 FOR KEY SHARE", projectID)
	if err != nil {
		return res, err
	}
	if tag.RowsAffected() == 0 {
		return res, fail(http.StatusConflict, "the project was deleted")
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", int32(projectLock), int32(projectID)); err != nil {
		return res, err
	}
	var org int64
	var branch string
	state := map[string]time.Time{}
	if err := tx.QueryRow(ctx, "SELECT org_id, branch, state FROM projects WHERE id = $1", projectID).Scan(&org, &branch, &state); err != nil {
		return res, err
	}
	countOpen := func() error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM findings WHERE project_id = $1 AND status = 'open'", projectID).Scan(&res.Open)
	}
	if digest != nil {
		err := tx.QueryRow(ctx, "SELECT id FROM scans WHERE project_id = $1 AND digest = $2", projectID, digest).Scan(&res.ScanID)
		if err == nil {
			return res, countOpen() // a replay
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return res, err
		}
	}
	if err := saveScan(ctx, tx, projectID, r, scanID, digest, &res.ScanID); err != nil {
		return res, err
	}

	old, err := loadKnown(ctx, tx, projectID)
	if err != nil {
		return res, err
	}
	if r.Branch != "" && branch != "" && r.Branch != branch {
		for _, f := range r.Findings {
			if e, ok := old[f.Fingerprint]; !f.Ignored && (!ok || e.status == statusFixed) {
				res.New++
			}
		}
		return res, countOpen()
	}
	if branch == "" {
		branch = r.Branch
	}

	// Freshness is tracked per kind, because CI often runs separate jobs for
	// e.g. dependencies and code, and pushes them in any order.
	present := map[model.Kind]bool{}
	for _, f := range r.Findings {
		present[f.Kind] = true
	}
	fresh := func(key string) bool { return !r.StartedAt.Before(state[key]) }
	current := map[model.Kind]bool{}
	for k := range kinds {
		k := model.Kind(k)
		if current[k] = fresh(string(k)); current[k] && (present[k] || r.Complete(k)) {
			state[string(k)] = r.StartedAt
		}
	}
	if fresh("packages") && (len(r.Packages) > 0 || r.Complete(model.KindSCA) || r.Complete(model.KindContainer)) {
		state["packages"] = r.StartedAt
		if err := replacePackages(ctx, tx, projectID, r.Packages); err != nil {
			return res, err
		}
	}

	now := time.Now()
	note := fmt.Sprintf("scan %d", res.ScanID)
	var events []findingEvent
	batch := &pgx.Batch{}
	for i := range r.Findings {
		f := &r.Findings[i]
		e, existed := old[f.Fingerprint]
		delete(old, f.Fingerprint) // what remains was not in the report
		if !current[f.Kind] {
			continue
		}
		next, evs := transition(e, existed, f, now, note)
		events = append(events, evs...)
		if next.status == statusOpen && (!existed || e.status == statusFixed) {
			res.New++
			res.urgent.add(f.Severity)
		}
		data := *f                                  // the report must stay as it is, for another attempt
		data.Ignored, data.IgnoreReason = false, "" // kept in columns
		queueUpsert(batch, org, projectID, &data, next)
		if batch.Len() == 1000 {
			if err := tx.SendBatch(ctx, batch).Close(); err != nil {
				return res, err
			}
			batch = &pgx.Batch{}
		}
	}
	if batch.Len() > 0 {
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return res, err
		}
	}

	var gone []int64
	for fp, e := range old {
		if e.status != statusFixed && current[e.kind] && r.Complete(e.kind) {
			gone = append(gone, e.id)
			events = append(events, findingEvent{fp, "scan", "fixed", note})
			if e.status == statusOpen {
				res.Fixed++
			}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE findings SET status = 'fixed', fixed_at = now(), closed_at = coalesce(closed_at, now())
		WHERE project_id = $1 AND id = ANY($2)`, projectID, gone); err != nil {
		return res, err
	}
	if err := saveEvents(ctx, tx, projectID, events); err != nil {
		return res, err
	}
	if _, err := tx.Exec(ctx, "UPDATE projects SET branch = $2, state = $3, target_type = $4 WHERE id = $1", projectID, branch, state, r.TargetType); err != nil {
		return res, err
	}
	return res, countOpen()
}

// transition decides the new state of a finding that is in the report.
func transition(e known, existed bool, f *model.Finding, now time.Time, note string) (known, []findingEvent) {
	var evs []findingEvent
	add := func(actor, action, note string) {
		evs = append(evs, findingEvent{f.Fingerprint, actor, action, note})
	}
	expired := e.by == "user" && e.until != nil && !e.until.After(now)
	next := known{status: statusOpen}
	switch {
	case e.by == "user" && !expired:
		next = known{status: statusIgnored, by: "user", reason: e.reason, until: e.until}
	case f.Ignored:
		next = known{status: statusIgnored, by: "policy", reason: f.IgnoreReason}
	}

	switch {
	case !existed:
		add("scan", "opened", note)
	case e.status == statusFixed && next.by == "user":
		add("scan", "ignored", "found again, still ignored")
	case e.status == statusFixed:
		add("scan", "reopened", note)
	case expired:
		add("system", "reopened", "ignore expired")
	case e.status == statusIgnored && next.status == statusOpen:
		add("policy", "reopened", "no longer ignored by policy")
	}
	if next.by == "policy" && (e.by != "policy" || e.status == statusFixed) {
		add("policy", "ignored", next.reason)
	}
	return next, evs
}

func saveScan(ctx context.Context, tx pgx.Tx, projectID int64, r *model.Report, scanID int64, digest []byte, id *int64) error {
	var n counts
	for _, f := range r.Findings {
		if !f.Ignored {
			n.add(f.Severity)
		}
	}
	if scanID == 0 {
		return tx.QueryRow(ctx, `INSERT INTO scans (project_id, status, trigger, branch, commit, finished_at, digest, counts, scanners)
			VALUES ($1, 'done', 'push', $2, $3, now(), $4, $5, $6) RETURNING id`,
			projectID, r.Branch, r.Commit, digest, n, r.Scanners).Scan(id)
	}
	err := tx.QueryRow(ctx, `UPDATE scans SET status = 'done', finished_at = now(), branch = $3, commit = $4, counts = $5, scanners = $6
		WHERE id = $1 AND project_id = $2 AND status = 'running' RETURNING id`,
		scanID, projectID, r.Branch, r.Commit, n, r.Scanners).Scan(id)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(http.StatusConflict, "the scan was cancelled")
	}
	return err
}

func loadKnown(ctx context.Context, tx pgx.Tx, projectID int64) (map[string]known, error) {
	// Locked so that a concurrent triage is not overwritten.
	rows, _ := tx.Query(ctx, `SELECT fingerprint, id, kind, status, ignored_by, ignore_reason, ignore_until
		FROM findings WHERE project_id = $1 ORDER BY id FOR UPDATE`, projectID)
	old := map[string]known{}
	var fp string
	var e known
	_, err := pgx.ForEachRow(rows, []any{&fp, &e.id, &e.kind, &e.status, &e.by, &e.reason, &e.until}, func() error {
		old[fp] = e
		e.until = nil
		return nil
	})
	return old, err
}

func queueUpsert(b *pgx.Batch, org, projectID int64, f *model.Finding, n known) {
	words := append([]string{f.Title, f.RuleID, f.Location.File}, f.Aliases...)
	fixable := false
	if f.Package != nil {
		words = append(words, f.Package.Name)
		fixable = f.Package.FixedVersion != ""
	}
	b.Queue(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable,
			search, data, status, ignored_by, ignore_reason, ignore_until, closed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, CASE WHEN $13 = 'open' THEN NULL ELSE now() END)
		ON CONFLICT (project_id, fingerprint) DO UPDATE SET
			kind = excluded.kind, severity = excluded.severity, severity_rank = excluded.severity_rank, score = excluded.score,
			reachability = excluded.reachability, kev = excluded.kev, fixable = excluded.fixable, search = excluded.search, data = excluded.data,
			status = excluded.status, ignored_by = excluded.ignored_by, ignore_reason = excluded.ignore_reason, ignore_until = excluded.ignore_until,
			last_seen = now(), fixed_at = NULL,
			closed_at = CASE WHEN excluded.status = 'open' THEN NULL ELSE coalesce(findings.closed_at, now()) END`,
		org, projectID, f.Fingerprint, string(f.Kind), string(f.Severity), f.Severity.Rank(), f.Score, string(f.Reachability), f.KEV, fixable,
		strings.ToLower(strings.Join(words, "\n")), f, n.status, n.by, n.reason, n.until)
}

func saveEvents(ctx context.Context, tx pgx.Tx, projectID int64, events []findingEvent) error {
	for chunk := range slices.Chunk(events, 5000) {
		var cols [4][]string
		for _, e := range chunk {
			for i, v := range []string{e.fingerprint, e.actor, e.action, e.note} {
				cols[i] = append(cols[i], v)
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO finding_events (finding_id, actor, action, note)
			SELECT f.id, e.actor, e.action, e.note
			FROM unnest($2::text[], $3::text[], $4::text[], $5::text[]) WITH ORDINALITY AS e (fingerprint, actor, action, note, n)
			JOIN findings f ON f.project_id = $1 AND f.fingerprint = e.fingerprint ORDER BY e.n`,
			projectID, cols[0], cols[1], cols[2], cols[3])
		if err != nil {
			return err
		}
	}
	return nil
}

func replacePackages(ctx context.Context, tx pgx.Tx, projectID int64, pkgs []model.Package) error {
	if _, err := tx.Exec(ctx, "DELETE FROM packages WHERE project_id = $1", projectID); err != nil {
		return err
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"packages"}, []string{"project_id", "name", "version", "data"},
		pgx.CopyFromSlice(len(pkgs), func(i int) ([]any, error) {
			data, err := json.Marshal(pkgs[i])
			return []any{projectID, pkgs[i].Name, pkgs[i].Version, data}, err
		}))
	return err
}

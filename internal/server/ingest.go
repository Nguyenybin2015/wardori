package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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

	urgent counts // new findings for the Slack message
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
			if err := requireFlag(ctx, tx, c.org, flagReportUpload); err != nil {
				return err
			}
			project, err := ingestTarget(ctx, tx, c, rep)
			if err != nil {
				return err
			}
			if res, err = s.apply(ctx, tx, project, rep, 0, 0, up.digest); err != nil {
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
	id      int64
	kind    model.Kind
	sources []string
	status  string
	by      string // who ignored it: user, policy or empty
	reason  string
	until   *time.Time
	restart bool // the time to fix it starts again
}

type findingEvent struct{ fingerprint, actor, action, note string }

func kindHasPerSource(state map[string]time.Time, k model.Kind) bool {
	suffix := ":" + string(k)
	for key := range state {
		if strings.HasPrefix(key, "src:") && strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}

func isFreshFor(r *model.Report, origState map[string]time.Time, sources []string, k model.Kind) bool {
	srcs := model.EffectiveSources(sources, k)
	if len(srcs) == 0 {
		return !r.StartedAt.Before(origState[string(k)])
	}
	if !kindHasPerSource(origState, k) {
		return !r.StartedAt.Before(origState[string(k)])
	}
	legacyFloor, hasLegacy := origState["legacy:"+string(k)]
	for _, src := range srcs {
		if t, ok := origState["src:"+src+":"+string(k)]; ok {
			if r.StartedAt.Before(t) {
				return false
			}
		} else if hasLegacy && r.StartedAt.Before(legacyFloor) {
			return false
		}
	}
	return true
}

func activelyIgnored(f *model.Finding, now time.Time) bool {
	return f.Ignored && (f.IgnoreUntil == nil || f.IgnoreUntil.After(now))
}

func allScannersFailed(r *model.Report) (bool, string) {
	var ran int
	var errs []string
	for _, s := range r.Scanners {
		if s.Name == "coverage" || s.IsEnrichment() || s.Name == "licences" || s.Name == "reach-deep" || (s.Status == "skipped" && len(s.Kinds) == 0) {
			continue
		}
		ran++
		if s.Status != "error" {
			return false, ""
		}
		msg := s.Name
		if s.Error != "" {
			msg += ": " + s.Error
		}
		errs = append(errs, msg)
	}
	if ran == 0 {
		return false, ""
	}
	out := "all scanners failed: " + strings.Join(errs, "; ")
	cut(&out, 1000)
	return true, out
}

// apply records a validated report and moves the project's findings to the state
// it describes. scanID is the running scan that produced it (with its lease
// attempts), or 0 for a pushed report.
func (s *server) apply(ctx context.Context, tx pgx.Tx, projectID int64, r *model.Report, scanID int64, attempts int, digest []byte) (ingestResult, error) {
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
		return tx.QueryRow(ctx, "SELECT count(*) FROM findings WHERE project_id = $1 AND "+effectiveOpen, projectID).Scan(&res.Open)
	}
	if digest != nil {
		err := tx.QueryRow(ctx, "SELECT id FROM scans WHERE project_id = $1 AND digest = $2", projectID, digest).Scan(&res.ScanID)
		if err == nil {
			return res, countOpen() // a replay
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return res, err
		}
	}
	if err := saveScan(ctx, tx, projectID, r, scanID, attempts, digest, &res.ScanID); err != nil {
		return res, err
	}

	old, err := loadKnown(ctx, tx, projectID)
	if err != nil {
		return res, err
	}
	if r.Branch != "" && branch != "" && r.Branch != branch {
		now := time.Now()
		for i := range r.Findings {
			f := &r.Findings[i]
			if e, ok := old[f.Fingerprint]; !activelyIgnored(f, now) && (!ok || e.status == statusFixed) {
				res.New++
			}
		}
		return res, countOpen()
	}
	if branch == "" {
		branch = r.Branch
	}

	// Freshness is tracked per kind and per source, because CI often runs
	// separate jobs or scanners and pushes them in any order.
	origState := maps.Clone(state)
	present := map[model.Kind]bool{}
	for _, f := range r.Findings {
		present[f.Kind] = true
	}
	fresh := func(key string) bool { return !r.StartedAt.Before(origState[key]) }
	updateState := func(key string) {
		if !r.StartedAt.Before(state[key]) {
			state[key] = r.StartedAt
		}
	}
	recordLegacy := func(k model.Kind) {
		if !kindHasPerSource(origState, k) && !origState[string(k)].IsZero() {
			if _, exists := state["legacy:"+string(k)]; !exists {
				state["legacy:"+string(k)] = origState[string(k)]
			}
		}
	}
	for _, sc := range r.Scanners {
		if sc.Name != "coverage" && sc.Status == "ok" && sc.Error == "" {
			for _, sk := range sc.Kinds {
				if r.Complete(sk) && isFreshFor(r, origState, []string{sc.Name}, sk) {
					recordLegacy(sk)
					updateState("src:" + sc.Name + ":" + string(sk))
				}
			}
		}
	}
	for _, f := range r.Findings {
		if isFreshFor(r, origState, f.Sources, f.Kind) {
			for _, src := range model.EffectiveSources(f.Sources, f.Kind) {
				recordLegacy(f.Kind)
				updateState("src:" + src + ":" + string(f.Kind))
			}
		}
	}
	for k := range kinds {
		k := model.Kind(k)
		if fresh(string(k)) && (present[k] || r.Complete(k)) {
			updateState(string(k))
		}
	}
	// A licence scan lists all packages too, but not when a scanner for vulnerable packages failed next to it.
	licensesOnly := r.Complete(model.KindLicense) && !slices.ContainsFunc(r.Scanners, func(s model.ScannerRun) bool {
		return slices.Contains(s.Kinds, model.KindSCA) || slices.Contains(s.Kinds, model.KindContainer)
	})
	if fresh("packages") && (r.Complete(model.KindSCA) || licensesOnly || r.Complete(model.KindContainer)) {
		updateState("packages")
		if err := replacePackages(ctx, tx, projectID, r.Packages); err != nil {
			return res, err
		}
	}

	settings, err := loadSettings(ctx, tx, org)
	if err != nil {
		return res, err
	}
	now := time.Now()
	note := fmt.Sprintf("scan %d", res.ScanID)
	var events []findingEvent
	batch := &pgx.Batch{}
	for i := range r.Findings {
		f := &r.Findings[i]
		e, existed := old[f.Fingerprint]
		delete(old, f.Fingerprint) // what remains was not in the report
		if !isFreshFor(r, origState, f.Sources, f.Kind) || (existed && !isFreshFor(r, origState, e.sources, e.kind)) {
			continue
		}
		next, evs := transition(e, existed, f, now, note)
		events = append(events, evs...)
		if next.status == statusOpen && (!existed || e.status == statusFixed) {
			res.New++
			if settings.features[flagSlackNew] {
				res.urgent.add(f.Severity)
			}
		}
		data := *f                                                         // the report must stay as it is, for another attempt
		data.Ignored, data.IgnoreReason, data.IgnoreUntil = false, "", nil // kept in columns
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
		if e.status != statusFixed && isFreshFor(r, origState, e.sources, e.kind) && r.CompleteSources(e.sources, e.kind) {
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
	expired := (e.by == "user" || e.by == "policy") && e.until != nil && !e.until.After(now)
	next := known{status: statusOpen}
	switch {
	case e.by == "user" && !expired:
		next = known{status: statusIgnored, by: "user", reason: e.reason, until: e.until}
	case activelyIgnored(f, now):
		next = known{status: statusIgnored, by: "policy", reason: f.IgnoreReason, until: f.IgnoreUntil}
	}

	// A user who ignores and reopens a finding gains no time to fix it.
	next.restart = existed && (e.status == statusFixed || e.status == statusIgnored && e.by == "policy" && next.status == statusOpen)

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
	if next.by == "policy" && (e.by != "policy" || e.status == statusFixed || expired) {
		add("policy", "ignored", next.reason)
	}
	return next, evs
}

func saveScan(ctx context.Context, tx pgx.Tx, projectID int64, r *model.Report, scanID int64, attempts int, digest []byte, id *int64) error {
	now := time.Now()
	var n counts
	for i := range r.Findings {
		if !activelyIgnored(&r.Findings[i], now) {
			n.add(r.Findings[i].Severity)
		}
	}
	status, errMsg := "done", ""
	if failed, msg := allScannersFailed(r); failed {
		status, errMsg = "failed", msg
	}
	notes := r.Notes
	if notes == nil {
		notes = []string{}
	}
	if scanID == 0 {
		return tx.QueryRow(ctx, `INSERT INTO scans (project_id, status, trigger, branch, commit, error, finished_at, digest, counts, scanners, notes)
			VALUES ($1, $2, 'push', $3, $4, $5, now(), $6, $7, $8, $9) RETURNING id`,
			projectID, status, r.Branch, r.Commit, errMsg, digest, n, r.Scanners, notes).Scan(id)
	}
	err := tx.QueryRow(ctx, `UPDATE scans SET status = $3, finished_at = now(), error = $4, branch = $5, commit = $6, counts = $7, scanners = $8, notes = $9
		WHERE id = $1 AND project_id = $2 AND status = 'running' AND attempts = $10 RETURNING id`,
		scanID, projectID, status, errMsg, r.Branch, r.Commit, n, r.Scanners, notes, attempts).Scan(id)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(http.StatusConflict, "the scan was cancelled")
	}
	return err
}

func loadKnown(ctx context.Context, tx pgx.Tx, projectID int64) (map[string]known, error) {
	// Locked so that a concurrent triage is not overwritten.
	rows, _ := tx.Query(ctx, `SELECT fingerprint, id, kind, coalesce(data->'sources', '[]'::jsonb), status, ignored_by, ignore_reason, ignore_until
		FROM findings WHERE project_id = $1 ORDER BY id FOR UPDATE`, projectID)
	old := map[string]known{}
	var fp string
	var e known
	_, err := pgx.ForEachRow(rows, []any{&fp, &e.id, &e.kind, &e.sources, &e.status, &e.by, &e.reason, &e.until}, func() error {
		old[fp] = e
		e.sources, e.until = nil, nil
		return nil
	})
	return old, err
}

// keepKeyCheck is an SQL condition: the key worked lately, and this report does
// not say anything about it, because it was not checked or gave no answer.
const keepKeyCheck = `(findings.kind = 'secret' AND findings.data->'keyCheck'->>'status' = 'active' AND NOT excluded.data ? 'keyCheck'
	AND (findings.data->'keyCheck'->>'at')::timestamptz BETWEEN now() - interval '30 days' AND now() + interval '1 day')`

const keptScore = "least(1000, excluded.score + 300)" // as the engine does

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
			kind = excluded.kind, severity = excluded.severity, severity_rank = excluded.severity_rank, score = CASE WHEN `+keepKeyCheck+` THEN `+keptScore+` ELSE excluded.score END,
			reachability = excluded.reachability, kev = excluded.kev, fixable = excluded.fixable, search = excluded.search, 
			data = CASE WHEN `+keepKeyCheck+` THEN excluded.data || jsonb_build_object('keyCheck', findings.data->'keyCheck', 'score', `+keptScore+`) ELSE excluded.data END,
			status = excluded.status, ignored_by = excluded.ignored_by,
			ignore_owner = CASE WHEN excluded.ignored_by = 'user' THEN findings.ignore_owner END, ignore_reason = excluded.ignore_reason, ignore_until = excluded.ignore_until,
			last_seen = now(), fixed_at = NULL,
			closed_at = CASE WHEN excluded.status = 'open' THEN NULL ELSE coalesce(findings.closed_at, now()) END,
			sla_start = CASE WHEN `+policyEnded+` THEN findings.ignore_until WHEN $17 THEN now() ELSE findings.sla_start END,
			overdue_notified_at = CASE WHEN $17 OR `+policyEnded+` THEN NULL ELSE findings.overdue_notified_at END`,
		org, projectID, f.Fingerprint, string(f.Kind), string(f.Severity), f.Severity.Rank(), f.Score, string(f.Reachability), f.KEV, fixable,
		strings.ToLower(strings.Join(words, "\n")), f, n.status, n.by, n.reason, n.until, n.restart)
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

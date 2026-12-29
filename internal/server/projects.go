package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

func (c *counts) add(s model.Severity) {
	switch s {
	case model.Critical:
		c.Critical++
	case model.High:
		c.High++
	case model.Medium:
		c.Medium++
	case model.Low:
		c.Low++
	default:
		c.Unknown++
	}
}

const severityCounts = `count(*) FILTER (WHERE severity = 'critical') AS critical, count(*) FILTER (WHERE severity = 'high') AS high,
	count(*) FILTER (WHERE severity = 'medium') AS medium, count(*) FILTER (WHERE severity = 'low') AS low,
	count(*) FILTER (WHERE severity = 'unknown') AS unknown`

type project struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	TargetType      string     `json:"targetType"`
	RepoURL         string     `json:"repoUrl"`
	Branch          string     `json:"branch"`
	Environment     string     `json:"environment"`
	Role            string     `json:"role"` // the caller's
	LastScanAt      *time.Time `json:"lastScanAt"`
	Stale           bool       `json:"stale"`          // not scanned for too long
	LastScanStatus  string     `json:"lastScanStatus"` // empty if never scanned
	LastScanPartial bool       `json:"lastScanPartial"`
	LastScanNotes   []string   `json:"lastScanNotes"`
	Open            counts     `json:"open"`
	Score           int        `json:"score"`        // highest score of an open finding
	GitHubIssues    string     `json:"githubIssues"` // confirmed, unconfirmed, or empty if they cannot be opened
}

// issuesConfirmed is an SQL condition on a project: somebody confirmed that
// issues may be opened in its repository. It ends when the repository changes.
const issuesConfirmed = "(issues_repo <> '' AND issues_repo = repo_key)"

var projectQuery = `SELECT p.id, p.name, p.target_type, p.repo_url, p.branch, p.environment, done.finished_at, coalesce(last.status, ''),
		coalesce(last.partial, false), coalesce(last.notes, '[]'::jsonb),
		f.critical, f.high, f.medium, f.low, f.unknown, f.score, ` + issuesConfirmed + `, ` + staleP + `
	FROM projects p
	LEFT JOIN LATERAL (
		SELECT status, notes,
			(status = 'done' AND (
				(jsonb_typeof(notes) = 'array' AND jsonb_array_length(notes) > 0)
				OR CASE WHEN jsonb_typeof(scanners) = 'array' THEN
					NOT EXISTS (
						SELECT 1 FROM jsonb_array_elements(scanners) AS sc
						WHERE sc->>'status' = 'ok'
							AND jsonb_typeof(sc->'kinds') = 'array'
							AND jsonb_array_length(sc->'kinds') > 0
					)
					OR EXISTS (
						SELECT 1 FROM jsonb_array_elements(scanners) AS sc
						WHERE sc->>'status' = 'error'
							OR (sc->>'status' = 'skipped' AND jsonb_typeof(sc->'kinds') = 'array' AND jsonb_array_length(sc->'kinds') > 0)
							OR (sc->>'status' = 'ok' AND coalesce(sc->>'error', '') <> '')
					)
				ELSE true END
			)) AS partial
		FROM scans WHERE project_id = p.id ORDER BY id DESC LIMIT 1
	) last ON true
	` + lastDone + `
	CROSS JOIN LATERAL (SELECT ` + severityCounts + `, coalesce(max(score), 0) AS score
		FROM findings WHERE project_id = p.id AND ` + effectiveOpen + `) f
	WHERE p.id IN `

// queryProjects loads projects from the subquery that caller.scope returned.
func (s *server) queryProjects(ctx context.Context, q querier, c *caller, scope, suffix string, a args) ([]project, error) {
	rows, _ := q.Query(ctx, projectQuery+"("+scope+") "+suffix, a...)
	return pgx.AppendRows([]project{}, rows, func(row pgx.CollectableRow) (p project, err error) {
		var confirmed bool
		err = row.Scan(&p.ID, &p.Name, &p.TargetType, &p.RepoURL, &p.Branch, &p.Environment, &p.LastScanAt, &p.LastScanStatus,
			&p.LastScanPartial, &p.LastScanNotes,
			&p.Open.Critical, &p.Open.High, &p.Open.Medium, &p.Open.Low, &p.Open.Unknown, &p.Score, &confirmed, &p.Stale)
		p.GitHubIssues = s.githubIssues(c, p.RepoURL, confirmed)
		p.Role = c.roleOn(p.Name, p.Environment).String()
		if p.LastScanNotes == nil {
			p.LastScanNotes = []string{}
		}
		return p, err
	})
}

func (s *server) githubIssues(c *caller, repoURL string, confirmed bool) string {
	if _, _, ok := s.issuesRepo(c.orgName, repoURL); !ok {
		return ""
	}
	if confirmed {
		return "confirmed"
	}
	return "unconfirmed"
}

func (s *server) listProjects(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	env, stale := q.environment(), q.flag("stale")
	if q.err != nil {
		return q.err
	}
	ctx := r.Context()
	var a args
	var out []project
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		only := ""
		if stale {
			if err := requireFlag(ctx, db, c.org, flagStaleProjects); err != nil {
				return err
			}
			only = "AND " + staleP + " "
		}
		out, err = s.queryProjects(ctx, db, c, c.scope(&a, viewer, env), only+"ORDER BY p.name, p.environment", a)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) getProject(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var p project
	err = s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		p, err = s.loadProject(ctx, db, c, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, p)
}

func (s *server) loadProject(ctx context.Context, q querier, c *caller, id int64) (project, error) {
	var a args
	scope := c.scope(&a, viewer, nil)
	ps, err := s.queryProjects(ctx, q, c, scope, "AND p.id = "+a.add(id), a)
	if err != nil {
		return project{}, err
	}
	if len(ps) == 0 {
		return project{}, errNotFound
	}
	return ps[0], nil
}

func (s *server) createProject(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in struct{ Name, RepoURL, Branch, Environment string }
	if err := decode(w, r, &in); err != nil {
		return err
	}
	name, err := projectName(in.Name)
	if err != nil {
		return err
	}
	if !validBranch(in.Branch) {
		return fail(http.StatusBadRequest, "invalid branch name")
	}
	key, private := "", false
	if in.RepoURL != "" {
		u, err := parseRepoURL(in.RepoURL)
		if err != nil {
			return err
		}
		in.RepoURL, key, private = u.String(), repoKey(u), s.usesGitToken(c.orgName, u)
	}
	ctx := r.Context()
	var p project
	err = s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		if c.roleOn(name, in.Environment) < member {
			return fail(http.StatusForbidden, "your role does not allow creating this project in this environment")
		}
		if private && c.orgRole() < member {
			// The scan could show the code of repositories the caller has no access to.
			return fail(http.StatusForbidden, "this server reads repositories on this host with its own token, so linking one needs the member role in the whole organisation")
		}
		var id int64
		err := tx.QueryRow(ctx, "INSERT INTO projects (org_id, name, environment, repo_url, repo_key, branch) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
			c.org, name, in.Environment, in.RepoURL, key, in.Branch).Scan(&id)
		if err != nil {
			return projectConflict(err)
		}
		if err := audit(ctx, tx, c.org, c.name, "project.create", projectLabel(name, in.Environment), in.RepoURL); err != nil {
			return err
		}
		p, err = s.loadProject(ctx, tx, c, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, p)
}

// projectConflict translates violations of the constraints on name and environment.
func projectConflict(err error) error {
	switch {
	case isUniqueViolation(err):
		return fail(http.StatusConflict, "a project with this name already exists in this environment")
	case isForeignKeyViolation(err):
		return errUnknownEnvironment
	}
	return err
}

// projectName validates a new name. A scope ending in * is a prefix, so a name must not contain one.
func projectName(s string) (string, error) {
	name, err := cleanName("name", s)
	if err == nil && strings.Contains(name, "*") {
		err = fail(http.StatusBadRequest, "a project name must not contain *")
	}
	return name, err
}

func projectLabel(name, env string) string {
	if env == "" {
		return name
	}
	return name + " (" + env + ")"
}

func (s *server) updateProject(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Environment, Branch *string
		GitHubIssues        *bool
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if in.Branch != nil && !validBranch(*in.Branch) {
		return fail(http.StatusBadRequest, "invalid branch name")
	}
	ctx := r.Context()
	var out project
	err = s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		old, err := requireProject(ctx, tx, c, id, member, writeLock)
		if err != nil {
			return err
		}
		env, branch := old.env, old.branch
		if in.Environment != nil {
			env = *in.Environment
		}
		if in.Branch != nil {
			branch = *in.Branch
		}
		if c.roleOn(old.name, env) < member {
			return fail(http.StatusForbidden, "your role does not allow moving the project to this environment")
		}
		issues := old.issues
		if in.GitHubIssues != nil {
			if c.orgRole() < member { // the token of the server may open issues in repositories the caller has nothing to do with
				return fail(http.StatusForbidden, "confirming the repository for GitHub issues needs the member role in the whole organisation")
			}
			if s.githubIssues(c, old.repo, false) == "" {
				return fail(http.StatusConflict, "this server cannot open issues in the repository of this project")
			}
			issues = *in.GitHubIssues
		}
		if env != old.env || branch != old.branch || issues != old.issues {
			if _, err := tx.Exec(ctx, "UPDATE projects SET environment = $2, branch = $3, issues_repo = CASE WHEN $4 THEN repo_key ELSE '' END WHERE id = $1", id, env, branch, issues); err != nil {
				return projectConflict(err)
			}
			detail := fmt.Sprintf("environment %q to %q, branch %q to %q", old.env, env, old.branch, branch)
			if issues != old.issues {
				detail += fmt.Sprintf(", GitHub issues %t to %t", old.issues, issues)
			}
			if err := audit(ctx, tx, c.org, c.name, "project.update", projectLabel(old.name, old.env), detail); err != nil {
				return err
			}
		}
		out, err = s.loadProject(ctx, tx, c, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) deleteProject(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	return noContent(w, s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		p, err := requireProject(ctx, tx, c, id, member, writeLock)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM projects WHERE id = $1", id); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "project.delete", projectLabel(p.name, p.env), "")
	}))
}

func (s *server) scanProject(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var scan int64
	err = s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		p, err := requireProject(ctx, tx, c, id, developer, shareLock)
		if err == nil {
			err = requireFlag(ctx, tx, c.org, flagManualScan)
		}
		switch {
		case err != nil:
			return err
		case p.repo == "":
			return fail(http.StatusConflict, "this project has no repository URL")
		case s.cfg.Scan == nil:
			return fail(http.StatusServiceUnavailable, "this server cannot run scans")
		}
		var waiting int
		err = tx.QueryRow(ctx, `SELECT count(*) FROM scans s JOIN projects p ON p.id = s.project_id
			WHERE s.status = 'queued' AND p.org_id = $1 AND p.id <> $2`, c.org, id).Scan(&waiting)
		if err != nil {
			return err
		}
		if waiting >= maxQueued {
			return &apiError{http.StatusTooManyRequests, "too many scans of this organisation are waiting, try again later", 300}
		}
		if scan, err = enqueue(ctx, tx, id, p.branch, "manual"); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "project.scan", projectLabel(p.name, p.env), "")
	})
	if err != nil {
		return err
	}
	s.wakeWorker()
	return writeJSON(w, http.StatusAccepted, map[string]int64{"scanId": scan})
}

// enqueue adds a scan, or returns the one already waiting for this project.
func enqueue(ctx context.Context, q querier, project int64, branch, trigger string) (id int64, err error) {
	// The no-op update makes RETURNING work for the existing row too.
	err = q.QueryRow(ctx, `INSERT INTO scans (project_id, status, trigger, branch) VALUES ($1, 'queued', $2, $3)
		ON CONFLICT (project_id) WHERE status = 'queued' DO UPDATE SET branch = excluded.branch RETURNING id`,
		project, trigger, branch).Scan(&id)
	return id, err
}

type scan struct {
	ID         int64           `json:"id"`
	Status     string          `json:"status"`
	Trigger    string          `json:"trigger"`
	Branch     string          `json:"branch"`
	Commit     string          `json:"commit"`
	Error      string          `json:"error"`
	CreatedAt  time.Time       `json:"createdAt"`
	FinishedAt *time.Time      `json:"finishedAt"`
	Counts     counts          `json:"counts"`
	Scanners   json.RawMessage `json:"scanners"` // []model.ScannerRun
	Notes      []string        `json:"notes"`
}

func (s *server) listScans(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	q := newQuery(r)
	limit, offset := q.limit(), q.int("offset", 0)
	if q.err != nil {
		return q.err
	}
	ctx, out := r.Context(), []scan{}
	err = s.db.readTx(ctx, func(tx pgx.Tx) error {
		if _, err := requireProject(ctx, tx, c, id, viewer, noLock); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, `SELECT id, status, trigger, branch, commit, error, created_at, finished_at, counts, scanners, notes
			FROM scans WHERE project_id = $1 ORDER BY id DESC LIMIT $2 OFFSET $3`, id, limit, offset)
		var err error
		out, err = pgx.AppendRows(out, rows, pgx.RowToStructByPos[scan])
		for i := range out {
			if out[i].Notes == nil {
				out[i].Notes = []string{}
			}
		}
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) listPackages(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	q := newQuery(r)
	limit, offset := q.limit(), q.int("offset", 0)
	if q.err != nil {
		return q.err
	}
	match := likePattern(q.Get("q"))
	ctx, out := r.Context(), page[json.RawMessage]{Items: []json.RawMessage{}}
	err = s.db.readTx(ctx, func(tx pgx.Tx) error {
		if _, err := requireProject(ctx, tx, c, id, viewer, noLock); err != nil {
			return err
		}
		if err := requireFlag(ctx, tx, c.org, flagPackages); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM packages WHERE project_id = $1 AND lower(name) LIKE $2", id, match).Scan(&out.Total); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, `SELECT data FROM packages WHERE project_id = $1 AND lower(name) LIKE $2
			ORDER BY name, version, id LIMIT $3 OFFSET $4`, id, match, limit, offset)
		var err error
		out.Items, err = pgx.AppendRows(out.Items, rows, pgx.RowTo[json.RawMessage])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

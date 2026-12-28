package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	statusOpen    = "open"
	statusFixed   = "fixed"
	statusIgnored = "ignored"
)

var (
	severities = set("critical", "high", "medium", "low", "unknown")
	kinds      = set("sca", "code", "container", "iac", "secret", "license")
	reaches    = set("unknown", "called", "imported", "not_imported", "not_called")
)

type issue struct {
	model.Finding
	ID          int64      `json:"id"`
	ProjectID   int64      `json:"projectId"`
	ProjectName string     `json:"projectName"`
	Status      string     `json:"status"`
	FirstSeen   time.Time  `json:"firstSeen"`
	LastSeen    time.Time  `json:"lastSeen"`
	FixedAt     *time.Time `json:"fixedAt"`
	IgnoreUntil *time.Time `json:"ignoreUntil"`
	Environment string     `json:"environment"`
	CanTriage   bool       `json:"canTriage"`
	DueAt       *time.Time `json:"dueAt"`
	Overdue     bool       `json:"overdue"`
}

type event struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Note   string    `json:"note"`
}

const (
	effectiveOpen     = "(status = 'open' OR (status = 'ignored' AND ignore_until IS NOT NULL AND ignore_until <= now()))"
	effectiveOpenF    = "(f.status = 'open' OR (f.status = 'ignored' AND f.ignore_until IS NOT NULL AND f.ignore_until <= now()))"
	effectiveIgnoredF = "(f.status = 'ignored' AND (f.ignore_until IS NULL OR f.ignore_until > now()))"
)

const issueQuery = `SELECT f.data, f.id, f.project_id, p.name,
		CASE WHEN f.status = 'ignored' AND f.ignore_until IS NOT NULL AND f.ignore_until <= now() THEN 'open' ELSE f.status END,
		f.first_seen, f.last_seen, f.fixed_at, f.ignore_reason, f.ignore_until, p.environment,
		` + dueF + `, coalesce(` + dueF + ` <= now(), false)
	FROM findings f JOIN projects p ON p.id = f.project_id` + joinSettings

func (c *caller) scanIssue(row pgx.CollectableRow) (i issue, err error) {
	var reason string
	err = row.Scan(&i.Finding, &i.ID, &i.ProjectID, &i.ProjectName, &i.Status, &i.FirstSeen, &i.LastSeen, &i.FixedAt, &reason, &i.IgnoreUntil, &i.Environment, &i.DueAt, &i.Overdue)
	i.CanTriage = c.roleOn(i.ProjectName, i.Environment) >= member
	i.Ignored, i.IgnoreReason = i.Status == statusIgnored, ""
	if i.Ignored {
		i.IgnoreReason = reason
	} else {
		i.IgnoreUntil = nil
	}
	return i, err
}

// likePattern matches lower-case text that contains s literally.
func likePattern(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(strings.TrimSpace(s))) + "%"
}

func (s *server) listFindings(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	var a args
	// The organisation is implied by the scope; repeating it lets the indexes work.
	where := "WHERE f.project_id IN (" + c.scope(&a, viewer, q.environment()) + ") AND f.org_id = " + a.add(c.org)
	and := func(cond string, arg any) {
		where += fmt.Sprintf(" AND "+cond, a.add(arg))
	}
	if v := q.Get("project"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			q.reject("project")
		}
		and("f.project_id = %s", id)
	}
	if v := q.Get("status"); v != "" {
		switch v {
		case statusOpen:
			where += " AND " + effectiveOpenF
		case statusIgnored:
			where += " AND " + effectiveIgnoredF
		case statusFixed:
			where += " AND f.status = 'fixed'"
		default:
			q.reject("status")
		}
	}
	if v := q.list("severity", severities); v != nil {
		and("f.severity = ANY(%s)", v)
	}
	if v := q.list("kind", kinds); v != nil {
		and("f.kind = ANY(%s)", v)
	}
	if v := q.list("reach", reaches); v != nil {
		and("f.reachability = ANY(%s)", v)
	}
	if q.flag("kev") {
		where += " AND f.kev"
	}
	if q.flag("fixable") {
		where += " AND f.fixable"
	}
	overdue := q.flag("overdue")
	if overdue {
		where += " AND " + dueF + " <= now()"
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		and("f.search LIKE %s", likePattern(v))
	}
	order, ok := map[string]string{
		"":         "f.score DESC, f.id DESC",
		"score":    "f.score DESC, f.id DESC",
		"severity": "f.severity_rank DESC, f.score DESC, f.id DESC",
		"newest":   "f.first_seen DESC, f.id DESC",
	}[q.Get("sort")]
	if !ok {
		q.reject("sort")
	}
	limit, offset := q.limit(), q.int("offset", 0)
	if q.err != nil {
		return q.err
	}

	ctx, out := r.Context(), page[issue]{Items: []issue{}}
	err := s.db.readTx(ctx, func(tx pgx.Tx) error {
		if overdue {
			if err := requireFlag(ctx, tx, c.org, flagSLA); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM findings f"+joinSettings+where, a...).Scan(&out.Total); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, fmt.Sprintf("%s %s ORDER BY %s LIMIT %d OFFSET %d", issueQuery, where, order, limit, offset), a...)
		var err error
		out.Items, err = pgx.AppendRows(out.Items, rows, c.scanIssue)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func loadIssue(ctx context.Context, q querier, c *caller, id int64) (issue, error) {
	var a args
	rows, _ := q.Query(ctx, issueQuery+"WHERE f.project_id IN ("+c.scope(&a, viewer, nil)+") AND f.id = "+a.add(id), a...)
	i, err := pgx.CollectExactlyOneRow(rows, c.scanIssue)
	if errors.Is(err, pgx.ErrNoRows) {
		err = errNotFound
	}
	return i, err
}

func (s *server) getFinding(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	out := struct {
		issue
		History []event `json:"history"`
	}{History: []event{}}
	ctx := r.Context()
	err = s.db.readTx(ctx, func(tx pgx.Tx) error {
		var err error
		if out.issue, err = loadIssue(ctx, tx, c, id); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, "SELECT at, actor, action, note FROM finding_events WHERE finding_id = $1 ORDER BY id DESC LIMIT 200", id)
		out.History, err = pgx.AppendRows(out.History, rows, pgx.RowToStructByPos[event])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// parseUntil accepts a timestamp, or a date that is valid until its end (UTC).
func parseUntil(v *string) (*time.Time, error) {
	if v == nil || *v == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, *v)
	if err != nil {
		if t, err = time.Parse(time.DateOnly, *v); err != nil {
			return nil, fail(http.StatusBadRequest, "until must be an RFC 3339 timestamp or null")
		}
		t = t.AddDate(0, 0, 1)
	}
	if !t.After(time.Now()) {
		return nil, fail(http.StatusBadRequest, "until must be in the future")
	}
	return &t, nil
}

func (s *server) triage(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Status, Reason string
		Until          *string
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if utf8.RuneCountInString(in.Reason) > 1000 {
		return fail(http.StatusBadRequest, "reason must not be longer than 1000 characters")
	}
	var until *time.Time
	switch in.Status {
	case statusIgnored:
		if in.Reason == "" {
			return fail(http.StatusBadRequest, "a reason is required to ignore a finding")
		}
		if until, err = parseUntil(in.Until); err != nil {
			return err
		}
	case statusOpen:
	default:
		return fail(http.StatusBadRequest, "status must be ignored or open")
	}

	ctx := r.Context()
	var out issue
	err = s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		if err := lockFinding(ctx, tx, c, id, member); err != nil {
			return err
		}
		if in.Status == statusIgnored {
			if err := requireFlag(ctx, tx, c.org, flagIgnoreIssues); err != nil {
				return err
			}
		}
		var status, by string
		var curUntil *time.Time
		err := tx.QueryRow(ctx, "SELECT status, ignored_by, ignore_until FROM findings WHERE id = $1 AND org_id = $2", id, c.org).
			Scan(&status, &by, &curUntil)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errNotFound
		case err != nil:
			return err
		case status == statusFixed:
			return fail(http.StatusConflict, "this finding is already fixed")
		case in.Status == statusOpen && status == statusIgnored && by == "policy" && (curUntil == nil || curUntil.After(time.Now())):
			return fail(http.StatusConflict, "this finding is ignored by the project's policy file; change it there")
		}
		if in.Status != statusOpen || status != statusOpen {
			action := "ignored"
			if in.Status == statusOpen {
				action = "reopened"
				_, err = tx.Exec(ctx, `UPDATE findings SET status = 'open', ignored_by = '', ignore_reason = '', ignore_until = NULL, closed_at = NULL,
					`+restartSLA+` WHERE id = $1 AND org_id = $2`, id, c.org)
			} else {
				_, err = tx.Exec(ctx, `UPDATE findings SET status = 'ignored', ignored_by = 'user', ignore_reason = $3, ignore_until = $4,
					closed_at = coalesce(closed_at, now()), `+restartSLA+` WHERE id = $1 AND org_id = $2`, id, c.org, in.Reason, until)
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "INSERT INTO finding_events (finding_id, actor, action, note) VALUES ($1, $2, $3, $4)", id, c.name, action, in.Reason); err != nil {
				return err
			}
			if err := audit(ctx, tx, c.org, c.name, "finding."+action, fmt.Sprintf("finding %d", id), in.Reason); err != nil {
				return err
			}
		}
		out, err = loadIssue(ctx, tx, c, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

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

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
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
	IgnoredBy   string     `json:"ignoredBy"` // user, policy, rule, or empty when it is not ignored
	Owner       *owner     `json:"owner"`
	Ticket      *ticket    `json:"ticket"`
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

const effectiveStatusF = "(CASE WHEN f.status = 'ignored' AND f.ignore_until IS NOT NULL AND f.ignore_until <= now() THEN 'open' ELSE f.status END)"

const issueQuery = `SELECT f.data, f.id, f.project_id, p.name,
		` + effectiveStatusF + `,
		f.first_seen, f.last_seen, f.fixed_at, f.ignore_reason, f.ignore_until, p.environment,
		` + dueF + `, coalesce(` + dueF + ` <= now(), false),
		f.ignored_by, u.id, coalesce(u.email, ''), CASE WHEN u.id IS NULL THEN false ELSE ` + userSees + ` END,
		t.id, coalesce(t.target, ''), coalesce(t.status, ''), coalesce(t.base, ''), coalesce(t.url, ''), coalesce(t.created_by, ''), coalesce(t.created_at, now())
	FROM findings f JOIN projects p ON p.id = f.project_id` + joinSettings + joinOwner + joinTicket

func (c *caller) scanIssue(row pgx.CollectableRow) (i issue, err error) {
	var reason, by string
	var ownerID, ticketID *int64
	var o owner
	var t ticket
	err = row.Scan(&i.Finding, &i.ID, &i.ProjectID, &i.ProjectName, &i.Status, &i.FirstSeen, &i.LastSeen, &i.FixedAt, &reason, &i.IgnoreUntil, &i.Environment, &i.DueAt, &i.Overdue,
		&by, &ownerID, &o.Email, &o.HasAccess,
		&ticketID, &t.Target, &t.Status, &t.base, &t.URL, &t.CreatedBy, &t.CreatedAt)
	if ticketID != nil {
		t.id, i.Ticket = *ticketID, &t
		if t.open() {
			t.LinkBase = t.base
		}
	}
	i.CanTriage = c.roleOn(i.ProjectName, i.Environment) >= member
	i.Ignored, i.IgnoreReason = i.Status == statusIgnored, ""
	if i.Ignored {
		i.IgnoreReason, i.IgnoredBy = reason, by
		if ownerID != nil {
			o.ID, i.Owner = *ownerID, &o
		}
	} else {
		i.IgnoreUntil = nil
	}
	return i, err
}

// keyStatus reads the filter for what the check of a leaked key found.
func (q *query) keyStatus() string {
	v := q.Get("key")
	if v != "" && v != keycheck.Active && v != keycheck.Refused {
		q.reject("key")
	}
	return v
}

// likePattern matches lower-case text that contains s literally.
func likePattern(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(strings.TrimSpace(s))) + "%"
}

// findings reads the filters and the order of a list of findings, for a query
// on findings f with joinSettings. needs are the flags that the filters depend on.
func (c *caller) findings(q *query, a *args) (where, order string, needs []flag) {
	// The organisation is implied by the scope; repeating it lets the indexes work.
	where = "WHERE f.project_id IN (" + c.scope(a, viewer, q.environment()) + ") AND f.org_id = " + a.add(c.org)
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
	if v := q.keyStatus(); v != "" {
		and("f.kind = 'secret' AND f.data->'keyCheck'->>'status' = %s", v)
	}
	if q.flag("kev") {
		where += " AND f.kev"
	}
	if q.flag("fixable") {
		where += " AND f.fixable"
	}
	if q.flag("overdue") {
		needs = append(needs, flagSLA)
		where += " AND " + dueF + " <= now()"
	}
	expiring, sort := q.expiring(), q.Get("sort")
	switch expiring {
	case 0:
	case neverExpires:
		where += " AND f.ignore_until IS NULL"
	default:
		and("f.ignore_until <= now() + make_interval(days => %s::int)", expiring)
	}
	if expiring != 0 && sort == "" {
		sort = "expiry"
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		and("f.search LIKE %s", likePattern(v))
	}
	var ok bool
	order, ok = map[string]string{
		"":         "f.score DESC, f.id DESC",
		"score":    "f.score DESC, f.id DESC",
		"severity": "f.severity_rank DESC, f.score DESC, f.id DESC",
		"newest":   "f.first_seen DESC, f.id DESC",
		"expiry":   "f.ignore_until NULLS LAST, f.score DESC, f.id DESC",
	}[sort]
	if !ok {
		q.reject("sort")
	}
	if sort == "expiry" && q.Get("status") != statusIgnored {
		q.reject("sort")
	}
	if expiring != 0 || sort == "expiry" {
		needs = append(needs, flagRiskOwner)
	}
	return where, order, needs
}

func requireFlags(ctx context.Context, q querier, org int64, flags []flag) error {
	for _, f := range flags {
		if err := requireFlag(ctx, q, org, f); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) listFindings(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	var a args
	where, order, needs := c.findings(q, &a)
	limit, offset := q.limit(), q.int("offset", 0)
	if q.err != nil {
		return q.err
	}

	ctx, out := r.Context(), page[issue]{Items: []issue{}}
	err := s.db.readTx(ctx, func(tx pgx.Tx) error {
		if err := requireFlags(ctx, tx, c.org, needs); err != nil {
			return err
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
		TicketTargets []string    `json:"ticketTargets"`
		Suggestion    *suggestion `json:"suggestion"`
		CanSuggest    bool        `json:"canSuggest"`
		History       []event     `json:"history"`
	}{History: []event{}}
	ctx := r.Context()
	err = s.db.readTx(ctx, func(tx pgx.Tx) error {
		var err error
		if out.issue, err = loadIssue(ctx, tx, c, id); err != nil {
			return err
		}
		if out.TicketTargets, err = s.ticketTargets(ctx, tx, c, &out.issue); err != nil {
			return err
		}
		if out.Suggestion, out.CanSuggest, err = s.suggestionFor(ctx, tx, c, &out.issue); err != nil {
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
		Owner          *int64
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if utf8.RuneCountInString(in.Reason) > 1000 {
		return fail(http.StatusBadRequest, "reason must not be longer than 1000 characters")
	}
	if in.Owner != nil && (*in.Owner < 1 || in.Status != statusIgnored) {
		return fail(http.StatusBadRequest, "owner must be the id of a user, and only comes with the status ignored")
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
		owned := false // whether to store an owner
		if in.Status == statusIgnored {
			o, err := loadSettings(ctx, tx, c.org)
			if err != nil {
				return err
			}
			owned = o.features[flagRiskOwner]
			if !o.features[flagIgnoreIssues] || in.Owner != nil && !owned {
				return errFeatureOff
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
		case status == statusIgnored && by == "policy" && (curUntil == nil || curUntil.After(time.Now())):
			return fail(http.StatusConflict, "this finding is ignored by the project's policy file; change it there")
		}
		if in.Status != statusOpen || status != statusOpen {
			action, note := "ignored", in.Reason
			if in.Status == statusOpen {
				action = "reopened"
				_, err = tx.Exec(ctx, `UPDATE findings SET status = 'open', ignored_by = '', ignore_owner = NULL, ignore_reason = '', ignore_until = NULL, rule_id = NULL, rule_done = true, closed_at = NULL,
					`+restartSLA+` WHERE id = $1 AND org_id = $2`, id, c.org)
			} else {
				var owner *int64
				if owned {
					owner = &c.user
					if in.Owner != nil {
						owner = in.Owner
					}
					email, err := ownerEmail(ctx, tx, id, *owner)
					if err != nil {
						return err
					}
					note += " (owner: " + email + ")"
				}
				_, err = tx.Exec(ctx, `UPDATE findings SET status = 'ignored', ignored_by = 'user', ignore_owner = $5, ignore_reason = $3, ignore_until = $4, rule_id = NULL, rule_done = true,
					closed_at = coalesce(closed_at, now()), `+restartSLA+` WHERE id = $1 AND org_id = $2`, id, c.org, in.Reason, until, owner)
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "INSERT INTO finding_events (finding_id, actor, action, note) VALUES ($1, $2, $3, $4)", id, c.name, action, note); err != nil {
				return err
			}
			if err := audit(ctx, tx, c.org, c.name, "finding."+action, fmt.Sprintf("finding %d", id), note); err != nil {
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

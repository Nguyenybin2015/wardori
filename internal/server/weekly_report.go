package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	defaultReportDay  = 1 // as in 014_weekly_report.sql
	defaultReportHour = 8
	maxReportProjects = 500
)

var errNoReportWebhook = fail(http.StatusConflict, "the weekly report needs WARDORI_SLACK_WEBHOOK to be set on the server")

// reportCounts are findings that are open now, or became known or were fixed in the period.
type reportCounts struct{ open, fresh, fixed int }

func (n *reportCounts) add(m reportCounts) {
	n.open, n.fresh, n.fixed = n.open+m.open, n.fresh+m.fresh, n.fixed+m.fixed
}

type reportNumbers struct {
	severity                  map[string]reportCounts
	total                     reportCounts
	overdue, kev, workingKeys int
	projects, stale           int
	fixSeconds                float64 // of all that were fixed in the period
}

// inPeriod is an SQL condition for a time in the days before end, two parameters.
func inPeriod(column, days, end string) string {
	return fmt.Sprintf("(%[1]s > %[3]s::timestamptz - make_interval(hours => 24 * %[2]s::int) AND %[1]s <= %[3]s::timestamptz)", column, days, end)
}

// loadReport counts what is in the projects of the subquery scope, which uses a.
func loadReport(ctx context.Context, tx pgx.Tx, scope string, a args, days int, end time.Time) (n reportNumbers, err error) {
	if err = tx.QueryRow(ctx, "SELECT count(*), count(*) FILTER (WHERE "+staleP+") FROM projects p"+lastDone+"WHERE p.id IN ("+scope+")", a...).
		Scan(&n.projects, &n.stale); err != nil {
		return n, err
	}
	d, e := a.add(days), a.add(end)
	fixed := "f.status = 'fixed' AND " + inPeriod("f.fixed_at", d, e)
	rows, _ := tx.Query(ctx, `SELECT f.severity, count(*) FILTER (WHERE `+effectiveOpenF+`), count(*) FILTER (WHERE `+inPeriod("f.first_seen", d, e)+`),
			count(*) FILTER (WHERE `+fixed+`), count(*) FILTER (WHERE `+dueF+` <= now()), count(*) FILTER (WHERE f.kev AND `+effectiveOpenF+`),
			count(*) FILTER (WHERE f.kind = 'secret' AND `+effectiveOpenF+` AND f.data->'keyCheck'->>'status' = 'active'),
			coalesce(sum(extract(epoch FROM f.fixed_at - f.first_seen)) FILTER (WHERE `+fixed+`), 0)::float8
		FROM findings f`+joinSettings+`WHERE f.project_id IN (`+scope+`) GROUP BY f.severity`, a...)
	n.severity = map[string]reportCounts{}
	var severity string
	var c reportCounts
	var overdue, kev, keys int
	var seconds float64
	_, err = pgx.ForEachRow(rows, []any{&severity, &c.open, &c.fresh, &c.fixed, &overdue, &kev, &keys, &seconds}, func() error {
		n.severity[severity] = c
		n.total.add(c)
		n.overdue, n.kev, n.workingKeys, n.fixSeconds = n.overdue+overdue, n.kev+kev, n.workingKeys+keys, n.fixSeconds+seconds
		return nil
	})
	return n, err
}

// ---- the weekly message

func (s *server) reportText(n reportNumbers) string {
	of := func(n int, one, more string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.Itoa(n) + " " + more
	}
	lines := []string{
		fmt.Sprintf("Wardori weekly report: %s (%d critical, %d high).", of(n.total.open, "open issue", "open issues"), n.severity["critical"].open, n.severity["high"].open),
		fmt.Sprintf("Last 7 days: %d new, %d fixed.", n.total.fresh, n.total.fixed),
	}
	for _, l := range []struct {
		n         int
		one, more string
	}{
		{n.overdue, "past its fix deadline.", "past their fix deadline."},
		{n.kev, "known to be exploited.", "known to be exploited."},
		{n.workingKeys, "leaked key still works.", "leaked keys still work."},
		{n.stale, "project without a recent scan.", "projects without a recent scan."},
	} {
		if l.n > 0 {
			lines = append(lines, of(l.n, l.one, l.more))
		}
	}
	return strings.Join(append(lines, s.cfg.PublicURL+"/"), "\n")
}

// claimReport works like claimOverdue. The slot is the last time that matches the
// schedule. A retry planned before it belongs to an earlier slot.
const claimReport = `WITH due AS MATERIALIZED (
		SELECT o.org_id, x.slot FROM org_settings o
			CROSS JOIN LATERAL (SELECT date_trunc('week', now() AT TIME ZONE 'utc') + make_interval(days => o.report_day - 1, hours => o.report_hour) AS at) w
			CROSS JOIN LATERAL (SELECT (CASE WHEN w.at > now() AT TIME ZONE 'utc' THEN w.at - interval '7 days' ELSE w.at END) AT TIME ZONE 'utc' AS slot) x
		WHERE o.flags->>'` + string(flagWeeklyReport) + `' = 'true' AND x.slot > now() - interval '24 hours'
			AND (o.report_after IS NULL OR x.slot > o.report_after)
			AND (o.report_retry_at IS NULL OR o.report_retry_at <= now())
			AND (o.report_retry_at IS NULL OR o.report_retry_at <= x.slot OR o.report_tries < 3)
		ORDER BY o.org_id LIMIT 1 FOR UPDATE OF o SKIP LOCKED
	)
	UPDATE org_settings SET report_retry_at = now() + interval '1 hour',
		report_tries = CASE WHEN report_retry_at > due.slot THEN report_tries + 1 ELSE 1 END
	FROM due WHERE org_settings.org_id = due.org_id
	RETURNING org_settings.org_id, due.slot`

// sendWeeklyReports tells Slack once a week how each organisation is doing. Like
// notifySlack it sends only counts and a link. Quiet weeks are sent too:
// silence would look the same as a report that is broken.
func (s *server) sendWeeklyReports(ctx context.Context) error {
	if s.cfg.SlackWebhook == "" {
		return nil
	}
	for {
		var org int64
		var slot time.Time
		var n reportNumbers
		err := s.db.tx(ctx, func(tx pgx.Tx) (err error) {
			if err = tx.QueryRow(ctx, claimReport).Scan(&org, &slot); err != nil {
				return err
			}
			n, err = loadOrgReport(ctx, tx, org, slot)
			return err
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if n.projects > 0 {
			// All organisations share the webhook, so the others wait for the next round too.
			if err := postSlack(s.cfg.SlackWebhook, s.reportText(n)); err != nil {
				return fmt.Errorf("slack: %w", err)
			}
		}
		if err := s.markReportSent(ctx, org, slot); err != nil {
			return err
		}
	}
}

func loadOrgReport(ctx context.Context, tx pgx.Tx, org int64, end time.Time) (reportNumbers, error) {
	return loadReport(ctx, tx, "SELECT id FROM projects WHERE org_id = $1", args{org}, 7, end)
}

func (s *server) markReportSent(ctx context.Context, org int64, slot time.Time) error {
	// The server may be stopping, but the message is out.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	_, err := s.db.exec(ctx, "UPDATE org_settings SET report_after = greatest(report_after, $2) WHERE org_id = $1", org, slot)
	return err
}

type reportSchedule struct {
	Day  int `json:"day"` // 1 is Monday
	Hour int `json:"hour"`
}

func (r reportSchedule) String() string {
	return fmt.Sprintf("%s %02d:00 UTC", time.Weekday(r.Day%7), r.Hour)
}

func (s *server) getReportSchedule(w http.ResponseWriter, r *http.Request, c *caller) error {
	o, err := s.settings(r.Context(), c.org)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, o.report)
}

func (s *server) putReportSchedule(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in map[string]*int
	if err := decode(w, r, &in); err != nil {
		return err
	}
	day, hour := in["day"], in["hour"]
	if len(in) != 2 || day == nil || hour == nil || *day < 1 || *day > 7 || *hour < 0 || *hour > 23 {
		return fail(http.StatusBadRequest, "send only day, from 1 (Monday) to 7, and hour, from 0 to 23")
	}
	o, err := s.changeSettings(r.Context(), c, "report.update", func(o *orgSettings) (string, error) {
		old := o.report
		if o.report = (reportSchedule{*day, *hour}); o.report == old {
			return "", nil
		}
		return fmt.Sprintf("%s -> %s", old, o.report), nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, o.report)
}

// testReport sends the message now, and leaves the schedule alone.
func (s *server) testReport(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	o, err := s.settings(ctx, c.org)
	switch {
	case err != nil:
		return err
	case !o.features[flagWeeklyReport]:
		return errFeatureOff
	case s.cfg.SlackWebhook == "":
		return errNoReportWebhook
	case !s.logins.allow(fmt.Sprintf("report %d", c.org), 5):
		return fail(http.StatusTooManyRequests, "too many test messages, try again later")
	}
	var n reportNumbers
	err = s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		var now time.Time
		if err := tx.QueryRow(ctx, "SELECT now()").Scan(&now); err != nil {
			return err
		}
		if n, err = loadOrgReport(ctx, tx, c.org, now); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "report.test", "", "")
	})
	if err != nil {
		return err
	}
	if err := postSlack(s.cfg.SlackWebhook, s.reportText(n)); err != nil {
		s.log.Error("slack notification failed", "err", err)
		return fail(http.StatusBadGateway, "Slack did not accept the message")
	}
	return noContent(w, nil)
}

// ---- the summary file

type reportProject struct {
	name, env                   string
	critical, high, medium, low int
	fresh, fixed                int
	scanned                     *time.Time
	stale                       bool
}

func (s *server) downloadReport(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	days := q.int("days", 30)
	if days != 7 && days != 30 && days != 90 {
		q.reject("days")
	}
	env := q.environment()
	var a args
	scope := c.scope(&a, viewer, env)
	if q.err != nil {
		return q.err
	}
	ctx := r.Context()
	var now time.Time
	var n reportNumbers
	var o orgSettings
	var projects []reportProject
	err := s.db.readTx(ctx, func(tx pgx.Tx) (err error) {
		if o, err = loadSettings(ctx, tx, c.org); err != nil {
			return err
		}
		if !o.features[flagExport] {
			return errFeatureOff
		}
		if err = tx.QueryRow(ctx, "SELECT now()").Scan(&now); err != nil {
			return err
		}
		if n, err = loadReport(ctx, tx, scope, a, days, now); err != nil {
			return err
		}
		b := append(args{}, a...)
		d, e := b.add(days), b.add(now)
		open := func(severity string) string {
			return "count(*) FILTER (WHERE f.severity = '" + severity + "' AND " + effectiveOpenF + ") AS " + severity
		}
		rows, _ := tx.Query(ctx, `SELECT p.name, p.environment, coalesce(f.critical, 0), coalesce(f.high, 0), coalesce(f.medium, 0), coalesce(f.low, 0),
				coalesce(f.fresh, 0), coalesce(f.fixed, 0), done.finished_at, `+staleP+`
			FROM projects p`+lastDone+`LEFT JOIN (
				SELECT f.project_id, `+open("critical")+`, `+open("high")+`, `+open("medium")+`, `+open("low")+`,
					count(*) FILTER (WHERE `+inPeriod("f.first_seen", d, e)+`) AS fresh,
					count(*) FILTER (WHERE f.status = 'fixed' AND `+inPeriod("f.fixed_at", d, e)+`) AS fixed
				FROM findings f WHERE f.project_id IN (`+scope+`) GROUP BY f.project_id
			) f ON f.project_id = p.id
			WHERE p.id IN (`+scope+`) ORDER BY 3 DESC, 4 DESC, 5 DESC, 6 DESC, p.name, p.id LIMIT `+strconv.Itoa(maxReportProjects), b...)
		projects = nil
		var p reportProject
		_, err = pgx.ForEachRow(rows, []any{&p.name, &p.env, &p.critical, &p.high, &p.medium, &p.low, &p.fresh, &p.fixed, &p.scanned, &p.stale}, func() error {
			projects = append(projects, p)
			return nil
		})
		return err
	})
	if err != nil {
		return err
	}
	now = now.UTC()
	out := reportHTML(n, projects, o.features, days, env, now)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="wardori-report-%s.html"`, now.Format(time.DateOnly)))
	h.Set("Content-Length", strconv.Itoa(len(out)))
	_, err = w.Write(out)
	return err
}

const reportStyle = `h2 { font-size: 16px; margin: 28px 0 4px; }
table.small { width: auto; min-width: 360px; }
.n { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
.date { white-space: nowrap; }
.total td { font-weight: 600; }
.stale { color: #a5002b; font-weight: 600; }
`

func reportHTML(n reportNumbers, projects []reportProject, on features, days int, env *string, now time.Time) []byte {
	var b bytes.Buffer
	b.WriteString(htmlStart("Wardori report", reportStyle))
	fmt.Fprintf(&b, "<h1>Wardori report</h1>\n<p>The %d days up to %s UTC, the time of this export.", days, now.Format("2006-01-02 15:04"))
	if env != nil {
		name := *env
		if name == "" {
			name = "none"
		}
		b.WriteString(" Only projects with this environment: " + html.EscapeString(name) + ".")
	}
	b.WriteString("</p>\n<h2>Issues</h2>\n<table class=\"small\">\n<thead><tr><th>Severity</th><th class=\"n\">Open now</th><th class=\"n\">New</th><th class=\"n\">Fixed</th></tr></thead>\n<tbody>\n")
	row := func(class, label string, c reportCounts) {
		fmt.Fprintf(&b, `<tr class="%s"><td>%s</td><td class="n">%d</td><td class="n">%d</td><td class="n">%d</td></tr>`+"\n", class, label, c.open, c.fresh, c.fixed)
	}
	for _, s := range [][2]string{{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"}, {"unknown", "Unknown"}} {
		row("", s[1], n.severity[s[0]])
	}
	row("total", "Total", n.total)
	b.WriteString("</tbody>\n</table>\n<h2>Other numbers</h2>\n<table class=\"small\">\n<tbody>\n")
	other := func(label, value string) {
		fmt.Fprintf(&b, `<tr><td>%s</td><td class="n">%s</td></tr>`+"\n", label, value)
	}
	if on[flagSLA] {
		other("Open issues past their fix deadline", strconv.Itoa(n.overdue))
	}
	other("Open issues known to be exploited", strconv.Itoa(n.kev))
	other("Leaked keys that still work", strconv.Itoa(n.workingKeys))
	if on[flagTrends] && n.total.fixed > 0 {
		average := n.fixSeconds / float64(n.total.fixed) / 86400
		other("Average days to fix, for issues fixed in this period", strconv.FormatFloat(math.Round(average*10)/10, 'f', -1, 64))
	}
	other("Projects", strconv.Itoa(n.projects))
	if on[flagStaleProjects] {
		other("Projects not scanned lately", strconv.Itoa(n.stale))
	}
	b.WriteString("</tbody>\n</table>\n<h2>Projects</h2>\n<table>\n<thead><tr><th>Project</th><th>Environment</th>")
	for _, l := range []string{"Critical", "High", "Medium", "Low", "New", "Fixed"} {
		fmt.Fprintf(&b, `<th class="n">%s</th>`, l)
	}
	b.WriteString("<th>Last scan</th></tr></thead>\n<tbody>\n")
	for _, p := range projects {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td>", html.EscapeString(p.name), html.EscapeString(p.env))
		for _, v := range []int{p.critical, p.high, p.medium, p.low, p.fresh, p.fixed} {
			fmt.Fprintf(&b, `<td class="n">%d</td>`, v)
		}
		scanned := "Never"
		if p.scanned != nil {
			scanned = p.scanned.UTC().Format(time.DateOnly)
		}
		if p.stale {
			scanned += ` <span class="stale">Not scanned lately</span>`
		}
		b.WriteString(`<td class="date">` + scanned + "</td></tr>\n")
	}
	b.WriteString("</tbody>\n</table>\n")
	switch more := n.projects - len(projects); {
	case more == 1:
		b.WriteString("<p>and 1 more project</p>\n")
	case more > 1:
		fmt.Fprintf(&b, "<p>and %d more projects</p>\n", more)
	}
	b.WriteString("</body>\n</html>\n")
	return b.Bytes()
}

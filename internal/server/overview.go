package server

import (
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"
)

type trendPoint struct {
	Date     string `json:"date"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
}

type overview struct {
	Projects     int            `json:"projects"`
	Stale        int            `json:"staleProjects"`
	Open         counts         `json:"open"`
	ByKind       map[string]int `json:"byKind"`
	KEV          int            `json:"kev"`
	Fixable      int            `json:"fixable"`
	FixedLast30d int            `json:"fixedLast30d"`
	MTTRDays     *float64       `json:"mttrDays"` // findings fixed in the last 90 days
	Trend        []trendPoint   `json:"trend"`
	TopProjects  []project      `json:"topProjects"`
}

const effectiveClosed = "(CASE WHEN status = 'ignored' AND ignore_until IS NOT NULL AND ignore_until <= now() THEN NULL ELSE closed_at END)"

// Every finding adds one on the day it was first seen and takes one away on the
// day it was closed, so one pass and a running sum give the daily open counts.
const trendQuery = `WITH days AS (
		SELECT generate_series(current_date - 29, current_date, interval '1 day')::date AS day
	), changes AS (
		SELECT greatest(first_seen::date, current_date - 29) AS day, severity, 1 AS n FROM findings
			WHERE project_id IN (%[1]s) AND (` + effectiveClosed + ` IS NULL OR ` + effectiveClosed + ` >= current_date - 29)
		UNION ALL
		SELECT ` + effectiveClosed + `::date, severity, -1 FROM findings WHERE project_id IN (%[1]s) AND ` + effectiveClosed + ` >= current_date - 29
	), daily AS (
		SELECT day, sum(n) FILTER (WHERE severity = 'critical') AS c, sum(n) FILTER (WHERE severity = 'high') AS h,
			sum(n) FILTER (WHERE severity = 'medium') AS m, sum(n) FILTER (WHERE severity = 'low') AS l
		FROM changes GROUP BY day
	)
	SELECT to_char(day, 'YYYY-MM-DD'), coalesce(sum(c) OVER w, 0)::int, coalesce(sum(h) OVER w, 0)::int,
		coalesce(sum(m) OVER w, 0)::int, coalesce(sum(l) OVER w, 0)::int
	FROM days LEFT JOIN daily USING (day) WINDOW w AS (ORDER BY day) ORDER BY day`

func (s *server) overview(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	var a args
	scope := c.scope(&a, viewer, q.environment()) // every number below is limited to these projects
	if q.err != nil {
		return q.err
	}
	ctx := r.Context()
	out := overview{ByKind: map[string]int{}, Trend: []trendPoint{}}
	for k := range kinds {
		out.ByKind[k] = 0
	}
	err := s.db.readTx(ctx, func(tx pgx.Tx) error {
		o, err := loadSettings(ctx, tx, c.org)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM (`+scope+`) p), `+severityCounts+`,
				count(*) FILTER (WHERE kev), count(*) FILTER (WHERE fixable)
			FROM findings WHERE project_id IN (`+scope+`) AND `+effectiveOpen, a...).
			Scan(&out.Projects, &out.Open.Critical, &out.Open.High, &out.Open.Medium, &out.Open.Low, &out.Open.Unknown, &out.KEV, &out.Fixable)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, "SELECT count(*) FROM projects p"+lastDone+"WHERE p.id IN ("+scope+") AND "+staleP, a...).Scan(&out.Stale); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE fixed_at > now() - interval '30 days'),
				(avg(extract(epoch FROM fixed_at - first_seen)) / 86400)::float8
			FROM findings WHERE project_id IN (`+scope+`) AND status = 'fixed' AND fixed_at > now() - interval '90 days'`, a...).
			Scan(&out.FixedLast30d, &out.MTTRDays)
		if err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, "SELECT kind, count(*) FROM findings WHERE project_id IN ("+scope+") AND "+effectiveOpen+" GROUP BY kind", a...)
		var kind string
		var n int
		if _, err = pgx.ForEachRow(rows, []any{&kind, &n}, func() error { out.ByKind[kind] = n; return nil }); err != nil {
			return err
		}
		if o.features[flagTrends] {
			rows, _ = tx.Query(ctx, fmt.Sprintf(trendQuery, scope), a...)
			if out.Trend, err = pgx.AppendRows(out.Trend, rows, pgx.RowToStructByPos[trendPoint]); err != nil {
				return err
			}
		} else {
			out.Trend, out.MTTRDays = nil, nil
		}
		out.TopProjects, err = s.queryProjects(ctx, tx, c, scope, "ORDER BY f.score DESC, f.critical DESC, f.high DESC, p.name, p.id LIMIT 5", a)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

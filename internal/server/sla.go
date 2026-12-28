package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// slaDays are the days to fix a finding, by severity; nil means no deadline.
type slaDays struct {
	Critical *int `json:"critical"`
	High     *int `json:"high"`
	Medium   *int `json:"medium"`
	Low      *int `json:"low"`
}

func (s *server) getSLA(w http.ResponseWriter, r *http.Request, c *caller) error {
	o, err := s.settings(r.Context(), c.org)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, o.days)
}

func (s *server) putSLA(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in map[string]*int
	if err := decode(w, r, &in); err != nil {
		return err
	}
	for _, name := range []string{"critical", "high", "medium", "low"} {
		if n, ok := in[name]; !ok || n != nil && (*n < 1 || *n > 3650) {
			return fail(http.StatusBadRequest, "%s must be 1 to 3650 days, or null for no deadline", name)
		}
	}
	if len(in) != 4 {
		return fail(http.StatusBadRequest, "only critical, high, medium and low have a deadline")
	}
	o, err := s.changeSettings(r.Context(), c, "sla.update", func(o *orgSettings) (string, error) {
		old := o.days
		o.days = slaDays{in["critical"], in["high"], in["medium"], in["low"]}
		var changes []string
		for _, d := range []struct {
			name     string
			old, now *int
		}{{"critical", old.Critical, o.days.Critical}, {"high", old.High, o.days.High}, {"medium", old.Medium, o.days.Medium}, {"low", old.Low, o.days.Low}} {
			if a, b := daysText(d.old), daysText(d.now); a != b {
				changes = append(changes, fmt.Sprintf("%s: %s -> %s", d.name, a, b))
			}
		}
		return strings.Join(changes, ", "), nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, o.days)
}

func daysText(n *int) string {
	if n == nil {
		return "none"
	}
	return strconv.Itoa(*n)
}

// restartSLA sets the start of the time to fix, in an UPDATE of findings: a
// policy's ignore that ran out starts it, a user's does not.
const (
	policyEnded = "findings.status = 'ignored' AND findings.ignored_by = 'policy' AND findings.ignore_until <= now()"
	restartSLA  = "sla_start = CASE WHEN " + policyEnded + " THEN findings.ignore_until ELSE findings.sla_start END, " +
		"overdue_notified_at = CASE WHEN " + policyEnded + " THEN NULL ELSE findings.overdue_notified_at END"
)

// joinSettings and dueF give the deadline of finding f, NULL when it has none.
// An organisation without settings has the feature off.
const (
	joinSettings = " LEFT JOIN org_settings o ON o.org_id = f.org_id "
	dueF         = "(CASE WHEN o.sla AND " + effectiveOpenF + " THEN CASE WHEN f.status = 'ignored' AND f.ignored_by = 'policy' THEN f.ignore_until ELSE f.sla_start END + make_interval(hours => 24 * " +
		"CASE f.severity WHEN 'critical' THEN o.sla_critical WHEN 'high' THEN o.sla_high WHEN 'medium' THEN o.sla_medium WHEN 'low' THEN o.sla_low END) END)"
)

// Claiming plans the next try first, so that servers do not send twice and a
// server that dies while sending does not lose the day.
const claimOverdue = `UPDATE org_settings SET overdue_day = (now() AT TIME ZONE 'utc')::date, overdue_retry_at = now() + interval '1 hour',
		overdue_tries = CASE WHEN overdue_day = (now() AT TIME ZONE 'utc')::date THEN overdue_tries + 1 ELSE 1 END
	WHERE org_id = (
		SELECT o.org_id FROM org_settings o WHERE o.sla AND o.sla_slack
			AND (o.overdue_sent_at IS NULL OR (o.overdue_sent_at AT TIME ZONE 'utc')::date < (now() AT TIME ZONE 'utc')::date)
			AND (o.overdue_retry_at IS NULL OR o.overdue_retry_at <= now())
			AND (o.overdue_day IS DISTINCT FROM (now() AT TIME ZONE 'utc')::date OR o.overdue_tries < 3)
			AND EXISTS (SELECT 1 FROM findings f WHERE f.org_id = o.org_id AND f.overdue_notified_at IS NULL AND ` + dueF + ` <= now())
		ORDER BY o.org_id LIMIT 1 FOR UPDATE OF o SKIP LOCKED)
	RETURNING org_id, now()`

// notifyOverdue tells Slack once a day and organisation how many findings
// passed their deadline since the last message. Like notifySlack it sends only
// counts and a link.
func (s *server) notifyOverdue(ctx context.Context) error {
	if s.cfg.SlackWebhook == "" {
		return nil
	}
	for {
		var org int64
		var at time.Time
		var n counts
		err := s.db.tx(ctx, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, claimOverdue).Scan(&org, &at); err != nil {
				return err
			}
			return tx.QueryRow(ctx, "SELECT "+severityCounts+" FROM findings f"+joinSettings+
				"WHERE f.org_id = $1 AND f.overdue_notified_at IS NULL AND "+dueF+" <= $2", org, at).
				Scan(&n.Critical, &n.High, &n.Medium, &n.Low, &n.Unknown)
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		text := fmt.Sprintf("Wardori: %d more findings are past their fix deadline (%d critical, %d high, %d medium, %d low). %s/issues?overdue=1",
			n.Critical+n.High+n.Medium+n.Low, n.Critical, n.High, n.Medium, n.Low, s.cfg.PublicURL)
		// All organisations share the webhook, so the others wait for the next round too.
		if err := postSlack(s.cfg.SlackWebhook, text); err != nil {
			return fmt.Errorf("slack: %w", err)
		}
		if err := s.markOverdueSent(ctx, org, at); err != nil {
			return err
		}
	}
}

func (s *server) markOverdueSent(ctx context.Context, org int64, at time.Time) error {
	// The server may be stopping, but the message is out.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	// On its own: whatever happens to the marks, it is not sent twice.
	if _, err := s.db.exec(ctx, "UPDATE org_settings SET overdue_sent_at = now() WHERE org_id = $1", org); err != nil {
		return err
	}
	return s.applyTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `WITH told AS (
				SELECT f.id FROM findings f`+joinSettings+`WHERE f.org_id = $1 AND f.overdue_notified_at IS NULL AND `+dueF+` <= $2
				ORDER BY f.id FOR UPDATE OF f
			) UPDATE findings SET overdue_notified_at = now() FROM told WHERE findings.id = told.id`, org, at)
		return err
	})
}

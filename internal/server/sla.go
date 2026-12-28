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

var errFeatureOff = fail(http.StatusConflict, "this feature is turned off")

// features are what an organisation can switch on and off.
type features struct {
	SLA      bool `json:"sla"`
	SLASlack bool `json:"slaSlack"`
}

// slaDays are the days to fix a finding, by severity; nil means no deadline.
type slaDays struct {
	Critical *int `json:"critical"`
	High     *int `json:"high"`
	Medium   *int `json:"medium"`
	Low      *int `json:"low"`
}

type orgSettings struct {
	features
	days slaDays
}

func loadSettings(ctx context.Context, q querier, org int64) (o orgSettings, err error) {
	err = q.QueryRow(ctx, "SELECT sla, sla_slack, sla_critical, sla_high, sla_medium, sla_low FROM org_settings WHERE org_id = $1", org).
		Scan(&o.SLA, &o.SLASlack, &o.days.Critical, &o.days.High, &o.days.Medium, &o.days.Low)
	if errors.Is(err, pgx.ErrNoRows) {
		return orgSettings{days: slaDays{new(7), new(30), new(90), new(180)}}, nil
	}
	return o, err
}

func (s *server) settings(ctx context.Context, org int64) (o orgSettings, err error) {
	err = s.db.conn(ctx, func(db *pgx.Conn) error {
		o, err = loadSettings(ctx, db, org)
		return err
	})
	return o, err
}

// changeSettings lets an administrator change the settings. change returns
// what to write to the audit log; nothing is stored when that is empty.
func (s *server) changeSettings(ctx context.Context, c *caller, action string, change func(*orgSettings) (string, error)) (o orgSettings, err error) {
	err = s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		if o, err = loadSettings(ctx, tx, c.org); err != nil {
			return err
		}
		detail, err := change(&o)
		if err != nil || detail == "" {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO org_settings (org_id, sla, sla_slack, sla_critical, sla_high, sla_medium, sla_low)
			VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (org_id) DO UPDATE SET sla = excluded.sla, sla_slack = excluded.sla_slack,
				sla_critical = excluded.sla_critical, sla_high = excluded.sla_high, sla_medium = excluded.sla_medium, sla_low = excluded.sla_low`,
			c.org, o.SLA, o.SLASlack, o.days.Critical, o.days.High, o.days.Medium, o.days.Low); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, action, "", detail)
	})
	return o, err
}

type featureSettings struct {
	features
	SlackConfigured bool `json:"slackConfigured"`
}

func (s *server) getFeatures(w http.ResponseWriter, r *http.Request, c *caller) error {
	o, err := s.settings(r.Context(), c.org)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, featureSettings{o.features, s.cfg.SlackWebhook != ""})
}

func (s *server) patchFeatures(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in map[string]*bool
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if len(in) == 0 {
		return fail(http.StatusBadRequest, "name at least one feature")
	}
	for name, on := range in {
		if name != "sla" && name != "slaSlack" {
			return fail(http.StatusBadRequest, "unknown feature")
		}
		if on == nil {
			return fail(http.StatusBadRequest, "a feature must be true or false")
		}
	}
	o, err := s.changeSettings(r.Context(), c, "features.update", func(o *orgSettings) (string, error) {
		old := o.features
		if on := in["sla"]; on != nil {
			o.SLA = *on
		}
		if on := in["slaSlack"]; on != nil {
			o.SLASlack = *on
		} else if !o.SLA {
			o.SLASlack = false
		}
		switch {
		case o.SLASlack && !o.SLA:
			return "", fail(http.StatusConflict, "the Slack message needs fix deadlines to be on")
		case o.SLASlack && !old.SLASlack && s.cfg.SlackWebhook == "":
			return "", fail(http.StatusConflict, "the Slack message needs WARDORI_SLACK_WEBHOOK to be set on the server")
		}
		var changes []string
		for _, f := range []struct {
			name     string
			old, now bool
		}{{"sla", old.SLA, o.SLA}, {"slaSlack", old.SLASlack, o.SLASlack}} {
			if f.old != f.now {
				changes = append(changes, fmt.Sprintf("%s: %t -> %t", f.name, f.old, f.now))
			}
		}
		return strings.Join(changes, ", "), nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, featureSettings{o.features, s.cfg.SlackWebhook != ""})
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

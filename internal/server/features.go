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

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

var errFeatureOff = fail(http.StatusConflict, "this feature is turned off")

// flag is the name of a feature that an organisation can turn on and off.
type flag string

const (
	flagSLA              flag = "sla"
	flagSLASlack         flag = "slaSlack"
	flagManualScan       flag = "manualScan"
	flagScheduledScan    flag = "scheduledScan"
	flagWebhookScan      flag = "webhookScan"
	flagReportUpload     flag = "reportUpload"
	flagScanDependencies flag = "scanDependencies"
	flagScanCode         flag = "scanCode"
	flagScanSecrets      flag = "scanSecrets"
	flagScanHistory      flag = "scanSecretHistory"
	flagCheckKeys        flag = "checkKeys"
	flagScanConfig       flag = "scanConfig"
	flagScanLicenses     flag = "scanLicenses"
	flagIgnoreIssues     flag = "ignoreIssues"
	flagAIExport         flag = "aiExport"
	flagPackages         flag = "packages"
	flagTrends           flag = "trends"
	flagSlackNew         flag = "slackNew"
	flagRiskOwner        flag = "riskOwner"
	flagExport           flag = "export"
	flagTickets          flag = "tickets"
	flagStaleProjects    flag = "staleProjects"
	flagUpgrades         flag = "upgrades"
	flagWeeklyReport     flag = "weeklyReport"
	flagAutomation       flag = "automation"
	flagAITriage         flag = "aiTriage"
)

// flagDefaults has every flag, with its value until an administrator changes it.
var flagDefaults = features{
	flagSLA: false, flagSLASlack: false, flagTickets: false, flagScanHistory: false, flagCheckKeys: false, flagWeeklyReport: false, flagAutomation: false, flagAITriage: false,
	flagManualScan: true, flagScheduledScan: true, flagWebhookScan: true, flagReportUpload: true,
	flagScanDependencies: true, flagScanCode: true, flagScanSecrets: true, flagScanConfig: true, flagScanLicenses: true,
	flagIgnoreIssues: true, flagAIExport: true, flagPackages: true, flagTrends: true, flagSlackNew: true, flagRiskOwner: true, flagExport: true,
	flagStaleProjects: true, flagUpgrades: true,
}

// scanFlags are the kinds that scans on the server look for.
var scanFlags = []struct {
	flag flag
	kind model.Kind
}{
	{flagScanDependencies, model.KindSCA}, {flagScanCode, model.KindCode}, {flagScanSecrets, model.KindSecret},
	{flagScanConfig, model.KindIaC}, {flagScanLicenses, model.KindLicense},
}

type features map[flag]bool

// skippedKinds are the kinds that scans on the server leave out.
func (f features) skippedKinds() (kinds []model.Kind) {
	for _, s := range scanFlags {
		if !f[s.flag] {
			kinds = append(kinds, s.kind)
		}
	}
	return kinds
}

// notTurnedOff is an SQL condition on project p, for a flag that is on by default.
func notTurnedOff(f flag) string {
	return "NOT EXISTS (SELECT 1 FROM org_settings WHERE org_id = p.org_id AND flags->>'" + string(f) + "' = 'false')"
}

type orgSettings struct {
	features
	days      slaDays
	staleDays int
	report    reportSchedule
}

func loadSettings(ctx context.Context, q querier, org int64) (orgSettings, error) {
	o := orgSettings{features: maps.Clone(flagDefaults), staleDays: defaultStaleDays, report: reportSchedule{defaultReportDay, defaultReportHour}}
	var sla, slaSlack bool
	var changed features
	err := q.QueryRow(ctx, "SELECT sla, sla_slack, flags, sla_critical, sla_high, sla_medium, sla_low, stale_days, report_day, report_hour FROM org_settings WHERE org_id = $1", org).
		Scan(&sla, &slaSlack, &changed, &o.days.Critical, &o.days.High, &o.days.Medium, &o.days.Low, &o.staleDays, &o.report.Day, &o.report.Hour)
	if errors.Is(err, pgx.ErrNoRows) {
		o.days = slaDays{new(7), new(30), new(90), new(180)}
		return o, nil
	}
	for f, on := range changed {
		if _, ok := flagDefaults[f]; ok { // a newer version may have had more
			o.features[f] = on
		}
	}
	o.features[flagSLA], o.features[flagSLASlack] = sla, slaSlack // in columns, for the queries in sla.go
	return o, err
}

// requireFlag refuses what the organisation turned off. Callers check the
// permission first, so that nobody learns more than their role allows.
func requireFlag(ctx context.Context, q querier, org int64, f flag) error {
	o, err := loadSettings(ctx, q, org)
	if err == nil && !o.features[f] {
		return errFeatureOff
	}
	return err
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
		old, schedule := maps.Clone(o.features), o.report
		detail, err := change(&o)
		if err != nil || detail == "" {
			return err
		}
		changed := features{}
		for f, on := range o.features {
			if f != flagSLA && f != flagSLASlack && on != old[f] {
				changed[f] = on
			}
		}
		flags, err := json.Marshal(changed)
		if err != nil {
			return err
		}
		// A time that already passed is not one that the administrator chose.
		restart := o.report != schedule || o.features[flagWeeklyReport] && !old[flagWeeklyReport]
		if _, err := tx.Exec(ctx, `INSERT INTO org_settings (org_id, sla, sla_slack, flags, sla_critical, sla_high, sla_medium, sla_low, stale_days, report_day, report_hour, report_after)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, CASE WHEN $12 THEN now() END) ON CONFLICT (org_id) DO UPDATE SET sla = excluded.sla, sla_slack = excluded.sla_slack,
				flags = org_settings.flags || excluded.flags,
				sla_critical = excluded.sla_critical, sla_high = excluded.sla_high, sla_medium = excluded.sla_medium, sla_low = excluded.sla_low,
				stale_days = excluded.stale_days, report_day = excluded.report_day, report_hour = excluded.report_hour,
				report_after = CASE WHEN $12 THEN now() ELSE org_settings.report_after END,
				report_retry_at = CASE WHEN $12 THEN NULL ELSE org_settings.report_retry_at END,
				report_tries = CASE WHEN $12 THEN 0 ELSE org_settings.report_tries END`,
			c.org, o.features[flagSLA], o.features[flagSLASlack], flags, o.days.Critical, o.days.High, o.days.Medium, o.days.Low, o.staleDays,
			o.report.Day, o.report.Hour, restart); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, action, "", detail)
	})
	return o, err
}

// writeFeatures answers with every flag and what they need on the server.
func (s *server) writeFeatures(w http.ResponseWriter, f features) error {
	out := map[flag]bool{"slackConfigured": s.cfg.SlackWebhook != ""}
	maps.Copy(out, f)
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) getFeatures(w http.ResponseWriter, r *http.Request, c *caller) error {
	o, err := s.settings(r.Context(), c.org)
	if err != nil {
		return err
	}
	return s.writeFeatures(w, o.features)
}

func (s *server) patchFeatures(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in map[flag]*bool
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if len(in) == 0 {
		return fail(http.StatusBadRequest, "name at least one feature")
	}
	for f, on := range in {
		if _, ok := flagDefaults[f]; !ok {
			return fail(http.StatusBadRequest, "unknown feature")
		}
		if on == nil {
			return fail(http.StatusBadRequest, "a feature must be true or false")
		}
	}
	o, err := s.changeSettings(r.Context(), c, "features.update", func(o *orgSettings) (string, error) {
		now, old := o.features, maps.Clone(o.features)
		for f, on := range in {
			now[f] = *on
		}
		if in[flagSLASlack] == nil && !now[flagSLA] {
			now[flagSLASlack] = false
		}
		switch {
		case now[flagSLASlack] && !now[flagSLA]:
			return "", fail(http.StatusConflict, "the Slack message needs fix deadlines to be on")
		case now[flagSLASlack] && !old[flagSLASlack] && s.cfg.SlackWebhook == "":
			return "", fail(http.StatusConflict, "the Slack message needs WARDORI_SLACK_WEBHOOK to be set on the server")
		case now[flagWeeklyReport] && !old[flagWeeklyReport] && s.cfg.SlackWebhook == "":
			return "", errNoReportWebhook
		case len(now.skippedKinds()) == len(scanFlags):
			return "", fail(http.StatusConflict, "scans must look for at least one kind of issue; to stop scanning, turn off the flags that start scans")
		}
		var changes []string
		for _, f := range slices.Sorted(maps.Keys(now)) {
			if old[f] != now[f] {
				changes = append(changes, fmt.Sprintf("%s: %t -> %t", f, old[f], now[f]))
			}
		}
		return strings.Join(changes, ", "), nil
	})
	if err != nil {
		return err
	}
	return s.writeFeatures(w, o.features)
}

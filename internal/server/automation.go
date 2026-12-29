package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	maxAutomationRules       = 50
	maxAutoTicketsPerRun     = 10
	maxAutoTicketsPerRule24h = 20
	maxAutoTicketAttempts    = 3
	autoTicketRetryDelay     = 15 * time.Minute

	automationLock = 0x6175746f // "auto": serialises rule changes per organisation
	autoTicketLock = 0x61746b74 // "atkt": serialises the 24h ticket quota check per rule
)

var onlyValues = set("kev", "fixable", "noFix", "dev", "test", "imported", "notImported", "lowEpss")

type ruleAction struct {
	Type   string `json:"type"`
	Reason string `json:"reason,omitempty"`
	Days   int    `json:"days,omitempty"`
	Target string `json:"target,omitempty"`
}

type ruleConditions struct {
	Severities  []string `json:"severities,omitempty"`
	Kinds       []string `json:"kinds,omitempty"`
	Environment *string  `json:"environment"`
	Project     string   `json:"project,omitempty"`
	Package     string   `json:"package,omitempty"`
	Issue       string   `json:"issue,omitempty"`
	Only        []string `json:"only,omitempty"`
}

type automationRule struct {
	ID          int64          `json:"id"`
	Name        string         `json:"name"`
	Enabled     bool           `json:"enabled"`
	Action      ruleAction     `json:"action"`
	Conditions  ruleConditions `json:"conditions"`
	CreatedAt   time.Time      `json:"createdAt"`
	CreatedBy   string         `json:"createdBy"`
	Ignoring    int            `json:"ignoring"`
	Waiting     int            `json:"waiting"`
	LastError   string         `json:"lastError"`
	LastErrorAt *time.Time     `json:"lastErrorAt"`
}

type storedRule struct {
	id         int64
	name       string
	action     ruleAction
	conditions ruleConditions
}

type ruleExample struct {
	ID          int64  `json:"id"`
	Title       string `json:"title"`
	ProjectName string `json:"projectName"`
}

type rulePreviewResponse struct {
	Matches  int           `json:"matches"`
	Examples []ruleExample `json:"examples"`
}

type ruleInput struct {
	Name       string          `json:"name"`
	Enabled    *bool           `json:"enabled"`
	Action     json.RawMessage `json:"action"`
	Conditions *ruleConditions `json:"conditions"`
}

type rulePreviewInput struct {
	Action     json.RawMessage `json:"action"`
	Conditions *ruleConditions `json:"conditions"`
}

func decodeStrict(w http.ResponseWriter, r *http.Request, v any) error {
	b, err := readBody(w, r, maxBody)
	if err != nil {
		return err
	}
	if indexNUL(b) >= 0 {
		return fail(http.StatusBadRequest, "NUL characters are not allowed")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fail(http.StatusBadRequest, "invalid JSON or wrong field type")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fail(http.StatusBadRequest, "invalid JSON or wrong field type")
	}
	return nil
}

func validateRuleName(s string) (string, error) {
	s = strings.TrimSpace(s)
	n := utf8.RuneCountInString(s)
	if n < 1 || n > 80 || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return "", fail(http.StatusBadRequest, "name must be 1 to 80 printable characters on one line")
	}
	return s, nil
}

func validateRuleAction(raw json.RawMessage) (ruleAction, error) {
	var fields map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &fields) != nil || fields == nil {
		return ruleAction{}, fail(http.StatusBadRequest, "action is required")
	}
	var kind string
	if rawType, ok := fields["type"]; !ok || json.Unmarshal(rawType, &kind) != nil {
		return ruleAction{}, fail(http.StatusBadRequest, "action.type must be ignore or ticket")
	}
	switch kind {
	case "ignore":
		for k := range fields {
			if k != "type" && k != "reason" && k != "days" {
				return ruleAction{}, fail(http.StatusBadRequest, "action has an unexpected field %q for ignore", k)
			}
		}
		var reason *string
		if rawReason, ok := fields["reason"]; !ok || json.Unmarshal(rawReason, &reason) != nil || reason == nil {
			return ruleAction{}, fail(http.StatusBadRequest, "action.reason is required")
		}
		r := strings.TrimSpace(*reason)
		if n := utf8.RuneCountInString(r); n < 1 || n > 500 || !utf8.ValidString(r) {
			return ruleAction{}, fail(http.StatusBadRequest, "action.reason must be 1 to 500 characters")
		}
		var days *int
		if rawDays, ok := fields["days"]; !ok || json.Unmarshal(rawDays, &days) != nil || days == nil {
			return ruleAction{}, fail(http.StatusBadRequest, "action.days is required")
		}
		if *days < 1 || *days > 365 {
			return ruleAction{}, fail(http.StatusBadRequest, "action.days must be from 1 to 365")
		}
		return ruleAction{Type: "ignore", Reason: r, Days: *days}, nil
	case "ticket":
		for k := range fields {
			if k != "type" && k != "target" {
				return ruleAction{}, fail(http.StatusBadRequest, "action has an unexpected field %q for ticket", k)
			}
		}
		var target *string
		if rawTarget, ok := fields["target"]; !ok || json.Unmarshal(rawTarget, &target) != nil || target == nil {
			return ruleAction{}, fail(http.StatusBadRequest, "action.target is required")
		}
		if trackerNames[*target] == "" {
			return ruleAction{}, fail(http.StatusBadRequest, "action.target must be jira, github, gitlab, redmine or webhook")
		}
		return ruleAction{Type: "ticket", Target: *target}, nil
	default:
		return ruleAction{}, fail(http.StatusBadRequest, "action.type must be ignore or ticket")
	}
}

func validateStringSet(name string, in []string, allowed map[string]bool) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if !allowed[v] {
			return nil, fail(http.StatusBadRequest, "invalid value %q in conditions.%s", v, name)
		}
		if seen[v] {
			return nil, fail(http.StatusBadRequest, "duplicate value %q in conditions.%s", v, name)
		}
		seen[v] = true
		out = append(out, v)
	}
	return out, nil
}

func validatePattern(name, s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if utf8.RuneCountInString(s) > 200 || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return "", fail(http.StatusBadRequest, "conditions.%s must be at most 200 printable characters", name)
	}
	if s == "*" {
		return "", fail(http.StatusBadRequest, "conditions.%s cannot be only *", name)
	}
	if strings.Contains(strings.TrimSuffix(s, "*"), "*") {
		return "", fail(http.StatusBadRequest, "* is only allowed at the end of conditions.%s", name)
	}
	return s, nil
}

func validateRuleSpec(action ruleAction, in *ruleConditions) (ruleConditions, error) {
	if in == nil {
		return ruleConditions{}, fail(http.StatusBadRequest, "conditions is required")
	}
	var c ruleConditions
	var err error
	if c.Severities, err = validateStringSet("severities", in.Severities, severities); err != nil {
		return c, err
	}
	if c.Kinds, err = validateStringSet("kinds", in.Kinds, kinds); err != nil {
		return c, err
	}
	if in.Environment != nil {
		if *in.Environment != "" && !envPattern.MatchString(*in.Environment) {
			return c, fail(http.StatusBadRequest, "invalid value in conditions.environment")
		}
		env := *in.Environment
		c.Environment = &env
	}
	if c.Project, err = validatePattern("project", in.Project); err != nil {
		return c, err
	}
	if c.Package, err = validatePattern("package", in.Package); err != nil {
		return c, err
	}
	if c.Issue, err = validatePattern("issue", in.Issue); err != nil {
		return c, err
	}
	if c.Only, err = validateStringSet("only", in.Only, onlyValues); err != nil {
		return c, err
	}
	if slices.Contains(c.Only, "fixable") && slices.Contains(c.Only, "noFix") {
		return c, fail(http.StatusBadRequest, "conditions.only cannot contain both fixable and noFix")
	}
	if slices.Contains(c.Only, "imported") && slices.Contains(c.Only, "notImported") {
		return c, fail(http.StatusBadRequest, "conditions.only cannot contain both imported and notImported")
	}
	if len(c.Severities) == 0 && len(c.Kinds) == 0 && c.Environment == nil &&
		c.Project == "" && c.Package == "" && c.Issue == "" && len(c.Only) == 0 {
		return c, fail(http.StatusBadRequest, "at least one condition is required")
	}
	if action.Type == "ignore" && slices.Contains(c.Only, "kev") {
		return c, fail(http.StatusBadRequest, "an ignore rule cannot match known exploited issues")
	}
	return c, nil
}

func actionDetail(a ruleAction) string {
	if a.Type == "ignore" {
		unit := "days"
		if a.Days == 1 {
			unit = "day"
		}
		return fmt.Sprintf("ignore for %d %s: %s", a.Days, unit, a.Reason)
	}
	return "ticket: " + a.Target
}

func matchPattern(pattern, value string, fold bool) bool {
	if fold {
		pattern = strings.ToLower(pattern)
		value = strings.ToLower(value)
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(value, prefix)
	}
	return value == pattern
}

func matchesRule(cond ruleConditions, projectName, env string, f *model.Finding) bool {
	if len(cond.Severities) > 0 && !slices.Contains(cond.Severities, string(f.Severity)) {
		return false
	}
	if len(cond.Kinds) > 0 && !slices.Contains(cond.Kinds, string(f.Kind)) {
		return false
	}
	if cond.Environment != nil && *cond.Environment != env {
		return false
	}
	if cond.Project != "" && !matchPattern(cond.Project, projectName, false) {
		return false
	}
	if cond.Package != "" {
		if f.Package == nil || f.Package.Name == "" || !matchPattern(cond.Package, f.Package.Name, true) {
			return false
		}
	}
	if cond.Issue != "" {
		hit := matchPattern(cond.Issue, f.RuleID, true)
		for _, alias := range f.Aliases {
			if hit {
				break
			}
			hit = matchPattern(cond.Issue, alias, true)
		}
		if !hit {
			return false
		}
	}
	for _, flag := range cond.Only {
		switch flag {
		case "kev":
			if !f.KEV {
				return false
			}
		case "fixable":
			if f.Package == nil || (f.Kind != model.KindSCA && f.Kind != model.KindContainer) || f.Package.FixedVersion == "" {
				return false
			}
		case "noFix":
			if f.Package == nil || (f.Kind != model.KindSCA && f.Kind != model.KindContainer) || f.Package.FixedVersion != "" {
				return false
			}
		case "dev":
			if f.Package == nil || !f.Package.Dev {
				return false
			}
		case "test":
			if !f.Test {
				return false
			}
		case "imported":
			if f.Reachability != model.ReachImported && f.Reachability != model.ReachCalled {
				return false
			}
		case "notImported":
			if f.Reachability != model.ReachNotImported && f.Reachability != model.ReachNotCalled {
				return false
			}
		case "lowEpss":
			if !(f.EPSS > 0 && f.EPSS < 0.01) {
				return false
			}
		}
	}
	return true
}

func firstMatchingRule(rules []storedRule, kind, projectName, env string, f *model.Finding) *storedRule {
	for i := range rules {
		if rules[i].action.Type == kind && matchesRule(rules[i].conditions, projectName, env, f) {
			return &rules[i]
		}
	}
	return nil
}

func checkActionFlag(o orgSettings, action ruleAction) error {
	if action.Type == "ticket" && !o.features[flagTickets] {
		return fail(http.StatusConflict, "tickets must be turned on before creating or updating a ticket rule")
	}
	if action.Type == "ignore" && !o.features[flagIgnoreIssues] {
		return fail(http.StatusConflict, "ignoring issues must be turned on before creating or updating an ignore rule")
	}
	return nil
}

func (s *server) requireAutomation(ctx context.Context, org int64) error {
	return s.db.conn(ctx, func(db *pgx.Conn) error {
		return requireFlag(ctx, db, org, flagAutomation)
	})
}

// writeAdminRule runs a rule mutation under the shared access lock so it cannot
// deadlock with ingest (which holds shared accessLock and KEY SHARE on rules).
func (s *server) writeAdminRule(ctx context.Context, c *caller, fn func(pgx.Tx, *caller) error) error {
	return s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		if c.token || c.orgRole() < admin {
			return errForbidden
		}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", int32(automationLock), int32(c.org)); err != nil {
			return err
		}
		if err := requireFlag(ctx, tx, c.org, flagAutomation); err != nil {
			return err
		}
		return fn(tx, c)
	})
}

const automationRuleSelect = `SELECT r.id, r.name, r.enabled, r.action, r.conditions, r.created_at, r.created_by,
		(SELECT count(*) FROM findings f WHERE f.org_id = r.org_id AND f.rule_id = r.id AND f.ignored_by = 'rule' AND ` + effectiveIgnoredF + `)::int,
		(SELECT count(*) FROM automation_ticket_queue q WHERE q.rule_id = r.id)::int,
		r.last_error, r.last_error_at
	FROM automation_rules r WHERE r.org_id = $1`

func loadAutomationRule(ctx context.Context, q querier, org, id int64) (r automationRule, err error) {
	err = q.QueryRow(ctx, automationRuleSelect+" AND r.id = $2", org, id).Scan(
		&r.ID, &r.Name, &r.Enabled, &r.Action, &r.Conditions, &r.CreatedAt, &r.CreatedBy,
		&r.Ignoring, &r.Waiting, &r.LastError, &r.LastErrorAt,
	)
	return r, err
}

func (s *server) listAutomationRules(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	out := []automationRule{}
	err := s.db.readTx(ctx, func(tx pgx.Tx) error {
		if err := requireFlag(ctx, tx, c.org, flagAutomation); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, automationRuleSelect+" ORDER BY r.id ASC", c.org)
		if err != nil {
			return err
		}
		out, err = pgx.AppendRows(out, rows, pgx.RowToStructByPos[automationRule])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) createAutomationRule(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	if err := s.requireAutomation(ctx, c.org); err != nil {
		return err
	}
	var in ruleInput
	if err := decodeStrict(w, r, &in); err != nil {
		return err
	}
	name, err := validateRuleName(in.Name)
	if err != nil {
		return err
	}
	action, err := validateRuleAction(in.Action)
	if err != nil {
		return err
	}
	cond, err := validateRuleSpec(action, in.Conditions)
	if err != nil {
		return err
	}
	enabled := in.Enabled == nil || *in.Enabled

	var out automationRule
	err = s.writeAdminRule(ctx, c, func(tx pgx.Tx, c *caller) error {
		o, err := loadSettings(ctx, tx, c.org)
		if err != nil {
			return err
		}
		if err := checkActionFlag(o, action); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM automation_rules WHERE org_id = $1", c.org).Scan(&count); err != nil {
			return err
		}
		if count >= maxAutomationRules {
			return fail(http.StatusConflict, "an organisation can have at most %d automation rules", maxAutomationRules)
		}
		var id int64
		err = tx.QueryRow(ctx, `INSERT INTO automation_rules (org_id, name, enabled, action, conditions, created_by)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, c.org, name, enabled, action, cond, c.name).Scan(&id)
		if isUniqueViolation(err) {
			return fail(http.StatusConflict, "an automation rule with this name already exists")
		} else if err != nil {
			return err
		}
		detail := actionDetail(action)
		if !enabled {
			detail += " (disabled)"
		}
		if err := audit(ctx, tx, c.org, c.name, "automation.create", name, detail); err != nil {
			return err
		}
		out, err = loadAutomationRule(ctx, tx, c.org, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, out)
}

func (s *server) updateAutomationRule(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	if err := s.requireAutomation(ctx, c.org); err != nil {
		return err
	}
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in ruleInput
	if err := decodeStrict(w, r, &in); err != nil {
		return err
	}
	name, err := validateRuleName(in.Name)
	if err != nil {
		return err
	}
	action, err := validateRuleAction(in.Action)
	if err != nil {
		return err
	}
	cond, err := validateRuleSpec(action, in.Conditions)
	if err != nil {
		return err
	}
	enabled := in.Enabled != nil && *in.Enabled

	var out automationRule
	err = s.writeAdminRule(ctx, c, func(tx pgx.Tx, c *caller) error {
		o, err := loadSettings(ctx, tx, c.org)
		if err != nil {
			return err
		}
		var oldAction ruleAction
		err = tx.QueryRow(ctx, "SELECT action FROM automation_rules WHERE id = $1 AND org_id = $2 FOR UPDATE", id, c.org).Scan(&oldAction)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		if err := checkActionFlag(o, action); err != nil {
			return err
		}
		actionChanged := oldAction.Type != action.Type || oldAction.Target != action.Target
		_, err = tx.Exec(ctx, `UPDATE automation_rules SET name = $3, enabled = $4, action = $5, conditions = $6,
				last_error = CASE WHEN $7 THEN '' ELSE last_error END,
				last_error_at = CASE WHEN $7 THEN NULL ELSE last_error_at END
			WHERE id = $1 AND org_id = $2`, id, c.org, name, enabled, action, cond, actionChanged)
		if isUniqueViolation(err) {
			return fail(http.StatusConflict, "an automation rule with this name already exists")
		} else if err != nil {
			return err
		}
		if actionChanged {
			if _, err := tx.Exec(ctx, "DELETE FROM automation_ticket_queue WHERE rule_id = $1", id); err != nil {
				return err
			}
		}
		detail := actionDetail(action)
		if !enabled {
			detail += " (disabled)"
		}
		if err := audit(ctx, tx, c.org, c.name, "automation.update", name, detail); err != nil {
			return err
		}
		out, err = loadAutomationRule(ctx, tx, c.org, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func parseReopenParam(r *http.Request) (bool, error) {
	vs, ok := r.URL.Query()["reopen"]
	if !ok {
		return false, nil
	}
	if len(vs) != 1 || (vs[0] != "true" && vs[0] != "false") {
		return false, fail(http.StatusBadRequest, "reopen must be true or false")
	}
	return vs[0] == "true", nil
}

func (s *server) deleteAutomationRule(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	if err := s.requireAutomation(ctx, c.org); err != nil {
		return err
	}
	id, err := pathID(r)
	if err != nil {
		return err
	}
	reopen, err := parseReopenParam(r)
	if err != nil {
		return err
	}
	return noContent(w, s.writeAdminRule(ctx, c, func(tx pgx.Tx, c *caller) error {
		if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '15s'"); err != nil {
			return err
		}
		var name string
		var action ruleAction
		err := tx.QueryRow(ctx, "SELECT name, action FROM automation_rules WHERE id = $1 AND org_id = $2 FOR UPDATE", id, c.org).Scan(&name, &action)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		if reopen {
			if _, err := tx.Exec(ctx, `WITH targets AS (
					SELECT f.id FROM findings f
					WHERE f.org_id = $1 AND f.rule_id = $2 AND f.ignored_by = 'rule' AND `+effectiveIgnoredF+`
					ORDER BY f.id FOR UPDATE
				), reopened AS (
					UPDATE findings SET status = 'open', ignored_by = '', ignore_owner = NULL, ignore_reason = '',
						ignore_until = NULL, rule_id = NULL, rule_done = false, closed_at = NULL
					FROM targets WHERE findings.id = targets.id RETURNING findings.id
				)
				INSERT INTO finding_events (finding_id, actor, action, note)
				SELECT id, $3, 'reopened', $4 FROM reopened`, c.org, id, c.name, "rule deleted: "+name); err != nil {
				return err
			}
		}
		// Detach remaining findings in id order so ON DELETE SET NULL cannot deadlock with ingest.
		if _, err := tx.Exec(ctx, `WITH targets AS (
				SELECT id FROM findings WHERE org_id = $1 AND rule_id = $2 ORDER BY id FOR UPDATE
			) UPDATE findings SET rule_id = NULL FROM targets WHERE findings.id = targets.id`, c.org, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM automation_rules WHERE id = $1 AND org_id = $2", id, c.org); err != nil {
			return err
		}
		detail := actionDetail(action)
		if reopen && action.Type == "ignore" {
			detail += ", reopened"
		}
		return audit(ctx, tx, c.org, c.name, "automation.delete", name, detail)
	}))
}

func (s *server) previewAutomationRule(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	if err := s.requireAutomation(ctx, c.org); err != nil {
		return err
	}
	var in rulePreviewInput
	if err := decodeStrict(w, r, &in); err != nil {
		return err
	}
	action, err := validateRuleAction(in.Action)
	if err != nil {
		return err
	}
	cond, err := validateRuleSpec(action, in.Conditions)
	if err != nil {
		return err
	}

	out := rulePreviewResponse{Examples: []ruleExample{}}
	err = s.db.readTx(ctx, func(tx pgx.Tx) error {
		if err := requireFlag(ctx, tx, c.org, flagAutomation); err != nil {
			return err
		}
		a := args{c.org}
		where := "WHERE f.org_id = $1 AND " + effectiveOpenF
		if action.Type == "ignore" {
			where += " AND NOT f.rule_done AND NOT f.kev AND NOT coalesce(f.kind = 'secret' AND f.data->'keyCheck'->>'status' = 'active' AND (f.data->'keyCheck'->>'at')::timestamptz BETWEEN now() - interval '30 days' AND now() + interval '1 day', false)"
		}
		if len(cond.Severities) > 0 {
			where += " AND f.severity = ANY(" + a.add(cond.Severities) + ")"
		}
		if len(cond.Kinds) > 0 {
			where += " AND f.kind = ANY(" + a.add(cond.Kinds) + ")"
		}
		if cond.Environment != nil {
			where += " AND p.environment = " + a.add(*cond.Environment)
		}
		if slices.Contains(cond.Only, "kev") {
			where += " AND f.kev"
		}
		if slices.Contains(cond.Only, "fixable") {
			where += " AND f.fixable AND f.kind IN ('sca', 'container')"
		}
		rows, err := tx.Query(ctx, `SELECT f.id, p.name, p.environment, f.data
			FROM findings f JOIN projects p ON p.id = f.project_id `+where+` ORDER BY f.score DESC, f.id DESC`, a...)
		if err != nil {
			return err
		}
		var id int64
		var projectName, env string
		var f model.Finding
		_, err = pgx.ForEachRow(rows, []any{&id, &projectName, &env, &f}, func() error {
			if matchesRule(cond, projectName, env, &f) {
				out.Matches++
				if len(out.Examples) < 5 {
					title := f.Title
					if f.Kind == model.KindSecret {
						title = secretTitle(f.RuleID)
					}
					out.Examples = append(out.Examples, ruleExample{ID: id, Title: title, ProjectName: projectName})
				}
			}
			f = model.Finding{}
			return nil
		})
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func ruleErrText(err error) string {
	msg := "internal error"
	var ae *apiError
	if errors.As(err, &ae) {
		msg = ae.msg
	}
	msg = strings.ToValidUTF8(strings.ReplaceAll(msg, "\x00", ""), "?")
	return shortenTo(msg, 300)
}

type ticketStep int

const (
	stepEmpty ticketStep = iota
	stepSkipped
	stepProcessed
)

// sendAutomationTickets delivers queued automatic tickets during maintain.
// Every step is safe when several servers run at once.
func (s *server) sendAutomationTickets(ctx context.Context) error {
	if err := s.pruneAutomationTicketQueue(ctx); err != nil {
		return err
	}
	var skippedRules []int64
	skipped := 0
	for processed := 0; processed < maxAutoTicketsPerRun && skipped < maxAutoTicketsPerRun*5 && ctx.Err() == nil; {
		var step ticketStep
		var retryRule int64
		var err error
		for range maxAttempts {
			step, retryRule, err = s.processOneAutoTicket(ctx, skippedRules)
			if !isDeadlock(err) {
				break
			}
		}
		if err != nil {
			return err
		}
		if retryRule != 0 {
			skippedRules = append(skippedRules, retryRule)
			continue
		}
		switch step {
		case stepEmpty:
			return nil
		case stepSkipped:
			skipped++
		case stepProcessed:
			processed++
		}
	}
	return nil
}

func (s *server) pruneAutomationTicketQueue(ctx context.Context) error {
	_, err := s.db.exec(ctx, `DELETE FROM automation_ticket_queue q
		WHERE q.id IN (
			SELECT q.id FROM automation_ticket_queue q
			JOIN findings f ON f.id = q.finding_id
			LEFT JOIN org_settings o ON o.org_id = q.org_id
			LEFT JOIN automation_rules r ON r.id = q.rule_id
			WHERE NOT coalesce((o.flags->>'automation')::boolean, false)
				OR NOT coalesce((o.flags->>'tickets')::boolean, false)
				OR r.id IS NULL OR NOT r.enabled
				OR r.action->>'type' <> 'ticket' OR r.action->>'target' <> q.target
				OR NOT `+effectiveOpenF+`
				OR EXISTS (SELECT 1 FROM tickets t WHERE t.finding_id = q.finding_id)
			FOR UPDATE OF q SKIP LOCKED
		)`)
	return err
}

func (s *server) recordRuleQueueFailure(ctx context.Context, q querier, queueID, ruleID int64, attempts int, msg string) error {
	if _, err := q.Exec(ctx, "UPDATE automation_rules SET last_error = $2, last_error_at = now() WHERE id = $1", ruleID, msg); err != nil {
		return err
	}
	if attempts+1 >= maxAutoTicketAttempts {
		_, err := q.Exec(ctx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
		return err
	}
	_, err := q.Exec(ctx, "UPDATE automation_ticket_queue SET attempts = attempts + 1, retry_at = now() + interval '15 minutes' WHERE id = $1", queueID)
	return err
}

func (s *server) processOneAutoTicket(ctx context.Context, skippedRules []int64) (step ticketStep, skipRule int64, err error) {
	if skippedRules == nil {
		skippedRules = []int64{}
	}
	// First pick a candidate without holding row locks across tables.
	var (
		queueID, orgID, findingID, ruleID, ticketID int64
		attempts                                    int
		target, ruleName, orgName                   string
		actor                                       *caller
		to                                          *tracker
		prepFailed                                  bool
		picked                                      bool
	)
	err = s.db.conn(ctx, func(db *pgx.Conn) error {
		err := db.QueryRow(ctx, `SELECT q.id, q.org_id, q.finding_id, q.rule_id, q.target, org.name
			FROM automation_ticket_queue q
			JOIN findings f ON f.id = q.finding_id
			JOIN automation_rules r ON r.id = q.rule_id
			JOIN orgs org ON org.id = q.org_id
			JOIN org_settings o ON o.org_id = q.org_id
			WHERE q.retry_at <= now()
				AND NOT (q.rule_id = ANY($1::bigint[]))
				AND coalesce((o.flags->>'automation')::boolean, false)
				AND coalesce((o.flags->>'tickets')::boolean, false)
				AND r.enabled AND r.action->>'type' = 'ticket' AND r.action->>'target' = q.target
				AND `+effectiveOpenF+`
				AND NOT EXISTS (SELECT 1 FROM tickets t WHERE t.finding_id = q.finding_id)
				AND (SELECT count(*) FROM tickets t WHERE t.rule_id = q.rule_id AND t.created_at > now() - interval '24 hours') < $2
			ORDER BY f.score DESC, f.id DESC, q.id ASC
			LIMIT 1`, skippedRules, maxAutoTicketsPerRule24h).
			Scan(&queueID, &orgID, &findingID, &ruleID, &target, &orgName)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			picked = true
		}
		return err
	})
	if err != nil || !picked {
		return stepEmpty, 0, err
	}

	// Claim in the canonical lock order:
	// automation_rules (KEY SHARE) -> findings (KEY SHARE) -> automation_ticket_queue (UPDATE SKIP LOCKED).
	// Matches apply(), deleteAutomationRule(), and updateAutomationRule() so deadlocks cannot occur.
	var claimed bool
	err = s.db.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", int32(autoTicketLock), int32(ruleID)); err != nil {
			return err
		}
		var enabled bool
		var action ruleAction
		err := tx.QueryRow(ctx, "SELECT name, enabled, action FROM automation_rules WHERE id = $1 AND org_id = $2 FOR KEY SHARE", ruleID, orgID).
			Scan(&ruleName, &enabled, &action)
		if errors.Is(err, pgx.ErrNoRows) {
			_, err = tx.Exec(ctx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
			return err
		} else if err != nil {
			return err
		}
		var fid int64
		err = tx.QueryRow(ctx, "SELECT id FROM findings WHERE id = $1 AND org_id = $2 FOR KEY SHARE", findingID, orgID).Scan(&fid)
		if errors.Is(err, pgx.ErrNoRows) {
			_, err = tx.Exec(ctx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
			return err
		} else if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, "SELECT attempts FROM automation_ticket_queue WHERE id = $1 AND retry_at <= now() FOR UPDATE SKIP LOCKED", queueID).Scan(&attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // claimed or removed concurrently
		} else if err != nil {
			return err
		}
		settings, err := loadSettings(ctx, tx, orgID)
		if err != nil {
			return err
		}
		if !settings.features[flagAutomation] || !settings.features[flagTickets] || !enabled || action.Type != "ticket" || action.Target != target {
			_, err = tx.Exec(ctx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
			return err
		}
		var recent int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM tickets WHERE rule_id = $1 AND created_at > now() - interval '24 hours'", ruleID).Scan(&recent); err != nil {
			return err
		}
		if recent >= maxAutoTicketsPerRule24h {
			skipRule = ruleID
			return nil
		}
		actor = &caller{org: orgID, orgName: orgName, name: "rule: " + ruleName, grants: []grant{{role: admin}}}
		i, err := loadIssue(ctx, tx, actor, findingID)
		if errors.Is(err, errNotFound) || (err == nil && (i.Status != statusOpen || i.Ticket != nil)) {
			_, err = tx.Exec(ctx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
			return err
		}
		if err != nil {
			return err
		}
		claimed = true
		to, err = s.tracker(ctx, tx, actor, target, &i)
		if err != nil {
			prepFailed = true
			return s.recordRuleQueueFailure(ctx, tx, queueID, ruleID, attempts, ruleErrText(err))
		}
		err = tx.QueryRow(ctx, `INSERT INTO tickets (finding_id, org_id, target, status, base, created_by, rule_id)
			VALUES ($1, $2, $3, 'creating', $4, $5, $6)
			ON CONFLICT (finding_id) DO NOTHING RETURNING id`,
			findingID, orgID, target, to.base, actor.name, ruleID).Scan(&ticketID)
		if errors.Is(err, pgx.ErrNoRows) {
			claimed = false
			_, err = tx.Exec(ctx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
			return err
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE automation_ticket_queue SET retry_at = now() + interval '15 minutes' WHERE id = $1", queueID)
		return err
	})
	if err != nil || skipRule != 0 {
		return stepSkipped, skipRule, err
	}
	if !claimed {
		return stepSkipped, 0, nil
	}
	if prepFailed {
		return stepProcessed, 0, nil
	}

	link, unknown, sendErr := s.send(context.WithoutCancel(ctx), to)
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()

	if to.target == targetWebhook && sendErr == nil {
		var savedURL string
		var dbErr error
		for range maxAttempts {
			dbErr = s.db.conn(saveCtx, func(db *pgx.Conn) error {
				return db.QueryRow(saveCtx, "UPDATE tickets SET status = 'done', url = CASE WHEN url = '' THEN $2 ELSE url END WHERE id = $1 RETURNING url", ticketID, link).Scan(&savedURL)
			})
			if dbErr == nil || errors.Is(dbErr, pgx.ErrNoRows) {
				break
			}
		}
		if errors.Is(dbErr, pgx.ErrNoRows) {
			_ = s.lateTicket(findingID, link)
		} else if dbErr != nil {
			s.log.Error("storing automatic webhook ticket failed", "finding", findingID, "url", link, "err", dbErr)
		} else {
			_, _ = s.db.exec(saveCtx, "UPDATE automation_rules SET last_error = '', last_error_at = NULL WHERE id = $1", ruleID)
			if savedURL == link {
				note := cmp.Or(link, targetWebhook)
				s.recordTicket(context.WithoutCancel(ctx), actor, findingID, note, note)
			}
		}
		_, _ = s.db.exec(saveCtx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
		return stepProcessed, 0, nil
	}

	n, settleErr := s.settleTicket(ticketID, link, unknown)
	if settleErr != nil {
		s.log.Error("storing result of automatic ticket failed", "finding", findingID, "err", settleErr)
	}
	switch {
	case sendErr == nil:
		_, _ = s.db.exec(saveCtx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
		if settleErr == nil && n > 0 {
			_, _ = s.db.exec(saveCtx, "UPDATE automation_rules SET last_error = '', last_error_at = NULL WHERE id = $1", ruleID)
			s.recordTicket(context.WithoutCancel(ctx), actor, findingID, link, link)
		} else if settleErr == nil && n == 0 {
			_ = s.lateTicket(findingID, link)
		}
	case unknown:
		_, _ = s.db.exec(saveCtx, "UPDATE automation_rules SET last_error = $2, last_error_at = now() WHERE id = $1", ruleID, ruleErrText(sendErr))
		_, _ = s.db.exec(saveCtx, "DELETE FROM automation_ticket_queue WHERE id = $1", queueID)
	default:
		if err := s.db.conn(saveCtx, func(db *pgx.Conn) error {
			return s.recordRuleQueueFailure(saveCtx, db, queueID, ruleID, attempts, ruleErrText(sendErr))
		}); err != nil {
			s.log.Error("updating automatic ticket retry failed", "finding", findingID, "err", err)
		}
	}
	return stepProcessed, 0, nil
}

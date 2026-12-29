package server

// Tests of docs/specs/automation-rules.md (A1–A20).

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

func autoEnv(t *testing.T, change func(*Config)) (*env, *client, *client, *fakeTracker) {
	t.Helper()
	ft := &fakeTracker{t: t}
	e := newEnv(t, func(c *Config) {
		c.SecretKey = testKey
		c.GitTokenHost = "github.com"
		c.GitTokenOrg = "acme"
		c.IssuesToken = testIssuesPAT
		if change != nil {
			change(c)
		}
	})
	e.s.trackers = &http.Client{Transport: ft}
	admin := e.login("acme", "admin@example.com", "admin")
	tok := admin.newToken()
	return e, admin, tok, ft
}

func setupJira(c *client) {
	c.Helper()
	c.do("PUT", "/api/jira", map[string]any{
		"site": testJiraSite, "email": testJiraEmail, "token": testJiraToken,
		"projectKey": "ABC", "issueType": "Bug",
	}, 200, nil)
}

func autoReport(project string, fs ...model.Finding) *model.Report {
	r := testReport(fs...)
	r.Project = project
	r.Scanners = []model.ScannerRun{
		{Name: "fake", Status: "ok", Kinds: []model.Kind{model.KindSCA, model.KindCode}},
		{Name: "opengrep", Status: "ok", Kinds: []model.Kind{model.KindCode}},
		{Name: "gitleaks", Status: "ok", Kinds: []model.Kind{model.KindSecret}},
		{Name: "trivy", Status: "ok", Kinds: []model.Kind{model.KindContainer, model.KindIaC}},
	}
	return r
}

func (c *client) wantConflict(method, path string, in any) {
	c.Helper()
	var out struct{ Error string }
	c.do(method, path, in, 409, &out)
	if out.Error == "" {
		c.Errorf("%s %s: empty 409 error message", method, path)
	}
}

func autoFinding(fp string, sev model.Severity, kind model.Kind) model.Finding {
	f := finding(fp)
	f.Severity = sev
	f.Kind = kind
	f.Score = sev.Rank() * 100
	if kind != model.KindSCA && kind != model.KindContainer && kind != model.KindLicense {
		f.Package = nil
	}
	switch kind {
	case model.KindCode:
		f.Sources = []string{"opengrep"}
	case model.KindSecret:
		f.Sources = []string{"gitleaks"}
	case model.KindContainer:
		f.Sources = []string{"trivy"}
	case model.KindIaC:
		f.Sources = []string{"trivy"}
	}
	return f
}

func ignoreRuleBody(name string, days int, reason string, cond map[string]any) map[string]any {
	return map[string]any{
		"name":       name,
		"action":     map[string]any{"type": "ignore", "reason": reason, "days": days},
		"conditions": cond,
	}
}

func ticketRuleBody(name, target string, cond map[string]any) map[string]any {
	return map[string]any{
		"name":       name,
		"action":     map[string]any{"type": "ticket", "target": target},
		"conditions": cond,
	}
}

func (c *client) createRule(body any) (r automationRule) {
	c.Helper()
	c.do("POST", "/api/automation/rules", body, 201, &r)
	return r
}

func (c *client) issueHistory(id int64) []event {
	c.Helper()
	var out struct {
		History []event `json:"history"`
	}
	c.do("GET", fmt.Sprintf("/api/findings/%d", id), nil, 200, &out)
	return out.History
}

func TestA1FlagOffByDefaultAndRefusesRoutes(t *testing.T) {
	t.Parallel()
	e, admin, tok, _ := autoEnv(t, nil)
	member, _ := admin.addUser("m@example.com", "member")
	anon := &client{env: e}

	var me struct {
		Features map[string]bool `json:"features"`
	}
	admin.do("GET", "/api/me", nil, 200, &me)
	if me.Features["automation"] {
		t.Fatal("automation flag must default to false")
	}

	// Local dashboard (A2) also reports automation: false.
	ls := newLocalHandler(testReport(finding("f1")), nil)
	req := httptest.NewRequest("GET", "/api/me", nil)
	rec := httptest.NewRecorder()
	ls.ServeHTTP(rec, req)
	var localMe struct {
		Features map[string]bool `json:"features"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &localMe); err != nil {
		t.Fatal(err)
	}
	if v, ok := localMe.Features["automation"]; !ok || v {
		t.Fatalf("local /api/me automation = (%v, %v), want (false, true)", v, ok)
	}

	routes := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/automation/rules", nil},
		{"POST", "/api/automation/rules", ignoreRuleBody("r", 10, "why", map[string]any{"severities": []string{"low"}})},
		{"PUT", "/api/automation/rules/1", ignoreRuleBody("r", 10, "why", map[string]any{"severities": []string{"low"}})},
		{"DELETE", "/api/automation/rules/1", nil},
		{"POST", "/api/automation/rules/preview", map[string]any{"action": map[string]any{"type": "ignore", "reason": "x", "days": 10}, "conditions": map[string]any{"severities": []string{"low"}}}},
	}
	for _, rt := range routes {
		anon.do(rt.method, rt.path, rt.body, 401, nil)
		member.do(rt.method, rt.path, rt.body, 403, nil)
		tok.do(rt.method, rt.path, rt.body, 403, nil)
		admin.refused(rt.method, rt.path, rt.body)
	}

	// Turn on, add rules, ignore one issue and queue one ticket, then turn off.
	admin.turn(true, "automation", "tickets")
	setupJira(admin)
	admin.createRule(ignoreRuleBody("ign", 30, "low noise", map[string]any{"severities": []string{"low"}}))
	admin.createRule(ticketRuleBody("tkt", "jira", map[string]any{"severities": []string{"critical"}}))
	pid := admin.newProject("shop", "")
	tok.push(autoReport("shop", autoFinding("low-1", model.Low, model.KindSCA), autoFinding("crit-1", model.Critical, model.KindSCA)))
	if got := admin.issues(pid)["low-1"]; got.Status != statusIgnored || got.IgnoredBy != "rule" {
		t.Fatalf("low-1 = (%s, %s), want (ignored, rule)", got.Status, got.IgnoredBy)
	}
	e.wantCount(1, "automation_ticket_queue")

	// Turn off automation: waiting tickets cleared on maintain; existing rule-ignore kept; new scans do not apply rules.
	admin.turn(false, "automation")
	e.s.maintain(t.Context())
	e.wantCount(0, "automation_ticket_queue")
	tok.push(autoReport("shop",
		autoFinding("low-1", model.Low, model.KindSCA),
		autoFinding("low-2", model.Low, model.KindSCA),
		autoFinding("crit-2", model.Critical, model.KindSCA),
	))
	iss := admin.issues(pid)
	if iss["low-1"].Status != statusIgnored || iss["low-1"].IgnoredBy != "rule" {
		t.Errorf("existing rule ignore changed after flag off: %+v", iss["low-1"])
	}
	if iss["low-2"].Status != statusOpen {
		t.Errorf("new finding was ignored while automation is off: %+v", iss["low-2"])
	}
	e.wantCount(0, "automation_ticket_queue")
}

func TestA3Validation(t *testing.T) {
	t.Parallel()
	_, admin, _, _ := autoEnv(t, nil)
	admin.turn(true, "automation", "tickets")
	setupJira(admin)

	bad := func(label string, body any, want int) {
		t.Helper()
		raw, ok := body.(string)
		if !ok {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			raw = string(b)
		}
		if got := admin.status("POST", "/api/automation/rules", raw); got != want {
			t.Errorf("%s: got status %d, want %d", label, got, want)
		}
	}

	validCond := map[string]any{"severities": []string{"low"}}
	bad("empty name", ignoreRuleBody("   ", 10, "ok", validCond), 400)
	bad("name > 80 runes", ignoreRuleBody(strings.Repeat("a", 81), 10, "ok", validCond), 400)
	bad("name newline", ignoreRuleBody("line1\nline2", 10, "ok", validCond), 400)
	bad("name control", ignoreRuleBody("bad\x07name", 10, "ok", validCond), 400)
	bad("empty reason", ignoreRuleBody("r1", 10, "   ", validCond), 400)
	bad("reason > 500 runes", ignoreRuleBody("r1", 10, strings.Repeat("x", 501), validCond), 400)
	bad("days 0", ignoreRuleBody("r1", 0, "ok", validCond), 400)
	bad("days 366", ignoreRuleBody("r1", 366, "ok", validCond), 400)
	bad("days float", `{"name":"r1","action":{"type":"ignore","reason":"ok","days":1.5},"conditions":{"severities":["low"]}}`, 400)
	bad("ignore missing reason", `{"name":"r1","action":{"type":"ignore","days":10},"conditions":{"severities":["low"]}}`, 400)
	bad("ignore missing days", `{"name":"r1","action":{"type":"ignore","reason":"ok"},"conditions":{"severities":["low"]}}`, 400)
	bad("ignore with target field", `{"name":"r1","action":{"type":"ignore","reason":"ok","days":10,"target":"jira"},"conditions":{"severities":["low"]}}`, 400)
	bad("ignore with null target field", `{"name":"r1","action":{"type":"ignore","reason":"ok","days":10,"target":null},"conditions":{"severities":["low"]}}`, 400)
	bad("ticket with reason field", `{"name":"r1","action":{"type":"ticket","target":"jira","reason":""},"conditions":{"severities":["low"]}}`, 400)
	bad("ticket with days field", `{"name":"r1","action":{"type":"ticket","target":"jira","days":0},"conditions":{"severities":["low"]}}`, 400)
	bad("ticket with null days field", `{"name":"r1","action":{"type":"ticket","target":"jira","days":null},"conditions":{"severities":["low"]}}`, 400)
	bad("ticket bad target", ticketRuleBody("r1", "linear", validCond), 400)
	bad("unknown action type", `{"name":"r1","action":{"type":"delete"},"conditions":{"severities":["low"]}}`, 400)
	bad("empty conditions", ignoreRuleBody("r1", 10, "ok", map[string]any{}), 400)
	bad("null conditions", ignoreRuleBody("r1", 10, "ok", nil), 400)
	bad("only empty slices", ignoreRuleBody("r1", 10, "ok", map[string]any{"severities": []string{}, "only": []string{}, "environment": nil}), 400)
	bad("unknown severity", ignoreRuleBody("r1", 10, "ok", map[string]any{"severities": []string{"blocker"}}), 400)
	bad("duplicate severity", ignoreRuleBody("r1", 10, "ok", map[string]any{"severities": []string{"low", "low"}}), 400)
	bad("unknown kind", ignoreRuleBody("r1", 10, "ok", map[string]any{"kinds": []string{"dast"}}), 400)
	bad("duplicate kind", ignoreRuleBody("r1", 10, "ok", map[string]any{"kinds": []string{"sca", "sca"}}), 400)
	bad("bad environment", ignoreRuleBody("r1", 10, "ok", map[string]any{"environment": "PROD!"}), 400)
	bad("project lone star", ignoreRuleBody("r1", 10, "ok", map[string]any{"project": "*"}), 400)
	bad("project middle star", ignoreRuleBody("r1", 10, "ok", map[string]any{"project": "a*b"}), 400)
	bad("package lone star", ignoreRuleBody("r1", 10, "ok", map[string]any{"package": "*"}), 400)
	bad("issue middle star", ignoreRuleBody("r1", 10, "ok", map[string]any{"issue": "CVE-*-1"}), 400)
	bad("pattern > 200", ignoreRuleBody("r1", 10, "ok", map[string]any{"package": strings.Repeat("p", 201)}), 400)
	bad("unknown only", ignoreRuleBody("r1", 10, "ok", map[string]any{"only": []string{"magic"}}), 400)
	bad("dup only", ignoreRuleBody("r1", 10, "ok", map[string]any{"only": []string{"dev", "dev"}}), 400)
	bad("fixable+noFix", ignoreRuleBody("r1", 10, "ok", map[string]any{"only": []string{"fixable", "noFix"}}), 400)
	bad("imported+notImported", ignoreRuleBody("r1", 10, "ok", map[string]any{"only": []string{"imported", "notImported"}}), 400)
	bad("ignore+kev", ignoreRuleBody("r1", 10, "ok", map[string]any{"only": []string{"kev"}}), 400)
	bad("unknown top field", `{"name":"r1","extra":1,"action":{"type":"ticket","target":"jira"},"conditions":{"severities":["high"]}}`, 400)
	bad("trailing json", `{"name":"r1","action":{"type":"ticket","target":"jira"},"conditions":{"severities":["high"]}}{}`, 400)

	// ticket+kev IS allowed.
	r := admin.createRule(ticketRuleBody("  KEV Rule  ", "jira", map[string]any{"only": []string{"kev"}}))
	if r.Name != "KEV Rule" || !r.Enabled {
		t.Fatalf("unexpected created rule: %+v", r)
	}
	// Case-insensitive duplicate name -> 409.
	bad("duplicate name ci", ticketRuleBody("kev rule", "jira", validCond), 409)

	// environment: "" (unassigned) is valid.
	admin.createRule(ignoreRuleBody("unassigned env", 1, "r", map[string]any{"environment": ""}))

	// Max 50 rules per org.
	for i := 2; i < maxAutomationRules; i++ {
		admin.createRule(ignoreRuleBody(fmt.Sprintf("rule-%d", i), 365, "r", validCond))
	}
	bad("51st rule", ignoreRuleBody("rule-51", 10, "r", validCond), 409)
}

func TestA4CRUDPreviewDeleteAndAudit(t *testing.T) {
	t.Parallel()
	e, admin, tok, _ := autoEnv(t, nil)
	other := e.login("other", "other@example.com", "admin")
	admin.turn(true, "automation", "tickets")
	other.turn(true, "automation", "tickets")

	r1 := admin.createRule(ignoreRuleBody("First", 30, "noise", map[string]any{"severities": []string{"low"}}))
	r2 := admin.createRule(ignoreRuleBody("Second", 15, "also noise", map[string]any{"severities": []string{"medium"}}))
	if !r1.Enabled || !r2.Enabled {
		t.Fatal("POST with omitted enabled must default to true")
	}

	var list []automationRule
	admin.do("GET", "/api/automation/rules", nil, 200, &list)
	if len(list) != 2 || list[0].ID != r1.ID || list[1].ID != r2.ID {
		t.Fatalf("list order mismatch: %+v", list)
	}

	// Cross-org 404.
	other.do("PUT", fmt.Sprintf("/api/automation/rules/%d", r1.ID), ignoreRuleBody("x", 10, "y", map[string]any{"severities": []string{"low"}}), 404, nil)
	other.do("DELETE", fmt.Sprintf("/api/automation/rules/%d", r1.ID), nil, 404, nil)

	// PUT replaces all fields including enabled (omitted -> false).
	var updated automationRule
	admin.do("PUT", fmt.Sprintf("/api/automation/rules/%d", r1.ID), ignoreRuleBody("First Renamed", 7, "shorter", map[string]any{"severities": []string{"low"}}), 200, &updated)
	if updated.Enabled || updated.Name != "First Renamed" || updated.Action.Days != 7 {
		t.Fatalf("PUT full replace failed: %+v", updated)
	}
	// Re-enable r1.
	body := ignoreRuleBody("First Renamed", 7, "shorter", map[string]any{"severities": []string{"low"}})
	body["enabled"] = true
	admin.do("PUT", fmt.Sprintf("/api/automation/rules/%d", r1.ID), body, 200, &updated)

	// Create project with 7 low open issues (1 KEV, 1 active key, 1 manually reopened) and 1 medium.
	pid := admin.newProject("shop", "")
	kev := autoFinding("low-kev", model.Low, model.KindSCA)
	kev.KEV = true
	kev.Score = 999
	key := autoFinding("low-key", model.Low, model.KindSecret)
	key.KeyCheck = &model.KeyCheck{Status: keycheck.Active, Host: "api.github.com", At: time.Now().UTC()}
	key.Score = 998
	var batch []model.Finding
	batch = append(batch, kev, key)
	for i := range 6 {
		f := autoFinding(fmt.Sprintf("low-%d", i), model.Low, model.KindSCA)
		f.Score = 100 + i
		batch = append(batch, f)
	}
	// Push before enabling r1? r1 is enabled now, so temporarily disable r1 to seed open issues, then test preview.
	body["enabled"] = false
	admin.do("PUT", fmt.Sprintf("/api/automation/rules/%d", r1.ID), body, 200, nil)
	tok.push(autoReport("shop", batch...))
	iss := admin.issues(pid)
	// Manually ignore then reopen low-0 so rule_done = true.
	admin.do("PATCH", fmt.Sprintf("/api/findings/%d", iss["low-0"].ID), map[string]any{"status": "ignored", "reason": "human"}, 200, nil)
	admin.do("PATCH", fmt.Sprintf("/api/findings/%d", iss["low-0"].ID), map[string]any{"status": "open"}, 200, nil)

	// Preview ignore rule: low-kev, low-key, low-0 excluded; low-1..low-5 = 5 matches, highest score first (low-5 first).
	var prev rulePreviewResponse
	admin.do("POST", "/api/automation/rules/preview", map[string]any{
		"action":     map[string]any{"type": "ignore", "reason": "r", "days": 10},
		"conditions": map[string]any{"severities": []string{"low"}},
	}, 200, &prev)
	if prev.Matches != 5 || len(prev.Examples) != 5 {
		t.Fatalf("ignore preview = %+v, want 5 matches and 5 examples", prev)
	}
	if prev.Examples[0].ID != iss["low-5"].ID {
		t.Errorf("preview first example = %+v, want low-5 (%d)", prev.Examples[0], iss["low-5"].ID)
	}
	// Preview ticket rule includes KEV, key, and manually reopened -> 8 matches, capped at 5 examples, KEV first.
	admin.do("POST", "/api/automation/rules/preview", map[string]any{
		"action":     map[string]any{"type": "ticket", "target": "jira"},
		"conditions": map[string]any{"severities": []string{"low"}},
	}, 200, &prev)
	if prev.Matches != 8 || len(prev.Examples) != 5 || prev.Examples[0].ID != iss["low-kev"].ID {
		t.Fatalf("ticket preview = %+v, want 8 matches, 5 examples, low-kev first", prev)
	}

	// Re-enable r1 and apply on scan.
	body["enabled"] = true
	admin.do("PUT", fmt.Sprintf("/api/automation/rules/%d", r1.ID), body, 200, nil)
	tok.push(autoReport("shop", batch...))
	admin.do("GET", "/api/automation/rules", nil, 200, &list)
	if list[0].Ignoring != 5 {
		t.Fatalf("r1.Ignoring = %d, want 5", list[0].Ignoring)
	}

	// Bad reopen param -> 400.
	for _, bad := range []string{"?reopen=1", "?reopen=0", "?reopen=", "?reopen=yes", "?reopen=true&reopen=false"} {
		admin.do("DELETE", fmt.Sprintf("/api/automation/rules/%d%s", r1.ID, bad), nil, 400, nil)
	}

	// Delete r1 with ?reopen=true: reopens the 5 issues with admin actor & "rule deleted: <name>", allowing r3 to match next scan.
	admin.do("DELETE", fmt.Sprintf("/api/automation/rules/%d?reopen=true", r1.ID), nil, 204, nil)
	iss = admin.issues(pid)
	if iss["low-1"].Status != statusOpen {
		t.Fatalf("low-1 after reopen delete = %s, want open", iss["low-1"].Status)
	}
	h := admin.issueHistory(iss["low-1"].ID)
	if len(h) == 0 || h[0].Actor != "admin@example.com" || h[0].Action != "reopened" || h[0].Note != "rule deleted: First Renamed" {
		t.Errorf("unexpected reopen history: %+v", h[0])
	}
	r3 := admin.createRule(ignoreRuleBody("Replacement", 10, "new rule", map[string]any{"severities": []string{"low"}}))
	tok.push(autoReport("shop", batch...))
	iss = admin.issues(pid)
	if iss["low-1"].Status != statusIgnored || iss["low-1"].IgnoredBy != "rule" {
		t.Errorf("low-1 should be re-ignored by replacement rule after reopen delete, got %+v", iss["low-1"])
	}
	if iss["low-0"].Status != statusOpen {
		t.Errorf("low-0 (human reopened) must remain open, got %+v", iss["low-0"])
	}

	// Delete r3 without reopen: issues stay ignored until expiry and rule_done stays true.
	admin.do("DELETE", fmt.Sprintf("/api/automation/rules/%d", r3.ID), nil, 204, nil)
	iss = admin.issues(pid)
	if iss["low-1"].Status != statusIgnored || iss["low-1"].IgnoredBy != "rule" {
		t.Errorf("low-1 should stay ignored after delete without reopen, got %+v", iss["low-1"])
	}

	for _, action := range []string{"automation.create", "automation.update", "automation.delete"} {
		if len(admin.audits(action)) == 0 {
			t.Errorf("missing audit entry for %s", action)
		}
	}
}

func TestA5ToA12AutoIgnoreBehavior(t *testing.T) {
	t.Parallel()
	slack := newSlackLog(t)
	e, admin, tok, _ := autoEnv(t, func(c *Config) { c.SlackWebhook = slack.URL })
	admin.turn(true, "automation", "sla")
	admin.do("PUT", "/api/sla", map[string]any{"critical": 7, "high": 30, "medium": 90, "low": 180}, 200, nil)

	// Two matching rules: lowest id must win.
	rFirst := admin.createRule(ignoreRuleBody("First rule", 20, "first reason", map[string]any{"severities": []string{"high", "low"}}))
	admin.createRule(ignoreRuleBody("Second rule", 5, "second reason", map[string]any{"severities": []string{"high", "low"}}))

	pid := admin.newProject("shop", "")
	// First report sets default branch "main".
	fMain := autoFinding("high-1", model.High, model.KindSCA)
	res := tok.push(autoReport("shop", fMain))
	// A9: rule-ignored new issue does not count in res.New and sends no Slack alert.
	if res.New != 0 {
		t.Errorf("res.New = %d, want 0 for rule-ignored finding", res.New)
	}
	if msgs := slack.take(e); len(msgs) != 0 {
		t.Errorf("unexpected Slack messages for rule-ignored finding: %v", msgs)
	}
	iss := admin.issues(pid)["high-1"]
	if iss.Status != statusIgnored || iss.IgnoredBy != "rule" || iss.Owner != nil || iss.IgnoreReason != "first reason" {
		t.Fatalf("high-1 = %+v, want ignored by first rule with no owner", iss)
	}
	// A8: event order is opened then ignored with note "<reason> (rule: <name>)".
	h := admin.issueHistory(iss.ID)
	if len(h) != 2 || h[0].Actor != "rule" || h[0].Action != "ignored" || h[0].Note != "first reason (rule: First rule)" || h[1].Action != "opened" {
		t.Errorf("unexpected history: %+v", h)
	}

	// Non-default branch push must not apply rules.
	feat := autoReport("shop", autoFinding("branch-low", model.Low, model.KindSCA))
	feat.Branch = "feature/test"
	resFeat := tok.push(feat)
	if resFeat.New != 1 {
		t.Errorf("non-default branch res.New = %d, want 1", resFeat.New)
	}

	// A11: SLA start does not advance when rule ignores or expires.
	var origSLA time.Time
	e.value(&origSLA, "SELECT sla_start FROM findings WHERE id = $1", iss.ID)
	pastSLA := origSLA.Add(-48 * time.Hour)
	e.sql("UPDATE findings SET sla_start = $2 WHERE id = $1", iss.ID, pastSLA)

	// A6: rule-ignored finding becomes KEV -> reopened immediately with actor "rule" and note "now known to be exploited".
	fKEV := autoFinding("high-1", model.High, model.KindSCA)
	fKEV.KEV = true
	tok.push(autoReport("shop", fKEV))
	iss = admin.issues(pid)["high-1"]
	if iss.Status != statusOpen {
		t.Fatalf("KEV finding should reopen, got %+v", iss)
	}
	h = admin.issueHistory(iss.ID)
	if h[0].Actor != "rule" || h[0].Action != "reopened" || h[0].Note != "now known to be exploited" {
		t.Errorf("unexpected KEV reopen event: %+v", h[0])
	}
	// Next scan with KEV still leaves it open.
	tok.push(autoReport("shop", fKEV))
	if admin.issues(pid)["high-1"].Status != statusOpen {
		t.Fatal("KEV finding must stay open")
	}

	// A6: active secret (direct and kept 30d check).
	sec := autoFinding("sec-1", model.Low, model.KindSecret)
	tok.push(autoReport("shop", sec))
	if admin.issues(pid)["sec-1"].Status != statusIgnored {
		t.Fatal("unchecked low secret should be rule-ignored")
	}
	secActive := autoFinding("sec-1", model.Low, model.KindSecret)
	secActive.KeyCheck = &model.KeyCheck{Status: keycheck.Active, Host: "api.github.com", At: time.Now().UTC()}
	tok.push(autoReport("shop", secActive))
	issSec := admin.issues(pid)["sec-1"]
	if issSec.Status != statusOpen {
		t.Fatalf("active secret should reopen, got %+v", issSec)
	}
	if h := admin.issueHistory(issSec.ID); h[0].Actor != "rule" || h[0].Action != "reopened" || h[0].Note != "the key still works" {
		t.Errorf("unexpected active key reopen event: %+v", h[0])
	}
	// Kept active key (report omits keyCheck within 30d) must NOT be ignored.
	sec2 := autoFinding("sec-2", model.Low, model.KindSecret)
	sec2.KeyCheck = &model.KeyCheck{Status: keycheck.Active, Host: "api.github.com", At: time.Now().UTC()}
	tok.push(autoReport("shop", sec2))
	sec2NoCheck := autoFinding("sec-2", model.Low, model.KindSecret)
	tok.push(autoReport("shop", sec2NoCheck))
	if admin.issues(pid)["sec-2"].Status != statusOpen {
		t.Fatalf("kept active secret must stay open")
	}

	// A7: expired rule ignore is NOT re-ignored; SLA start unchanged (A11).
	fExp := autoFinding("exp-1", model.Low, model.KindSCA)
	tok.push(autoReport("shop", fExp))
	expID := admin.issues(pid)["exp-1"].ID
	e.sql("UPDATE findings SET ignore_until = now() - interval '1 minute', sla_start = $2 WHERE id = $1", expID, pastSLA)
	e.s.maintain(t.Context())
	if admin.issues(pid)["exp-1"].Status != statusOpen {
		t.Fatal("expired rule ignore should reopen")
	}
	tok.push(autoReport("shop", fExp))
	if admin.issues(pid)["exp-1"].Status != statusOpen {
		t.Fatal("expired rule ignore must not be re-ignored")
	}
	var afterSLA time.Time
	e.value(&afterSLA, "SELECT sla_start FROM findings WHERE id = $1", expID)
	if !afterSLA.Equal(pastSLA) {
		t.Errorf("SLA start changed on rule ignore expiry: got %v, want %v", afterSLA, pastSLA)
	}

	// A7: fixed then reopened re-evaluates fresh (does not keep old rule ignore, matches current rule).
	fFix := autoFinding("fix-1", model.Low, model.KindSCA)
	tok.push(autoReport("shop", fFix))
	if admin.issues(pid)["fix-1"].Status != statusIgnored {
		t.Fatal("fix-1 should be rule-ignored")
	}
	// Empty SCA report marks fix-1 as fixed.
	tok.push(autoReport("shop"))
	if admin.issues(pid)["fix-1"].Status != statusFixed {
		t.Fatalf("fix-1 should be fixed, got %s", admin.issues(pid)["fix-1"].Status)
	}
	// Disable first rule so the second rule now matches when fix-1 returns.
	dis := ignoreRuleBody("First rule", 20, "first reason", map[string]any{"severities": []string{"high", "low"}})
	dis["enabled"] = false
	admin.do("PUT", fmt.Sprintf("/api/automation/rules/%d", rFirst.ID), dis, 200, nil)
	tok.push(autoReport("shop", fFix))
	issFix := admin.issues(pid)["fix-1"]
	if issFix.Status != statusIgnored || issFix.IgnoredBy != "rule" || issFix.IgnoreReason != "second reason" {
		t.Errorf("fixed->reopened should re-evaluate against current rules, got %+v", issFix)
	}

	// A10: policy file overrides rule.
	fPol := autoFinding("pol-1", model.Low, model.KindSCA)
	tok.push(autoReport("shop", fPol))
	if admin.issues(pid)["pol-1"].IgnoredBy != "rule" {
		t.Fatal("pol-1 should start ignored by rule")
	}
	fPolIgnored := autoFinding("pol-1", model.Low, model.KindSCA)
	fPolIgnored.Ignored = true
	fPolIgnored.IgnoreReason = "from policy"
	tok.push(autoReport("shop", fPolIgnored))
	if got := admin.issues(pid)["pol-1"]; got.Status != statusIgnored || got.IgnoredBy != "policy" || got.IgnoreReason != "from policy" {
		t.Errorf("policy must override rule, got %+v", got)
	}

	// A5: ignoreIssues off prevents new auto-ignores.
	admin.turn(false, "ignoreIssues")
	tok.push(autoReport("shop", autoFinding("no-ign", model.Low, model.KindSCA)))
	if admin.issues(pid)["no-ign"].Status != statusOpen {
		t.Fatal("ignoreIssues off must prevent new auto-ignores")
	}
	// A17: creating/updating ignore rule while ignoreIssues is off -> 409.
	admin.wantConflict("POST", "/api/automation/rules", ignoreRuleBody("blocked", 10, "r", map[string]any{"severities": []string{"low"}}))
}

func TestA5MatchingConditions(t *testing.T) {
	t.Parallel()
	_, admin, tok, _ := autoEnv(t, nil)
	admin.turn(true, "automation")

	// Project prefix (case-sensitive), package prefix (case-insensitive), issue alias prefix (case-insensitive),
	// environment "" vs named, only: dev, test, notImported, lowEpss (0 excluded), noFix vs fixable.
	admin.createRule(ignoreRuleBody("shop-deps", 10, "noise", map[string]any{
		"severities":  []string{"low", "medium"},
		"kinds":       []string{"sca"},
		"environment": "",
		"project":     "shop-*",
		"package":     "LOD*",
		"issue":       "ghsa-abc*",
		"only":        []string{"dev", "notImported", "noFix", "lowEpss"},
	}))
	admin.createRule(ignoreRuleBody("tests", 10, "test code", map[string]any{
		"kinds": []string{"code"},
		"only":  []string{"test"},
	}))

	pidMatch := admin.newProject("shop-web", "")
	pidCase := admin.newProject("Shop-web", "")
	var prodProj project
	admin.do("POST", "/api/projects", map[string]string{"name": "shop-api", "environment": "production"}, 201, &prodProj)

	mk := func(fp string, epss float64, fix string, dev bool, reach model.Reachability, pkg, alias string) model.Finding {
		f := autoFinding(fp, model.Low, model.KindSCA)
		f.EPSS = epss
		f.Reachability = reach
		f.Package = &model.Package{Name: pkg, Version: "1.0.0", Ecosystem: "npm", FixedVersion: fix, Dev: dev}
		f.Aliases = []string{alias}
		return f
	}
	testCode := autoFinding("t-code", model.High, model.KindCode)
	testCode.Test = true
	prodCode := autoFinding("p-code", model.High, model.KindCode)

	tok.push(autoReport("shop-web",
		mk("hit", 0.005, "", true, model.ReachNotCalled, "lodash", "GHSA-ABC-123"),
		mk("zero-epss", 0, "", true, model.ReachNotImported, "lodash", "GHSA-ABC-123"),
		mk("has-fix", 0.005, "2.0.0", true, model.ReachNotImported, "lodash", "GHSA-ABC-123"),
		mk("imported", 0.005, "", true, model.ReachImported, "lodash", "GHSA-ABC-123"),
		mk("not-dev", 0.005, "", false, model.ReachNotImported, "lodash", "GHSA-ABC-123"),
		mk("wrong-pkg", 0.005, "", true, model.ReachNotImported, "express", "GHSA-ABC-123"),
		mk("wrong-alias", 0.005, "", true, model.ReachNotImported, "lodash", "GHSA-XYZ-999"),
		testCode,
		prodCode,
	))
	iss := admin.issues(pidMatch)
	if iss["hit"].Status != statusIgnored || iss["t-code"].Status != statusIgnored {
		t.Fatalf("expected hit and t-code ignored: hit=%s t-code=%s", iss["hit"].Status, iss["t-code"].Status)
	}
	for _, fp := range []string{"zero-epss", "has-fix", "imported", "not-dev", "wrong-pkg", "wrong-alias", "p-code"} {
		if iss[fp].Status != statusOpen {
			t.Errorf("%s should stay open, got %s", fp, iss[fp].Status)
		}
	}

	// Case-sensitive project mismatch.
	rCase := testReport(mk("hit", 0.005, "", true, model.ReachNotImported, "lodash", "GHSA-ABC-123"))
	rCase.Project = "Shop-web"
	tok.push(rCase)
	if admin.issues(pidCase)["hit"].Status != statusOpen {
		t.Error("project match must be case-sensitive")
	}
	// Environment mismatch.
	rProd := testReport(mk("hit", 0.005, "", true, model.ReachNotImported, "lodash", "GHSA-ABC-123"))
	rProd.Project, rProd.Environment = "shop-api", "production"
	tok.push(rProd)
	if admin.issues(prodProj.ID)["hit"].Status != statusOpen {
		t.Error("environment '' must not match production")
	}
}

func TestA13ToA17AutoTicketsAndLimits(t *testing.T) {
	t.Parallel()
	e, admin, tok, ft := autoEnv(t, nil)
	admin.turn(true, "automation")

	// A17: ticket rule refused while tickets flag is off.
	admin.wantConflict("POST", "/api/automation/rules", ticketRuleBody("tkt", "jira", map[string]any{"severities": []string{"critical"}}))
	admin.turn(true, "tickets")
	setupJira(admin)

	// Pre-existing open issue must NOT get a ticket when rule is added later.
	pid := admin.newProject("app", testRepo)
	admin.do("PATCH", fmt.Sprintf("/api/projects/%d", pid), map[string]any{"githubIssues": true}, 200, nil)
	pre := autoFinding("pre-open", model.Critical, model.KindSCA)
	tok.push(testReport(pre))

	// Add ignore rule + Jira ticket rule + GitHub ticket rule.
	admin.createRule(ignoreRuleBody("ign-low", 10, "low", map[string]any{"severities": []string{"low"}}))
	tRule := admin.createRule(ticketRuleBody("jira-crit", "jira", map[string]any{"severities": []string{"critical", "low"}}))
	ghRule := admin.createRule(ticketRuleBody("gh-high", "github", map[string]any{"severities": []string{"high"}}))

	// Push pre-open + 12 new criticals (scores 900..911) + 1 low (ignored by rule) + 1 high (GitHub).
	fs := []model.Finding{pre, autoFinding("low-ign", model.Low, model.KindSCA), autoFinding("high-gh", model.High, model.KindSCA)}
	for i := range 12 {
		f := autoFinding(fmt.Sprintf("crit-%02d", i), model.Critical, model.KindSCA)
		f.Score = 900 + i
		fs = append(fs, f)
	}
	tok.push(testReport(fs...))

	// A13: pre-open and rule-ignored low-ign are not queued; 12 criticals + 1 high = 13 queued.
	e.wantCount(13, "automation_ticket_queue")

	// A14: first maintain sends at most 10, highest scores first (crit-11..crit-02).
	e.s.maintain(t.Context())
	calls := ft.take()
	created := 0
	for _, c := range calls {
		if c.creates() {
			created++
		}
	}
	if created != 10 {
		t.Fatalf("first maintain created %d tickets, want 10", created)
	}
	iss := admin.issues(pid)
	if iss["crit-11"].Ticket == nil || iss["crit-11"].Ticket.CreatedBy != "rule: jira-crit" {
		t.Fatalf("highest score crit-11 ticket = %+v", iss["crit-11"].Ticket)
	}
	if iss["crit-00"].Ticket != nil || iss["high-gh"].Ticket != nil {
		t.Fatalf("lower scores should still wait: crit-00=%+v high-gh=%+v", iss["crit-00"].Ticket, iss["high-gh"].Ticket)
	}
	if h := admin.issueHistory(iss["crit-11"].ID); h[0].Actor != "rule: jira-crit" || h[0].Action != "ticket" {
		t.Errorf("unexpected ticket history: %+v", h[0])
	}
	if len(admin.audits("finding.ticket")) != 10 {
		t.Errorf("expected 10 finding.ticket audits, got %d", len(admin.audits("finding.ticket")))
	}

	// Second maintain sends the remaining 3 (including GitHub after checking repo is private).
	e.s.maintain(t.Context())
	if iss = admin.issues(pid); iss["high-gh"].Ticket == nil || iss["high-gh"].Ticket.Target != "github" {
		t.Fatalf("high-gh ticket = %+v", iss["high-gh"].Ticket)
	}
	e.wantCount(0, "automation_ticket_queue")

	// A14: 20 tickets per rule per 24h cap (tRule already has 12). Queue 10 more -> only 8 more sent.
	more := append([]model.Finding{}, fs...)
	for i := range 10 {
		f := autoFinding(fmt.Sprintf("cap-%02d", i), model.Critical, model.KindSCA)
		f.Score = 800 + i
		more = append(more, f)
	}
	tok.push(testReport(more...))
	e.s.maintain(t.Context())
	var tRuleSent int
	e.value(&tRuleSent, "SELECT count(*) FROM tickets WHERE rule_id = $1", tRule.ID)
	if tRuleSent != maxAutoTicketsPerRule24h {
		t.Fatalf("tRuleSent = %d, want %d", tRuleSent, maxAutoTicketsPerRule24h)
	}
	var waiting int
	e.value(&waiting, "SELECT count(*) FROM automation_ticket_queue WHERE rule_id = $1", tRule.ID)
	if waiting != 2 {
		t.Fatalf("waiting after 24h cap = %d, want 2", waiting)
	}

	// A16: definite failure retries after 15m up to 3 attempts, records lastError (<= 300), clears on success.
	longMsg := strings.Repeat("e", 400)
	ft.on(onlyFor(onCreate, 400, longMsg))
	fRetry := autoFinding("retry-1", model.High, model.KindSCA)
	tok.push(testReport(append(more, fRetry)...))
	e.s.maintain(t.Context())
	var gotRule automationRule
	var rules []automationRule
	admin.do("GET", "/api/automation/rules", nil, 200, &rules)
	for _, r := range rules {
		if r.ID == ghRule.ID {
			gotRule = r
		}
	}
	if gotRule.LastError == "" || len([]rune(gotRule.LastError)) > 300 || gotRule.LastErrorAt == nil {
		t.Fatalf("expected truncated lastError and lastErrorAt, got %+v", gotRule)
	}
	// Not retried immediately before 15m.
	var attempts int
	e.value(&attempts, "SELECT attempts FROM automation_ticket_queue WHERE rule_id = $1", ghRule.ID)
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
	e.s.maintain(t.Context())
	e.value(&attempts, "SELECT attempts FROM automation_ticket_queue WHERE rule_id = $1", ghRule.ID)
	if attempts != 1 {
		t.Fatalf("must not retry before 15m, got attempts = %d", attempts)
	}
	// Advance retry_at twice more -> dropped after 3rd failure.
	for want := 2; want <= 3; want++ {
		e.sql("UPDATE automation_ticket_queue SET retry_at = now() - interval '1 second' WHERE rule_id = $1", ghRule.ID)
		e.s.maintain(t.Context())
	}
	e.wantCount(0, "automation_ticket_queue WHERE rule_id = $1", ghRule.ID)

	// Next success clears lastError.
	ft.on(nil)
	tok.push(testReport(append(more, fRetry, autoFinding("retry-ok", model.High, model.KindSCA))...))
	e.s.maintain(t.Context())
	admin.do("GET", "/api/automation/rules", nil, 200, &rules)
	for _, r := range rules {
		if r.ID == ghRule.ID && (r.LastError != "" || r.LastErrorAt != nil) {
			t.Fatalf("lastError should clear on success: %+v", r)
		}
	}

	// A16: unknown response leaves ticket status 'unknown' and does not retry.
	ft.on(onlyFor(onCreate, 502, "{}"))
	tok.push(testReport(append(more, fRetry, autoFinding("retry-ok", model.High, model.KindSCA), autoFinding("unk-1", model.High, model.KindSCA))...))
	e.s.maintain(t.Context())
	if tkt := admin.issues(pid)["unk-1"].Ticket; tkt == nil || tkt.Status != ticketUnknown {
		t.Fatalf("unk-1 ticket = %+v, want unknown", tkt)
	}
	e.wantCount(0, "automation_ticket_queue WHERE rule_id = $1", ghRule.ID)

	// Two servers calling maintain concurrently create only one ticket.
	ft.on(nil)
	s2 := startEnv(t, e.db, func(c *Config) {
		c.SecretKey = testKey
		c.GitTokenHost = "github.com"
		c.GitTokenOrg = "acme"
		c.IssuesToken = testIssuesPAT
	})
	s2.s.trackers = &http.Client{Transport: ft}
	ft.take()
	tok.push(testReport(append(more, fRetry, autoFinding("retry-ok", model.High, model.KindSCA), autoFinding("unk-1", model.High, model.KindSCA), autoFinding("race-1", model.High, model.KindSCA))...))
	var wg sync.WaitGroup
	for _, srv := range []*server{e.s, s2.s} {
		wg.Add(1)
		go func(srv *server) {
			defer wg.Done()
			_ = srv.sendAutomationTickets(t.Context())
		}(srv)
	}
	wg.Wait()
	creates := 0
	for _, c := range ft.take() {
		if c.creates() {
			creates++
		}
	}
	if creates != 1 {
		t.Fatalf("concurrent maintain created %d tickets, want 1", creates)
	}
}

func TestA16WebhookAutoTicket(t *testing.T) {
	t.Parallel()
	_, admin, tok, ft := autoEnv(t, nil)
	admin.turn(true, "automation", "tickets")
	admin.do("PUT", "/api/trackers/webhook", map[string]any{
		"site":    "https://hooks.example.com/tickets",
		"project": "https://tickets.example.com/browse/",
		"token":   "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
	}, 200, nil)
	admin.createRule(ticketRuleBody("hook-rule", "webhook", map[string]any{"severities": []string{"critical"}}))
	pid := admin.newProject("svc", "")
	ft.on(onlyFor(onCreate, 200, `{"url":"https://tickets.example.com/browse/42"}`))
	tok.push(autoReport("svc", autoFinding("c1", model.Critical, model.KindSCA)))
	admin.env.s.maintain(t.Context())
	if tkt := admin.issues(pid)["c1"].Ticket; tkt == nil || tkt.Status != ticketDone || tkt.URL != "https://tickets.example.com/browse/42" || tkt.CreatedBy != "rule: hook-rule" {
		t.Fatalf("webhook ticket = %+v", tkt)
	}
}

func TestA20ConcurrentDeleteAndIngest(t *testing.T) {
	t.Parallel()
	_, admin, tok, _ := autoEnv(t, nil)
	admin.turn(true, "automation")
	admin.newProject("race-proj", "")

	var wg sync.WaitGroup
	stop := make(chan struct{})
	errCh := make(chan error, 32)

	wg.Go(func() {
		for i := range 25 {
			r := admin.createRule(ignoreRuleBody(fmt.Sprintf("r-%d", i), 10, "temp", map[string]any{"severities": []string{"low"}}))
			q := ""
			if i%2 == 0 {
				q = "?reopen=true"
			}
			if code := admin.status("DELETE", fmt.Sprintf("/api/automation/rules/%d%s", r.ID, q), ""); code != 204 {
				errCh <- fmt.Errorf("delete rule %d: status %d", r.ID, code)
			}
		}
		close(stop)
	})
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			rep := testReport(autoFinding(fmt.Sprintf("f-%d", i%5), model.Low, model.KindSCA))
			rep.Project = "race-proj"
			b, err := json.Marshal(rep)
			if err != nil {
				errCh <- err
				return
			}
			if code := tok.status("POST", "/api/ingest", string(b)); code != 200 {
				errCh <- fmt.Errorf("ingest %d: status %d", i, code)
			}
		}
	})
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestA15MigrationBackfill(t *testing.T) {
	t.Parallel()
	dsn := newDB(t)
	ctx := t.Context()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name < "migrations/015" {
			sql, _ := migrations.ReadFile(name)
			exec(string(sql))
			exec("INSERT INTO schema_migrations (name) VALUES ($1)", name)
		}
	}
	exec("INSERT INTO orgs (name) VALUES ('acme')")
	exec("INSERT INTO projects (org_id, name) SELECT id, 'p' FROM orgs")
	ins := func(fp, status, by string) int64 {
		var id int64
		if err := db.QueryRow(ctx, `INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status, ignored_by)
			SELECT org_id, id, $1, 'sca', 'low', 1, 100, 'unknown', false, false, '', '{}', $2, $3 FROM projects RETURNING id`, fp, status, by).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	idUserIgn := ins("user-ign", "ignored", "user")
	idManualReopen := ins("manual-reopen", "open", "")
	idFixedAfterManual := ins("fixed-after-manual", "open", "")
	idUntouched := ins("untouched", "open", "")
	idFixed := ins("still-fixed", "fixed", "user")
	exec("INSERT INTO finding_events (finding_id, actor, action) VALUES ($1, 'a@example.com', 'reopened')", idManualReopen)
	exec("INSERT INTO finding_events (finding_id, actor, action) VALUES ($1, 'a@example.com', 'ignored'), ($1, 'scan', 'fixed'), ($1, 'scan', 'reopened')", idFixedAfterManual)

	e := startEnv(t, dsn, nil)
	check := func(fp string, id int64, want bool) {
		t.Helper()
		var got bool
		e.value(&got, "SELECT rule_done FROM findings WHERE id = $1", id)
		if got != want {
			t.Errorf("%s rule_done = %t, want %t", fp, got, want)
		}
	}
	check("user-ign", idUserIgn, true)
	check("manual-reopen", idManualReopen, true)
	check("fixed-after-manual", idFixedAfterManual, false)
	check("untouched", idUntouched, false)
	check("still-fixed", idFixed, false)
	_ = slices.Equal[[]int]
}

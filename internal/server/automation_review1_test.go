package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestAutoReviewSkipContinuesBatch(t *testing.T) {
	t.Parallel()
	e, admin, tok, ft := autoEnv(t, nil)
	admin.turn(true, "automation", "tickets")
	setupJira(admin)
	admin.createRule(ticketRuleBody("jira-crit", "jira", map[string]any{"severities": []string{"critical"}}))
	pid := admin.newProject("app", "")
	f1 := autoFinding("c1", model.Critical, model.KindSCA)
	f1.Score = 950
	f2 := autoFinding("c2", model.Critical, model.KindSCA)
	f2.Score = 900
	tok.push(autoReport("app", f1, f2))

	// Give c1 a manual ticket directly right before sendAutomationTickets (skipping prune).
	iss := admin.issues(pid)
	e.sql(`INSERT INTO tickets (finding_id, org_id, target, status, base, created_by)
		SELECT id, org_id, 'jira', 'done', 'https://acme.atlassian.net/browse/', 'human@example.com' FROM findings WHERE id = $1`, iss["c1"].ID)
	// Calling sendAutomationTickets must skip c1 (already ticketed) and still send c2 in the same run.
	if err := e.s.sendAutomationTickets(t.Context()); err != nil {
		t.Fatal(err)
	}
	if tkt := admin.issues(pid)["c2"].Ticket; tkt == nil || tkt.CreatedBy != "rule: jira-crit" {
		t.Fatalf("c2 should have been sent despite skipped c1, got %+v", tkt)
	}
	creates := 0
	for _, c := range ft.take() {
		if c.creates() {
			creates++
		}
	}
	if creates != 1 {
		t.Fatalf("created %d tickets, want 1", creates)
	}
}

func TestAutoReviewQuotaRaceTwoServers(t *testing.T) {
	t.Parallel()
	e, admin, tok, ft := autoEnv(t, nil)
	admin.turn(true, "automation", "tickets")
	setupJira(admin)
	rule := admin.createRule(ticketRuleBody("jira-all", "jira", map[string]any{"severities": []string{"critical"}}))
	pid := admin.newProject("app", "")

	// Seed 19 already-sent tickets within the last 24 hours.
	seed := make([]model.Finding, 0, 21)
	for i := range 19 {
		seed = append(seed, autoFinding(fmt.Sprintf("old-%02d", i), model.Critical, model.KindSCA))
	}
	tok.push(autoReport("app", seed...))
	iss := admin.issues(pid)
	for i := range 19 {
		e.sql(`INSERT INTO tickets (finding_id, org_id, target, status, base, created_by, rule_id)
			SELECT id, org_id, 'jira', 'done', 'https://acme.atlassian.net/browse/', 'rule: jira-all', $2 FROM findings WHERE id = $1`,
			iss[fmt.Sprintf("old-%02d", i)].ID, rule.ID)
	}
	e.sql("DELETE FROM automation_ticket_queue")

	// Queue 2 new findings; run two servers concurrently -> exactly 20 total tickets, 1 left waiting.
	tok.push(autoReport("app", append(seed, autoFinding("new-1", model.Critical, model.KindSCA), autoFinding("new-2", model.Critical, model.KindSCA))...))
	s2 := startEnv(t, e.db, func(c *Config) { c.SecretKey = testKey })
	s2.s.trackers = &http.Client{Transport: ft}
	var wg sync.WaitGroup
	for _, srv := range []*server{e.s, s2.s} {
		wg.Go(func() {
			if err := srv.sendAutomationTickets(t.Context()); err != nil {
				t.Errorf("sendAutomationTickets: %v", err)
			}
		})
	}
	wg.Wait()
	var sent, waiting int
	e.value(&sent, "SELECT count(*) FROM tickets WHERE rule_id = $1", rule.ID)
	e.value(&waiting, "SELECT count(*) FROM automation_ticket_queue WHERE rule_id = $1", rule.ID)
	if sent != 20 || waiting != 1 {
		t.Fatalf("after quota race: sent=%d waiting=%d, want 20 and 1", sent, waiting)
	}
}

func TestAutoReviewConcurrentTicketQueueIngestDeleteAndUpdate(t *testing.T) {
	t.Parallel()
	e, admin, tok, ft := autoEnv(t, nil)
	admin.turn(true, "automation", "tickets")
	setupJira(admin)
	admin.do("PUT", "/api/trackers/gitlab", map[string]any{
		"site": "https://gitlab.com", "project": "acme/sec", "token": "glpat-secret",
	}, 200, nil)
	admin.newProject("race-tkt", "")
	ft.on(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Host, "gitlab.com") && r.Method == "GET" {
			return answerWith(200, `{"visibility":"private"}`), nil
		}
		if strings.Contains(r.URL.Host, "gitlab.com") && r.Method == "POST" {
			return answerWith(201, `{"iid":1}`), nil
		}
		return nil, nil
	})

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Go(func() {
		for i := range 15 {
			r := admin.createRule(ticketRuleBody(fmt.Sprintf("tr-%d", i), "jira", map[string]any{"severities": []string{"high"}}))
			tok.push(autoReport("race-tkt", autoFinding(fmt.Sprintf("tf-%d", i), model.High, model.KindSCA)))
			if i%2 == 0 {
				body := ticketRuleBody(r.Name, "gitlab", map[string]any{"severities": []string{"high"}})
				body["enabled"] = true
				raw, _ := json.Marshal(body)
				admin.status("PUT", fmt.Sprintf("/api/automation/rules/%d", r.ID), string(raw))
			}
			if code := admin.status("DELETE", fmt.Sprintf("/api/automation/rules/%d", r.ID), ""); code != 204 {
				t.Errorf("delete rule %d: status %d", r.ID, code)
			}
		}
		close(stop)
	})
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := e.s.sendAutomationTickets(t.Context()); err != nil {
				t.Errorf("sendAutomationTickets: %v", err)
			}
		}
	})
	wg.Wait()
}

func TestAutoReviewErrorOrderAuditAndPreviewSafety(t *testing.T) {
	t.Parallel()
	e, admin, tok, _ := autoEnv(t, nil)
	admin.turn(true, "automation", "tickets")
	setupJira(admin)
	rule := admin.createRule(ticketRuleBody("tkt", "jira", map[string]any{"severities": []string{"high"}}))

	// PUT nonexistent rule while tickets flag is off -> 404 (not 409); existing rule -> 409.
	admin.turn(false, "tickets")
	admin.do("PUT", "/api/automation/rules/999999", ticketRuleBody("x", "jira", map[string]any{"severities": []string{"high"}}), 404, nil)
	admin.wantConflict("PUT", fmt.Sprintf("/api/automation/rules/%d", rule.ID), ticketRuleBody("tkt", "jira", map[string]any{"severities": []string{"high"}}))

	// DELETE ?reopen=true on a ticket rule must not log ", reopened".
	admin.do("DELETE", fmt.Sprintf("/api/automation/rules/%d?reopen=true", rule.ID), nil, 204, nil)
	if got := admin.audits("automation.delete"); len(got) != 1 || strings.Contains(got[0], "reopened") {
		t.Fatalf("ticket rule delete audit = %v, should not mention reopened", got)
	}

	// Preview redacts raw secret title and matches 30-day keyCheck window.
	admin.newProject("sec-proj", "")
	oldSec := autoFinding("old-sec", model.Low, model.KindSecret)
	oldSec.Title = "Leak ghp_VERYSECRETVALUE"
	oldSec.RuleID = "github-pat"
	oldSec.KeyCheck = &model.KeyCheck{Status: keycheck.Active, Host: "api.github.com", At: time.Now().UTC().Add(-40 * 24 * time.Hour)}
	freshSec := autoFinding("fresh-sec", model.Low, model.KindSecret)
	freshSec.Title = "Leak ghp_FRESHSECRET"
	freshSec.RuleID = "github-pat"
	freshSec.KeyCheck = &model.KeyCheck{Status: keycheck.Active, Host: "api.github.com", At: time.Now().UTC()}
	tok.push(autoReport("sec-proj", oldSec, freshSec))

	var prev rulePreviewResponse
	admin.do("POST", "/api/automation/rules/preview", map[string]any{
		"action":     map[string]any{"type": "ignore", "reason": "r", "days": 10},
		"conditions": map[string]any{"kinds": []string{"secret"}},
	}, 200, &prev)
	if prev.Matches != 1 || len(prev.Examples) != 1 {
		t.Fatalf("preview = %+v, want only old-sec (keyCheck > 30d)", prev)
	}
	if strings.Contains(prev.Examples[0].Title, "VERYSECRETVALUE") || prev.Examples[0].Title != "Hard-coded secret: github pat" {
		t.Fatalf("preview leaked raw secret title: %q", prev.Examples[0].Title)
	}

	// Prune drops queued ticket when finding is fixed or rule is disabled/changed.
	admin.turn(true, "tickets")
	r2 := admin.createRule(ticketRuleBody("tkt2", "jira", map[string]any{"severities": []string{"critical"}}))
	e.sql("UPDATE automation_rules SET last_error = 'boom', last_error_at = now() WHERE id = $1", r2.ID)
	tok.push(autoReport("sec-proj", oldSec, freshSec, autoFinding("q1", model.Critical, model.KindSCA)))
	e.wantCount(1, "automation_ticket_queue WHERE rule_id = $1", r2.ID)
	// Switch rule target to webhook -> clears lastError and queue rows.
	upd := ticketRuleBody("tkt2", "webhook", map[string]any{"severities": []string{"critical"}})
	upd["enabled"] = true
	var got automationRule
	admin.do("PUT", fmt.Sprintf("/api/automation/rules/%d", r2.ID), upd, 200, &got)
	if got.LastError != "" || got.LastErrorAt != nil || got.Waiting != 0 {
		t.Fatalf("action change should clear lastError and queue: %+v", got)
	}
}

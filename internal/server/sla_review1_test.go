package server

// Tests of docs/specs/triage-sla-export-tickets.md, "Bổ sung MR 1 sau review".
// The code at the start of every name is that of the example in the specification.

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// policyIgnore makes a finding look as if the policy file ignored it until a
// time, long after it was found.
func (e *env) policyIgnore(fp string, until time.Time) {
	e.Helper()
	e.since(fp, ago(100*day))
	e.sql("UPDATE findings SET ignore_until = $2 WHERE fingerprint = $1", fp, until)
	e.wantCount(1, "findings WHERE fingerprint = $1 AND severity = 'high' AND status = 'ignored' AND ignored_by = 'policy'", fp)
}

func TestA10ePolicyIgnoreExpiredBeforeMaintain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	later := timePtr(time.Now().Add(time.Hour).UTC())
	c.newToken().push(testReport(byPolicy("active", later), byPolicy("expired", later), byPolicy("almost", later), byPolicy("overdue", later)))

	expired, almost, overdue := ago(time.Minute), ago(30*day-time.Minute), ago(30*day+time.Minute)
	e.policyIgnore("active", *later)
	e.policyIgnore("expired", expired)
	e.policyIgnore("almost", almost)
	e.policyIgnore("overdue", overdue)

	c.wantNoDue("active")
	c.wantDueAt("expired", expired, 30, false)
	c.wantDueAt("almost", almost, 30, false)
	c.wantDueAt("overdue", overdue, 30, true)
	c.wantList("&overdue=1", "overdue")
}

func TestA10fUserIgnoresAfterPolicyIgnoreExpired(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true}`)
	m, _ := c.addUser("m@example.com", "member")
	c.newToken().push(testReport(byPolicy("1", timePtr(time.Now().Add(time.Hour).UTC()))))
	expired := ago(time.Minute)
	e.policyIgnore("1", expired)

	list, _ := m.dues("")
	path := fmt.Sprintf("/api/findings/%d", list["1"].ID)
	m.do("PATCH", path, `{"status":"ignored","reason":"x"}`, 200, nil)
	m.wantNoDue("1")
	m.do("PATCH", path, `{"status":"open"}`, 200, nil)
	m.wantDueAt("1", expired, 30, false)
}

func TestA11bShutdownWhileSlackAnswers(t *testing.T) {
	t.Parallel()
	slack := newSlackFake(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	slack.onPost = cancel // before Slack answers 200
	e := newEnv(t, func(c *Config) { c.SlackWebhook = slack.hook })
	c := e.login("acme", "a@example.com", "admin")
	c.setFeatures(`{"sla":true,"slaSlack":true}`)
	c.newToken().push(slaReport(finding("1")))
	e.since("1", ago(31*day))

	// The specification does not say what it returns here.
	if err := e.s.notifyOverdue(ctx); err != nil {
		t.Logf("notifyOverdue: %v", err)
	}
	slack.wantMessages(e, 1, "the server stops while Slack answers")
	if ctx.Err() == nil {
		t.Fatal("the context was not cancelled")
	}
	e.wantCount(1, "org_settings WHERE overdue_sent_at IS NOT NULL")
	e.wantCount(1, "findings WHERE overdue_notified_at IS NOT NULL")

	e.sql("UPDATE org_settings SET overdue_retry_at = now() - interval '1 second'")
	e.notifyOverdue()
	slack.wantMessages(e, 1, "the next run after the restart")
}

-- Automation rules that temporarily ignore matching findings or queue tickets for new ones.
CREATE TABLE automation_rules (
	id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	org_id        bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
	name          text NOT NULL,
	enabled       boolean NOT NULL DEFAULT true,
	action        jsonb NOT NULL,
	conditions    jsonb NOT NULL,
	created_at    timestamptz NOT NULL DEFAULT now(),
	created_by    text NOT NULL,
	last_error    text NOT NULL DEFAULT '',
	last_error_at timestamptz
);
CREATE UNIQUE INDEX automation_rules_org_name ON automation_rules (org_id, lower(name));
CREATE INDEX automation_rules_org ON automation_rules (org_id, id);

-- Findings waiting for an automatic ticket; maintain sends them with limits and retries.
CREATE TABLE automation_ticket_queue (
	id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	org_id     bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
	finding_id bigint NOT NULL UNIQUE REFERENCES findings ON DELETE CASCADE,
	rule_id    bigint NOT NULL REFERENCES automation_rules ON DELETE CASCADE,
	target     text NOT NULL CHECK (target IN ('jira', 'github', 'gitlab', 'redmine', 'webhook')),
	attempts   int NOT NULL DEFAULT 0,
	retry_at   timestamptz NOT NULL DEFAULT now(),
	created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX automation_ticket_queue_rule ON automation_ticket_queue (rule_id);
CREATE INDEX automation_ticket_queue_due ON automation_ticket_queue (retry_at, id);

ALTER TABLE findings DROP CONSTRAINT findings_ignored_by_check,
	ADD CONSTRAINT findings_ignored_by_check CHECK (ignored_by IN ('', 'user', 'policy', 'rule'));
ALTER TABLE findings
	ADD COLUMN rule_id bigint REFERENCES automation_rules ON DELETE SET NULL,
	ADD COLUMN rule_done boolean NOT NULL DEFAULT false;
CREATE INDEX findings_rule ON findings (rule_id) WHERE rule_id IS NOT NULL;

-- Findings that a person already ignored or reopened are left alone by rules.
UPDATE findings f SET rule_done = true
WHERE f.status <> 'fixed' AND (
	f.ignored_by = 'user'
	OR EXISTS (
		SELECT 1 FROM finding_events e
		WHERE e.finding_id = f.id
			AND e.action IN ('ignored', 'reopened')
			AND e.actor NOT IN ('scan', 'policy', 'system', 'rule')
			AND e.id > coalesce((SELECT max(x.id) FROM finding_events x WHERE x.finding_id = f.id AND x.action = 'fixed'), 0)
	)
);

ALTER TABLE tickets ADD COLUMN rule_id bigint REFERENCES automation_rules ON DELETE SET NULL;
CREATE INDEX tickets_rule_created ON tickets (rule_id, created_at) WHERE rule_id IS NOT NULL;

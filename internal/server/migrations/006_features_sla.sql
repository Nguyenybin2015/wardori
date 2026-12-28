-- What an organisation switched on. No row: the defaults in sla.go.
CREATE TABLE org_settings (
    org_id           bigint PRIMARY KEY REFERENCES orgs ON DELETE CASCADE,
    sla              boolean NOT NULL DEFAULT false,
    sla_slack        boolean NOT NULL DEFAULT false,
    sla_critical     int CHECK (sla_critical BETWEEN 1 AND 3650), -- days to fix; NULL: no deadline
    sla_high         int CHECK (sla_high BETWEEN 1 AND 3650),
    sla_medium       int CHECK (sla_medium BETWEEN 1 AND 3650),
    sla_low          int CHECK (sla_low BETWEEN 1 AND 3650),
    -- The daily message about overdue findings.
    overdue_sent_at  timestamptz,
    overdue_retry_at timestamptz,
    overdue_day      date, -- UTC day that overdue_tries counts
    overdue_tries    int NOT NULL DEFAULT 0
);

-- The time to fix a finding runs from sla_start. It moves when a fixed finding
-- comes back or the policy file stops ignoring it, never when a user reopens it.
ALTER TABLE findings ADD COLUMN sla_start timestamptz NOT NULL DEFAULT now();
ALTER TABLE findings ADD COLUMN overdue_notified_at timestamptz;
UPDATE findings f SET sla_start = coalesce((
    SELECT max(e.at) FROM finding_events e WHERE e.finding_id = f.id
        AND (e.actor = 'scan' AND e.action IN ('reopened', 'ignored') OR e.actor = 'policy' AND e.action = 'reopened')), f.first_seen);

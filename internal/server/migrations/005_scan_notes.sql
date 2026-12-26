ALTER TABLE scans ADD COLUMN notes jsonb NOT NULL DEFAULT '[]';

CREATE INDEX findings_project_expiry ON findings (project_id, ignore_until) INCLUDE (severity, score)
    WHERE status = 'ignored' AND ignore_until IS NOT NULL;
CREATE INDEX findings_org_expiry ON findings (org_id, ignore_until)
    WHERE status = 'ignored' AND ignore_until IS NOT NULL;

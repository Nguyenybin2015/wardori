-- When the weekly Slack message is sent (1 is Monday, hours are UTC), and what
-- was done about it: no message for a time up to report_after.
ALTER TABLE org_settings
	ADD COLUMN report_day int NOT NULL DEFAULT 1 CHECK (report_day BETWEEN 1 AND 7),
	ADD COLUMN report_hour int NOT NULL DEFAULT 8 CHECK (report_hour BETWEEN 0 AND 23),
	ADD COLUMN report_after timestamptz,
	ADD COLUMN report_retry_at timestamptz,
	ADD COLUMN report_tries int NOT NULL DEFAULT 0;

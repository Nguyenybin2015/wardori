-- For a webhook, site is the whole address and project what links to tickets start with, or empty.
ALTER TABLE tracker_config DROP CONSTRAINT tracker_config_target_check,
	ADD CONSTRAINT tracker_config_target_check CHECK (target IN ('gitlab', 'redmine', 'webhook'));
ALTER TABLE tickets DROP CONSTRAINT tickets_target_check,
	ADD CONSTRAINT tickets_target_check CHECK (target IN ('jira', 'github', 'gitlab', 'redmine', 'webhook'));

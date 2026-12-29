ALTER TABLE tracker_config DROP CONSTRAINT tracker_config_target_check,
	ADD CONSTRAINT tracker_config_target_check CHECK (target IN ('gitlab', 'redmine'));
ALTER TABLE tickets DROP CONSTRAINT tickets_target_check,
	ADD CONSTRAINT tickets_target_check CHECK (target IN ('jira', 'github', 'gitlab', 'redmine'));

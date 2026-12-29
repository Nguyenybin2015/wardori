-- Trackers that need no more than an address, a project and a token.
CREATE TABLE tracker_config (
	org_id  bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
	target  text NOT NULL CHECK (target IN ('gitlab')),
	site    text NOT NULL,
	project text NOT NULL,
	token   bytea NOT NULL, -- encrypted
	PRIMARY KEY (org_id, target)
);
ALTER TABLE tickets DROP CONSTRAINT tickets_target_check,
	ADD CONSTRAINT tickets_target_check CHECK (target IN ('jira', 'github', 'gitlab'));

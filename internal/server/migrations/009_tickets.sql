-- One ticket per finding in the tracker of the organisation. Wardori only creates it.
CREATE TABLE jira_config (
	org_id      bigint PRIMARY KEY REFERENCES orgs ON DELETE CASCADE,
	site        text NOT NULL,
	email       text NOT NULL,
	token       bytea NOT NULL, -- encrypted
	project_key text NOT NULL,
	issue_type  text NOT NULL
);
CREATE TABLE tickets (
	id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, -- of the attempt: trying again makes a new row
	finding_id bigint NOT NULL UNIQUE REFERENCES findings ON DELETE CASCADE,
	org_id     bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
	target     text NOT NULL CHECK (target IN ('jira', 'github')),
	status     text NOT NULL CHECK (status IN ('creating', 'done', 'unknown')),
	base       text NOT NULL, -- what the link must start with
	url        text NOT NULL DEFAULT '',
	created_by text NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now()
);
-- The repo_key for which somebody confirmed that issues may be opened there.
ALTER TABLE projects ADD COLUMN issues_repo text NOT NULL DEFAULT '';

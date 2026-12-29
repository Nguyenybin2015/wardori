-- The organisation's own key for suggestions by AI, and what was used of its
-- daily limit (UTC).
CREATE TABLE ai_config (
	org_id      bigint PRIMARY KEY REFERENCES orgs ON DELETE CASCADE,
	key         bytea, -- encrypted; removing it keeps the row, or the daily limit could be reset that way
	model       text NOT NULL,
	daily_limit int NOT NULL CHECK (daily_limit BETWEEN 1 AND 1000),
	used_day    date,
	used        int NOT NULL DEFAULT 0
);

-- What AI said about a finding, at most one answer each. Without a verdict there is none yet.
CREATE TABLE finding_suggestions (
	finding_id bigint PRIMARY KEY REFERENCES findings ON DELETE CASCADE,
	asked_at   timestamptz, -- while an answer is awaited
	verdict    text NOT NULL DEFAULT '' CHECK (verdict IN ('', 'likely_real', 'likely_not_a_problem', 'unclear')),
	reason     text NOT NULL DEFAULT '',
	checks     jsonb NOT NULL DEFAULT '[]',
	model      text NOT NULL DEFAULT '',
	basis      bytea, -- hash of what was sent, to tell when it has changed
	created_by text NOT NULL DEFAULT '',
	created_at timestamptz
);

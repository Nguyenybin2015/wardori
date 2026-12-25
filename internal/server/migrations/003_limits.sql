ALTER TABLE orgs ADD COLUMN scan_claimed_at timestamptz; -- last time a queued scan was started, for fair turns

CREATE TABLE server_keys (
    name  text PRIMARY KEY,
    value bytea NOT NULL
);

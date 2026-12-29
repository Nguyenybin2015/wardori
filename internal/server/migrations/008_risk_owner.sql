-- Who answers for ignoring a finding. The index lets the deletion of a user find them.
ALTER TABLE findings ADD COLUMN ignore_owner bigint REFERENCES users ON DELETE SET NULL;
CREATE INDEX findings_ignore_owner ON findings (ignore_owner) WHERE ignore_owner IS NOT NULL;

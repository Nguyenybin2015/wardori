-- Flags of an organisation that somebody changed; the others have the default in features.go.
ALTER TABLE org_settings ADD COLUMN flags jsonb NOT NULL DEFAULT '{}';

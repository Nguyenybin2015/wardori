-- Days without a complete scan after which a project counts as not scanned lately.
ALTER TABLE org_settings ADD COLUMN stale_days int NOT NULL DEFAULT 14 CHECK (stale_days BETWEEN 1 AND 365);

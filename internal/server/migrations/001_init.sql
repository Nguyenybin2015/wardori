CREATE TABLE orgs (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id        bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    email         text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('viewer', 'member', 'admin')),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX users_org ON users (org_id, id);

CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES users ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expiry ON sessions (expires_at);

CREATE TABLE tokens (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id       bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    name         text NOT NULL,
    prefix       text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX tokens_org ON tokens (org_id, id);

CREATE TABLE projects (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id      bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    name        text NOT NULL,
    target_type text NOT NULL DEFAULT 'directory',
    repo_url    text NOT NULL DEFAULT '',
    repo_key    text NOT NULL DEFAULT '', -- host/path, normalised to match webhooks
    branch      text NOT NULL DEFAULT '', -- default branch; empty until known
    state       jsonb NOT NULL DEFAULT '{}', -- kind -> startedAt of the newest report applied to it
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);
CREATE INDEX projects_repo ON projects (repo_key) WHERE repo_key <> '';

CREATE TABLE scans (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id   bigint NOT NULL REFERENCES projects ON DELETE CASCADE,
    status       text NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed')),
    trigger      text NOT NULL,
    branch       text NOT NULL DEFAULT '',
    commit       text NOT NULL DEFAULT '',
    error        text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    heartbeat_at timestamptz,
    attempts     int NOT NULL DEFAULT 0,
    digest       bytea, -- of an ingested report, to recognise replays
    counts       jsonb NOT NULL DEFAULT '{}',
    scanners     jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX scans_project ON scans (project_id, id DESC);
CREATE INDEX scans_running ON scans (heartbeat_at) WHERE status = 'running';
CREATE UNIQUE INDEX scans_queued ON scans (project_id) WHERE status = 'queued';
CREATE UNIQUE INDEX scans_digest ON scans (project_id, digest) WHERE digest IS NOT NULL;

CREATE TABLE findings (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id        bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    project_id    bigint NOT NULL REFERENCES projects ON DELETE CASCADE,
    fingerprint   text NOT NULL,
    kind          text NOT NULL,
    severity      text NOT NULL,
    severity_rank smallint NOT NULL,
    score         int NOT NULL,
    reachability  text NOT NULL,
    kev           boolean NOT NULL,
    fixable       boolean NOT NULL,
    search        text NOT NULL, -- lower case
    data          jsonb NOT NULL, -- model.Finding
    status        text NOT NULL CHECK (status IN ('open', 'fixed', 'ignored')),
    -- The ignore outlives status 'fixed', so an ignored finding that comes back is still ignored.
    ignored_by    text NOT NULL DEFAULT '' CHECK (ignored_by IN ('', 'user', 'policy')),
    ignore_reason text NOT NULL DEFAULT '',
    ignore_until  timestamptz,
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    fixed_at      timestamptz,
    closed_at     timestamptz, -- when it stopped being open, fixed or ignored; drives the trend
    UNIQUE (project_id, fingerprint)
);
CREATE INDEX findings_org_score ON findings (org_id, status, score DESC, id DESC);
CREATE INDEX findings_org_severity ON findings (org_id, status, severity_rank DESC, score DESC, id DESC);
CREATE INDEX findings_org_newest ON findings (org_id, status, first_seen DESC, id DESC);
CREATE INDEX findings_project_score ON findings (project_id, status, score DESC, id DESC);
CREATE INDEX findings_project_open ON findings (project_id, severity) INCLUDE (score) WHERE status = 'open';
CREATE INDEX findings_expiry ON findings (ignore_until) WHERE status = 'ignored' AND ignore_until IS NOT NULL;

CREATE TABLE finding_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id bigint NOT NULL REFERENCES findings ON DELETE CASCADE,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text NOT NULL,
    action     text NOT NULL,
    note       text NOT NULL DEFAULT ''
);
CREATE INDEX finding_events_finding ON finding_events (finding_id, id);

CREATE TABLE packages (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint NOT NULL REFERENCES projects ON DELETE CASCADE,
    name       text NOT NULL,
    version    text NOT NULL,
    data       jsonb NOT NULL -- model.Package
);
CREATE INDEX packages_project ON packages (project_id, name, version, id);

CREATE TABLE audit (
    id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    at     timestamptz NOT NULL DEFAULT now(),
    actor  text NOT NULL,
    action text NOT NULL,
    target text NOT NULL DEFAULT '',
    detail text NOT NULL DEFAULT ''
);
CREATE INDEX audit_org ON audit (org_id, id DESC);

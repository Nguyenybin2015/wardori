CREATE TABLE environments (
    org_id     bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    name       text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, name)
);
INSERT INTO environments (org_id, name)
    SELECT id, unnest(ARRAY['development', 'staging', 'production']) FROM orgs;

-- Everywhere below, environment_ref lets a foreign key keep environments from
-- being deleted while in use; '' means unassigned and refers to nothing.
ALTER TABLE projects ADD COLUMN environment text NOT NULL DEFAULT '';
ALTER TABLE projects ADD COLUMN environment_ref text GENERATED ALWAYS AS (nullif(environment, '')) STORED;
ALTER TABLE projects ADD FOREIGN KEY (org_id, environment_ref) REFERENCES environments (org_id, name);
ALTER TABLE projects DROP CONSTRAINT projects_org_id_name_key;
ALTER TABLE projects ADD UNIQUE (org_id, name, environment);
CREATE INDEX projects_environment ON projects (org_id, environment_ref);

ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL; -- users created by single sign-on
ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('none', 'viewer', 'developer', 'member', 'admin'));

ALTER TABLE sessions ADD COLUMN sso boolean NOT NULL DEFAULT false;

-- Scope columns of tokens and grants: NULL means all, project may end in '*'.
ALTER TABLE tokens ADD COLUMN project text;
ALTER TABLE tokens ADD COLUMN environment text;
ALTER TABLE tokens ADD COLUMN environment_ref text GENERATED ALWAYS AS (nullif(environment, '')) STORED;
ALTER TABLE tokens ADD COLUMN expires_at timestamptz;
ALTER TABLE tokens ADD FOREIGN KEY (org_id, environment_ref) REFERENCES environments (org_id, name);

CREATE TABLE groups (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id        bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    name          text NOT NULL,
    external_name text, -- value in the identity provider's groups claim
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

CREATE TABLE group_members (
    group_id bigint NOT NULL REFERENCES groups ON DELETE CASCADE,
    user_id  bigint NOT NULL REFERENCES users ON DELETE CASCADE,
    via      text NOT NULL CHECK (via IN ('manual', 'sso')),
    PRIMARY KEY (group_id, user_id, via)
);
CREATE INDEX group_members_user ON group_members (user_id);

CREATE TABLE grants (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id          bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    user_id         bigint REFERENCES users ON DELETE CASCADE,
    group_id        bigint REFERENCES groups ON DELETE CASCADE,
    role            text NOT NULL CHECK (role IN ('viewer', 'developer', 'member', 'admin')),
    project         text,
    environment     text,
    environment_ref text GENERATED ALWAYS AS (nullif(environment, '')) STORED,
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_by      text NOT NULL,
    FOREIGN KEY (org_id, environment_ref) REFERENCES environments (org_id, name),
    CHECK (num_nonnulls(user_id, group_id) = 1),
    CHECK (role <> 'admin' OR (project IS NULL AND environment IS NULL))
);
CREATE INDEX grants_user ON grants (user_id);
CREATE INDEX grants_group ON grants (group_id);
CREATE UNIQUE INDEX grants_unique ON grants (org_id, coalesce(user_id, 0), coalesce(group_id, 0), role,
    (project IS NULL), coalesce(project, ''), (environment IS NULL), coalesce(environment, ''));

CREATE TABLE sso_config (
    org_id          bigint PRIMARY KEY REFERENCES orgs ON DELETE CASCADE,
    enabled         boolean NOT NULL,
    issuer          text NOT NULL,
    client_id       text NOT NULL,
    client_secret   bytea NOT NULL, -- encrypted
    label           text NOT NULL,
    allowed_domains text[] NOT NULL,
    groups_claim    text NOT NULL,
    default_role    text NOT NULL CHECK (default_role IN ('none', 'viewer', 'developer', 'member')),
    require_sso     boolean NOT NULL
);

CREATE TABLE identities (
    org_id  bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    issuer  text NOT NULL,
    subject text NOT NULL,
    user_id bigint NOT NULL REFERENCES users ON DELETE CASCADE,
    PRIMARY KEY (org_id, issuer, subject),
    UNIQUE (user_id, issuer)
);

CREATE TABLE sso_states (
    state_hash   bytea PRIMARY KEY,
    browser_hash bytea NOT NULL,
    org_id       bigint NOT NULL REFERENCES orgs ON DELETE CASCADE,
    issuer       text NOT NULL,
    nonce        text NOT NULL,
    verifier     text NOT NULL,
    return_to    text NOT NULL,
    expires_at   timestamptz NOT NULL
);
CREATE INDEX sso_states_expiry ON sso_states (expires_at);

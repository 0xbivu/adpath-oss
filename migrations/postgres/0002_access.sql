CREATE TABLE access_accounts (
    username TEXT PRIMARY KEY NOT NULL,
    password_hash TEXT NOT NULL,
    administrator BIGINT NOT NULL CHECK (administrator IN (0, 1)),
    active BIGINT NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    revision BIGINT NOT NULL DEFAULT 1
);

CREATE UNIQUE INDEX access_single_administrator ON access_accounts(administrator) WHERE administrator = 1;

CREATE TABLE access_memberships (
    id TEXT NOT NULL UNIQUE,
    project TEXT NOT NULL REFERENCES projects(id),
    username TEXT NOT NULL REFERENCES access_accounts(username),
    role TEXT NOT NULL CHECK (role IN ('analyst', 'reviewer', 'viewer')),
    PRIMARY KEY (project, username)
);

CREATE INDEX access_memberships_by_user ON access_memberships(username, project);

CREATE TABLE access_credentials (
    id TEXT PRIMARY KEY NOT NULL,
    digest TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL REFERENCES access_accounts(username),
    revision BIGINT NOT NULL,
    membership TEXT REFERENCES access_memberships(id) ON DELETE CASCADE,
    expires_at BIGINT NOT NULL,
    revoked_at BIGINT
);

CREATE INDEX access_credentials_by_membership ON access_credentials(membership);
CREATE INDEX access_credentials_by_expiry ON access_credentials(expires_at);

CREATE TABLE access_login_window (
    singleton BIGINT PRIMARY KEY NOT NULL CHECK (singleton = 1),
    window_start BIGINT NOT NULL,
    attempts BIGINT NOT NULL
);

CREATE TABLE access_audit (
    id TEXT PRIMARY KEY NOT NULL,
    actor TEXT,
    action TEXT NOT NULL,
    subject TEXT,
    project TEXT,
    recorded_at BIGINT NOT NULL
);

CREATE INDEX access_audit_recent ON access_audit(recorded_at DESC, id);

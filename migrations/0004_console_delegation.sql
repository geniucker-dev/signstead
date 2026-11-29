ALTER TABLE console_users
    ADD COLUMN instance_admin boolean NOT NULL DEFAULT false,
    ADD COLUMN disabled_at timestamptz;
UPDATE console_users SET instance_admin = true;

CREATE TABLE project_admins (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES console_users,
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX project_admins_by_user ON project_admins (user_id, project_id);

CREATE TABLE console_invites (
    digest bytea PRIMARY KEY,
    id uuid UNIQUE NOT NULL,
    email text NOT NULL,
    issuer_id uuid NOT NULL REFERENCES console_users,
    instance_admin boolean NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '7 days',
    consumed_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX console_invites_by_issuer ON console_invites (issuer_id) WHERE consumed_at IS NULL AND revoked_at IS NULL;
CREATE INDEX console_invites_by_email ON console_invites (email) WHERE consumed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE console_invite_projects (
    invite_id uuid NOT NULL REFERENCES console_invites (id),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    PRIMARY KEY (invite_id, project_id)
);

CREATE TABLE console_recoveries (
    user_id uuid PRIMARY KEY REFERENCES console_users,
    digest bytea UNIQUE NOT NULL,
    expires_at timestamptz NOT NULL
);

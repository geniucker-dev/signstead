CREATE TABLE passkeys (
    id uuid PRIMARY KEY,
    project_id uuid,
    scope uuid GENERATED ALWAYS AS (coalesce(project_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED,
    user_id uuid NOT NULL,
    console_user_id uuid GENERATED ALWAYS AS (CASE WHEN project_id IS NULL THEN user_id END) STORED,
    rp text NOT NULL,
    credential_id bytea NOT NULL,
    credential jsonb NOT NULL,
    name text NOT NULL,
    UNIQUE (scope,rp,credential_id),
    FOREIGN KEY (console_user_id) REFERENCES console_users ON DELETE CASCADE,
    FOREIGN KEY (project_id,user_id) REFERENCES project_users ON DELETE CASCADE
);
CREATE INDEX passkeys_owner ON passkeys (scope,rp,user_id);

CREATE TABLE passkey_ceremonies (
    digest bytea PRIMARY KEY,
    scope uuid NOT NULL,
    rp text NOT NULL,
    browser_digest bytea NOT NULL,
    session_digest bytea,
    user_id uuid,
    purpose text NOT NULL CHECK (purpose IN ('register','discover','email','reauthenticate')),
    state jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '5 minutes'
);
CREATE INDEX passkey_ceremonies_expiry ON passkey_ceremonies (expires_at);
CREATE INDEX passkey_ceremonies_scope ON passkey_ceremonies (scope);
ALTER TABLE console_users ADD COLUMN passkeys_valid_after timestamptz NOT NULL DEFAULT '-infinity';
ALTER TABLE project_users ADD COLUMN passkeys_valid_after timestamptz NOT NULL DEFAULT '-infinity';
ALTER TABLE console_recoveries ADD COLUMN revoke_passkeys boolean NOT NULL DEFAULT false;

CREATE TABLE project_recoveries (
    project_id uuid NOT NULL,
    user_id uuid NOT NULL,
    digest bytea NOT NULL,
    revoke_passkeys boolean NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '30 minutes',
    PRIMARY KEY (project_id,user_id),
    UNIQUE (project_id,digest),
    FOREIGN KEY (project_id,user_id) REFERENCES project_users ON DELETE CASCADE
);

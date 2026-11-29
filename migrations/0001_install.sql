CREATE TABLE console_users (
    id uuid PRIMARY KEY,
    email text UNIQUE NOT NULL,
    password_hash text NOT NULL
);
CREATE TABLE bootstrap (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    digest bytea NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE TABLE console_sessions (
    digest bytea PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES console_users,
    authenticated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '7 days'
);
CREATE TABLE projects (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    host text UNIQUE NOT NULL,
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'active', 'retired')),
    issuer text UNIQUE,
    probe text NOT NULL,
    activated_at timestamptz,
    CHECK ((state = 'draft' AND issuer IS NULL AND activated_at IS NULL) OR
           (state <> 'draft' AND issuer IS NOT NULL AND issuer = 'https://' || host AND activated_at IS NOT NULL))
);
CREATE TABLE signing_keys (
    project_id uuid PRIMARY KEY REFERENCES projects,
    kid uuid UNIQUE NOT NULL,
    kek_version integer NOT NULL CHECK (kek_version = 1),
    encrypted_key bytea NOT NULL,
    jwk jsonb NOT NULL
);
CREATE TABLE project_users (
    project_id uuid NOT NULL REFERENCES projects,
    id uuid NOT NULL,
    email text NOT NULL,
    password_hash text NOT NULL,
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, email)
);
CREATE TABLE invites (
    project_id uuid NOT NULL REFERENCES projects,
    digest bytea NOT NULL,
    email text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '7 days',
    consumed_at timestamptz,
    PRIMARY KEY (project_id, digest)
);
CREATE TABLE project_sessions (
    project_id uuid NOT NULL,
    digest bytea NOT NULL,
    user_id uuid NOT NULL,
    authenticated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '30 days',
    PRIMARY KEY (project_id, digest),
    UNIQUE (project_id, user_id, digest),
    FOREIGN KEY (project_id, user_id) REFERENCES project_users
);
CREATE TABLE clients (
    project_id uuid NOT NULL REFERENCES projects,
    id uuid NOT NULL,
    name text NOT NULL,
    redirect_uri text NOT NULL,
    login_uri text NOT NULL,
    secret_digest bytea NOT NULL,
    PRIMARY KEY (project_id, id)
);
CREATE TABLE website_grants (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    user_id uuid NOT NULL,
    PRIMARY KEY (project_id, client_id, user_id),
    FOREIGN KEY (project_id, client_id) REFERENCES clients,
    FOREIGN KEY (project_id, user_id) REFERENCES project_users
);
CREATE TABLE authorizations (
    project_id uuid NOT NULL,
    digest bytea NOT NULL,
    client_id uuid NOT NULL,
    browser_digest bytea NOT NULL,
    request jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '5 minutes',
    PRIMARY KEY (project_id, digest),
    FOREIGN KEY (project_id, client_id) REFERENCES clients
);
CREATE TABLE authorization_codes (
    project_id uuid NOT NULL,
    digest bytea NOT NULL,
    client_id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_digest bytea NOT NULL,
    request jsonb NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '90 seconds',
    PRIMARY KEY (project_id, digest),
    FOREIGN KEY (project_id, client_id) REFERENCES clients,
    FOREIGN KEY (project_id, user_id, session_digest) REFERENCES project_sessions (project_id, user_id, digest) ON DELETE CASCADE
);
CREATE TABLE access_tokens (
    project_id uuid NOT NULL,
    digest bytea NOT NULL,
    client_id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_digest bytea NOT NULL,
    scope text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '5 minutes',
    PRIMARY KEY (project_id, digest),
    FOREIGN KEY (project_id, client_id) REFERENCES clients,
    FOREIGN KEY (project_id, user_id, session_digest) REFERENCES project_sessions (project_id, user_id, digest) ON DELETE CASCADE
);
CREATE TABLE audit_events (
    id uuid PRIMARY KEY,
    project_id uuid REFERENCES projects,
    actor_id uuid,
    action text NOT NULL,
    target text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

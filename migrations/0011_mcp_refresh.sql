ALTER TABLE mcp_clients ADD COLUMN allow_offline boolean NOT NULL DEFAULT false;
ALTER TABLE mcp_grants ADD COLUMN offline_approved boolean NOT NULL DEFAULT false;

CREATE TABLE mcp_refresh_families (
    project_id uuid NOT NULL,
    grant_id uuid NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '720 hours',
    PRIMARY KEY (project_id,grant_id),
    FOREIGN KEY (project_id,grant_id) REFERENCES mcp_grants ON DELETE CASCADE
);
CREATE INDEX mcp_refresh_family_expiry ON mcp_refresh_families (expires_at);

CREATE TABLE mcp_refresh_tokens (
    project_id uuid NOT NULL,
    digest bytea NOT NULL,
    grant_id uuid NOT NULL,
    previous_digest bytea,
    used_at timestamptz,
    PRIMARY KEY (project_id,digest),
    UNIQUE (project_id,grant_id,digest),
    FOREIGN KEY (project_id,grant_id) REFERENCES mcp_refresh_families ON DELETE CASCADE,
    FOREIGN KEY (project_id,grant_id,previous_digest)
        REFERENCES mcp_refresh_tokens (project_id,grant_id,digest)
);
CREATE UNIQUE INDEX mcp_refresh_current ON mcp_refresh_tokens (project_id,grant_id)
    WHERE used_at IS NULL;

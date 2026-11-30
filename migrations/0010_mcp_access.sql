CREATE TABLE mcp_resources (
    project_id uuid NOT NULL REFERENCES projects,
    id uuid NOT NULL,
    name text NOT NULL,
    uri text NOT NULL,
    secret_digest bytea NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    PRIMARY KEY (project_id,id),
    UNIQUE (project_id,uri)
);
CREATE TABLE mcp_scopes (
    project_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    description text NOT NULL,
    PRIMARY KEY (project_id,resource_id,scope),
    FOREIGN KEY (project_id,resource_id) REFERENCES mcp_resources
);
CREATE TABLE mcp_clients (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    resource_id uuid NOT NULL,
    name text NOT NULL,
    redirect_uri text NOT NULL,
    secret_digest bytea NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    PRIMARY KEY (project_id,id),
    UNIQUE (project_id,id,resource_id),
    FOREIGN KEY (project_id,resource_id) REFERENCES mcp_resources
);
CREATE TABLE mcp_client_scopes (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    PRIMARY KEY (project_id,client_id,scope),
    FOREIGN KEY (project_id,client_id,resource_id) REFERENCES mcp_clients (project_id,id,resource_id),
    FOREIGN KEY (project_id,resource_id,scope) REFERENCES mcp_scopes
);
CREATE TABLE mcp_user_scopes (
    project_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    user_id uuid NOT NULL,
    PRIMARY KEY (project_id,resource_id,scope,user_id),
    FOREIGN KEY (project_id,resource_id,scope) REFERENCES mcp_scopes,
    FOREIGN KEY (project_id,user_id) REFERENCES project_users ON DELETE CASCADE
);
CREATE TABLE mcp_group_scopes (
    project_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (project_id,resource_id,scope,group_id),
    FOREIGN KEY (project_id,resource_id,scope) REFERENCES mcp_scopes,
    FOREIGN KEY (project_id,group_id) REFERENCES project_groups ON DELETE CASCADE
);
CREATE VIEW mcp_user_scope_sources AS
    SELECT project_id,resource_id,scope,user_id,NULL::uuid AS group_id FROM mcp_user_scopes
    UNION ALL
    SELECT g.project_id,g.resource_id,g.scope,m.user_id,g.group_id
      FROM mcp_group_scopes g JOIN group_members m USING(project_id,group_id);
CREATE VIEW mcp_eligible_scopes AS
    SELECT DISTINCT s.project_id,s.resource_id,s.user_id,s.scope,c.client_id
      FROM mcp_user_scope_sources s JOIN mcp_client_scopes c USING(project_id,resource_id,scope)
      JOIN mcp_clients cl ON (cl.project_id,cl.id)=(c.project_id,c.client_id)
      JOIN mcp_resources r ON (r.project_id,r.id)=(c.project_id,c.resource_id)
      WHERE cl.enabled AND r.enabled;
CREATE TABLE mcp_requests (
    project_id uuid NOT NULL,
    digest bytea NOT NULL,
    browser_digest bytea NOT NULL,
    client_id uuid NOT NULL,
    request jsonb NOT NULL,
    user_id uuid,
    session_digest bytea,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes',
    PRIMARY KEY (project_id,digest),
    FOREIGN KEY (project_id,client_id) REFERENCES mcp_clients,
    FOREIGN KEY (project_id,user_id,session_digest) REFERENCES project_sessions (project_id,user_id,digest) ON DELETE CASCADE
);
CREATE TABLE mcp_grants (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    client_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scopes text[] NOT NULL,
    PRIMARY KEY (project_id,id),
    UNIQUE (project_id,user_id,client_id,resource_id),
    UNIQUE (project_id,id,user_id),
    FOREIGN KEY (project_id,user_id) REFERENCES project_users ON DELETE CASCADE,
    FOREIGN KEY (project_id,client_id,resource_id) REFERENCES mcp_clients (project_id,id,resource_id)
);
CREATE TABLE mcp_codes (
    project_id uuid NOT NULL,
    digest bytea NOT NULL,
    grant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_digest bytea NOT NULL,
    request jsonb NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '90 seconds',
    PRIMARY KEY (project_id,digest),
    FOREIGN KEY (project_id,grant_id,user_id) REFERENCES mcp_grants (project_id,id,user_id) ON DELETE CASCADE,
    FOREIGN KEY (project_id,user_id,session_digest) REFERENCES project_sessions (project_id,user_id,digest) ON DELETE CASCADE
);
CREATE TABLE mcp_tokens (
    project_id uuid NOT NULL,
    digest bytea NOT NULL,
    grant_id uuid NOT NULL,
    scopes text[] NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes',
    PRIMARY KEY (project_id,digest),
    FOREIGN KEY (project_id,grant_id) REFERENCES mcp_grants ON DELETE CASCADE
);

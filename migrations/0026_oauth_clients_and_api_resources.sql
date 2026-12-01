LOCK TABLE projects, applications, clients, website_redirect_uris,
    website_grants, website_group_grants, website_consents,
    authorizations, authorization_codes, access_tokens,
    mcp_resources, mcp_scopes, mcp_clients, resource_client_redirect_uris,
    mcp_client_scopes, mcp_requests, mcp_grants, mcp_codes, mcp_tokens,
    mcp_refresh_families, mcp_refresh_tokens, mcp_user_scopes, mcp_group_scopes
    IN ACCESS EXCLUSIVE MODE;

DO $migration$
BEGIN
    IF EXISTS (SELECT FROM clients JOIN mcp_clients USING (project_id, id)) THEN
        RAISE EXCEPTION 'OAuth client IDs collide within a project';
    END IF;
END;
$migration$;

CREATE TABLE oauth_clients (
    project_id uuid NOT NULL REFERENCES projects,
    id uuid NOT NULL,
    name text NOT NULL,
    client_type text NOT NULL CHECK (client_type IN ('confidential_web', 'native_public')),
    token_auth_method text NOT NULL CHECK (token_auth_method IN ('client_secret_basic', 'client_secret_post', 'none')),
    secret_digest bytea,
    secret_revision uuid,
    previous_secret_digest bytea,
    previous_secret_expires_at timestamptz,
    enabled boolean NOT NULL DEFAULT true,
    revision uuid NOT NULL,
    oidc_enabled boolean NOT NULL,
    launch_url text,
    consent_mode text NOT NULL DEFAULT 'implicit' CHECK (consent_mode IN ('implicit', 'explicit')),
    allow_no_pkce boolean NOT NULL DEFAULT false,
    PRIMARY KEY (project_id, id),
    CHECK ((previous_secret_digest IS NULL) = (previous_secret_expires_at IS NULL)),
    CHECK (
        (client_type = 'confidential_web' AND secret_digest IS NOT NULL
            AND token_auth_method IN ('client_secret_basic', 'client_secret_post'))
        OR (client_type = 'native_public' AND secret_digest IS NULL AND previous_secret_digest IS NULL
            AND previous_secret_expires_at IS NULL AND token_auth_method = 'none')
    ),
    CHECK (oidc_enabled OR (launch_url IS NULL AND consent_mode = 'implicit' AND NOT allow_no_pkce)),
    CHECK (NOT allow_no_pkce OR (oidc_enabled AND client_type = 'confidential_web'
        AND token_auth_method = 'client_secret_post'))
);

INSERT INTO oauth_clients (
    project_id, id, name, client_type, token_auth_method, secret_digest, secret_revision,
    previous_secret_digest, previous_secret_expires_at, enabled, revision, oidc_enabled,
    launch_url, consent_mode, allow_no_pkce
)
SELECT c.project_id, c.id, a.name, c.client_type, c.token_auth_method, c.secret_digest, c.secret_revision,
    c.previous_secret_digest, c.previous_secret_expires_at, a.enabled, a.revision, true,
    a.launch_url, c.consent_mode, c.allow_no_pkce
FROM clients c JOIN applications a ON (a.project_id, a.id) = (c.project_id, c.application_id)
UNION ALL
SELECT project_id, id, name, client_type, token_auth_method, secret_digest, secret_revision,
    previous_secret_digest, previous_secret_expires_at, enabled, gen_random_uuid(), false,
    NULL, 'implicit', false
FROM mcp_clients;

CREATE TABLE client_redirect_uris (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    uri text COLLATE "C" NOT NULL,
    PRIMARY KEY (project_id, client_id, uri),
    FOREIGN KEY (project_id, client_id) REFERENCES oauth_clients ON DELETE CASCADE
);

INSERT INTO client_redirect_uris
SELECT project_id, client_id, uri FROM website_redirect_uris
UNION ALL
SELECT project_id, client_id, uri FROM resource_client_redirect_uris;

ALTER TABLE mcp_resources ADD COLUMN name text, ADD COLUMN enabled boolean, ADD COLUMN revision uuid,
    ADD COLUMN launch_url text;
UPDATE mcp_resources r SET name = a.name, enabled = a.enabled, revision = a.revision, launch_url = a.launch_url
FROM applications a WHERE (a.project_id, a.id) = (r.project_id, r.application_id);

DO $migration$
BEGIN
    IF EXISTS (
        SELECT FROM mcp_resources r JOIN applications a
          ON (a.project_id, a.id) = (r.project_id, r.application_id)
        WHERE (r.name COLLATE "C", r.enabled, r.revision)
            IS DISTINCT FROM (a.name COLLATE "C", a.enabled, a.revision)
            OR NOT (r.launch_url COLLATE "C" IS NOT DISTINCT FROM a.launch_url)
    ) THEN
        RAISE EXCEPTION 'API resource backfill did not preserve application details';
    END IF;
END;
$migration$;

ALTER TABLE mcp_resources
    ALTER COLUMN name SET NOT NULL,
    ALTER COLUMN enabled SET NOT NULL,
    ALTER COLUMN enabled SET DEFAULT true,
    ALTER COLUMN revision SET NOT NULL;
ALTER TABLE mcp_resources RENAME TO api_resources;

CREATE TABLE client_resource_access (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    allow_offline boolean NOT NULL DEFAULT false,
    PRIMARY KEY (project_id, client_id, resource_id),
    FOREIGN KEY (project_id, client_id) REFERENCES oauth_clients ON DELETE CASCADE,
    FOREIGN KEY (project_id, resource_id) REFERENCES api_resources ON DELETE CASCADE
);

CREATE INDEX client_resource_access_by_resource ON client_resource_access (project_id, resource_id, client_id);

INSERT INTO client_resource_access
SELECT project_id, id, resource_id, allow_offline FROM mcp_clients;

CREATE TABLE client_resource_scopes (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope text NOT NULL,
    PRIMARY KEY (project_id, client_id, resource_id, scope),
    FOREIGN KEY (project_id, client_id, resource_id) REFERENCES client_resource_access ON DELETE CASCADE,
    FOREIGN KEY (project_id, resource_id, scope) REFERENCES mcp_scopes ON DELETE CASCADE
);

CREATE INDEX client_resource_scopes_by_scope ON client_resource_scopes (project_id, resource_id, scope, client_id);

INSERT INTO client_resource_scopes
SELECT project_id, client_id, resource_id, scope FROM mcp_client_scopes;

CREATE OR REPLACE VIEW mcp_eligible_scopes AS
    SELECT DISTINCT s.project_id, s.resource_id, s.user_id, s.scope, c.client_id
    FROM mcp_user_scope_sources s JOIN client_resource_scopes c USING (project_id, resource_id, scope)
    JOIN client_resource_access a USING (project_id, client_id, resource_id)
    JOIN oauth_clients cl ON (cl.project_id, cl.id) = (a.project_id, a.client_id)
    JOIN api_resources r ON (r.project_id, r.id) = (a.project_id, a.resource_id)
    WHERE cl.enabled AND r.enabled;

ALTER TABLE mcp_requests ADD COLUMN resource_id uuid;
UPDATE mcp_requests q SET resource_id = c.resource_id
FROM mcp_clients c JOIN api_resources r ON (r.project_id, r.id) = (c.project_id, c.resource_id)
WHERE (q.project_id, q.client_id) = (c.project_id, c.id)
    AND r.uri COLLATE "C" = q.request->>'resource';
DELETE FROM mcp_requests WHERE resource_id IS NULL;
ALTER TABLE mcp_requests ALTER COLUMN resource_id SET NOT NULL;

CREATE INDEX mcp_requests_client_resource ON mcp_requests (project_id, client_id, resource_id);
CREATE INDEX mcp_grants_client_resource ON mcp_grants (project_id, client_id, resource_id);

-- Verify the copy and record live row counts before replacing any foreign keys.
DO $migration$
DECLARE
    child text;
    previous_counts jsonb := '{}';
    row_count bigint;
    live_tables text[] := ARRAY[
        'website_grants', 'website_group_grants', 'website_consents', 'authorizations',
        'authorization_codes', 'access_tokens', 'mcp_requests', 'mcp_grants', 'mcp_codes',
        'mcp_tokens', 'mcp_refresh_families', 'mcp_refresh_tokens', 'mcp_scopes',
        'mcp_user_scopes', 'mcp_group_scopes', 'api_resources', 'oauth_clients',
        'client_redirect_uris', 'client_resource_access', 'client_resource_scopes'
    ];
BEGIN
    IF (SELECT count(*) FROM applications) <>
           (SELECT count(*) FROM clients) + (SELECT count(*) FROM api_resources)
        OR (SELECT count(*) FROM oauth_clients) <>
           (SELECT count(*) FROM clients) + (SELECT count(*) FROM mcp_clients)
        OR (SELECT count(*) FROM client_redirect_uris) <>
           (SELECT count(*) FROM website_redirect_uris) + (SELECT count(*) FROM resource_client_redirect_uris)
        OR (SELECT count(*) FROM client_resource_access) <> (SELECT count(*) FROM mcp_clients)
        OR (SELECT count(*) FROM client_resource_scopes) <> (SELECT count(*) FROM mcp_client_scopes)
        OR EXISTS (
            SELECT FROM clients c JOIN applications a ON (a.project_id, a.id) = (c.project_id, c.application_id)
            LEFT JOIN oauth_clients n ON (n.project_id, n.id) = (c.project_id, c.id)
            WHERE (n.name COLLATE "C", n.client_type, n.token_auth_method, n.secret_digest, n.secret_revision,
                   n.previous_secret_digest, n.previous_secret_expires_at, n.enabled, n.revision, n.oidc_enabled,
                   n.launch_url COLLATE "C", n.consent_mode, n.allow_no_pkce)
                IS DISTINCT FROM
                  (a.name COLLATE "C", c.client_type, c.token_auth_method, c.secret_digest, c.secret_revision,
                   c.previous_secret_digest, c.previous_secret_expires_at, a.enabled, a.revision, true,
                   a.launch_url COLLATE "C", c.consent_mode, c.allow_no_pkce)
        )
        OR EXISTS (
            SELECT FROM mcp_clients c LEFT JOIN oauth_clients n USING (project_id, id)
            WHERE (n.name COLLATE "C", n.client_type, n.token_auth_method, n.secret_digest, n.secret_revision,
                   n.previous_secret_digest, n.previous_secret_expires_at, n.enabled, n.oidc_enabled)
                IS DISTINCT FROM
                  (c.name COLLATE "C", c.client_type, c.token_auth_method, c.secret_digest, c.secret_revision,
                   c.previous_secret_digest, c.previous_secret_expires_at, c.enabled, false)
        )
        OR EXISTS (
            (SELECT * FROM website_redirect_uris UNION ALL SELECT * FROM resource_client_redirect_uris)
            EXCEPT SELECT * FROM client_redirect_uris
        )
        OR EXISTS (
            SELECT project_id, id, resource_id, allow_offline FROM mcp_clients
            EXCEPT SELECT * FROM client_resource_access
        )
        OR EXISTS (SELECT * FROM mcp_client_scopes EXCEPT SELECT * FROM client_resource_scopes)
    THEN
        RAISE EXCEPTION 'OAuth client backfill did not preserve the existing configuration';
    END IF;

    FOREACH child IN ARRAY live_tables LOOP
        EXECUTE format('SELECT count(*) FROM %I', child) INTO row_count;
        previous_counts := previous_counts || jsonb_build_object(child, row_count);
    END LOOP;

    FOREACH child IN ARRAY ARRAY[
        'website_grants', 'website_group_grants', 'website_consents',
        'authorizations', 'authorization_codes', 'access_tokens'
    ] LOOP
        EXECUTE format(
            'ALTER TABLE %I DROP CONSTRAINT %I, ADD FOREIGN KEY (project_id, client_id)
             REFERENCES oauth_clients ON DELETE CASCADE',
            child, child || '_project_id_client_id_fkey');
    END LOOP;

    ALTER TABLE mcp_grants DROP CONSTRAINT mcp_grants_project_id_client_id_resource_id_fkey,
        ADD FOREIGN KEY (project_id, client_id, resource_id) REFERENCES client_resource_access ON DELETE CASCADE;
    ALTER TABLE mcp_requests DROP CONSTRAINT mcp_requests_project_id_client_id_fkey,
        ADD FOREIGN KEY (project_id, client_id, resource_id) REFERENCES client_resource_access ON DELETE CASCADE;
    ALTER TABLE api_resources DROP COLUMN application_id;

    DROP TABLE website_redirect_uris, resource_client_redirect_uris, mcp_client_scopes,
        mcp_clients, clients, applications;

    FOREACH child IN ARRAY live_tables LOOP
        EXECUTE format('SELECT count(*) FROM %I', child) INTO row_count;
        IF row_count <> (previous_counts->>child)::bigint THEN
            RAISE EXCEPTION 'OAuth migration changed the number of rows in %', child;
        END IF;
    END LOOP;
END;
$migration$;

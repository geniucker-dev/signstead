CREATE TABLE applications (
    project_id uuid NOT NULL REFERENCES projects,
    id uuid NOT NULL,
    name text NOT NULL,
    launch_url text,
    enabled boolean NOT NULL DEFAULT true,
    revision uuid NOT NULL,
    PRIMARY KEY (project_id, id)
);

ALTER TABLE clients
    ADD COLUMN application_id uuid,
    ADD COLUMN consent_mode text NOT NULL DEFAULT 'implicit'
        CHECK (consent_mode IN ('implicit', 'explicit')),
    ADD COLUMN client_type text NOT NULL DEFAULT 'confidential_web'
        CHECK (client_type IN ('confidential_web', 'native_public')),
    ALTER COLUMN secret_digest DROP NOT NULL,
    DROP CONSTRAINT clients_token_auth_method_check,
    ADD CONSTRAINT clients_credential_kind CHECK (
        (client_type = 'confidential_web' AND secret_digest IS NOT NULL
            AND token_auth_method IN ('client_secret_basic', 'client_secret_post'))
        OR
        (client_type = 'native_public' AND secret_digest IS NULL
            AND previous_secret_digest IS NULL AND previous_secret_expires_at IS NULL
            AND token_auth_method = 'none' AND NOT allow_no_pkce)
    );

ALTER TABLE mcp_resources ADD COLUMN application_id uuid;
ALTER TABLE mcp_clients
    ALTER COLUMN secret_digest DROP NOT NULL,
    ADD COLUMN client_type text NOT NULL DEFAULT 'confidential_web'
        CHECK (client_type IN ('confidential_web', 'native_public')),
    ADD COLUMN token_auth_method text NOT NULL DEFAULT 'client_secret_basic'
        CHECK (token_auth_method IN ('client_secret_basic', 'none')),
    ADD CONSTRAINT mcp_clients_credential_kind CHECK (
        (client_type = 'confidential_web' AND secret_digest IS NOT NULL
            AND token_auth_method = 'client_secret_basic')
        OR
        (client_type = 'native_public' AND secret_digest IS NULL
            AND previous_secret_digest IS NULL AND previous_secret_expires_at IS NULL
            AND token_auth_method = 'none')
    );

CREATE TABLE website_redirect_uris (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    uri text COLLATE "C" NOT NULL,
    PRIMARY KEY (project_id, client_id, uri),
    FOREIGN KEY (project_id, client_id) REFERENCES clients (project_id, id) ON DELETE CASCADE
);

CREATE TABLE resource_client_redirect_uris (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    uri text COLLATE "C" NOT NULL,
    PRIMARY KEY (project_id, client_id, uri),
    FOREIGN KEY (project_id, client_id) REFERENCES mcp_clients (project_id, id) ON DELETE CASCADE
);

CREATE TABLE website_consents (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    user_id uuid NOT NULL,
    scopes text[] NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (project_id, client_id, user_id),
    FOREIGN KEY (project_id, client_id) REFERENCES clients (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, user_id) REFERENCES project_users (project_id, id) ON DELETE CASCADE
);

UPDATE clients SET application_id = gen_random_uuid();
INSERT INTO applications (project_id, id, name, launch_url, enabled, revision)
    SELECT project_id, application_id, name, login_uri, true, gen_random_uuid() FROM clients;
INSERT INTO website_redirect_uris (project_id, client_id, uri)
    SELECT project_id, id, redirect_uri FROM clients;

UPDATE mcp_resources SET application_id = gen_random_uuid();
INSERT INTO applications (project_id, id, name, launch_url, enabled, revision)
    SELECT project_id, application_id, name, NULL, enabled, gen_random_uuid() FROM mcp_resources;
INSERT INTO resource_client_redirect_uris (project_id, client_id, uri)
    SELECT project_id, id, redirect_uri FROM mcp_clients;

DO $migration$
BEGIN
    IF (SELECT count(*) FROM applications) <>
           (SELECT count(*) FROM clients) + (SELECT count(*) FROM mcp_resources)
        OR (SELECT count(*) FROM website_redirect_uris) <> (SELECT count(*) FROM clients)
        OR (SELECT count(*) FROM resource_client_redirect_uris) <> (SELECT count(*) FROM mcp_clients)
        OR EXISTS (
            SELECT 1 FROM clients c
            LEFT JOIN applications a ON (a.project_id, a.id) = (c.project_id, c.application_id)
            LEFT JOIN website_redirect_uris u ON (u.project_id, u.client_id) = (c.project_id, c.id)
            WHERE a.name COLLATE "C" IS DISTINCT FROM c.name
               OR a.launch_url COLLATE "C" IS DISTINCT FROM c.login_uri
               OR a.enabled IS DISTINCT FROM true OR u.uri IS DISTINCT FROM c.redirect_uri
        )
        OR EXISTS (
            SELECT 1 FROM mcp_resources r
            LEFT JOIN applications a ON (a.project_id, a.id) = (r.project_id, r.application_id)
            WHERE a.name COLLATE "C" IS DISTINCT FROM r.name
               OR a.launch_url IS NOT NULL OR a.enabled IS DISTINCT FROM r.enabled
        )
        OR EXISTS (
            SELECT 1 FROM mcp_clients c
            LEFT JOIN resource_client_redirect_uris u ON (u.project_id, u.client_id) = (c.project_id, c.id)
            WHERE u.uri IS DISTINCT FROM c.redirect_uri
        )
    THEN
        RAISE EXCEPTION 'Application backfill did not preserve the existing configuration';
    END IF;
END;
$migration$;

ALTER TABLE clients
    ALTER COLUMN application_id SET NOT NULL,
    ADD UNIQUE (project_id, application_id),
    ADD FOREIGN KEY (project_id, application_id) REFERENCES applications ON DELETE CASCADE;
ALTER TABLE mcp_resources
    ALTER COLUMN application_id SET NOT NULL,
    ADD UNIQUE (project_id, application_id),
    ADD FOREIGN KEY (project_id, application_id) REFERENCES applications ON DELETE CASCADE;

CREATE OR REPLACE VIEW mcp_eligible_scopes AS
    SELECT DISTINCT s.project_id, s.resource_id, s.user_id, s.scope, c.client_id
    FROM mcp_user_scope_sources s JOIN mcp_client_scopes c USING (project_id, resource_id, scope)
    JOIN mcp_clients cl ON (cl.project_id, cl.id) = (c.project_id, c.client_id)
    JOIN mcp_resources r ON (r.project_id, r.id) = (c.project_id, c.resource_id)
    JOIN applications a ON (a.project_id, a.id) = (r.project_id, r.application_id)
    WHERE cl.enabled AND a.enabled;

-- Configuration and live credentials belong to their registered client or resource.
-- Audit rows have no such foreign key and survive deletion.
DO $migration$
DECLARE
    fk record;
BEGIN
    FOR fk IN
        SELECT conrelid::regclass AS child, conname, pg_get_constraintdef(oid) AS definition
        FROM pg_constraint
        WHERE contype = 'f' AND confdeltype = 'a'
          AND confrelid IN ('clients'::regclass, 'mcp_clients'::regclass,
                           'mcp_resources'::regclass, 'mcp_scopes'::regclass)
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I %s ON DELETE CASCADE',
                       fk.child, fk.conname, fk.conname, fk.definition);
    END LOOP;
END;
$migration$;

ALTER TABLE clients DROP COLUMN name, DROP COLUMN login_uri, DROP COLUMN redirect_uri;
ALTER TABLE mcp_resources DROP COLUMN name, DROP COLUMN enabled;
ALTER TABLE mcp_clients DROP COLUMN redirect_uri;

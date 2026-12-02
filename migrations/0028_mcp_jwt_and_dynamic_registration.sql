LOCK TABLE projects, api_resources, oauth_clients, client_redirect_uris,
    client_resource_access, client_resource_scopes, mcp_requests, mcp_grants,
    mcp_codes, mcp_tokens, mcp_refresh_families, mcp_refresh_tokens
    IN ACCESS EXCLUSIVE MODE;

ALTER TABLE api_resources
    ALTER COLUMN secret_digest DROP NOT NULL,
    ADD COLUMN access_token_format text NOT NULL DEFAULT 'opaque'
        CHECK (access_token_format IN ('opaque', 'jwt')),
    ADD COLUMN jwt_include_email boolean NOT NULL DEFAULT false,
    ADD COLUMN allow_dynamic_registration boolean NOT NULL DEFAULT false,
    ADD COLUMN allow_dynamic_offline boolean NOT NULL DEFAULT false,
    ADD CHECK ((access_token_format = 'opaque' AND secret_digest IS NOT NULL)
        OR (access_token_format = 'jwt' AND secret_digest IS NULL AND secret_revision IS NULL
            AND previous_secret_digest IS NULL AND previous_secret_expires_at IS NULL)),
    ADD CHECK (access_token_format = 'jwt' OR NOT jwt_include_email),
    ADD CHECK (allow_dynamic_registration OR NOT allow_dynamic_offline);

ALTER TABLE oauth_clients
    ADD COLUMN dynamic boolean NOT NULL DEFAULT false,
    ADD COLUMN dynamic_approved boolean NOT NULL DEFAULT false,
    ADD COLUMN dynamic_allow_offline boolean NOT NULL DEFAULT false,
    ADD COLUMN dynamic_requested_scopes text[] CHECK (dynamic OR dynamic_requested_scopes IS NULL),
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD CHECK (NOT dynamic OR NOT oidc_enabled),
    ADD CHECK (dynamic OR NOT dynamic_approved),
    ADD CHECK (dynamic OR NOT dynamic_allow_offline);

CREATE INDEX oauth_clients_unapproved_dynamic_created
    ON oauth_clients (created_at) WHERE dynamic AND NOT dynamic_approved;

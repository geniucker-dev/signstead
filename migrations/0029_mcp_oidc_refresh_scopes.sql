LOCK TABLE mcp_refresh_families IN ACCESS EXCLUSIVE MODE;

ALTER TABLE mcp_refresh_families
    ADD COLUMN oidc_scopes text[] NOT NULL DEFAULT '{}',
    ADD CHECK (
        oidc_scopes <@ ARRAY['openid', 'profile', 'email']::text[]
        AND (cardinality(oidc_scopes) = 0 OR 'openid' = ANY(oidc_scopes))
    );

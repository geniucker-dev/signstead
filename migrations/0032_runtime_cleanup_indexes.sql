CREATE INDEX mcp_pat_cleanup
    ON mcp_personal_tokens (
        (public_jwk IS NOT NULL),
        (LEAST(expires_at, revoked_at)),
        id
    );

CREATE INDEX projects_draft_domain_expiry
    ON projects (domain_expires_at)
    WHERE state = 'draft';

ALTER TABLE projects ALTER COLUMN host DROP NOT NULL;
ALTER TABLE projects DROP CONSTRAINT projects_state_check, DROP CONSTRAINT projects_check;
ALTER TABLE projects
    ADD COLUMN candidate_host text,
    ADD COLUMN domain_external boolean NOT NULL DEFAULT false,
    ADD COLUMN domain_verified boolean NOT NULL DEFAULT false,
    ADD COLUMN domain_expires_at timestamptz,
    ADD COLUMN domain_txt_digest bytea,
    ADD CONSTRAINT projects_state_check CHECK (state IN ('draft','active','suspended','retired')),
    ADD CONSTRAINT projects_issuer_check CHECK (
        (state = 'draft' AND issuer IS NULL AND activated_at IS NULL)
        OR (state <> 'draft' AND host IS NOT NULL AND issuer IS NOT NULL
            AND issuer = 'https://' || host AND activated_at IS NOT NULL)
    );
UPDATE projects SET candidate_host=host, domain_verified=true,
    domain_expires_at=CASE WHEN state='draft' THEN clock_timestamp()+interval '24 hours' END;
ALTER TABLE projects ADD CONSTRAINT projects_draft_claim_check CHECK (
    state <> 'draft' OR ((host IS NULL) = (domain_expires_at IS NULL))
);

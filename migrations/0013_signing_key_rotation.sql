ALTER TABLE signing_keys
    DROP CONSTRAINT signing_keys_pkey,
    ADD PRIMARY KEY (project_id,kid),
    ALTER COLUMN encrypted_key DROP NOT NULL,
    ADD COLUMN state text NOT NULL DEFAULT 'active',
    ADD COLUMN published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN last_token_expires bigint NOT NULL DEFAULT 0,
    ADD COLUMN retire_after bigint,
    ADD CONSTRAINT signing_key_lifecycle CHECK (
        (state IN ('next','active') AND encrypted_key IS NOT NULL AND retire_after IS NULL)
        OR (state IN ('retiring','retired') AND encrypted_key IS NULL AND retire_after IS NOT NULL)
    );
CREATE UNIQUE INDEX signing_key_active ON signing_keys (project_id) WHERE state='active';
CREATE UNIQUE INDEX signing_key_next ON signing_keys (project_id) WHERE state='next';

ALTER TABLE clients
    ADD COLUMN secret_revision uuid,
    ADD COLUMN previous_secret_digest bytea,
    ADD COLUMN previous_secret_expires_at timestamptz,
    ADD CHECK ((previous_secret_digest IS NULL) = (previous_secret_expires_at IS NULL));

ALTER TABLE mcp_clients
    ADD COLUMN secret_revision uuid,
    ADD COLUMN previous_secret_digest bytea,
    ADD COLUMN previous_secret_expires_at timestamptz,
    ADD CHECK ((previous_secret_digest IS NULL) = (previous_secret_expires_at IS NULL));

ALTER TABLE mcp_resources
    ADD COLUMN secret_revision uuid,
    ADD COLUMN previous_secret_digest bytea,
    ADD COLUMN previous_secret_expires_at timestamptz,
    ADD CHECK ((previous_secret_digest IS NULL) = (previous_secret_expires_at IS NULL));

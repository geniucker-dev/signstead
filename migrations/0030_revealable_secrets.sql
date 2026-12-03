LOCK TABLE oauth_clients, api_resources IN ACCESS EXCLUSIVE MODE;

UPDATE oauth_clients
SET secret_revision = CASE
    WHEN secret_digest IS NOT NULL THEN COALESCE(secret_revision, id)
    ELSE NULL
END
WHERE (secret_digest IS NULL) <> (secret_revision IS NULL);

UPDATE api_resources
SET secret_revision = CASE
    WHEN secret_digest IS NOT NULL THEN COALESCE(secret_revision, id)
    ELSE NULL
END
WHERE (secret_digest IS NULL) <> (secret_revision IS NULL);

ALTER TABLE oauth_clients
    ADD COLUMN secret_kek_version integer REFERENCES kek_versions (version),
    ADD COLUMN secret_envelope bytea,
    ADD CONSTRAINT oauth_clients_secret_revision_presence
        CHECK ((secret_digest IS NULL) = (secret_revision IS NULL)),
    ADD CONSTRAINT oauth_clients_secret_envelope_pair
        CHECK ((secret_kek_version IS NULL) = (secret_envelope IS NULL)),
    ADD CONSTRAINT oauth_clients_secret_envelope_requires_digest
        CHECK (secret_envelope IS NULL OR secret_digest IS NOT NULL),
    ADD CONSTRAINT oauth_clients_dynamic_secret_unsealed
        CHECK (NOT dynamic OR secret_envelope IS NULL);

ALTER TABLE api_resources
    ADD COLUMN secret_kek_version integer REFERENCES kek_versions (version),
    ADD COLUMN secret_envelope bytea,
    ADD CONSTRAINT api_resources_secret_revision_presence
        CHECK ((secret_digest IS NULL) = (secret_revision IS NULL)),
    ADD CONSTRAINT api_resources_secret_envelope_pair
        CHECK ((secret_kek_version IS NULL) = (secret_envelope IS NULL)),
    ADD CONSTRAINT api_resources_secret_envelope_requires_digest
        CHECK (secret_envelope IS NULL OR secret_digest IS NOT NULL),
    ADD CONSTRAINT api_resources_jwt_secret_unsealed
        CHECK (access_token_format <> 'jwt' OR secret_envelope IS NULL);

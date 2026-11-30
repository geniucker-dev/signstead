ALTER TABLE kek_policy
    ADD COLUMN revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    ADD COLUMN previous_version integer REFERENCES kek_versions,
    ADD COLUMN passkey_decoy_envelope bytea,
    ADD CHECK ((revision = 0) = (previous_version IS NULL)),
    ADD CHECK (previous_version <> version);

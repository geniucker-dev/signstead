ALTER TABLE signing_keys
    DROP CONSTRAINT signing_keys_kek_version_check,
    ADD CHECK (kek_version > 0);
ALTER TABLE projects
    ADD COLUMN domain_txt_kek_version integer NOT NULL DEFAULT 1 CHECK (domain_txt_kek_version > 0);
CREATE TABLE kek_versions (
    version integer PRIMARY KEY CHECK (version > 0),
    fingerprint bytea UNIQUE CHECK (octet_length(fingerprint) = 32)
);
INSERT INTO kek_versions (version) VALUES (1);
CREATE TABLE kek_policy (
    singleton boolean PRIMARY KEY CHECK (singleton),
    version integer NOT NULL REFERENCES kek_versions
);
INSERT INTO kek_policy VALUES (true,1);

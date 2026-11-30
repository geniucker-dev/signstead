-- The previous schema did not reliably retain the issuer for pending links.
DELETE FROM project_recoveries;
ALTER TABLE project_recoveries ADD COLUMN issuer_id uuid NOT NULL REFERENCES console_users(id);
CREATE INDEX project_recoveries_issuer ON project_recoveries (issuer_id,project_id);

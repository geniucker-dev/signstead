ALTER TABLE projects ADD COLUMN domain_revision uuid NOT NULL DEFAULT gen_random_uuid();

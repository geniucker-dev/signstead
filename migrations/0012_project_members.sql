ALTER TABLE project_users ADD COLUMN disabled_at timestamptz;
ALTER TABLE invites
    ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN revoked_at timestamptz,
    ADD COLUMN replaced boolean NOT NULL DEFAULT false,
    ADD COLUMN days integer NOT NULL DEFAULT 7 CHECK (days BETWEEN 1 AND 30),
    ADD UNIQUE (project_id,id);
CREATE INDEX member_invites_by_email ON invites (project_id,email);
CREATE TABLE member_invite_batches (
    project_id uuid NOT NULL REFERENCES projects,
    id uuid NOT NULL,
    PRIMARY KEY (project_id,id)
);
ALTER TABLE authorizations ADD COLUMN member_id uuid;
ALTER TABLE authorizations ADD FOREIGN KEY (project_id,member_id) REFERENCES project_users;

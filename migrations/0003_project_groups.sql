CREATE TABLE project_groups (
    project_id uuid NOT NULL REFERENCES projects,
    id uuid NOT NULL,
    name text NOT NULL,
    PRIMARY KEY (project_id, id)
);
CREATE UNIQUE INDEX project_groups_name ON project_groups (project_id, lower(name));

CREATE TABLE group_members (
    project_id uuid NOT NULL,
    group_id uuid NOT NULL,
    user_id uuid NOT NULL,
    PRIMARY KEY (project_id, group_id, user_id),
    FOREIGN KEY (project_id, group_id) REFERENCES project_groups ON DELETE CASCADE,
    FOREIGN KEY (project_id, user_id) REFERENCES project_users
);
CREATE INDEX group_members_by_user ON group_members (project_id, user_id, group_id);

CREATE TABLE website_group_grants (
    project_id uuid NOT NULL,
    client_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (project_id, client_id, group_id),
    FOREIGN KEY (project_id, client_id) REFERENCES clients,
    FOREIGN KEY (project_id, group_id) REFERENCES project_groups ON DELETE CASCADE
);
CREATE INDEX website_group_grants_by_group ON website_group_grants (project_id, group_id, client_id);

CREATE TABLE invite_groups (
    project_id uuid NOT NULL,
    invite_digest bytea NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (project_id, invite_digest, group_id),
    FOREIGN KEY (project_id, invite_digest) REFERENCES invites ON DELETE CASCADE,
    FOREIGN KEY (project_id, group_id) REFERENCES project_groups ON DELETE CASCADE
);
CREATE INDEX invite_groups_by_group ON invite_groups (project_id, group_id);

CREATE VIEW website_access_sources AS
    SELECT project_id, client_id, user_id, NULL::uuid AS group_id FROM website_grants
    UNION ALL
    SELECT g.project_id, g.client_id, m.user_id, g.group_id
    FROM website_group_grants g JOIN group_members m USING (project_id, group_id);

CREATE INDEX website_grants_by_user ON website_grants (project_id, user_id, client_id);
CREATE INDEX authorization_codes_by_website ON authorization_codes (project_id, client_id, user_id);
CREATE INDEX access_tokens_by_website ON access_tokens (project_id, client_id, user_id);

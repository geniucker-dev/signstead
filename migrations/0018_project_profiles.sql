ALTER TABLE project_users
    ADD COLUMN display_name text CHECK (char_length(display_name) BETWEEN 1 AND 100),
    ADD COLUMN username text CHECK (
        username ~ '^[a-z0-9][a-z0-9._-]{1,46}[a-z0-9]$'
        AND username !~ '^member-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    ),
    ADD COLUMN profile_revision uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD CONSTRAINT project_users_username UNIQUE (project_id, username);

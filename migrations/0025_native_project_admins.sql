ALTER TABLE project_users
    ADD COLUMN role text NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin'));
CREATE INDEX project_users_active_admin ON project_users (project_id)
    WHERE role = 'admin' AND disabled_at IS NULL;

ALTER TABLE invites
    ADD COLUMN role text NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
    ADD COLUMN purpose text,
    ADD COLUMN issuer_instance_id uuid REFERENCES console_users(id),
    ADD COLUMN issuer_project_user_id uuid,
    ADD COLUMN request_id uuid,
    ADD FOREIGN KEY (project_id, issuer_project_user_id) REFERENCES project_users(project_id, id),
    ADD UNIQUE (project_id, request_id);
UPDATE invites SET purpose = 'legacy';
UPDATE invites SET revoked_at = clock_timestamp()
    WHERE consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced;
ALTER TABLE invites ALTER COLUMN purpose SET NOT NULL,
    ADD CHECK (
        (purpose = 'legacy' AND role = 'member' AND issuer_instance_id IS NULL AND issuer_project_user_id IS NULL)
        OR (purpose = 'member' AND role = 'member' AND issuer_instance_id IS NULL AND issuer_project_user_id IS NOT NULL)
        OR (purpose = 'coadmin' AND role = 'admin' AND issuer_instance_id IS NULL AND issuer_project_user_id IS NOT NULL)
        OR (purpose IN ('bootstrap', 'emergency') AND role = 'admin'
            AND issuer_instance_id IS NOT NULL AND issuer_project_user_id IS NULL)
    );
CREATE FUNCTION reject_legacy_invite() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR OLD.purpose <> 'legacy' THEN
        RAISE EXCEPTION 'legacy invites cannot be issued' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER invites_reject_legacy BEFORE INSERT OR UPDATE OF purpose ON invites
    FOR EACH ROW WHEN (NEW.purpose = 'legacy') EXECUTE FUNCTION reject_legacy_invite();
CREATE INDEX invites_by_instance_issuer ON invites (issuer_instance_id, project_id)
    WHERE issuer_instance_id IS NOT NULL;
CREATE INDEX invites_by_project_issuer ON invites (project_id, issuer_project_user_id)
    WHERE issuer_project_user_id IS NOT NULL;

-- Successful recovery consumes the row. Every outstanding old recovery loses its issuer.
DELETE FROM project_recoveries;
ALTER TABLE project_recoveries DROP COLUMN issuer_id,
    ADD COLUMN purpose text NOT NULL,
    ADD COLUMN issuer_instance_id uuid REFERENCES console_users(id),
    ADD COLUMN issuer_project_user_id uuid,
    ADD FOREIGN KEY (project_id, issuer_project_user_id) REFERENCES project_users(project_id, id),
    ADD CHECK (
        (purpose = 'member_reset' AND issuer_project_user_id IS NOT NULL AND issuer_instance_id IS NULL)
        OR (purpose = 'admin_emergency' AND issuer_instance_id IS NOT NULL AND issuer_project_user_id IS NULL)
    );
CREATE INDEX project_recoveries_by_instance_issuer ON project_recoveries (issuer_instance_id, project_id)
    WHERE issuer_instance_id IS NOT NULL;
CREATE INDEX project_recoveries_by_project_issuer ON project_recoveries (project_id, issuer_project_user_id)
    WHERE issuer_project_user_id IS NOT NULL;

ALTER TABLE audit_events ADD COLUMN actor_kind text, ADD COLUMN actor_label text;
-- Pre-0025 actions identify the actor's scope when UUIDs overlap. Unknown overlapping
-- actions stay unattributed. project_ref also retains scope for historical draft releases.
WITH actors AS (
    SELECT a.id, a.actor_id, c.instance_admin, c.email AS console_email, u.email AS project_email,
        CASE
            WHEN a.action LIKE 'oidc.%' OR a.action LIKE 'account.%' AND a.project_id IS NOT NULL
                OR a.action LIKE 'passkey.%' AND a.project_id IS NOT NULL
                OR a.action IN ('member.accepted', 'member.login', 'member.reauthenticated', 'group.invite_membership_added',
                    'member.recovery_completed', 'member.compromise_recovery_completed',
                    'mcp.consent_granted', 'mcp.offline_consent_granted', 'mcp.consent_denied',
                    'mcp.token_issued', 'mcp.token_refreshed', 'mcp.refresh_replay_revoked', 'mcp.refresh_revoked',
                    'mcp.connection_revoked', 'website.connection_revoked')
                THEN 'project'
            WHEN split_part(a.action, '.', 1) IN
                ('domain', 'console', 'application', 'member', 'group', 'secret', 'website', 'mcp')
                OR a.project_id IS NULL AND split_part(a.action, '.', 1) IN ('account', 'passkey')
                THEN 'console'
        END AS expected
    FROM audit_events a
    LEFT JOIN console_users c ON c.id = a.actor_id
    LEFT JOIN project_users u ON u.project_id = a.project_ref AND u.id = a.actor_id
), resolved AS (
    SELECT *, CASE
        WHEN actor_id IS NULL THEN 'system'
        WHEN project_email IS NOT NULL AND (expected = 'project'
            OR expected IS NULL AND console_email IS NULL) THEN 'project'
        WHEN console_email IS NOT NULL AND (expected = 'console'
            OR expected IS NULL AND project_email IS NULL)
            THEN CASE WHEN instance_admin THEN 'instance' ELSE 'legacy_console' END
        ELSE 'legacy_unknown'
    END AS kind FROM actors
)
UPDATE audit_events a SET actor_kind = r.kind, actor_label = CASE r.kind
    WHEN 'project' THEN r.project_email WHEN 'instance' THEN r.console_email
    WHEN 'legacy_console' THEN r.console_email END
FROM resolved r WHERE r.id = a.id;
ALTER TABLE audit_events ALTER COLUMN actor_kind SET NOT NULL,
    ADD CHECK (actor_kind IN ('instance', 'project', 'system', 'legacy_console', 'legacy_unknown'));

UPDATE console_invites i SET instance_admin = false
    WHERE EXISTS (SELECT FROM console_invite_projects x WHERE x.invite_id = i.id);
DROP TABLE console_invite_projects;
DELETE FROM console_invites i USING console_users u
    WHERE u.id = i.issuer_id AND (NOT i.instance_admin OR NOT u.instance_admin);
-- Removing the recipient would let an existing-account link create a new account.
UPDATE console_invites i SET revoked_at = clock_timestamp()
    FROM console_users u WHERE i.email = u.email AND NOT u.instance_admin
    AND i.consumed_at IS NULL AND i.revoked_at IS NULL;
DROP TABLE project_admins;
DELETE FROM passkey_ceremonies c USING console_users u
    WHERE c.scope = '00000000-0000-0000-0000-000000000000' AND NOT u.instance_admin
    AND (c.user_id = u.id OR EXISTS (
        SELECT FROM console_sessions s WHERE s.user_id = u.id AND s.digest = c.session_digest));
DELETE FROM console_sessions s USING console_users u WHERE u.id = s.user_id AND NOT u.instance_admin;
DELETE FROM console_recoveries r USING console_users u WHERE u.id = r.user_id AND NOT u.instance_admin;
-- The console-only generated foreign key cascades to that account's Passkeys.
DELETE FROM console_users WHERE NOT instance_admin;
ALTER TABLE console_users DROP COLUMN instance_admin;
ALTER TABLE console_invites DROP COLUMN instance_admin;

DO $$
BEGIN
    IF EXISTS (SELECT FROM project_users WHERE role <> 'member')
        OR EXISTS (SELECT FROM invites WHERE purpose <> 'legacy'
            OR consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced)
        OR EXISTS (SELECT FROM project_recoveries)
        OR EXISTS (SELECT FROM audit_events WHERE actor_kind IS NULL)
    THEN
        RAISE EXCEPTION 'native project administrator migration failed validation';
    END IF;
END;
$$;

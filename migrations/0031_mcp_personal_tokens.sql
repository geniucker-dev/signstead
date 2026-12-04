ALTER TABLE api_resources
    ADD COLUMN allow_personal_tokens boolean NOT NULL DEFAULT false;

CREATE FUNCTION mcp_is_pat_uuid(value uuid)
RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$
    SELECT left(value::text, 8) = '53535054'
       AND substr(value::text, 15, 1) = '8'
       AND substr(value::text, 20, 1) IN ('8', '9', 'a', 'b')
$$;

ALTER TABLE oauth_clients
    ADD CONSTRAINT oauth_clients_exclude_pat_ids
    CHECK (NOT mcp_is_pat_uuid(id));

ALTER TABLE signing_keys
    ADD CONSTRAINT signing_keys_exclude_pat_kids
    CHECK (NOT mcp_is_pat_uuid(kid));

CREATE FUNCTION mcp_valid_pat_scopes(value jsonb)
RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$
    SELECT CASE WHEN jsonb_typeof(value) = 'array' THEN
        jsonb_array_length(value) BETWEEN 1 AND 24
        AND NOT EXISTS (
            SELECT FROM jsonb_array_elements(value) AS e(item)
            WHERE jsonb_typeof(item) <> 'string'
               OR (item #>> '{}') COLLATE "C" !~ '^[A-Za-z0-9.:_-]{1,64}$'
               OR (item #>> '{}') IN ('openid','profile','email','offline_access')
        )
        AND value = (
            SELECT jsonb_agg(scope ORDER BY scope COLLATE "C")
            FROM (
                SELECT DISTINCT item COLLATE "C" AS scope
                FROM jsonb_array_elements_text(value) AS e(item)
            ) AS canonical
        )
    ELSE false END
$$;

CREATE TABLE mcp_personal_tokens (
    id uuid PRIMARY KEY CHECK (mcp_is_pat_uuid(id)),
    project_id uuid NOT NULL REFERENCES projects(id),
    user_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    name text NOT NULL CHECK (
        char_length(name) BETWEEN 1 AND 100
        AND name = btrim(name)
        AND name !~ '[[:cntrl:]]'
    ),
    scopes jsonb NOT NULL CHECK (mcp_valid_pat_scopes(scopes)),
    email_included boolean NOT NULL,
    token_digest bytea UNIQUE,
    kid uuid UNIQUE,
    public_jwk jsonb,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,

    FOREIGN KEY (project_id, user_id)
        REFERENCES project_users(project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, resource_id)
        REFERENCES api_resources(project_id, id) ON DELETE CASCADE,

    CHECK (expires_at - created_at IN
        (interval '168 hours', interval '720 hours', interval '2160 hours')),
    CHECK (last_used_at IS NULL OR
        (kid IS NULL AND last_used_at >= created_at AND last_used_at < expires_at)),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    CHECK (
        (kid IS NULL AND token_digest IS NOT NULL
            AND octet_length(token_digest) = 32
            AND public_jwk IS NULL AND NOT email_included)
        OR
        (kid IS NOT NULL AND kid = id AND token_digest IS NULL
            AND ((revoked_at IS NULL) = (public_jwk IS NOT NULL)))
    ),
    CHECK (
        public_jwk IS NULL OR (
            jsonb_typeof(public_jwk) = 'object'
            AND public_jwk ?& ARRAY['kty','use','alg','kid','n','e']
            AND public_jwk - ARRAY['kty','use','alg','kid','n','e'] = '{}'::jsonb
            AND public_jwk @> '{"kty":"RSA","use":"sig","alg":"RS256","e":"AQAB"}'
            AND public_jwk->'kid' = to_jsonb(kid::text)
            AND jsonb_typeof(public_jwk->'n') = 'string'
            -- PostgreSQL limits each regular expression repetition count to 255.
            AND (public_jwk->>'n') COLLATE "C" ~ '^[g-z0-9_-][A-Za-z0-9_-]{170}[A-Za-z0-9_-]{170}[Qw]$'
        )
    )
);

CREATE INDEX mcp_pat_member_resource_live
    ON mcp_personal_tokens (project_id, user_id, resource_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE INDEX mcp_pat_resource_live
    ON mcp_personal_tokens (project_id, resource_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE INDEX mcp_pat_project_jwt_live
    ON mcp_personal_tokens (project_id, expires_at)
    WHERE kid IS NOT NULL AND revoked_at IS NULL;

CREATE FUNCTION mcp_pat_before_member_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE mcp_personal_tokens
       SET revoked_at = clock_timestamp(), public_jwk = NULL
     WHERE project_id = OLD.project_id AND user_id = OLD.id
       AND revoked_at IS NULL;
    RETURN OLD;
END;
$$;

CREATE TRIGGER mcp_pat_member_delete
BEFORE DELETE ON project_users
FOR EACH ROW EXECUTE FUNCTION mcp_pat_before_member_delete();

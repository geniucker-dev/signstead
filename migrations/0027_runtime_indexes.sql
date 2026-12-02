CREATE INDEX authorization_codes_by_session ON authorization_codes (project_id, user_id, session_digest);
CREATE INDEX access_tokens_by_session ON access_tokens (project_id, user_id, session_digest);
CREATE INDEX mcp_codes_by_session ON mcp_codes (project_id, user_id, session_digest);
CREATE INDEX mcp_codes_by_grant ON mcp_codes (project_id, grant_id);
CREATE INDEX mcp_tokens_by_grant ON mcp_tokens (project_id, grant_id);
-- Migration 0026 already indexes mcp_requests (project_id, client_id, resource_id).

CREATE INDEX authorizations_expiry ON authorizations (expires_at);
CREATE INDEX authorization_codes_expiry ON authorization_codes (expires_at);
CREATE INDEX access_tokens_expiry ON access_tokens (expires_at);
CREATE INDEX mcp_requests_expiry ON mcp_requests (expires_at);
CREATE INDEX mcp_codes_expiry ON mcp_codes (expires_at);
CREATE INDEX mcp_tokens_expiry ON mcp_tokens (expires_at);
CREATE INDEX project_recoveries_expiry ON project_recoveries (expires_at);
CREATE INDEX console_recoveries_expiry ON console_recoveries (expires_at);
CREATE INDEX project_sessions_expiry ON project_sessions (expires_at);
CREATE INDEX project_sessions_last_seen ON project_sessions (last_seen);
CREATE INDEX console_sessions_expiry ON console_sessions (expires_at);
CREATE INDEX console_sessions_last_seen ON console_sessions (last_seen);

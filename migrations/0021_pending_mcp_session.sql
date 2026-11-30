-- Pending requests belong to the browser. Consent still requires the review
-- proof of the current session, and issued codes stay attached to that session.
ALTER TABLE mcp_requests DROP COLUMN user_id, DROP COLUMN session_digest;

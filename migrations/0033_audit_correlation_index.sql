CREATE INDEX audit_events_correlation
    ON audit_events (project_id, correlation_id, created_at DESC, id DESC)
    WHERE correlation_id IS NOT NULL;

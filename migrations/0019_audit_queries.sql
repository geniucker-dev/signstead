ALTER TABLE audit_events
    ADD COLUMN result text CHECK (result IN ('succeeded', 'denied')),
    ADD COLUMN correlation_id uuid,
    ADD COLUMN project_ref uuid;

UPDATE audit_events SET project_ref=project_id WHERE project_id IS NOT NULL;

CREATE INDEX audit_events_scope_order ON audit_events (project_id, created_at DESC, id DESC);

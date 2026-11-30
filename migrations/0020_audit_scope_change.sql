ALTER TABLE audit_events ADD COLUMN scope_change jsonb;

-- The 0019 writer always recorded a project UUID for this action and assigned a
-- correlation ID. Earlier writers could record a free-form name instead.
UPDATE audit_events
SET project_ref = CASE WHEN pg_input_is_valid(target, 'uuid') THEN target::uuid END
WHERE action = 'domain.draft_released' AND correlation_id IS NOT NULL AND project_ref IS NULL;

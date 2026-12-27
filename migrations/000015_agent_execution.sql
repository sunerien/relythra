-- +goose Up
-- Start the wall clock at the first claim, not when an alert was queued.
ALTER TABLE investigation_collection_jobs ADD COLUMN agent_deadline timestamptz;
CREATE UNIQUE INDEX agent_one_active_call ON tool_calls (investigation_id)
    WHERE tool_version='agent-v1' AND status='STARTED';
CREATE INDEX agent_recent_transitions ON investigation_transition_audits (occurred_at);
CREATE INDEX agent_recent_calls ON tool_calls (completed_at) WHERE tool_version='agent-v1';

-- +goose Down
-- Only for an isolated, drained database. Keep the immutable audit rows.
DROP INDEX agent_recent_calls;
DROP INDEX agent_recent_transitions;
DROP INDEX agent_one_active_call;
ALTER TABLE investigation_collection_jobs DROP COLUMN agent_deadline;

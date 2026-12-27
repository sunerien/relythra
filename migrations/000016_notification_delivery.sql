-- +goose Up
-- NULL message_id keeps pre-existing records read-only. Never backfill or
-- deliver historical reports on upgrade.
ALTER TABLE notifications
    ADD COLUMN message_id uuid,
    ADD COLUMN auto_attempt smallint,
    ADD COLUMN external_message_id text,
    ADD CONSTRAINT notification_attempt_budget CHECK (
        (message_id IS NULL AND auto_attempt IS NULL) OR
        (message_id IS NOT NULL AND auto_attempt IS NOT NULL AND auto_attempt BETWEEN 1 AND 3)
    );
CREATE INDEX notifications_dispatch_idx ON notifications(channel,target_ref,created_at,id)
    WHERE message_id IS NOT NULL AND status IN ('PENDING','SENDING');

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM notifications WHERE message_id IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot discard notification delivery history';
    END IF;
END;
$$;
-- +goose StatementEnd
DROP INDEX notifications_dispatch_idx;
ALTER TABLE notifications DROP CONSTRAINT notification_attempt_budget,
    DROP COLUMN external_message_id, DROP COLUMN auto_attempt, DROP COLUMN message_id;

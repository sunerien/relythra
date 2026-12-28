-- +goose Up
-- The latest bounded selection belongs to one investigation. Older incident
-- links and immutable evidence remain available for historical reports.
CREATE TABLE investigation_deployment_matches (
    investigation_id uuid PRIMARY KEY REFERENCES investigations(id) ON DELETE RESTRICT,
    window_start timestamptz NOT NULL,
    window_end timestamptz NOT NULL,
    match_total bigint NOT NULL CHECK (match_total >= 0),
    selected_ids uuid[] NOT NULL,
    CHECK (window_end > window_start AND window_end - window_start <= interval '24 hours'),
    CHECK (cardinality(selected_ids) = least(match_total, 100))
);

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    LOCK TABLE investigation_deployment_matches IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM investigation_deployment_matches) THEN
        RAISE EXCEPTION 'cannot discard recorded deployment matching windows';
    END IF;
END;
$$;
-- +goose StatementEnd
DROP TABLE investigation_deployment_matches;

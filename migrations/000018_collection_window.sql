-- +goose Up
-- The latest collection plan survives a crash before analysis. Completed
-- investigations also seal it in their immutable diagnosis manifest.
ALTER TABLE investigation_collection_jobs ADD COLUMN observation_plan jsonb
    CHECK (observation_plan IS NULL OR jsonb_typeof(observation_plan) = 'object');

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    LOCK TABLE investigation_collection_jobs IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM investigation_collection_jobs
               WHERE observation_plan IS NOT NULL AND diagnosis_snapshot->'deployment_coverage' IS NULL) THEN
        RAISE EXCEPTION 'cannot discard unsealed collection windows';
    END IF;
END;
$$;
-- +goose StatementEnd
ALTER TABLE investigation_collection_jobs DROP COLUMN observation_plan;
